//! Backup and restore, modelled on the official controller's: one file with
//! the settings plus a chosen amount of history (`days`: 0 settings only, N
//! days, -1 everything), automatic backups on a schedule keeping the newest N,
//! and restores that are staged and applied when apctl next starts. Unlike the
//! official controller's fixed built-in key, files are encrypted with a key the
//! operator supplies (AES-256-GCM); without a key they are written in clear.
//!
//! File layout (`.apb`):
//! - `APCTLBK1`, then a flags byte (bit 0: encrypted);
//! - encrypted: a 7-byte nonce prefix, then 1 MiB chunks, each sealed with
//!   AES-256-GCM under nonce = prefix | chunk counter (u32 BE) | last-chunk
//!   flag, with the 16-byte header as associated data, so reordering,
//!   truncation and tampering are all detected;
//! - the payload is a gzip-compressed tar of `manifest.json` (first) and the
//!   database snapshots `config.db`, and with history `metrics.db`, `logs.db`.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use axum::body::Body;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::{ApiError, AppState, Json, Path as UrlPath};
use crate::clock;
use crate::engine::SharedLive;
use crate::model::Ts;
use crate::store::{self, Db};

const MAGIC: &[u8; 8] = b"APCTLBK1";
const CHUNK: usize = 1 << 20;
const TAG: usize = 16;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The largest backup that can be uploaded.
const UPLOAD_LIMIT: u64 = 1 << 30;
/// Staged restores and uploads not used within this long are deleted.
const STAGING_TTL: Duration = Duration::from_secs(3600);
/// The files a backup may hold besides its manifest: never paths.
const DATABASES: [&str; 3] = ["config.db", "metrics.db", "logs.db"];
/// A backup's databases may unpack to at most this many times the size of
/// the backup file (or 64 MiB): SQLite files compress well, but nowhere near
/// as well as a crafted archive.
const MAX_RATIO: u64 = 100;

/// Where backups live and how they are sealed.
#[derive(Clone)]
pub struct Backups {
    pub data_dir: PathBuf,
    pub key: Option<[u8; 32]>,
    /// The schedule and the newest automatic backup, read once and then kept
    /// here by what changes them, rather than read again every minute.
    known: Arc<Mutex<Known>>,
}

#[derive(Default)]
struct Known {
    settings: Option<Settings>,
    /// When the newest automatic backup was made (0: none), once the
    /// directory has been read for it (`None`: not yet), deleted since or not.
    last_auto: Option<Ts>,
}

impl Backups {
    pub fn new(data_dir: PathBuf, key: Option<[u8; 32]>) -> Self {
        Backups { data_dir, key, known: Default::default() }
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The backup settings: the stored ones, read once (the defaults when
    /// none are stored). An error while they cannot be read: the schedule
    /// then makes and prunes nothing rather than act on the defaults.
    /// The lock is never held while the database or the directory is read.
    fn settings(&self, store: &store::Store) -> Result<Settings> {
        if let Some(s) = &self.known().settings {
            return Ok(s.clone());
        }
        // Settings saved meanwhile are newer than the ones read.
        let s = load_settings(store)?;
        Ok(self.known().settings.get_or_insert(s).clone())
    }

    /// When the newest automatic backup was made (0: none), deleted since or
    /// not: what [`LAST_AUTO`] says, or the newest one listed if newer. A time
    /// ahead of the clock (one set ahead once, then put right) counts for
    /// none: the schedule would wait for it to come, making no backup.
    fn last_auto(&self) -> Ts {
        let now = clock::now_ts();
        let past = |t: &Ts| *t <= now;
        if let Some(t) = self.known().last_auto.filter(past) {
            return t;
        }
        let noted = fs::read_to_string(self.dir().join(LAST_AUTO)).ok().and_then(|t| t.trim().parse().ok()).filter(past).unwrap_or(0);
        let found = list(self).iter().filter(|m| m.kind == Kind::Auto).map(|m| m.created).filter(past).fold(noted, Ts::max);
        // One made meanwhile is the newest.
        let mut k = self.known();
        let t = k.last_auto.filter(past).map_or(found, |t| t.max(found));
        k.last_auto = Some(t);
        t
    }

    pub fn dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }
    fn staging(&self) -> PathBuf {
        self.data_dir.join("restore")
    }
}

/// Reads a 32-byte key from a file holding 64 hex characters.
pub fn load_key(path: &Path) -> Result<[u8; 32]> {
    let text = fs::read_to_string(path).with_context(|| format!("reading backup key {}", path.display()))?;
    inform::parse_key(&text).context("the backup key must be 64 hex characters (32 bytes)")
}

// ---------------------------------------------------------------- sealing

fn nonce(prefix: &[u8; 7], counter: u32, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    n[7..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(last);
    n
}

/// Encrypts everything written to it in sealed chunks.
struct SealWriter<W: Write> {
    out: W,
    cipher: Aes256Gcm,
    header: Vec<u8>,
    prefix: [u8; 7],
    counter: u32,
    buf: Vec<u8>,
}

impl<W: Write> SealWriter<W> {
    fn new(out: W, key: &[u8; 32]) -> Result<Self> {
        Ok(Self::with_prefix(out, key, crate::random_bytes::<7>())?)
    }

    fn with_prefix(mut out: W, key: &[u8; 32], prefix: [u8; 7]) -> io::Result<Self> {
        let mut header = MAGIC.to_vec();
        header.push(1);
        header.extend_from_slice(&prefix);
        out.write_all(&header)?;
        // Room for the tag too: each chunk is sealed where it lies.
        Ok(SealWriter { out, cipher: Aes256Gcm::new(key.into()), header, prefix, counter: 0, buf: Vec::with_capacity(CHUNK + TAG) })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        let n = nonce(&self.prefix, self.counter, last);
        self.cipher
            .encrypt_in_place(&Nonce::try_from(&n[..]).expect("12 bytes"), &self.header, &mut self.buf)
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.out.write_all(&self.buf)?;
        self.counter = self.counter.checked_add(1).ok_or_else(|| io::Error::other("backup too large"))?;
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        self.seal(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for SealWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let take = (CHUNK - self.buf.len()).min(data.len());
        self.buf.extend_from_slice(&data[..take]);
        if self.buf.len() == CHUNK {
            self.seal(false)?;
        }
        Ok(take)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decrypts a sealed stream, failing on any tampering or truncation. Two
/// buffers take turns: the chunk being read (opened where it lies) and the
/// one after it, read ahead to know whether this one is the last.
struct OpenReader<R: Read> {
    inp: R,
    cipher: Aes256Gcm,
    header: Vec<u8>,
    prefix: [u8; 7],
    counter: u32,
    plain: Vec<u8>,
    pos: usize,
    ahead: Vec<u8>,
    done: bool,
}

/// Reads the next sealed chunk (or what is left) into `b`.
fn read_block<R: Read>(r: &mut R, b: &mut Vec<u8>) -> io::Result<()> {
    b.clear();
    r.take((CHUNK + TAG) as u64).read_to_end(b)?;
    Ok(())
}

impl<R: Read> OpenReader<R> {
    fn new(mut inp: R, key: &[u8; 32], header: Vec<u8>, prefix: [u8; 7]) -> io::Result<Self> {
        let mut ahead = Vec::with_capacity(CHUNK + TAG);
        read_block(&mut inp, &mut ahead)?;
        let plain = Vec::with_capacity(CHUNK + TAG);
        Ok(OpenReader { inp, cipher: Aes256Gcm::new(key.into()), header, prefix, counter: 0, plain, pos: 0, ahead, done: false })
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        std::mem::swap(&mut self.plain, &mut self.ahead);
        read_block(&mut self.inp, &mut self.ahead)?;
        let last = self.ahead.is_empty();
        let n = nonce(&self.prefix, self.counter, last);
        self.cipher
            .decrypt_in_place(&Nonce::try_from(&n[..]).expect("12 bytes"), &self.header, &mut self.plain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the backup is damaged, truncated or was made with a different key"))?;
        self.pos = 0;
        self.counter += 1;
        self.done = last;
        Ok(())
    }
}

impl<R: Read> Read for OpenReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plain.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = (self.plain.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Opens a backup file for reading its payload (gzip-compressed tar).
fn open_payload(path: &Path, key: Option<&[u8; 32]>) -> Result<Box<dyn Read>> {
    let mut f = BufReader::new(File::open(path)?);
    let mut head = [0u8; 9];
    f.read_exact(&mut head).context("not an apctl backup")?;
    if &head[..8] != MAGIC {
        bail!("not an apctl backup");
    }
    let gz: Box<dyn Read> = if head[8] & 1 == 1 {
        let key = key.ok_or_else(|| anyhow!("this backup is encrypted, but no backup key is configured"))?;
        let mut prefix = [0u8; 7];
        f.read_exact(&mut prefix)?;
        let mut header = head.to_vec();
        header.extend_from_slice(&prefix);
        Box::new(OpenReader::new(f, key, header, prefix)?)
    } else if key.is_some() {
        // With a key, only what was sealed with it is trusted: anyone who can
        // put a file in front of apctl could otherwise have it restored.
        bail!("this backup is not encrypted, but a backup key is configured: apctl only restores backups sealed with its key");
    } else {
        Box::new(f)
    };
    Ok(Box::new(flate2::read::GzDecoder::new(gz)))
}

// ---------------------------------------------------------------- content

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileInfo {
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub app: String,
    pub version: String,
    pub created: Ts,
    /// History kept: 0 settings only, N days, -1 everything.
    pub days: i64,
    pub files: std::collections::BTreeMap<String, FileInfo>,
}

/// What made a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Auto,
    Manual,
    PreRestore,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::Auto => "apctl-auto-",
            Kind::PreRestore => "apctl-prerestore-",
            Kind::Manual => "apctl-",
        }
    }
}

/// A backup's description, kept beside it (`<name>.json`) for listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub name: String,
    pub kind: Kind,
    pub version: String,
    pub created: Ts,
    pub days: i64,
    pub size: u64,
    pub encrypted: bool,
    /// The databases it holds ("config.db", "metrics.db", ...): a pre-restore
    /// copy (`days` -1) holds only those the restore replaced. Empty for a
    /// backup described before this was kept.
    #[serde(default)]
    pub files: Vec<String>,
}

fn sha256_file(path: &Path) -> Result<FileInfo> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok(FileInfo { size, sha256: hex::encode(h.finalize()) })
}

/// Hashes and counts what passes through to the file.
struct Hashing {
    out: File,
    hash: Sha256,
    size: u64,
}

impl Write for Hashing {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        let n = self.out.write(d)?;
        self.hash.update(&d[..n]);
        self.size += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// A snapshot copy, opened to be trimmed: it is thrown away if anything goes
/// wrong, so it needs no journal and no syncing.
fn scratch(p: &Path) -> Result<Connection> {
    let c = Connection::open(p)?;
    c.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY;")?;
    Ok(c)
}

/// A consistent copy of a live database.
fn snapshot(src: &Path, dst: &Path) -> Result<()> {
    let c = Connection::open_with_flags(src, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("opening {}", src.display()))?;
    c.execute_batch("PRAGMA busy_timeout=10000; PRAGMA temp_store=MEMORY;")?;
    c.execute("VACUUM INTO ?1", [dst.to_string_lossy()]).with_context(|| format!("copying {}", src.display()))?;
    Ok(())
}

/// A consistent copy of a live database for a backup without the history
/// older than `cutoff` (none: all of it). Clients that have a name (alias)
/// are kept whatever their age, as are open alerts, settings, keys, device
/// configs and acknowledgements, and the spectrum scans with any history (a
/// settings-only backup has none); login sessions never travel.
fn copy_for_backup(name: &str, src: &Path, dst: &Path, cutoff: Option<Ts>) -> Result<()> {
    match (name, cutoff) {
        ("config.db", Some(t)) => {
            // As retention does: an alert still open travels, so a restore neither raises it again
            // nor loses when it started.
            // Spectrum, never aged out but replaced, travels whole with any history (an AP's last
            // scan may be older than the days kept, yet within the week a plan reads); settings only, not at all.
            let take = |table: &str| match store::CONFIG_HISTORY.iter().find(|h| h.table == table) {
                Some(h) if h.keep.is_none() && t != Ts::MAX => Take::All,
                Some(h) => Take::Since(h.time),
                None if table == "sessions" => Take::Nothing,
                None if table == "clients" => Take::Unless(store::old_clients("live")),
                None if table == "alerts" => Take::Unless(store::OLD_ALERTS.into()),
                None => Take::All,
            };
            built(name, src, dst, t, take)
        }
        ("config.db", None) => {
            snapshot(src, dst)?;
            // The few session rows are overwritten in place.
            let c = scratch(dst)?;
            c.execute_batch("PRAGMA secure_delete=ON; DELETE FROM sessions;")?;
            Ok(())
        }
        // Every metric table in every tier.
        ("metrics.db", Some(t)) => {
            let metrics: Vec<String> = store::TABLES.iter().flat_map(|t| store::TIERS.iter().map(move |tier| format!("{}{}", t.name, tier.suffix))).collect();
            built(name, src, dst, t, |table| if metrics.iter().any(|m| m == table) { Take::Since("ts") } else { Take::All })
        }
        (_, cutoff) => {
            snapshot(src, dst)?;
            match cutoff {
                Some(t) if name == "logs.db" => trim_logs_db(dst, t),
                _ => Ok(()),
            }
        }
    }
}

/// Which rows of a table [`built`] copies.
enum Take {
    All,
    /// Those whose time, in this column, is the cutoff or later.
    Since(&'static str),
    /// Those this condition (on ?1, the cutoff; the live database is `live`)
    /// does not hold for.
    Unless(String),
    /// None: the table is made empty.
    Nothing,
}

/// A consistent copy of the live database `name` without the history older
/// than `t`: `take` says which rows of each table. It is built rather than
/// copied whole and trimmed: a daily backup reads a year of history, but writes
/// only what it keeps, and the copy has no free pages. A database with a
/// virtual table (logs.db's full-text index) cannot be built this way.
fn built(name: &str, src: &Path, dst: &Path, t: Ts, take: impl Fn(&str) -> Take) -> Result<()> {
    // As `scratch`, for the copy alone (unqualified, the journal mode would be
    // every attached database's).
    let mut c = Connection::open(dst)?;
    c.execute_batch("PRAGMA main.journal_mode=OFF; PRAGMA main.synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA busy_timeout=10000;")?;
    c.execute("ATTACH DATABASE ?1 AS live", [read_only_uri(src)]).with_context(|| format!("opening {}", src.display()))?;
    // One transaction: one consistent read of the live database.
    let tx = c.transaction()?;
    // The tables and their indexes as stored, then the rows, then the rest (a
    // trigger made first would fire on the copy's rows). Each index is made
    // before its table is filled, as VACUUM does: filled in order, it needs no
    // sort, which temp_store=MEMORY would hold whole in RAM.
    let objects: Vec<(String, String, String)> = tx
        .prepare("SELECT type, name, sql FROM live.sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite%' ORDER BY type NOT IN ('table', 'index'), rowid")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let (made, rest): (Vec<_>, Vec<_>) = objects.iter().partition(|(kind, ..)| kind == "table" || kind == "index");
    let make = |table: &str, sql: &str| -> Result<()> {
        if sql.starts_with("CREATE VIRTUAL") {
            bail!("{name}'s {table} cannot be copied for a backup: a virtual table");
        }
        // Unqualified, as stored: made in the copy.
        tx.execute_batch(sql).with_context(|| format!("copying {name}'s {table}"))
    };
    for (_, table, sql) in &made {
        make(table, sql)?;
    }
    for (_, table, _) in made.iter().filter(|(kind, ..)| kind == "table") {
        // Whole, SQLite copies the table's and its indexes' records as they are
        // stored, without decoding them, in index order (its transfer
        // optimisation); with a WHERE, row by row, decoded.
        let copy = format!("INSERT INTO main.\"{table}\" SELECT * FROM live.\"{table}\"");
        match take(table) {
            Take::All => tx.execute(&copy, [])?,
            // What a DELETE with the condition would keep: NULL is not true (an open alert's resolved_ts).
            Take::Unless(cond) => tx.execute(&format!("{copy} WHERE ({cond}) IS NOT TRUE"), [t])?,
            // The same rows whole when none is older: one probe, through the time column's index (spectrum, a
            // few rows a radio, has none: it comes here only for a settings-only backup, which takes none).
            Take::Since(time) => match tx.query_row(&format!("SELECT EXISTS (SELECT 1 FROM live.\"{table}\" WHERE \"{time}\" < ?1)"), [t], |r| r.get(0))? {
                true => tx.execute(&format!("{copy} WHERE \"{time}\" >= ?1"), [t])?,
                false => tx.execute(&copy, [])?,
            },
            Take::Nothing => 0,
        };
    }
    for (_, table, sql) in &rest {
        make(table, sql)?;
    }
    tx.commit()?;
    c.execute_batch("DETACH DATABASE live;")?;
    Ok(())
}

/// Drops the logs older than `t` from a copy of logs.db.
fn trim_logs_db(p: &Path, t: Ts) -> Result<()> {
    // What is deleted is overwritten in place, so the file need not be
    // rewritten to be rid of it: only when it frees much of the file
    // (zeroed pages would otherwise bloat the restored database, and
    // compress so well that the restore's size check could refuse it).
    let mut c = scratch(p)?;
    c.execute_batch("PRAGMA secure_delete=ON;")?;
    let tx = c.transaction()?;
    // A database from an older version may lack the table.
    if tx.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'logs'", [], |r| r.get::<_, i64>(0))? > 0 {
        trim_logs(&tx, t)?;
    }
    tx.commit()?;
    let pages = |pragma: &str| c.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, i64>(0));
    if pages("freelist_count")? * 4 > pages("page_count")? {
        // Into a file beside it, then over it: VACUUM in place builds the compacted
        // database in a temporary one first, which temp_store=MEMORY holds whole in RAM.
        let mut compact = p.as_os_str().to_owned();
        compact.push(".compact");
        let compact = PathBuf::from(compact);
        c.execute("VACUUM INTO ?1", [compact.to_string_lossy()])?;
        drop(c);
        fs::rename(&compact, p).with_context(|| format!("replacing {}", p.display()))?;
    }
    Ok(())
}

/// Drops the logs older than `t`. Their full-text index is built again from
/// the rows kept, rather than told of each row deleted by its trigger: that
/// would keep the deleted rows' entries in the copy, with a delete marker for
/// each, until segments are merged.
fn trim_logs(tx: &rusqlite::Transaction, t: Ts) -> Result<()> {
    if !tx.query_row("SELECT EXISTS (SELECT 1 FROM logs WHERE ts < ?1)", [t], |r| r.get::<_, bool>(0))? {
        return Ok(());
    }
    match tx.query_row("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'logs_ad'", [], |r| r.get::<_, String>(0)).optional()? {
        // The trigger goes back as it was, so the restored database keeps its index up to date.
        Some(trigger) => {
            tx.execute_batch("DROP TRIGGER logs_ad;")?;
            tx.execute("DELETE FROM logs WHERE ts < ?1", [t])?;
            tx.execute_batch(&trigger)?;
            tx.execute_batch("INSERT INTO logs_fts (logs_fts) VALUES ('rebuild');")?;
        }
        // A database without the index.
        None => {
            tx.execute("DELETE FROM logs WHERE ts < ?1", [t])?;
        }
    }
    Ok(())
}

/// `YYYYMMDD-HHMMSS` in UTC.
fn stamp(ts: Ts) -> String {
    let (y, m, d, h, mi, s) = wire::civil_from_secs(ts);
    format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}{s:02}")
}

/// One backup is written at a time (an automatic one may coincide with one
/// asked for), so each gets its own name.
static CREATING: Mutex<()> = Mutex::new(());

/// Writes a backup of the databases in `src_dir` and returns its description:
/// the settings alone (`days` 0), or with the history too.
pub fn create(b: &Backups, src_dir: &Path, kind: Kind, days: i64) -> Result<Meta> {
    let names: &[&str] = if days == 0 { &DATABASES[..1] } else { &DATABASES };
    create_of(b, src_dir, kind, days, names)
}

/// Writes a backup of the databases `names` in `src_dir` (those that exist).
fn create_of(b: &Backups, src_dir: &Path, kind: Kind, days: i64, names: &[&str]) -> Result<Meta> {
    let _one = CREATING.lock().unwrap_or_else(PoisonError::into_inner);
    let now = clock::now_ts();
    let dir = b.dir();
    fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".tmp-{now}-{}-{}", std::process::id(), crate::random_hex::<4>()));
    fs::create_dir(&tmp)?;
    // A name no other backup has: the time to the second, then a counter.
    let base = format!("{}{VERSION}-{}", kind.prefix(), stamp(now));
    let name = (1..)
        .map(|i| if i == 1 { format!("{base}.apb") } else { format!("{base}-{i}.apb") })
        .find(|n| !dir.join(n).exists() && !dir.join(format!("{n}.part")).exists())
        .expect("a free name");
    let part = dir.join(format!("{name}.part"));
    let result = (|| -> Result<Meta> {
        // Settings only drops all history; N days drops what is older; -1 keeps everything.
        let cutoff = match days {
            0 => Some(Ts::MAX),
            d if d > 0 => Some(now - d * 86400),
            _ => None,
        };
        for n in names {
            if src_dir.join(n).exists() {
                copy_for_backup(n, &src_dir.join(n), &tmp.join(n), cutoff)?;
            }
        }
        let mut files = std::collections::BTreeMap::new();
        for n in names {
            if tmp.join(n).exists() {
                files.insert(n.to_string(), sha256_file(&tmp.join(n))?);
            }
        }
        let manifest = Manifest { format: 1, app: "apctl".into(), version: VERSION.into(), created: now, days, files };
        {
            let out = BufWriter::new(fs::OpenOptions::new().write(true).create_new(true).open(&part)?);
            let sink = match &b.key {
                Some(k) => Sink::Sealed(Box::new(SealWriter::new(out, k)?)),
                None => {
                    let mut out = out;
                    out.write_all(MAGIC)?;
                    out.write_all(&[0])?;
                    Sink::Plain(out)
                }
            };
            let gz = flate2::write::GzEncoder::new(sink, flate2::Compression::default());
            let mut tar = tar::Builder::new(gz);
            let mj = serde_json::to_vec_pretty(&manifest)?;
            let mut h = tar::Header::new_gnu();
            h.set_size(mj.len() as u64);
            h.set_mode(0o600);
            h.set_mtime(now as u64);
            h.set_cksum();
            tar.append_data(&mut h, "manifest.json", mj.as_slice())?;
            for n in manifest.files.keys() {
                tar.append_path_with_name(tmp.join(n), n)?;
            }
            let gz = tar.into_inner()?;
            gz.finish()?.finish()?.sync_all()?;
        }
        // The description is in place, whole and synced, before the backup
        // is: a backup is never without one, and one left without its backup
        // (by a crash) is removed at the next start.
        let size = fs::metadata(&part)?.len();
        let files = manifest.files.into_keys().collect();
        let meta = Meta { name: name.clone(), kind, version: VERSION.into(), created: now, days, size, encrypted: b.key.is_some(), files };
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(tmp.join("meta.json"))?;
        f.write_all(&serde_json::to_vec_pretty(&meta)?)?;
        f.sync_all()?;
        fs::rename(tmp.join("meta.json"), dir.join(format!("{name}.json")))?;
        fs::rename(&part, dir.join(&name))?;
        sync_dir(&dir)?;
        // Noted once the backup is there for good: a failed one is not taken for made. Only
        // the schedule makes automatic backups (one at a time, under CREATING): this is the newest.
        if kind == Kind::Auto {
            if let Err(e) = write_synced(&dir.join(LAST_AUTO), now.to_string().as_bytes()).and_then(|()| sync_dir(&dir)) {
                tracing::warn!("cannot note when the automatic backup was made: {e:#}");
            }
            b.known().last_auto = Some(now);
        }
        Ok(meta)
    })();
    if result.is_err() {
        // Nothing half-written stays behind (the name is this call's own).
        let _ = fs::remove_file(&part);
        let _ = fs::remove_file(dir.join(&name));
        let _ = fs::remove_file(dir.join(format!("{name}.json")));
    }
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// Where the compressed archive goes: straight to the file, or sealed first.
enum Sink {
    Plain(BufWriter<File>),
    Sealed(Box<SealWriter<BufWriter<File>>>),
}

impl Sink {
    fn finish(self) -> io::Result<File> {
        let out = match self {
            Sink::Plain(w) => w,
            Sink::Sealed(w) => w.finish()?,
        };
        out.into_inner().map_err(|e| e.into_error())
    }
}

impl Write for Sink {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        match self {
            Sink::Plain(w) => w.write(d),
            Sink::Sealed(w) => w.write(d),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Unpacks a backup into `dest`, checking every file against the manifest.
pub fn unpack(path: &Path, key: Option<&[u8; 32]>, dest: &Path) -> Result<Manifest> {
    let limit = fs::metadata(path)?.len().saturating_mul(MAX_RATIO).max(64 << 20);
    fs::create_dir_all(dest)?;
    let mut ar = tar::Archive::new(open_payload(path, key)?);
    let mut manifest: Option<Manifest> = None;
    for entry in ar.entries()? {
        let mut e = entry?;
        let name = e.path()?.to_string_lossy().to_string();
        // apctl writes plain files only: no links, directories or sparse files,
        // whose size is not what the header says.
        if !e.header().entry_type().is_file() {
            bail!("unexpected entry in backup: {name}");
        }
        // `size` is what reading the entry gives, which a PAX record can set.
        if name == "manifest.json" {
            if manifest.is_some() {
                bail!("the backup has two manifests");
            }
            if e.size() > 1 << 20 {
                bail!("the backup's manifest is too large");
            }
            let mut s = String::new();
            (&mut e).take(1 << 20).read_to_string(&mut s)?;
            let m: Manifest = serde_json::from_str(&s).context("the backup's manifest is unreadable")?;
            // The manifest comes first: a backup apctl cannot restore is refused
            // before anything is unpacked (which can be a hundred times the file).
            if m.app != "apctl" || m.format != 1 {
                bail!("not an apctl backup (format {})", m.format);
            }
            if !version_ok(&m.version, VERSION) {
                bail!("this backup is from apctl {}, newer than this one ({VERSION}); upgrade apctl first", m.version);
            }
            check_names(&m)?;
            if m.files.values().fold(0u64, |n, f| n.saturating_add(f.size)) > limit {
                bail!("the backup's contents are far larger than the file: it is damaged");
            }
            manifest = Some(m);
            continue;
        }
        // Only the known database files, never paths.
        if !DATABASES.contains(&name.as_str()) {
            bail!("unexpected file in backup: {name}");
        }
        let m = manifest.as_ref().ok_or_else(|| anyhow!("the backup has no manifest"))?;
        let expected = m.files.get(&name).ok_or_else(|| anyhow!("{name} is not listed in the manifest"))?;
        // Checked before anything is written: with the manifest's total checked
        // against the file's size, a crafted archive cannot fill the disk.
        if e.size() != expected.size {
            bail!("{name} does not match its checksum: the backup is damaged");
        }
        // Hashed while it is written, a megabyte at a time (a file twice in the archive is refused).
        let file = fs::OpenOptions::new().write(true).create_new(true).open(dest.join(&name))?;
        let mut out = BufWriter::with_capacity(1 << 20, Hashing { out: file, hash: Sha256::new(), size: 0 });
        io::copy(&mut (&mut e).take(expected.size), &mut out)?;
        let out = out.into_inner().map_err(|e| e.into_error())?;
        out.out.sync_all()?;
        if (FileInfo { size: out.size, sha256: hex::encode(out.hash.finalize()) }) != *expected {
            bail!("{name} does not match its checksum: the backup is damaged");
        }
    }
    let m = manifest.ok_or_else(|| anyhow!("the backup has no manifest"))?;
    for n in m.files.keys() {
        if !dest.join(n).exists() {
            bail!("{n} is listed but missing: the backup is incomplete");
        }
    }
    Ok(m)
}

/// The manifest names files to restore by their place in the data directory:
/// only the known databases, so a crafted one cannot reach outside it.
fn check_names(m: &Manifest) -> Result<()> {
    match m.files.keys().find(|n| !DATABASES.contains(&n.as_str())) {
        Some(n) => bail!("unexpected file in backup: {n}"),
        None => Ok(()),
    }
}

/// Whether a backup made by `theirs` can be restored on `ours` (no newer
/// backups), compared as firmware versions are: a release candidate is older
/// than its release.
pub fn version_ok(theirs: &str, ours: &str) -> bool {
    crate::firmware::compare(theirs, ours).is_le()
}

// ---------------------------------------------------------------- restore

/// Whether a staging id is one `stage` made (`r` and digits).
fn valid_id(id: &str) -> bool {
    id.strip_prefix('r').is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
}

/// Applies a staged restore, if any, before the databases are opened: saves
/// the databases it replaces as a pre-restore backup, then swaps the staged
/// files in. A settings-only backup leaves the current statistics and logs
/// in place (and out of the pre-restore backup), and what the config.db it
/// replaces holds besides the settings is kept too: its history (events,
/// connections, neighbours, scans, dry runs), the network threats it reported, its
/// clients and APs as last seen, what it knows of each AP's config and encryption,
/// and its alerts (those resolved since the backup and those raised since) are copied
/// into the staged file first (see [`keep_history`]).
///
/// A restore that fails before any file has left staging is logged and set
/// aside (`pending.failed`, shown on the backups page) and apctl starts with
/// the data it has, rather than failing on every start. One that fails part
/// way keeps its marker and is taken up again at the next start: the files
/// already moved have no other copy. Also clears out staging left behind.
///
/// Staging and the marker are synced when written, and a restore records
/// that it has begun (`started`, beside the staged files) before it moves
/// anything, so a power cut can never pass a lost file for one moved in.
///
/// A marker that is there but cannot be read (permissions, a disk error)
/// leaves the restore's files and staging alone: they may be its only copy.
pub fn apply_pending(b: &Backups) {
    clean_unfinished(b);
    let marker = b.staging().join("pending");
    match pending(b) {
        Ok(Some(id)) => {
            let mut under_way = false;
            match apply(b, &id, &mut under_way) {
                Ok(()) => {
                    // The marker goes before the staged files: a crash in between
                    // must not show a finished restore as failed.
                    let _ = fs::remove_file(&marker);
                    let _ = fs::remove_file(b.staging().join("pending.failed"));
                    let _ = sync_dir(&b.staging());
                    let _ = fs::remove_dir_all(b.staging().join(&id));
                    tracing::warn!("restore complete");
                }
                Err(e) if under_way => {
                    tracing::error!("the staged restore failed part way; it is tried again at the next start: {e:#}");
                }
                Err(e) => {
                    tracing::error!("the staged restore failed; starting with the current data: {e:#}");
                    // Staged again, it begins afresh, with a copy of the data as it is then.
                    if valid_id(&id) {
                        let _ = fs::remove_file(b.staging().join(&id).join("started"));
                    }
                    let failed = b.staging().join("pending.failed");
                    if fs::write(&failed, format!("{e:#}")).is_err() || fs::remove_file(&marker).is_err() {
                        let _ = fs::rename(&marker, &failed);
                    }
                }
            }
        }
        // Files beside their place belong to a restore under way: only
        // without one are they left over (from a restore since replaced).
        Ok(None) => {
            for n in DATABASES {
                let p = b.data_dir.join(format!("{n}.restoring"));
                if p.exists() {
                    tracing::info!("removing {}, left by a restore that did not finish", p.display());
                    let _ = fs::remove_file(&p);
                }
            }
        }
        Err(e) => {
            tracing::error!("the restore marker {} cannot be read; starting with the current data, and leaving the restore's files where they are: {e}", marker.display());
            return;
        }
    }
    clean_staging(b);
}

/// The staged restore waiting to be applied, if any: the `pending` marker's id.
fn pending(b: &Backups) -> io::Result<Option<String>> {
    match fs::read_to_string(b.staging().join("pending")) {
        Ok(id) => Ok(Some(id.trim().to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Swaps a staged restore in. `under_way` is set once a file has left
/// staging (or a run has begun the restore before): from then on a failure
/// is retried rather than set aside.
fn apply(b: &Backups, id: &str, under_way: &mut bool) -> Result<()> {
    if !valid_id(id) {
        bail!("the restore marker names no staged backup ({id:?})");
    }
    let staged = b.staging().join(id);
    let manifest: Manifest = serde_json::from_slice(&fs::read(staged.join("manifest.json")).context("staged restore has no manifest")?)?;
    check_names(&manifest)?;
    tracing::warn!("restoring the backup made {} by apctl {} (history: {} days)", manifest.created, manifest.version, manifest.days);
    let restoring = |n: &str| b.data_dir.join(format!("{n}.restoring"));
    // Written before the first file leaves staging: with it, this is a
    // restore cut off part way (a crash, a stop), taken up again where it
    // stopped. Its pre-restore copy was made the first time, and a new one
    // would hold part of the restored data. (A file beside its place says the
    // same of a restore an older apctl began.)
    let started = staged.join("started");
    let resumed = started.exists() || manifest.files.keys().any(|n| restoring(n).is_file());
    *under_way = resumed;
    if !resumed {
        // Staging is synced once checked: a file gone before the restore has
        // begun means it is damaged, not that the file was moved in.
        if let Some(n) = manifest.files.keys().find(|n| !staged.join(n).exists()) {
            bail!("{n} is missing from the staged restore");
        }
        // The copy holds what the restore replaces, whole: a settings-only
        // restore leaves the statistics and logs where they are, and copying
        // them too would only make the start (before /healthz answers) slower.
        let replaced: Vec<&str> = manifest.files.keys().map(String::as_str).filter(|n| b.data_dir.join(n).exists()).collect();
        if !replaced.is_empty() {
            let pre = create_of(b, &b.data_dir, Kind::PreRestore, -1, &replaced).context("saving the current state before restoring")?;
            tracing::info!("saved the state before the restore as {}", pre.name);
            prune(b, Kind::PreRestore, KEEP_PRE_RESTORE);
        }
        // Before the restore has begun: if this fails, nothing has left staging
        // and the current data is as it was.
        if settings_only(&manifest) && replaced.contains(&"config.db") {
            keep_history(&staged.join("config.db"), &b.data_dir.join("config.db")).context("keeping the current history through a settings-only restore")?;
        }
        write_synced(&started, b"")?;
        sync_dir(&staged)?;
    }
    // Everything beside its place first: if a move fails, the current
    // databases are untouched. Staging is in the data directory, so these are
    // renames, not copies (the files were synced when they were unpacked).
    // A file moved is in no other place: it is never deleted here.
    for n in manifest.files.keys() {
        if staged.join(n).exists() {
            fs::rename(staged.join(n), restoring(n)).with_context(|| format!("moving {n} into place"))?;
            *under_way = true;
        }
    }
    sync_dir(&b.data_dir)?;
    for n in manifest.files.keys() {
        // Neither staged nor beside its place: moved in before the restore was cut off.
        if !restoring(n).exists() {
            continue;
        }
        // The replaced database's journal must never be applied to the
        // restored one: it goes first, so no crash can leave the two together.
        for suffix in ["-wal", "-shm"] {
            match fs::remove_file(b.data_dir.join(format!("{n}{suffix}"))) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e).with_context(|| format!("removing {n}{suffix}")),
                _ => {}
            }
        }
        sync_dir(&b.data_dir)?;
        fs::rename(restoring(n), b.data_dir.join(n))?;
        File::open(b.data_dir.join(n))?.sync_all()?;
    }
    sync_dir(&b.data_dir)
}

/// Whether a backup holds the settings alone: config.db, without its history.
fn settings_only(m: &Manifest) -> bool {
    m.days == 0 && m.files.keys().eq(["config.db"])
}

/// config.db's tables that a settings-only restore fills from the database it
/// replaces, each with whether it is taken whole (the backup's rows emptied first):
/// its history and the network threats reported, taken whole; the two that a backup
/// without history holds only in part (the clients with a name, the alerts still
/// open), the APs seen, what apctl knows of each AP it manages and the config last
/// pushed to each AP (`device_config`), where the replaced database's rows win.
///
/// The rest of config.db is the backup's, as the settings it holds:
/// - `controller_state`: the settings themselves;
/// - `client_aliases`: the clients' names and notes;
/// - `network_acks`: the networks acknowledged, with their notes;
/// - `backup_settings`: the backup schedule and how many to keep;
/// - `sessions`: none, as no backup carries one, so a restore ends every session;
/// - `firmware_releases` and `firmware_check`: the release feed as last fetched, which
///   is no setting but is fetched again a minute after the start that applies the
///   restore, so the backup's copy stands only until then.
fn kept_tables() -> impl Iterator<Item = (&'static str, bool)> {
    store::CONFIG_HISTORY.iter().map(|h| (h.table, true)).chain([("network_threats", true), ("clients", false), ("alerts", false), ("devices", false), ("managed_devices", false), ("device_config", false)])
}

/// Copies into a settings-only backup's staged config.db what the config.db it
/// replaces (`live`) holds besides the settings: the history tables' rows, the
/// network threats reported, the clients, the alerts, the APs seen, the managed
/// APs' records (`managed_devices`) and the configs last pushed (`device_config`). The restore
/// then puts the settings back (a client's name among them, in `client_aliases`, and
/// the acknowledged networks, in `network_acks`) and keeps the event log, the
/// connection history, the neighbours, the threats, the clients, the APs and the
/// alerts as they are. A client, an AP or an alert the backup holds too is taken as
/// `live` has it, since all three record what was seen, not what was set: a named
/// client as last seen, an AP's version, uptime, last contact and whether it was
/// reported offline as last seen (so its next inform is no firmware change or restart
/// against the backup's), an alert open when the backup was made as it ended. So is a
/// managed AP's record, which holds only what apctl learnt of the AP (no key, no
/// setting): the config version and digest it runs, so that the restored settings are
/// pushed if they differ from what it runs, and its AES-GCM pin, so that an AP that has
/// used AES-GCM since the backup is still refused CBC under its key. So is the config
/// last pushed to each AP (masked), which is what the AP runs: the next push's diff
/// (`config_applied`) and the dry run compare against it. An AP
/// `live` alone has (seen since) stays listed, as one whose record left the settings
/// another way does, until it is forgotten; one the backup alone has (forgotten since,
/// its record and key back with the backup's settings) keeps the backup's row, so it
/// is listed with them. The threats are `live`'s alone, as the neighbours they are of:
/// one reported since is not announced again, and one `live` has forgotten is, if it is
/// found again. An alert open in the backup alone is dropped: `live`
/// has resolved it and forgotten it since (or never had it), so it would come back
/// open for something long over, or beside one `live` has open for the same thing.
///
/// One transaction on the staged file, synced when it commits; `live` is only
/// read. The copy can be made again (cut off after its commit, before the restore
/// is marked as begun, or staged again after it was set aside) and takes `live` as
/// it is then: the history tables, empty in a backup without history, and the threats
/// are emptied first, and the clients, the APs and the alerts are told apart by their
/// keys. Only a client, an AP or a resolved alert that `live` has forgotten since the
/// first copy stays, until retention (or a forget) forgets it again.
fn keep_history(staged: &Path, live: &Path) -> Result<()> {
    let mut c = Connection::open_with_flags(staged, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI)
        .with_context(|| format!("opening {}", staged.display()))?;
    // EXTRA: the journal's removal at the commit is synced too.
    c.execute_batch("PRAGMA synchronous=EXTRA; PRAGMA temp_store=MEMORY; PRAGMA busy_timeout=10000;")?;
    c.execute("ATTACH DATABASE ?1 AS live", [read_only_uri(live)]).with_context(|| format!("opening {}", live.display()))?;
    let tx = c.transaction()?;
    // A backup made by an older apctl may lack a table or a column added since.
    store::update_config_schema(&tx)?;
    for (table, whole) in kept_tables() {
        if whole {
            tx.execute(&format!("DELETE FROM main.\"{table}\""), []).with_context(|| format!("emptying {table}"))?;
        }
        // By name: a column added to an older database comes last in it, and the
        // replaced one (brought up to date by the apctl that ran last) may lack one.
        let columns = |db: &str| -> Result<Vec<String>> {
            Ok(tx.prepare("SELECT name FROM pragma_table_info(?1, ?2)")?.query_map([table, db], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
        };
        let (ours, theirs) = (columns("main")?, columns("live")?);
        let shared: Vec<String> = ours.iter().filter(|c| theirs.contains(c)).map(|c| format!("\"{c}\"")).collect();
        // Not in the replaced database: nothing of it to keep.
        if shared.is_empty() {
            continue;
        }
        let columns = shared.join(", ");
        tx.execute(&format!("INSERT OR REPLACE INTO main.\"{table}\" ({columns}) SELECT {columns} FROM live.\"{table}\""), []).with_context(|| format!("copying {table}"))?;
        if table == "alerts" {
            tx.execute("DELETE FROM main.alerts WHERE resolved_ts IS NULL AND id NOT IN (SELECT id FROM live.alerts)", []).context("dropping alerts open in the backup alone")?;
        }
    }
    tx.commit()?;
    c.execute_batch("DETACH DATABASE live;")?;
    Ok(())
}

/// A database file as a URI that opens it read only (`?` and `#` in the path are escaped).
fn read_only_uri(path: &Path) -> String {
    let path = path.to_string_lossy().replace('%', "%25").replace('?', "%3f").replace('#', "%23");
    format!("file:{path}?mode=ro")
}

/// In the backups directory, when the newest automatic backup was made (seconds
/// since the epoch): the schedule counts from it after a restart even when that
/// backup was deleted, rather than make it again.
const LAST_AUTO: &str = ".last-auto";

/// Makes the renames in a directory durable.
fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all().with_context(|| format!("syncing {}", dir.display()))
}

/// Writes a file and syncs it (its directory still needs [`sync_dir`]).
fn write_synced(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::create(path).with_context(|| format!("writing {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Deletes what a backup cut off half way (a crash, a restart) left in the
/// backups directory: its snapshot copies, its unfinished archive and a
/// description without its backup. Only at start, when no backup can be in
/// progress.
fn clean_unfinished(b: &Backups) {
    for e in fs::read_dir(b.dir()).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let orphan = name.strip_suffix(".json").is_some_and(|apb| apb.ends_with(".apb") && !b.dir().join(apb).exists());
        if name.starts_with(".tmp-") || name.ends_with(".apb.part") || orphan {
            let p = e.path();
            tracing::info!("removing {name}, left by a backup that did not finish");
            let _ = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
        }
    }
}

/// Deletes staged restores and uploads that were left behind (older than an
/// hour), except the restore waiting to be applied: none while the marker
/// naming it cannot be read.
fn clean_staging(b: &Backups) {
    let Ok(keep) = pending(b) else { return };
    for e in fs::read_dir(b.staging()).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "pending" || name == "pending.failed" || keep.as_deref() == Some(name.as_str()) {
            continue;
        }
        // Ahead of the clock by more than the TTL (left while it was set well ahead) is old too; a
        // small step back of the clock must not delete an upload or unpack still being written.
        let old = e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().map_or_else(|ahead| ahead.duration() > STAGING_TTL, |age| age > STAGING_TTL));
        if old {
            let p = e.path();
            let _ = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
        }
    }
}

// ---------------------------------------------------------------- settings and schedule

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Frequency {
    Daily,
    Weekly,
    Monthly,
}

/// Also PUT /api/backups/settings' body, which names every field: one left
/// out is refused, not reset to its default (see `load_settings` for the stored row).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub frequency: Frequency,
    /// Time of day in UTC, minutes after midnight.
    pub minute_utc: u32,
    /// Weekly: 0 Monday .. 6 Sunday.
    pub weekday: u32,
    /// Monthly: day 1-28.
    pub monthday: u32,
    pub keep: usize,
    pub days: i64,
}

impl Default for Settings {
    /// Daily at 03:30 UTC (before the cluster's 04:00 volume sync), keep 14, settings only.
    fn default() -> Self {
        Settings { enabled: true, frequency: Frequency::Daily, minute_utc: 3 * 60 + 30, weekday: 0, monthday: 1, keep: 14, days: 0 }
    }
}

/// How much history a backup can hold.
fn valid_days(days: i64) -> Result<(), String> {
    if !(-1..=365).contains(&days) {
        return Err("history must be -1 (all), 0 (settings only) or 1-365 days".into());
    }
    Ok(())
}

impl Settings {
    fn validate(&self) -> Result<(), String> {
        if self.minute_utc >= 1440 || self.weekday > 6 || !(1..=28).contains(&self.monthday) {
            return Err("invalid time or day".into());
        }
        if !(1..=100).contains(&self.keep) {
            return Err("keep between 1 and 100 backups".into());
        }
        valid_days(self.days)
    }

    /// Whether a backup is scheduled on this day (days since 1970-01-01, UTC).
    fn runs_on(&self, day: Ts) -> bool {
        match self.frequency {
            // The setting counts from Monday = 0.
            Frequency::Weekly => (crate::clock::weekday(day) + 6) % 7 == Ts::from(self.weekday),
            Frequency::Monthly => crate::clock::civil_from_days(day).2 == i64::from(self.monthday),
            Frequency::Daily => true,
        }
    }

    fn at(&self, day: Ts) -> Ts {
        day * 86400 + Ts::from(self.minute_utc) * 60
    }

    /// The latest scheduled moment at or before `now` (0 if none in two months).
    pub fn last_due(&self, now: Ts) -> Ts {
        let today = now.div_euclid(86400);
        (0..62).map(|i| today - i).find(|d| self.runs_on(*d) && self.at(*d) <= now).map_or(0, |d| self.at(d))
    }

    /// The first scheduled moment after `now`.
    pub fn next_due(&self, now: Ts) -> Ts {
        let today = now.div_euclid(86400);
        (0..62).map(|i| today + i).find(|d| self.runs_on(*d) && self.at(*d) > now).map_or(0, |d| self.at(d))
    }
}

/// The stored backup settings, a field missing from them (one added since)
/// taking its default; the defaults when none are stored.
fn load_settings(store: &store::Store) -> Result<Settings> {
    let stored = store.read(Db::Config, |c| Ok(c.query_row("SELECT json FROM backup_settings WHERE id = 1", [], |r| r.get::<_, String>(0)).optional()?))?;
    let Some(stored) = stored else { return Ok(Settings::default()) };
    let Value::Object(stored) = serde_json::from_str(&stored)? else { bail!("the stored backup settings are not an object") };
    let Value::Object(mut settings) = serde_json::to_value(Settings::default())? else { unreachable!("Settings serialise as an object") };
    settings.extend(stored);
    Ok(serde_json::from_value(Value::Object(settings))?)
}

/// Backups in the directory, newest first. A description counts only beside
/// its own backup (`<name>.json`, with a name apctl gives): a copied one would
/// list a backup twice, and an edited one could name any file to prune.
pub fn list(b: &Backups) -> Vec<Meta> {
    let mut out: Vec<Meta> = fs::read_dir(b.dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let file = e.file_name().into_string().ok()?;
            let name = file.strip_suffix(".json").filter(|n| valid_name(n))?;
            let m = serde_json::from_slice::<Meta>(&fs::read(e.path()).ok()?).ok()?;
            (m.name == name).then_some(m)
        })
        .filter(|m| b.dir().join(&m.name).exists())
        .collect();
    out.sort_by(|a, b| b.created.cmp(&a.created).then(b.name.cmp(&a.name)));
    out
}

/// Deletes a backup: its file first (a description without one is not
/// listed), then its description. One already gone is no error.
fn remove(b: &Backups, name: &str) -> Result<()> {
    for path in [b.dir().join(name), b.dir().join(format!("{name}.json"))] {
        if let Err(e) = fs::remove_file(&path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e).with_context(|| format!("deleting {}", path.display()));
        }
    }
    Ok(())
}

/// How many pre-restore backups are kept.
const KEEP_PRE_RESTORE: usize = 3;

/// Keeps the newest `keep` backups of a kind. Those dated ahead of the clock
/// (one set ahead once, then put right) count as the oldest, as for
/// [`Backups::last_auto`]: else, with `keep` of them, each backup made would
/// be the one deleted.
fn prune(b: &Backups, kind: Kind, keep: usize) {
    let now = clock::now_ts();
    let mut of_kind: Vec<Meta> = list(b).into_iter().filter(|m| m.kind == kind).collect();
    // (Stable: newest first otherwise, as listed.)
    of_kind.sort_by_key(|m| m.created > now);
    for m in of_kind.iter().skip(keep) {
        if let Err(e) = remove(b, &m.name) {
            tracing::warn!("an old backup could not be deleted: {e:#}");
        }
    }
}

/// Runs automatic backups when due (checked every minute), and clears out
/// staging left behind.
pub fn schedule(b: Backups, store: Arc<store::Store>, live: SharedLive) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(60));
        // A long backup is followed by one check, not one per minute it took.
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut round = Round::default();
        loop {
            every.tick().await;
            round.check(&b, &store, &live).await;
        }
    });
}

/// What the schedule remembers from one check to the next.
#[derive(Default)]
struct Round {
    /// After a failed automatic backup, the next try waits an hour.
    retry_at: Ts,
    /// The backup settings could not be read at the last check (warned once).
    unreadable: bool,
    /// The day (since 1970-01-01, UTC) a due backup was last skipped for a run without settings (warned once a day).
    skipped_on: Option<Ts>,
}

impl Round {
    /// One check of the schedule: makes the automatic backup if it is due, and
    /// prunes the old ones after it. A run without settings (see
    /// `Live::without_settings`) makes and prunes none: each backup would hold
    /// none, and after `keep` of them the good ones would all be gone. A manual
    /// backup is still made.
    async fn check(&mut self, b: &Backups, store: &Arc<store::Store>, live: &SharedLive) -> Option<Meta> {
        let (b2, st) = (b.clone(), store.clone());
        let checked = tokio::task::spawn_blocking(move || {
            clean_staging(&b2);
            (b2.settings(&st), b2.last_auto())
        });
        let (s, last) = checked.await.ok()?;
        // The defaults could re-enable a schedule turned off, and prune
        // backups the stored `keep` keeps: no backup until they are read.
        let s = match s {
            Ok(s) => s,
            Err(e) => {
                if !std::mem::replace(&mut self.unreadable, true) {
                    tracing::warn!("the backup settings could not be read, no automatic backup is made until they can: {e:#}");
                }
                return None;
            }
        };
        self.unreadable = false;
        if !s.enabled {
            return None;
        }
        let now = clock::now_ts();
        let due = s.last_due(now);
        if last >= due || now - due > 6 * 3600 && last > 0 && now - last < 86400 || now < self.retry_at {
            return None;
        }
        if live.read().unwrap().without_settings() {
            if self.skipped_on.replace(now.div_euclid(86400)) != Some(now.div_euclid(86400)) {
                tracing::warn!(
                    "no automatic backup is made, and none pruned, while apctl runs without its settings: restore a backup (Settings > Backups, POST /api/backups/restore) or import the settings again"
                );
            }
            return None;
        }
        let (b2, dir) = (b.clone(), b.data_dir.clone());
        let made = tokio::task::spawn_blocking(move || {
            let m = create(&b2, &dir, Kind::Auto, s.days)?;
            prune(&b2, Kind::Auto, s.keep);
            Ok::<_, anyhow::Error>(m)
        });
        let failed = match made.await {
            Ok(Ok(m)) => {
                tracing::info!("automatic backup {} ({} bytes)", m.name, m.size);
                return Some(m);
            }
            Ok(Err(e)) => format!("{e:#}"),
            Err(e) => e.to_string(),
        };
        tracing::error!("automatic backup failed (trying again in an hour): {failed}");
        self.retry_at = now + 3600;
        None
    }
}

// ---------------------------------------------------------------- API

fn valid_name(name: &str) -> bool {
    name.starts_with("apctl-") && name.ends_with(".apb") && name.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)) && !name.contains("..")
}

/// GET /api/backups
pub async fn index(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    let b = s.backups.clone();
    let encrypted = b.key.is_some();
    let store = s.store.clone();
    let (settings, list, staged, failed) = tokio::task::spawn_blocking(move || {
        let staged = b.staging().join("pending").exists();
        (b.settings(&store), list(&b), staged, fs::read_to_string(b.staging().join("pending.failed")).ok())
    })
    .await?;
    // Unreadable, the schedule makes nothing (see `schedule`): no next run, and
    // the defaults only as the form's starting values.
    let (settings, error) = match settings {
        Ok(s) => (s, None),
        Err(e) => {
            tracing::warn!("the backup settings could not be read, the defaults are shown: {e:#}");
            (Settings::default(), Some(format!("The stored backup settings could not be read ({e:#}): no automatic backup is made until they are saved again.")))
        }
    };
    let next = (settings.enabled && error.is_none()).then(|| settings.next_due(clock::now_ts()));
    Ok(Json(json!({
        "encrypted": encrypted, "settings": settings, "settings_error": error, "next_run": next,
        "backups": list, "restore_pending": staged, "restore_failed": failed,
    })))
}

/// PUT /api/backups/settings
pub async fn put_settings(State(s): State<AppState>, Json(body): Json<Settings>) -> Result<Json<Value>, ApiError> {
    body.validate().map_err(ApiError::bad)?;
    let json = serde_json::to_string(&body).map_err(anyhow::Error::from)?;
    // Queued for storing and in effect at once, under the lock so that two
    // saves are stored in the order they take effect.
    let mut k = s.backups.known();
    s.writer.exec(Db::Config, "INSERT OR REPLACE INTO backup_settings (id, json) VALUES (1, ?1)", vec![rusqlite::types::Value::Text(json)]);
    k.settings = Some(body);
    drop(k);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    #[serde(default)]
    days: i64,
}

/// POST /api/backups: make a backup now.
pub async fn create_now(State(s): State<AppState>, Json(body): Json<CreateBody>) -> Result<Json<Value>, ApiError> {
    valid_days(body.days).map_err(ApiError::bad)?;
    let b = s.backups.clone();
    let dir = b.data_dir.clone();
    let writer = s.writer.clone();
    let meta = tokio::task::spawn_blocking(move || {
        // What is queued is committed first, so the backup has the last edits.
        if !writer.flush(Duration::from_secs(5)) {
            tracing::warn!("not all queued writes were stored before the backup");
        }
        create(&b, &dir, Kind::Manual, body.days)
    })
    .await??;
    Ok(Json(json!(meta)))
}

/// GET /api/backups/file/{name}: download.
pub async fn download(State(s): State<AppState>, UrlPath(name): UrlPath<String>) -> Result<Response, ApiError> {
    let b = s.backups.clone();
    if !valid_name(&name) {
        return Err(ApiError::bad("invalid backup name"));
    }
    let file = tokio::fs::File::open(b.dir().join(&name)).await.map_err(|_| ApiError::not_found("no such backup"))?;
    // The length lets the browser show progress; the file is read a megabyte
    // per trip to the blocking pool, and (as octet-stream) never recompressed.
    let len = file.metadata().await?.len();
    let body = Body::from_stream(tokio_util::io::ReaderStream::with_capacity(file, 1 << 20));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        body,
    )
        .into_response())
}

/// DELETE /api/backups/file/{name}
pub async fn delete(State(s): State<AppState>, UrlPath(name): UrlPath<String>) -> Result<Json<Value>, ApiError> {
    let b = s.backups.clone();
    let found = valid_name(&name)
        && tokio::task::spawn_blocking(move || {
            // The schedule still counts from it if it was the newest automatic one
            // (`last_auto`, kept across restarts): deleted, it is not made again
            // before its next time.
            let found = b.dir().join(&name).exists();
            if found {
                remove(&b, &name)?;
            }
            Ok::<_, anyhow::Error>(found)
        })
        .await??;
    if !found {
        return Err(ApiError::not_found("no such backup"));
    }
    Ok(Json(json!({ "ok": true })))
}

/// Unpacks and checks a backup into the staging area; returns its manifest and id.
fn stage(b: &Backups, path: &Path) -> Result<(String, Manifest)> {
    let id = format!("r{}{:05}", clock::now_ts(), u16::from_be_bytes(crate::random_bytes::<2>()));
    let dest = b.staging().join(&id);
    fs::create_dir_all(b.staging())?;
    fs::create_dir(&dest)?;
    // Synced, files and directories: a file lost from staging by a power cut
    // would be missing from the restore.
    let staged = unpack(path, b.key.as_ref(), &dest).and_then(|m| {
        write_synced(&dest.join("manifest.json"), &serde_json::to_vec_pretty(&m)?)?;
        sync_dir(&dest)?;
        sync_dir(&b.staging())?;
        Ok(m)
    });
    match staged {
        Ok(m) => Ok((id, m)),
        Err(e) => {
            let _ = fs::remove_dir_all(&dest);
            Err(e)
        }
    }
}

#[derive(Deserialize)]
pub struct RestoreBody {
    /// A backup in the list.
    name: Option<String>,
    /// A previously uploaded and checked backup.
    staged: Option<String>,
}

/// POST /api/backups/upload: checks an uploaded backup and stages it (not applied yet).
/// The body is streamed to disk, so large backups need no memory.
pub async fn upload(State(s): State<AppState>, body: Body) -> Result<Json<Value>, ApiError> {
    let b = s.backups.clone();
    tokio::fs::create_dir_all(b.staging()).await?;
    let name = format!("upload-{}-{}.apb", clock::now_ts(), crate::random_hex::<4>());
    let tmp = receive(body, TempFile(Some(b.staging().join(name)))).await?;
    let res = tokio::task::spawn_blocking(move || {
        let r = stage(&b, tmp.path());
        drop(tmp);
        r
    })
    .await?
    .map_err(refused)?;
    Ok(Json(json!({ "staged": res.0, "manifest": res.1 })))
}

/// Writes an upload to `tmp`, at most [`UPLOAD_LIMIT`]. If that fails, the
/// file is deleted (without blocking) and the error given back.
async fn receive(body: Body, tmp: TempFile) -> Result<TempFile, ApiError> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let received = async {
        // Written a megabyte per trip to the blocking pool, not one trip per body chunk.
        let mut file = tokio::io::BufWriter::with_capacity(1 << 20, tokio::fs::File::create_new(tmp.path()).await?);
        let mut stream = body.into_data_stream();
        // DefaultBodyLimit does not apply to a streamed body: count here.
        let mut size = 0u64;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| ApiError::bad(format!("upload interrupted: {e}")))?;
            size += chunk.len() as u64;
            if size > UPLOAD_LIMIT {
                return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "the backup is too large (1 GiB at most)".into()));
            }
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok(())
    }
    .await;
    match received {
        Ok(()) => Ok(tmp),
        Err(e) => {
            tmp.remove().await;
            Err(e)
        }
    }
}

/// Why a backup could not be staged or restored. Most reasons are the
/// backup's (damaged, wrong key, too new: 400, with the reason), a missing one
/// is 404, and apctl's own trouble (a full disk, permissions) is a 500.
fn refused(e: anyhow::Error) -> ApiError {
    use io::ErrorKind::*;
    let kind = e.chain().find_map(|c| c.downcast_ref::<io::Error>()).map(io::Error::kind);
    match kind {
        Some(NotFound) => ApiError::not_found(format!("{e:#}")),
        Some(StorageFull | QuotaExceeded | PermissionDenied | ReadOnlyFilesystem | OutOfMemory) => ApiError::from(e),
        _ => ApiError::bad(format!("{e:#}")),
    }
}

/// A file deleted when dropped, so an upload cut off half way leaves nothing
/// behind. Where it can, the async code deletes it with [`TempFile::remove`],
/// which does not block: the drop is for a request cancelled while it waits.
struct TempFile(Option<PathBuf>);

impl TempFile {
    fn path(&self) -> &Path {
        self.0.as_deref().expect("not removed yet")
    }

    async fn remove(mut self) {
        if let Some(p) = self.0.take() {
            let _ = tokio::fs::remove_file(p).await;
        }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// POST /api/backups/restore: marks a backup to be restored and restarts apctl.
/// Run as a task of its own: a request dropped mid-way (the page left, a proxy
/// giving up while a large backup is unpacked) must not leave the restore marked
/// and apctl running, to be applied at whatever start comes next.
pub async fn restore(State(s): State<AppState>, Json(body): Json<RestoreBody>) -> Result<Json<Value>, ApiError> {
    tokio::spawn(mark_and_restart(s, body)).await?
}

/// [`restore`]'s work.
async fn mark_and_restart(s: AppState, body: RestoreBody) -> Result<Json<Value>, ApiError> {
    let b = s.backups.clone();
    let (id, m) = tokio::task::spawn_blocking(move || -> Result<(String, Manifest)> {
        let (id, m) = match (body.name, body.staged) {
            (Some(name), _) if valid_name(&name) => {
                let path = b.dir().join(&name);
                if !path.exists() {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "no such backup").into());
                }
                stage(&b, &path)?
            }
            (_, Some(id)) if valid_id(&id) => {
                let m: Manifest = serde_json::from_slice(&fs::read(b.staging().join(&id).join("manifest.json")).context("that upload has expired")?)?;
                (id, m)
            }
            _ => bail!("say which backup to restore"),
        };
        let previous = fs::read_to_string(b.staging().join("pending")).ok();
        write_synced(&b.staging().join("pending"), id.as_bytes())?;
        let _ = fs::remove_file(b.staging().join("pending.failed"));
        sync_dir(&b.staging())?;
        // A restore staged before and now replaced.
        if let Some(p) = previous.as_deref().map(str::trim).filter(|p| *p != id && valid_id(p)) {
            let _ = fs::remove_dir_all(b.staging().join(p));
        }
        Ok((id, m))
    })
    .await?
    .map_err(refused)?;
    tracing::warn!("restore of backup from {} staged as {id}; restarting", m.created);
    // The process exits as at a SIGTERM (the answer sent, the engine's queue handled,
    // the writes committed: the copy saved before the restore, and the data kept if
    // it fails, have them), and the restore is applied on the next start. The exit
    // status is 75 (EX_TEMPFAIL), a failure, so that a restart policy of on-failure
    // restarts apctl as well as one of always.
    tokio::task::spawn_blocking(move || {
        // A backup being written is finished first, and none starts after it: the
        // lock is held until the process ends, so that none is cut off half way.
        let _one = CREATING.lock().unwrap_or_else(PoisonError::into_inner);
        s.exit.request(75);
        // A test's process goes on, and makes more backups.
        #[cfg(not(test))]
        loop {
            std::thread::park();
        }
    });
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::TestDir;

    fn dir(name: &str) -> TestDir {
        TestDir::new(&format!("backup-{name}"))
    }

    /// A data directory with a little of everything.
    fn data(name: &str) -> TestDir {
        let d = dir(name);
        let (store, writer) = store::Store::open(&d).unwrap();
        drop(writer);
        drop(store);
        let c = Connection::open(d.join("config.db")).unwrap();
        let now = clock::now_ts();
        c.execute_batch(&format!(
            "INSERT INTO events (ts, kind, data) VALUES ({old}, 'old', '{{}}'), ({now}, 'new', '{{}}');
             INSERT INTO clients (mac, hostname, last_seen) VALUES ('aa:aa:aa:aa:aa:01', 'gone', {old}), ('aa:aa:aa:aa:aa:02', 'named', {old}), ('aa:aa:aa:aa:aa:03', 'recent', {now});
             INSERT INTO client_aliases (mac, alias, updated) VALUES ('aa:aa:aa:aa:aa:02', 'Printer', {now});
             INSERT INTO sessions (token_hash, username, created, expires) VALUES ('5e55107-hash-of-a-token', 'u', {now}, {now});
             INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag, resolved_ts) VALUES
                 ('open', {old}, 'k1', 'c', 'warning', 'e', 't', 'm', 'g', NULL), ('closed', {old}, 'k2', 'c', 'warning', 'e', 't', 'm', 'g', {old}),
                 ('recent', {now}, 'k3', 'c', 'warning', 'e', 't', 'm', 'g', {now});",
            old = now - 40 * 86400
        ))
        .unwrap();
        let m = Connection::open(d.join("metrics.db")).unwrap();
        m.execute_batch(&format!("INSERT INTO ap_stats (mac, ts, cpu) VALUES ('ap', {}, 1.0), ('ap', {now}, 2.0);", now - 40 * 86400)).unwrap();
        d
    }

    /// A database's tables, indexes and the rest, as made and in the order
    /// stored (a copy that made its indexes after its tables lists them last),
    /// once SQLite has found every index whole and true to its table.
    fn schema(p: &Path) -> Vec<(String, String, Option<String>)> {
        let c = Connection::open(p).unwrap();
        assert_eq!(c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).unwrap(), "ok", "{}", p.display());
        let mut stmt = c.prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_sequence' ORDER BY rowid").unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }

    fn count(path: &Path, sql: &str) -> i64 {
        Connection::open(path).unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// The ids in a table, in order and comma-separated.
    fn ids(path: &Path, table: &str) -> String {
        Connection::open(path).unwrap().query_row(&format!("SELECT group_concat(id, ',') FROM (SELECT id FROM {table} ORDER BY id)"), [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn encrypted_round_trip_with_history_filter() {
        let src = data("rt");
        let b = Backups::new(src.to_path_buf(), Some([7u8; 32]));
        let m = create(&b, &src, Kind::Manual, 7).unwrap();
        assert!(m.encrypted && m.days == 7);
        let raw = fs::read(b.dir().join(&m.name)).unwrap();
        assert_eq!(&raw[..9], b"APCTLBK1\x01");
        assert!(!raw.windows(15).any(|w| w == b"SQLite format 3"), "contents must not be readable");
        let out = dir("rt-out");
        let man = unpack(&b.dir().join(&m.name), b.key.as_ref(), &out).unwrap();
        assert_eq!(man.files.keys().cloned().collect::<Vec<_>>(), vec!["config.db", "logs.db", "metrics.db"]);
        let cfg = out.join("config.db");
        assert_eq!(count(&cfg, "SELECT COUNT(*) FROM events"), 1, "old events dropped");
        assert_eq!(count(&cfg, "SELECT COUNT(*) FROM clients"), 2, "named and recent clients kept");
        assert_eq!(count(&cfg, "SELECT COUNT(*) FROM clients WHERE hostname = 'named'"), 1);
        assert_eq!(count(&cfg, "SELECT COUNT(*) FROM sessions"), 0, "login sessions never travel");
        assert_eq!(ids(&cfg, "alerts"), "open,recent", "open alerts travel whatever their age");
        // Built table by table: the live schema, and nothing of the rows left out.
        assert_eq!(schema(&cfg), schema(&src.join("config.db")));
        assert!(!fs::read(&cfg).unwrap().windows(17).any(|w| w == b"aa:aa:aa:aa:aa:01"), "a forgotten client leaves no trace");
        assert_eq!(count(&out.join("metrics.db"), "SELECT COUNT(*) FROM ap_stats"), 1);
        // The wrong key, or none, is refused.
        assert!(unpack(&b.dir().join(&m.name), Some(&[8u8; 32]), &dir("rt-wrong")).is_err());
        assert!(unpack(&b.dir().join(&m.name), None, &dir("rt-none")).is_err());
    }

    #[test]
    fn history_dropped_from_a_backup_leaves_no_trace_and_little_free_space() {
        let src = data("trim");
        let old = clock::now_ts() - 40 * 86400;
        let metrics = Connection::open(src.join("metrics.db")).unwrap();
        metrics.execute_batch(&format!("INSERT INTO ap_stats (mac, ts, cpu) VALUES ('old-ap-gone-0001', {old}, 3.0); INSERT INTO rollup_state VALUES ('kept', 7);")).unwrap();
        let b = Backups::new(src.to_path_buf(), None);
        // Built from the rows kept, with the live schema: nothing of the others.
        let out = dir("trim-few");
        unpack(&b.dir().join(create(&b, &src, Kind::Manual, 7).unwrap().name), None, &out).unwrap();
        assert_eq!(count(&out.join("metrics.db"), "SELECT COUNT(*) FROM ap_stats"), 1);
        assert!(!fs::read(out.join("metrics.db")).unwrap().windows(16).any(|w| w == b"old-ap-gone-0001"));
        assert_eq!(schema(&out.join("metrics.db")), schema(&src.join("metrics.db")));
        assert_eq!(count(&out.join("metrics.db"), "SELECT upto FROM rollup_state WHERE name = 'kept'"), 7, "the other tables whole");
        // Most of the file dropped: no free pages either.
        metrics
            .execute_batch(&format!("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000) INSERT INTO ap_stats (mac, ts, cpu) SELECT 'old-' || i, {old}, 1.0 FROM n;"))
            .unwrap();
        let out = dir("trim-many");
        unpack(&b.dir().join(create(&b, &src, Kind::Manual, 7).unwrap().name), None, &out).unwrap();
        assert_eq!(count(&out.join("metrics.db"), "SELECT COUNT(*) FROM ap_stats"), 1);
        assert_eq!(count(&out.join("metrics.db"), "PRAGMA freelist_count"), 0);
    }

    #[test]
    fn clients_and_alerts_left_out_of_a_backup_are_never_written_to_it() {
        let src = data("forget");
        let old = clock::now_ts() - 40 * 86400;
        Connection::open(src.join("config.db"))
            .unwrap()
            .execute_batch(&format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
                 INSERT INTO clients (mac, hostname, last_seen) SELECT printf('bb:bb:bb:bb:%02x:%02x', i / 256, i % 256), 'unnamed', {old} FROM n;
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
                 INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag, resolved_ts) SELECT 'resolved-' || i, {old}, 'k', 'c', 'warning', 'e', 't', 'm', 'g', {old} FROM n;"
            ))
            .unwrap();
        let b = Backups::new(src.to_path_buf(), None);
        let out = dir("forget-out");
        unpack(&b.dir().join(create(&b, &src, Kind::Manual, 7).unwrap().name), None, &out).unwrap();
        let cfg = out.join("config.db");
        assert_eq!((count(&cfg, "SELECT COUNT(*) FROM clients"), count(&cfg, "SELECT COUNT(*) FROM clients WHERE hostname IN ('named', 'recent')")), (2, 2));
        assert_eq!(ids(&cfg, "alerts"), "open,recent");
        // Left out as they are copied, not copied and then deleted: no free pages.
        assert_eq!(count(&cfg, "PRAGMA freelist_count"), 0);
        assert_eq!(schema(&cfg), schema(&src.join("config.db")));
    }

    #[test]
    fn a_scan_older_than_the_days_kept_travels_with_the_history_but_not_settings_only() {
        let src = data("scan-days");
        let now = clock::now_ts();
        Connection::open(src.join("config.db")).unwrap().execute(&format!("INSERT INTO spectrum (ap_mac, radio, channel, width, ts) VALUES ('ap', 'na', 36, 80, {})", now - 3 * 86400), []).unwrap();
        let scans = |cutoff: Option<Ts>| -> i64 {
            let dst = dir(&format!("scan-days-{cutoff:?}"));
            copy_for_backup("config.db", &src.join("config.db"), &dst.join("config.db"), cutoff).unwrap();
            Connection::open(dst.join("config.db")).unwrap().query_row("SELECT COUNT(*) FROM spectrum", [], |r| r.get(0)).unwrap()
        };
        assert_eq!((scans(Some(now - 86400)), scans(Some(Ts::MAX)), scans(None)), (1, 0, 1), "a day's history, settings only, everything");
    }

    #[test]
    fn a_table_copied_since_the_cutoff_has_the_same_rows_whether_or_not_any_is_older() {
        let d = dir("since");
        let src = d.join("src.db");
        Connection::open(&src)
            .unwrap()
            .execute_batch(
                "CREATE TABLE h (mac TEXT NOT NULL, ts INTEGER NOT NULL, v INTEGER, PRIMARY KEY (mac, ts)) WITHOUT ROWID; CREATE INDEX h_ts ON h (ts);
                 INSERT INTO h VALUES ('a', 10, 1), ('b', 20, 2), ('a', 30, 3);",
            )
            .unwrap();
        let copy = |t: Ts, name: &str| {
            let dst = d.join(name);
            built("test.db", &src, &dst, t, |_| Take::Since("ts")).unwrap();
            assert_eq!(schema(&dst), schema(&src));
            Connection::open(&dst).unwrap().query_row("SELECT group_concat(mac || ts, ',') FROM (SELECT * FROM h ORDER BY mac, ts)", [], |r| r.get::<_, String>(0)).unwrap()
        };
        assert_eq!(copy(10, "none-older.db"), "a10,a30,b20", "copied whole");
        assert_eq!(copy(20, "one-older.db"), "a30,b20");
    }

    #[test]
    fn logs_dropped_from_a_backup_leave_nothing_in_its_index() {
        let src = data("trim-logs");
        let now = clock::now_ts();
        let logs = Connection::open(src.join("logs.db")).unwrap();
        logs.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
             INSERT INTO logs (ts, program, msg) SELECT {old}, 'hostapd', 'stalewords ' || i || ' wifi1ap0 STA associated' FROM n;
             INSERT INTO logs (ts, program, msg) VALUES ({now}, 'mcad', 'freshword one'), ({now}, 'mcad', 'freshword two');",
            old = now - 40 * 86400
        ))
        .unwrap();
        let b = Backups::new(src.to_path_buf(), None);
        let out = dir("trim-logs-out");
        unpack(&b.dir().join(create(&b, &src, Kind::Manual, 7).unwrap().name), None, &out).unwrap();
        let p = out.join("logs.db");
        let found = |word: &str| count(&p, &format!("SELECT COUNT(*) FROM logs_fts WHERE logs_fts MATCH '{word}'"));
        assert_eq!((count(&p, "SELECT COUNT(*) FROM logs"), found("freshword"), found("stalewords")), (2, 2, 0));
        // Nothing of the dropped rows is left in the file, not even in the index.
        assert!(!fs::read(&p).unwrap().windows(10).any(|w| w == b"stalewords"));
        assert_eq!(count(&p, "PRAGMA freelist_count"), 0);
        // The restored index is whole, and kept up to date as before.
        let c = Connection::open(&p).unwrap();
        c.execute_batch("INSERT INTO logs_fts (logs_fts) VALUES ('integrity-check'); DELETE FROM logs WHERE msg = 'freshword one'; INSERT INTO logs (ts, msg) VALUES (1, 'newer');").unwrap();
        assert_eq!((found("freshword"), found("newer")), (1, 1));
        c.execute_batch("INSERT INTO logs_fts (logs_fts) VALUES ('integrity-check');").unwrap();
    }

    #[test]
    fn a_trimmed_logs_db_is_compacted_beside_it_and_replaces_it() {
        let d = dir("compact");
        let p = d.join("logs.db");
        let (store, writer) = store::Store::open(&d).unwrap();
        drop((store, writer));
        let now = clock::now_ts();
        Connection::open(&p)
            .unwrap()
            .execute_batch(&format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
                 INSERT INTO logs (ts, program, msg) SELECT {old}, 'hostapd', 'stalewords ' || i FROM n;
                 INSERT INTO logs (ts, program, msg) VALUES ({now}, 'mcad', 'freshword');",
                old = now - 40 * 86400
            ))
            .unwrap();
        let copy = d.join("copy");
        fs::create_dir(&copy).unwrap();
        let dst = copy.join("logs.db");
        snapshot(&p, &dst).unwrap();
        trim_logs_db(&dst, now - 7 * 86400).unwrap();
        let names: Vec<_> = fs::read_dir(&copy).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["logs.db"], "the compacted file took its place");
        assert_eq!((count(&dst, "SELECT COUNT(*) FROM logs"), count(&dst, "PRAGMA freelist_count")), (1, 0));
        assert_eq!(count(&dst, "SELECT COUNT(*) FROM logs_fts WHERE logs_fts MATCH 'freshword'"), 1);
        Connection::open(&dst).unwrap().execute_batch("INSERT INTO logs_fts (logs_fts) VALUES ('integrity-check');").unwrap();
    }

    #[test]
    fn settings_only_and_unencrypted() {
        let src = data("so");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Auto, 0).unwrap();
        assert!(!m.encrypted && m.name.starts_with("apctl-auto-"));
        let out = dir("so-out");
        let man = unpack(&b.dir().join(&m.name), None, &out).unwrap();
        assert_eq!(man.files.keys().cloned().collect::<Vec<_>>(), vec!["config.db"]);
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM events"), 0);
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 1);
        assert_eq!(ids(&out.join("config.db"), "alerts"), "open", "open alerts travel, resolved ones do not");
    }

    /// Seals `data` as apctl did before chunks were sealed in place: a new
    /// buffer per chunk, from the allocating AEAD calls.
    fn sealed_the_old_way(data: &[u8], key: &[u8; 32], prefix: [u8; 7]) -> Vec<u8> {
        use aes_gcm::aead::{Aead, Payload};
        let cipher = Aes256Gcm::new(key.into());
        let mut header = MAGIC.to_vec();
        header.push(1);
        header.extend_from_slice(&prefix);
        let mut out = header.clone();
        let mut seal = |msg: &[u8], i: u32, last: bool| {
            let n = nonce(&prefix, i, last);
            out.extend(cipher.encrypt(&Nonce::try_from(&n[..]).unwrap(), Payload { msg, aad: &header }).unwrap());
        };
        // Full chunks as they fill, then the rest (perhaps nothing) as the last.
        let (mut rest, mut i) = (data, 0);
        while rest.len() >= CHUNK {
            seal(&rest[..CHUNK], i, false);
            (rest, i) = (&rest[CHUNK..], i + 1);
        }
        seal(rest, i, true);
        out
    }

    #[test]
    fn sealing_in_place_writes_and_reads_the_same_bytes_as_before() {
        let key = [9u8; 32];
        let prefix = [1, 2, 3, 4, 5, 6, 7];
        for len in [0, 10, CHUNK, 2 * CHUNK + CHUNK / 2] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let old = sealed_the_old_way(&data, &key, prefix);
            let mut w = SealWriter::with_prefix(Vec::new(), &key, prefix).unwrap();
            w.write_all(&data).unwrap();
            assert!(w.finish().unwrap() == old, "{len} bytes: byte for byte as before");
            let mut r = OpenReader::new(&old[MAGIC.len() + 1 + 7..], &key, old[..MAGIC.len() + 1 + 7].to_vec(), prefix).unwrap();
            let mut back = Vec::new();
            r.read_to_end(&mut back).unwrap();
            assert!(back == data, "{len} bytes read back");
        }
    }

    #[test]
    fn tampering_and_truncation_are_detected() {
        let src = data("tamper");
        let b = Backups::new(src.to_path_buf(), Some([1u8; 32]));
        let m = create(&b, &src, Kind::Manual, -1).unwrap();
        let path = b.dir().join(&m.name);
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert!(unpack(&path, b.key.as_ref(), &dir("t1")).is_err(), "a flipped bit");
        fs::write(&path, &good[..good.len() - 40]).unwrap();
        assert!(unpack(&path, b.key.as_ref(), &dir("t2")).is_err(), "a cut-off file");
    }

    #[test]
    fn staged_restore_is_applied_on_start_with_a_pre_restore_copy() {
        let src = data("apply");
        let b = Backups::new(src.to_path_buf(), Some([3u8; 32]));
        let m = create(&b, &src, Kind::Manual, -1).unwrap();
        // Change the live data after the backup.
        Connection::open(src.join("config.db")).unwrap().execute_batch("DELETE FROM client_aliases;").unwrap();
        let (id, _) = stage(&b, &b.dir().join(&m.name)).unwrap();
        fs::write(b.staging().join("pending"), &id).unwrap();
        apply_pending(&b);
        assert_eq!(count(&src.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 1, "restored");
        assert!(!b.staging().join("pending").exists());
        let pre = list(&b).into_iter().find(|x| x.kind == Kind::PreRestore).expect("the replaced state was saved");
        let saved = unpack(&b.dir().join(&pre.name), b.key.as_ref(), &dir("apply-pre")).unwrap();
        assert_eq!(saved.files.keys().collect::<Vec<_>>(), ["config.db", "logs.db", "metrics.db"], "a restore of everything saves everything first");
        // Nothing pending: nothing happens.
        apply_pending(&b);
    }

    #[test]
    fn a_settings_only_restore_saves_only_the_settings_first() {
        let src = data("apply-settings");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, 0).unwrap();
        Connection::open(src.join("config.db")).unwrap().execute_batch("DELETE FROM client_aliases;").unwrap();
        let (id, _) = stage(&b, &b.dir().join(&m.name)).unwrap();
        fs::write(b.staging().join("pending"), &id).unwrap();
        apply_pending(&b);
        assert_eq!(count(&src.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 1, "restored");
        assert_eq!(count(&src.join("metrics.db"), "SELECT COUNT(*) FROM ap_stats"), 2, "the statistics are left in place");
        let pre = list(&b).into_iter().find(|x| x.kind == Kind::PreRestore).expect("the replaced settings were saved");
        assert_eq!((pre.days, pre.files.as_slice()), (-1, ["config.db".to_string()].as_slice()), "listed with what it holds");
        let out = dir("apply-settings-pre");
        let saved = unpack(&b.dir().join(&pre.name), None, &out).unwrap();
        assert_eq!(saved.files.keys().collect::<Vec<_>>(), ["config.db"], "only what the restore replaced");
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM events"), 2, "with all of its history");
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 0, "as it was before the restore");
    }

    /// A data directory as [`data`] makes it, with settings and a row in every history table,
    /// an AP (managed, with a config pushed), two network threats and an acknowledged network;
    /// a settings-only backup of it; then a day's changes: new settings, more history, the named
    /// client renamed by its AP and seen again (and its name cleared) and a new one, the open alert
    /// resolved and then raised again (a new id, the same key and entity), and another raised, the
    /// AP upgraded (and so restarted) and pushed a new config, another seen and pushed to, one
    /// threat forgotten and another reported, and the acknowledgement replaced. The backup is staged and marked to be restored.
    fn settings_only_restore(name: &str) -> (TestDir, Backups, String) {
        let src = data(name);
        let c = Connection::open(src.join("config.db")).unwrap();
        c.execute_batch(
            "INSERT INTO controller_state (id, json, imported_at) VALUES (1, '{\"as\": \"backed up\"}', 1);
             INSERT INTO connections (ts, ap_mac, client_mac, event_type, detail) VALUES (10, 'ap', 'aa:aa:aa:aa:aa:01', 'success', '{\"a\": 1}');
             INSERT INTO neighbors (bssid, ap_mac, first_seen, last_seen) VALUES ('n1', 'ap', 10, 10);
             INSERT INTO spectrum (ap_mac, radio, channel, width, ts) VALUES ('ap', 'na', 36, 80, 10);
             INSERT INTO dryrun_results (ts, mac, matches, comparison) VALUES (10, 'ap', 1, '{}');
             INSERT INTO devices (mac, hostname, version, first_seen, last_seen, uptime) VALUES ('02:00:00:00:00:01', 'Hall', '6.6.55', 5, 10, 1000);
             INSERT INTO managed_devices (mac, cfgversion, content, gcm, updated) VALUES ('02:00:00:00:00:01', 'aaaaaaaaaaaaaaaa', NULL, 0, 5);
             INSERT INTO device_config (mac, ts, cfgversion, mgmt_cfg, system_cfg) VALUES ('02:00:00:00:00:01', 5, 'aaaaaaaaaaaaaaaa', 'mgmt=backed up', 'system=backed up');
             INSERT INTO network_threats (kind, bssid, first_reported) VALUES ('evil_twin', 'n1', 5), ('rogue_ap', 'n0', 5);
             INSERT INTO network_acks (kind, bssid, note, ts) VALUES ('rogue_ap', 'n1', 'ours', 5);",
        )
        .unwrap();
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, 0).unwrap();
        c.execute_batch(
            "UPDATE controller_state SET json = '{\"as\": \"changed since\"}';
             DELETE FROM client_aliases;
             INSERT INTO events (ts, kind, data) VALUES (20, 'later', '{}');
             INSERT INTO connections (ts, ap_mac, client_mac, event_type) VALUES (20, 'ap', 'aa:aa:aa:aa:aa:04', 'failure');
             INSERT INTO neighbors (bssid, ap_mac, first_seen, last_seen) VALUES ('n2', 'ap', 20, 20);
             INSERT INTO clients (mac, hostname, last_seen) VALUES ('aa:aa:aa:aa:aa:04', 'later', 20);
             UPDATE clients SET hostname = 'renamed since', last_seen = last_seen + 86400, connected = 1 WHERE mac = 'aa:aa:aa:aa:aa:02';
             UPDATE alerts SET resolved_ts = 20 WHERE id = 'open';
             INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag) VALUES ('later', 20, 'k4', 'c', 'warning', 'e', 't', 'm', 'g'),
                 ('again', 30, 'k1', 'c', 'warning', 'e', 't', 'm', 'g');
             UPDATE devices SET version = '6.7.10', uptime = 300, last_seen = 20 WHERE mac = '02:00:00:00:00:01';
             INSERT INTO devices (mac, hostname, version, first_seen, last_seen, uptime) VALUES ('02:00:00:00:00:02', 'Attic', '6.7.10', 20, 20, 100);
             UPDATE managed_devices SET cfgversion = 'bbbbbbbbbbbbbbbb', gcm = 1, updated = 20 WHERE mac = '02:00:00:00:00:01';
             INSERT INTO managed_devices (mac, cfgversion, content, gcm, updated) VALUES ('02:00:00:00:00:02', '', NULL, 1, 20);
             UPDATE device_config SET ts = 20, cfgversion = 'bbbbbbbbbbbbbbbb', mgmt_cfg = 'mgmt=pushed since', system_cfg = 'system=pushed since' WHERE mac = '02:00:00:00:00:01';
             INSERT INTO device_config (mac, ts, cfgversion, mgmt_cfg, system_cfg) VALUES ('02:00:00:00:00:02', 20, 'cccccccccccccccc', 'mgmt=attic', 'system=attic');
             DELETE FROM network_threats WHERE bssid = 'n0';
             INSERT INTO network_threats (kind, bssid, first_reported) VALUES ('rogue_ap', 'n2', 20);
             DELETE FROM network_acks;
             INSERT INTO network_acks (kind, bssid, note, ts) VALUES ('rogue_ap', 'n2', 'since', 20);",
        )
        .unwrap();
        drop(c);
        let (id, _) = stage(&b, &b.dir().join(&m.name)).unwrap();
        fs::write(b.staging().join("pending"), &id).unwrap();
        (src, b, id)
    }

    /// Every row of what a settings-only restore keeps, table by table, each row as text.
    fn kept(config: &Path) -> Vec<(&'static str, Vec<String>)> {
        let c = Connection::open(config).unwrap();
        let rows = |table: &'static str| {
            let n: usize = c.prepare(&format!("SELECT * FROM {table}")).unwrap().column_count();
            let all = (0..n).map(|i| format!("quote(c{i})")).collect::<Vec<_>>().join(" || ',' || ");
            let named = (0..n).map(|i| format!("c{i}")).collect::<Vec<_>>().join(", ");
            let sql = format!("WITH t({named}) AS (SELECT * FROM {table}) SELECT {all} FROM t ORDER BY 1");
            (table, c.prepare(&sql).unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<Vec<String>>>().unwrap())
        };
        kept_tables().map(|(table, _)| rows(table)).collect()
    }

    #[test]
    fn a_settings_only_restore_keeps_the_history_the_backup_left_out() {
        let (src, b, id) = settings_only_restore("keep-history");
        let config = src.join("config.db");
        let before = kept(&config);
        assert_eq!(
            before.iter().map(|(t, rows)| (*t, rows.len())).collect::<Vec<_>>(),
            [("events", 3), ("connections", 2), ("neighbors", 2), ("spectrum", 1), ("dryrun_results", 1), ("network_threats", 2), ("clients", 4), ("alerts", 5), ("devices", 2), ("managed_devices", 2), ("device_config", 2)]
        );
        let staged = kept(&b.staging().join(&id).join("config.db"));
        assert_eq!(staged.iter().map(|(_, rows)| rows.len()).collect::<Vec<_>>(), [0, 0, 0, 0, 0, 2, 1, 1, 1, 1, 1], "the backup: no history, its threats, the named client, the open alert and its AP, managed and pushed to");
        apply_pending(&b);
        assert_eq!(marked(&b), (false, false));
        assert!(!b.staging().join(&id).exists(), "the staged files are removed");
        schema(&config);
        // The settings are the backup's.
        let text = |sql: &str| Connection::open(&config).unwrap().query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(text("SELECT json FROM controller_state"), "{\"as\": \"backed up\"}");
        assert_eq!(text("SELECT alias FROM client_aliases"), "Printer");
        // The rest is as it was: the event log, the connections (ids and all), the neighbours,
        // the scans, the dry runs, the threats, the clients (the named one as last seen), the
        // alerts and the APs.
        assert_eq!(kept(&config), before);
        assert_eq!(text("SELECT hostname || ',' || connected FROM clients WHERE mac = 'aa:aa:aa:aa:aa:02'"), "renamed since,1");
        // One alert is open for the thing raised again, and the one the backup held open is as it ended.
        assert_eq!(text("SELECT group_concat(id) FROM alerts WHERE key = 'k1' AND entity = 'e' AND resolved_ts IS NULL"), "again");
        assert_eq!(count(&config, "SELECT resolved_ts FROM alerts WHERE id = 'open'"), 20);
        assert_eq!(count(&config, "SELECT COUNT(*) FROM sessions"), 0, "a restore ends every session");
        // What it replaced is saved whole.
        let pre = list(&b).into_iter().find(|x| x.kind == Kind::PreRestore).unwrap();
        let out = dir("keep-history-pre");
        unpack(&b.dir().join(&pre.name), None, &out).unwrap();
        assert_eq!(kept(&out.join("config.db")), before);
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM controller_state WHERE json LIKE '%changed since%'"), 1);
    }

    #[test]
    fn a_settings_only_restore_keeps_the_aps_and_the_threats_as_last_seen() {
        use crate::engine::{Engine, Input, LiveMsg};
        let (src, b, id) = settings_only_restore("keep-aps");
        // An AP the replaced database has forgotten since the backup, whose record comes back with the backup's settings.
        Connection::open(b.staging().join(&id).join("config.db"))
            .unwrap()
            .execute_batch("INSERT INTO devices (mac, hostname, version, first_seen, last_seen, uptime) VALUES ('02:00:00:00:00:03', 'Gone', '6.6.55', 5, 10, 500);")
            .unwrap();
        apply_pending(&b);
        assert_eq!(marked(&b), (false, false));
        let config = src.join("config.db");
        let text = |sql: &str| Connection::open(&config).unwrap().query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        // The upgraded AP as last seen, the one seen since, and the forgotten one as the backup had it.
        let aps = "SELECT group_concat(mac || ',' || version || ',' || uptime || ',' || last_seen, ' ') FROM (SELECT * FROM devices ORDER BY mac)";
        assert_eq!(text(aps), "02:00:00:00:00:01,6.7.10,300,20 02:00:00:00:00:02,6.7.10,100,20 02:00:00:00:00:03,6.6.55,500,10");
        // The threats reported now, the one reported since among them as first reported; the acknowledgements are the backup's.
        let threats = "SELECT group_concat(kind || ',' || bssid || ',' || first_reported, ' ') FROM (SELECT * FROM network_threats ORDER BY bssid)";
        assert_eq!(text(threats), "evil_twin,n1,5 rogue_ap,n2,20");
        assert_eq!(text("SELECT group_concat(kind || ',' || bssid || ',' || note, ' ') FROM network_acks"), "rogue_ap,n1,ours");
        // The upgraded AP's next inform is no firmware change and no restart.
        let (store, writer) = store::Store::open(&src).unwrap();
        let live: SharedLive = Default::default();
        let (tx, mut rx) = tokio::sync::broadcast::channel(64);
        let mut engine = Engine::new(writer, Arc::new(wire::keys::KeyStore::default()), live, tx);
        engine.restore(&store).unwrap();
        engine.handle(Input::Inform { ts: 30, payload: json!({ "mac": "02:00:00:00:00:01", "uptime": 310, "version": "6.7.10", "vap_table": [] }) });
        let mut events = Vec::new();
        while let Ok(m) = rx.try_recv() {
            if let LiveMsg::Event(e) = m {
                events.push(e.kind.as_str());
            }
        }
        assert_eq!(events, Vec::<&str>::new());
    }

    #[tokio::test]
    async fn an_ap_on_aes_gcm_since_the_backup_is_still_refused_cbc_after_a_settings_only_restore() {
        const AP: &str = "02:00:00:00:00:01";
        let (src, b, id) = settings_only_restore("keep-gcm");
        // The backup holds the AP as it was then, before it used AES-GCM.
        assert_eq!(count(&b.staging().join(&id).join("config.db"), "SELECT gcm FROM managed_devices"), 0);
        apply_pending(&b);
        assert_eq!(marked(&b), (false, false));
        let config = src.join("config.db");
        let text = |sql: &str| Connection::open(&config).unwrap().query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        // Both records as the replaced database had them: the version each runs, and the pin.
        let managed = "SELECT group_concat(mac || ',' || cfgversion || ',' || gcm, ' ') FROM (SELECT * FROM managed_devices ORDER BY mac)";
        assert_eq!(text(managed), "02:00:00:00:00:01,bbbbbbbbbbbbbbbb,1 02:00:00:00:00:02,,1");
        // A CBC inform under the AP's own key is refused.
        let (store, writer) = store::Store::open(&src).unwrap();
        let mut keys = wire::keys::KeyStore::default();
        keys.insert(AP, &"42".repeat(16)).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(10);
        let active = Arc::new(crate::active::Active::new(&store, writer, Default::default(), Arc::new(keys), tx, apcfg::Controller::default(), Default::default()).unwrap());
        let packet = inform::seal(AP.parse().unwrap(), inform::Flags::ENCRYPTED, [7; 16], &[0x42; 16], json!({ "mac": AP, "uptime": 100 }).to_string().as_bytes());
        let peer = axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 1], 4711)));
        let response = crate::active::inform(axum::extract::State(active), peer, Default::default(), packet.into()).await;
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn a_config_pushed_since_the_backup_is_still_the_stored_push_after_a_settings_only_restore() {
        let (src, b, id) = settings_only_restore("keep-pushes");
        let staged = Connection::open(b.staging().join(&id).join("config.db")).unwrap();
        assert_eq!(staged.query_row("SELECT cfgversion FROM device_config", [], |r| r.get::<_, String>(0)).unwrap(), "aaaaaaaaaaaaaaaa", "the backup holds the push before");
        drop(staged);
        apply_pending(&b);
        assert_eq!(marked(&b), (false, false));
        // What each AP was last pushed, as the next push's diff and the dry run read it: the replaced database's.
        let config = Connection::open(src.join("config.db")).unwrap();
        let (hall, attic): (inform::Mac, inform::Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        let (push, at) = store::stored_push_at(&config, &hall).unwrap().unwrap();
        assert_eq!((push.cfgversion.as_deref(), push.mgmt_cfg.as_str(), push.system_cfg.as_str(), at), (Some("bbbbbbbbbbbbbbbb"), "mgmt=pushed since", "system=pushed since", Some(20)));
        assert_eq!(store::stored_pushes(&config, None).unwrap()[&attic].cfgversion.as_deref(), Some("cccccccccccccccc"));
    }

    #[test]
    fn history_is_kept_once_however_often_it_is_copied_and_whatever_made_the_backup() {
        let (src, b, id) = settings_only_restore("keep-twice");
        let (staged, live) = (b.staging().join(&id).join("config.db"), src.join("config.db"));
        // A backup from an apctl that had neither the alerts nor a connection's detail yet,
        // and a replaced database whose spectrum table is gone.
        let before = kept(&live);
        Connection::open(&staged).unwrap().execute_batch("DROP TABLE alerts; ALTER TABLE connections DROP COLUMN detail;").unwrap();
        Connection::open(&live).unwrap().execute_batch("DROP TABLE spectrum;").unwrap();
        keep_history(&staged, &live).unwrap();
        let once = kept(&staged);
        // Cut off after its commit, it is made again at the next start.
        keep_history(&staged, &live).unwrap();
        assert_eq!(kept(&staged), once);
        schema(&staged);
        assert!(!staged.with_file_name("config.db-journal").exists());
        let rows = |all: &[(&str, Vec<String>)], table: &str| all.iter().find(|(t, _)| *t == table).unwrap().1.clone();
        for table in ["events", "connections", "neighbors", "dryrun_results", "alerts"] {
            assert_eq!(rows(&once, table), rows(&before, table), "{table}");
        }
        assert_eq!((rows(&once, "spectrum").len(), rows(&once, "clients").len()), (0, 4));
        assert_eq!(count(&staged, "SELECT COUNT(*) FROM connections WHERE detail = '{\"a\": 1}'"), 1, "by name, into the column made for it");
    }

    #[test]
    fn a_copy_made_again_takes_the_replaced_database_as_it_is_then() {
        let (src, b, id) = settings_only_restore("keep-again");
        let (staged, live) = (b.staging().join(&id).join("config.db"), src.join("config.db"));
        keep_history(&staged, &live).unwrap();
        assert_eq!(kept(&staged), kept(&live));
        // Set aside after the copy and staged again later: by then retention has forgotten an
        // event, a neighbour was heard again, an alert resolved and a scan replaced the last.
        Connection::open(&live)
            .unwrap()
            .execute_batch(
                "DELETE FROM events WHERE kind = 'old'; UPDATE neighbors SET last_seen = 40 WHERE bssid = 'n2'; UPDATE alerts SET resolved_ts = 40 WHERE id = 'later';
                 DELETE FROM spectrum; INSERT INTO spectrum (ap_mac, radio, channel, width, ts) VALUES ('ap', 'ng', 6, 20, 40);",
            )
            .unwrap();
        keep_history(&staged, &live).unwrap();
        assert_eq!(kept(&staged), kept(&live));
    }

    #[test]
    fn an_alert_open_in_the_backup_alone_is_dropped_with_or_without_one_open_now_for_the_same_thing() {
        let (src, b, id) = settings_only_restore("keep-alerts");
        let (staged, live) = (b.staging().join(&id).join("config.db"), src.join("config.db"));
        // The replaced database no longer has the alert the backup holds open (as after a
        // restore of another backup), and has the same thing open again; another open alert
        // the backup alone holds has nothing open beside it.
        Connection::open(&live).unwrap().execute_batch("DELETE FROM alerts WHERE id = 'open';").unwrap();
        Connection::open(&staged)
            .unwrap()
            .execute_batch("INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag) VALUES ('only', 5, 'k5', 'c', 'warning', 'e', 't', 'm', 'g');")
            .unwrap();
        keep_history(&staged, &live).unwrap();
        let ids: String = Connection::open(&staged).unwrap().query_row("SELECT group_concat(id, ',') FROM (SELECT id FROM alerts ORDER BY id)", [], |r| r.get(0)).unwrap();
        assert_eq!(ids, "again,closed,later,recent", "the open ones are the replaced database's");
    }

    #[test]
    fn an_old_backups_open_alert_that_retention_has_forgotten_is_not_open_after_a_settings_only_restore() {
        let (src, b, id) = settings_only_restore("keep-forgotten");
        let (staged, live) = (b.staging().join(&id).join("config.db"), src.join("config.db"));
        // The backup is four months old and holds 'open' open, and 'both', open in the replaced
        // database too, where it has since been raised to critical. Retention has forgotten
        // 'open' long after it resolved, and nothing is open for the same thing now.
        let old = clock::now_ts() - 120 * 86400;
        let both = |severity: &str| format!("INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag) VALUES ('both', {old}, 'k6', 'c', '{severity}', 'e', 't', 'm', 'g');");
        Connection::open(&staged).unwrap().execute_batch(&format!("UPDATE alerts SET ts = {old} WHERE id = 'open'; {}", both("warning"))).unwrap();
        Connection::open(&live).unwrap().execute_batch(&format!("DELETE FROM alerts WHERE key = 'k1'; {}", both("critical"))).unwrap();
        apply_pending(&b);
        assert_eq!(marked(&b), (false, false));
        let config = src.join("config.db");
        let text = |sql: &str| Connection::open(&config).unwrap().query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(count(&config, "SELECT COUNT(*) FROM alerts WHERE key = 'k1'"), 0, "not back open after months");
        assert_eq!(text("SELECT group_concat(id || ':' || severity, ',') FROM (SELECT id, severity FROM alerts WHERE resolved_ts IS NULL ORDER BY id)"), "both:critical,later:warning");
    }

    #[test]
    fn the_replaced_database_is_read_with_the_journal_a_crash_left_beside_it() {
        let (src, b, id) = settings_only_restore("keep-wal");
        // Rows only in the write-ahead log, and the files as a crash would leave them: no -shm.
        let crashed = dir("keep-wal-crashed");
        {
            let c = Connection::open(src.join("config.db")).unwrap();
            c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; INSERT INTO events (ts, kind, data) VALUES (30, 'in the log', '{}');").unwrap();
            for n in ["config.db", "config.db-wal"] {
                fs::copy(src.join(n), crashed.join(n)).unwrap();
            }
            assert!(fs::metadata(crashed.join("config.db-wal")).unwrap().len() > 0);
        }
        let staged = b.staging().join(&id).join("config.db");
        keep_history(&staged, &crashed.join("config.db")).unwrap();
        assert_eq!(count(&staged, "SELECT COUNT(*) FROM events WHERE kind = 'in the log'"), 1);
        assert_eq!(count(&staged, "SELECT COUNT(*) FROM events"), 4);
    }

    #[test]
    fn a_settings_only_restore_whose_history_cannot_be_kept_is_set_aside() {
        let (src, b, id) = settings_only_restore("keep-fails");
        let config = src.join("config.db");
        let before = kept(&config);
        // The staged file is no database any more (it was checked when it was staged).
        let staged = b.staging().join(&id).join("config.db");
        fs::write(&staged, vec![7u8; 8192]).unwrap();
        apply_pending(&b);
        assert_eq!(marked(&b), (false, true), "set aside, as a restore that cannot begin");
        let why = fs::read_to_string(b.staging().join("pending.failed")).unwrap();
        assert!(why.starts_with("keeping the current history through a settings-only restore"), "{why}");
        assert!(staged.exists() && !b.staging().join(&id).join("started").exists(), "nothing has left staging, and it is not begun");
        // The current data is as it was, settings and all.
        schema(&config);
        assert_eq!(kept(&config), before);
        assert_eq!(count(&config, "SELECT COUNT(*) FROM controller_state WHERE json LIKE '%changed since%'"), 1);
        assert_eq!(aliases(&src), 0);
        assert!(DATABASES.iter().all(|n| !src.join(format!("{n}.restoring")).exists()));
    }

    #[test]
    fn the_newest_automatic_backup_is_known_without_reading_the_directory_again() {
        let src = data("last-auto");
        let b = Backups::new(src.to_path_buf(), None);
        create(&b, &src, Kind::Manual, 0).unwrap();
        assert_eq!(b.last_auto(), 0);
        let m = create(&b, &src, Kind::Auto, 0).unwrap();
        assert_eq!(b.known().last_auto, Some(m.created), "kept by the backup made");
        fs::remove_file(b.dir().join(format!("{}.json", m.name))).unwrap();
        assert_eq!(b.last_auto(), m.created, "not read again");
        // After a restart, a deleted one still counts.
        remove(&b, &m.name).unwrap();
        let again = Backups::new(src.to_path_buf(), None);
        assert_eq!(again.last_auto(), m.created);
        // A time ahead of the clock (set ahead once, then put right) is no backup made, noted or kept.
        let ahead = Backups::new(src.to_path_buf(), None);
        fs::write(b.dir().join(LAST_AUTO), (clock::now_ts() + 86400).to_string()).unwrap();
        assert_eq!(ahead.last_auto(), 0);
        ahead.known().last_auto = Some(clock::now_ts() + 86400);
        assert_eq!(ahead.last_auto(), 0, "read again");
        clean_unfinished(&again);
        assert!(b.dir().join(LAST_AUTO).exists(), "no leftover of an unfinished backup");
        assert_eq!(list(&again).iter().map(|m| m.kind).collect::<Vec<_>>(), [Kind::Manual], "nor a backup");
    }

    #[test]
    fn backups_dated_ahead_of_the_clock_are_pruned_first() {
        let src = data("ahead");
        let b = Backups::new(src.to_path_buf(), None);
        // Made while the clock was a day ahead, then put right.
        let ahead: Vec<Meta> = (0..2)
            .map(|_| {
                let mut m = create(&b, &src, Kind::Auto, 0).unwrap();
                m.created = clock::now_ts() + 86400;
                fs::write(b.dir().join(format!("{}.json", m.name)), serde_json::to_vec(&m).unwrap()).unwrap();
                m
            })
            .collect();
        let made = create(&b, &src, Kind::Auto, 0).unwrap();
        prune(&b, Kind::Auto, 2);
        let names: Vec<String> = list(&b).into_iter().map(|m| m.name).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&made.name), "the one just made is kept: {names:?}");
        assert!(ahead.iter().any(|m| names.contains(&m.name)), "{names:?}");
    }

    #[tokio::test]
    async fn no_automatic_backup_is_made_or_pruned_while_the_run_has_no_settings() {
        let src = data("without-settings");
        let (store, _writer) = store::Store::open(&src).unwrap();
        let made = Backups::new(src.to_path_buf(), None);
        // Two good ones, made days ago: the next is due.
        let now = clock::now_ts();
        let mut old: Vec<String> = (2..4)
            .map(|d| {
                let mut m = create(&made, &src, Kind::Auto, 0).unwrap();
                m.created = now - d * 86400;
                fs::write(made.dir().join(format!("{}.json", m.name)), serde_json::to_vec(&m).unwrap()).unwrap();
                m.name
            })
            .collect();
        old.sort();
        fs::write(made.dir().join(LAST_AUTO), (now - 2 * 86400).to_string()).unwrap();
        let b = Backups::new(src.to_path_buf(), None);
        b.known().settings = Some(Settings { keep: 1, ..Settings::default() });
        let names = || {
            let mut n: Vec<String> = list(&b).into_iter().map(|m| m.name).collect();
            n.sort();
            n
        };
        let live: SharedLive = Default::default();
        live.write().unwrap().settings_unreadable = true;
        let mut round = Round::default();
        for _ in 0..2 {
            assert!(round.check(&b, &store, &live).await.is_none());
            assert_eq!(names(), old, "none made, none pruned");
        }
        assert!(round.skipped_on.is_some());
        // An import brings settings (a restore starts apctl again, with them).
        live.write().unwrap().state = Some(Arc::new(json!({})));
        let m = round.check(&b, &store, &live).await.expect("the backup due");
        assert_eq!(names(), [m.name], "made, and the old ones pruned to keep");
    }

    #[test]
    fn a_description_counts_only_beside_its_own_backup() {
        let src = data("stray-meta");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Auto, 0).unwrap();
        let mut stray = m.clone();
        stray.name = "../config.db".into();
        fs::write(b.dir().join("apctl-auto-x.apb.json"), serde_json::to_vec(&stray).unwrap()).unwrap();
        fs::write(b.dir().join("apctl-auto-x.apb"), "x").unwrap();
        fs::copy(b.dir().join(format!("{}.json", m.name)), b.dir().join("apctl-copy.apb.json")).unwrap();
        fs::write(b.dir().join("apctl-copy.apb"), "x").unwrap();
        assert_eq!(list(&b).iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), [m.name.as_str()], "listed once");
        prune(&b, Kind::Auto, 0);
        assert!(src.join("config.db").exists(), "the live database is never pruned");
        assert!(list(&b).is_empty() && !b.dir().join(&m.name).exists());
    }

    #[test]
    fn unfinished_backups_are_cleared_at_start() {
        let src = data("unfinished");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, 0).unwrap();
        // What a backup cut off by a crash leaves behind.
        fs::create_dir_all(b.dir().join(".tmp-1-2-ab")).unwrap();
        fs::write(b.dir().join(".tmp-1-2-ab").join("config.db"), "x").unwrap();
        fs::write(b.dir().join("apctl-0.1.0-20260101-000000.apb.part"), "x").unwrap();
        fs::write(b.dir().join("apctl-0.1.0-20260101-000000.apb.json"), "{}").unwrap();
        apply_pending(&b);
        let left: Vec<String> = fs::read_dir(b.dir()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert!(left.iter().all(|n| !n.starts_with(".tmp-") && !n.ends_with(".part")), "{left:?}");
        assert!(!left.iter().any(|n| n.starts_with("apctl-0.1.0-")), "a description without its backup goes: {left:?}");
        assert!(left.contains(&format!("{}.json", m.name)), "{left:?}");
        assert!(list(&b).iter().any(|x| x.name == m.name), "finished backups are kept");
    }

    #[test]
    fn a_restore_keeps_three_pre_restore_copies() {
        let src = data("prune");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, 0).unwrap();
        for _ in 0..3 {
            create(&b, &src, Kind::PreRestore, 0).unwrap();
        }
        let (id, _) = stage(&b, &b.dir().join(&m.name)).unwrap();
        fs::write(b.staging().join("pending"), &id).unwrap();
        apply_pending(&b);
        assert!(!b.staging().join("pending").exists());
        assert_eq!(list(&b).iter().filter(|x| x.kind == Kind::PreRestore).count(), 3, "the oldest is dropped, even with automatic backups off");
        assert!(list(&b).iter().any(|x| x.name == m.name), "other backups are kept");
    }

    #[test]
    fn a_restore_cut_off_part_way_is_finished_on_the_next_start() {
        let src = data("resume");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, -1).unwrap();
        Connection::open(src.join("config.db")).unwrap().execute_batch("DELETE FROM client_aliases;").unwrap();
        let (id, _) = stage(&b, &b.dir().join(&m.name)).unwrap();
        fs::write(b.staging().join("pending"), &id).unwrap();
        // As if apctl stopped after moving config.db beside its place, with the
        // replaced database's journal still there (begun by an apctl that did
        // not mark it so).
        fs::rename(b.staging().join(&id).join("config.db"), src.join("config.db.restoring")).unwrap();
        fs::write(src.join("config.db-wal"), "the old journal").unwrap();
        apply_pending(&b);
        assert!(!b.staging().join("pending").exists() && !b.staging().join("pending.failed").exists());
        assert!(!src.join("config.db-wal").exists() && !src.join("config.db.restoring").exists());
        assert_eq!(count(&src.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 1, "restored");
        assert_eq!(count(&src.join("metrics.db"), "SELECT COUNT(*) FROM ap_stats"), 2, "the rest moved in too");
        assert!(!list(&b).iter().any(|x| x.kind == Kind::PreRestore), "no copy of the half-restored state");
    }

    /// A restore of all history staged and marked to be applied, made before
    /// the live config lost its client alias.
    fn staged_restore(name: &str) -> (TestDir, Backups, String) {
        let src = data(name);
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, -1).unwrap();
        Connection::open(src.join("config.db")).unwrap().execute_batch("DELETE FROM client_aliases;").unwrap();
        let (id, _) = stage(&b, &b.dir().join(&m.name)).unwrap();
        fs::write(b.staging().join("pending"), &id).unwrap();
        (src, b, id)
    }

    /// Marks a staged restore as begun, as a run does before it moves anything.
    fn begun(b: &Backups, id: &str) {
        fs::write(b.staging().join(id).join("started"), "").unwrap();
    }

    /// Puts something in the way of a path: a directory with a file in it
    /// cannot be renamed over or removed as a file.
    fn block(p: &Path) {
        fs::create_dir_all(p.join("x")).unwrap();
    }

    fn aliases(src: &Path) -> i64 {
        count(&src.join("config.db"), "SELECT COUNT(*) FROM client_aliases")
    }

    fn marked(b: &Backups) -> (bool, bool) {
        (b.staging().join("pending").exists(), b.staging().join("pending.failed").exists())
    }

    /// The restore is complete: everything in, nothing left over.
    fn finished(src: &Path, b: &Backups, id: &str, pre_restore: usize) {
        assert_eq!(marked(b), (false, false));
        assert!(!b.staging().join(id).exists(), "the staged files are removed");
        assert_eq!(aliases(src), 1, "restored");
        assert_eq!(count(&src.join("metrics.db"), "SELECT COUNT(*) FROM ap_stats"), 2, "the rest moved in too");
        assert!(DATABASES.iter().all(|n| !src.join(format!("{n}.restoring")).exists()));
        assert_eq!(list(b).iter().filter(|x| x.kind == Kind::PreRestore).count(), pre_restore);
    }

    #[test]
    fn a_restore_that_cannot_begin_is_set_aside() {
        let (src, b, id) = staged_restore("fail-first");
        block(&src.join("config.db.restoring"));
        apply_pending(&b);
        assert_eq!(marked(&b), (false, true));
        assert!(fs::read_to_string(b.staging().join("pending.failed")).unwrap().contains("moving config.db"));
        assert_eq!(aliases(&src), 0, "the current data is kept");
        assert!(b.staging().join(&id).join("config.db").exists(), "nothing has left staging");
        assert!(!b.staging().join(&id).join("started").exists(), "staged again, it begins afresh");
    }

    #[test]
    fn a_file_lost_from_staging_is_not_taken_for_one_moved_in() {
        let (src, b, id) = staged_restore("lost");
        // As if a power cut lost a staged file before the restore began.
        fs::remove_file(b.staging().join(&id).join("metrics.db")).unwrap();
        apply_pending(&b);
        assert_eq!(marked(&b), (false, true), "set aside, not reported complete");
        assert!(fs::read_to_string(b.staging().join("pending.failed")).unwrap().contains("metrics.db is missing"));
        assert_eq!(aliases(&src), 0, "the current data is kept");
        assert!(b.staging().join(&id).join("config.db").exists(), "nothing has left staging");
    }

    #[test]
    fn a_restore_that_fails_moving_files_aside_is_tried_again() {
        let (src, b, id) = staged_restore("fail-aside");
        // config.db goes beside its place, logs.db cannot.
        block(&src.join("logs.db.restoring"));
        apply_pending(&b);
        assert_eq!(marked(&b), (true, false), "kept for the next start");
        assert!(src.join("config.db.restoring").exists(), "the file moved has no other copy");
        assert_eq!(aliases(&src), 0, "the current databases are untouched");
        // Failing again as a resumed restore, it still deletes nothing.
        apply_pending(&b);
        assert_eq!(marked(&b), (true, false));
        assert!(src.join("config.db.restoring").exists());
        fs::remove_dir_all(src.join("logs.db.restoring")).unwrap();
        apply_pending(&b);
        finished(&src, &b, &id, 1);
    }

    #[test]
    fn a_restore_that_fails_swapping_files_in_is_tried_again() {
        let (src, b, id) = staged_restore("fail-swap");
        // As if a run had moved config.db and logs.db beside their place
        // (and saved the state before); logs.db's old journal cannot go.
        begun(&b, &id);
        for n in ["config.db", "logs.db"] {
            fs::rename(b.staging().join(&id).join(n), src.join(format!("{n}.restoring"))).unwrap();
        }
        block(&src.join("logs.db-wal"));
        apply_pending(&b);
        assert_eq!(marked(&b), (true, false), "kept for the next start");
        assert_eq!(aliases(&src), 1, "config.db is in");
        assert!(src.join("logs.db.restoring").exists() && src.join("metrics.db.restoring").exists());
        fs::remove_dir_all(src.join("logs.db-wal")).unwrap();
        apply_pending(&b);
        finished(&src, &b, &id, 0);
    }

    #[test]
    fn a_restore_cut_off_after_its_last_file_finishes() {
        let (src, b, id) = staged_restore("cut-last");
        begun(&b, &id);
        for n in DATABASES {
            fs::rename(b.staging().join(&id).join(n), src.join(n)).unwrap();
        }
        apply_pending(&b);
        finished(&src, &b, &id, 0);
    }

    #[test]
    fn files_beside_their_place_are_removed_only_without_a_restore_under_way() {
        let src = data("stale");
        let b = Backups::new(src.to_path_buf(), None);
        fs::write(src.join("metrics.db.restoring"), "x").unwrap();
        apply_pending(&b);
        assert!(!src.join("metrics.db.restoring").exists());
    }

    #[test]
    fn a_restore_marker_that_cannot_be_read_leaves_the_restore_alone() {
        let src = data("unreadable");
        let b = Backups::new(src.to_path_buf(), None);
        let id = "r1";
        fs::create_dir_all(b.staging().join(id)).unwrap();
        fs::write(b.staging().join(id).join("logs.db"), "staged").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(2 * 3600);
        File::open(b.staging().join(id)).unwrap().set_modified(old).unwrap();
        fs::write(src.join("config.db.restoring"), "the only copy").unwrap();
        // A marker that is there but cannot be read: not text, then not a file.
        fs::write(b.staging().join("pending"), [0xff, 0xfe]).unwrap();
        apply_pending(&b);
        fs::remove_file(b.staging().join("pending")).unwrap();
        fs::create_dir(b.staging().join("pending")).unwrap();
        apply_pending(&b);
        assert_eq!(fs::read_to_string(src.join("config.db.restoring")).unwrap(), "the only copy");
        assert!(b.staging().join(id).join("logs.db").exists(), "staging is kept too");
        assert_eq!(count(&src.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 1, "and apctl starts with the data it has");
    }

    #[test]
    fn backups_at_the_same_moment_get_their_own_names() {
        let src = data("same");
        let b = Backups::new(src.to_path_buf(), None);
        let names: Vec<String> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..3).map(|_| sc.spawn(|| create(&b, &src, Kind::Manual, 0).unwrap().name)).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 3, "{names:?}");
        assert_eq!(list(&b).len(), 3);
        for n in &names {
            assert!(unpack(&b.dir().join(n), None, &dir(&format!("same-{n}"))).is_ok(), "{n}");
        }
        // Nothing half-written is left over.
        assert!(fs::read_dir(b.dir()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().ends_with(".part") && !e.file_name().to_string_lossy().starts_with(".tmp")));
    }

    #[test]
    fn a_failed_restore_is_set_aside_and_apctl_starts() {
        let src = data("failed");
        let b = Backups::new(src.to_path_buf(), None);
        fs::create_dir_all(b.staging()).unwrap();
        fs::write(b.staging().join("pending"), "r123").unwrap();
        apply_pending(&b);
        assert!(!b.staging().join("pending").exists());
        assert!(fs::read_to_string(b.staging().join("pending.failed")).unwrap().contains("no manifest"));
        assert_eq!(count(&src.join("config.db"), "SELECT COUNT(*) FROM client_aliases"), 1, "the current data is kept");
        // A marker naming no staged backup.
        fs::write(b.staging().join("pending"), "../config.db").unwrap();
        apply_pending(&b);
        assert!(src.join("config.db").exists() && !b.staging().join("pending").exists());
    }

    /// A manifest listing `files`, for hand-made backups.
    fn manifest(files: &[(&str, u64)]) -> Manifest {
        let files = files.iter().map(|(n, size)| (n.to_string(), FileInfo { size: *size, sha256: "00".into() })).collect();
        Manifest { format: 1, app: "apctl".into(), version: VERSION.into(), created: 0, days: 0, files }
    }

    /// Writes an unencrypted backup holding `manifest` and then `entries`, as given.
    fn hand_made(path: &Path, manifest: &Manifest, entries: &[(&str, Vec<u8>)]) {
        let mj = serde_json::to_vec(manifest).unwrap();
        let all = std::iter::once(("manifest.json", mj)).chain(entries.iter().map(|(n, d)| (*n, d.clone())));
        crafted(path, all.map(|(n, d)| (tar::EntryType::Regular, n, d.len() as u64, d)).collect());
    }

    /// The same with entries of any type, each header saying the size given
    /// whatever data follows it: (type, name, size, data). A sparse file's
    /// data is its start, and it says it holds 4 GiB (the rest zeros).
    fn crafted(path: &Path, entries: Vec<(tar::EntryType, &str, u64, Vec<u8>)>) {
        let mut file = MAGIC.to_vec();
        file.push(0);
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(file, flate2::Compression::default()));
        for (kind, name, size, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_size(size);
            if kind == tar::EntryType::GNUSparse {
                let gnu = h.as_gnu_mut().unwrap();
                gnu.sparse[0].set_offset(0);
                gnu.sparse[0].set_length(size);
                gnu.sparse[1].set_offset(1 << 32);
                gnu.sparse[1].set_length(0);
                gnu.set_real_size(1 << 32);
            }
            h.set_cksum();
            tar.append_data(&mut h, name, data.as_slice()).unwrap();
        }
        fs::write(path, tar.into_inner().unwrap().finish().unwrap()).unwrap();
    }

    #[test]
    fn oversized_entries_are_refused_before_they_are_written() {
        let d = dir("oversized");
        hand_made(&d.join("x.apb"), &manifest(&[("config.db", 4)]), &[("config.db", vec![0u8; 4096])]);
        let out = d.join("out");
        let err = unpack(&d.join("x.apb"), None, &out).unwrap_err();
        assert!(err.to_string().contains("damaged"), "{err:#}");
        assert!(!out.join("config.db").exists());
        // A PAX size record makes the entry longer than its header says: that
        // size is the one checked.
        let regular = |name, size, data| (tar::EntryType::Regular, name, size, data);
        let pax = |size: u64| {
            let record = format!(" size={size}\n");
            let record = format!("{}{record}", record.len() + (record.len() + 2).to_string().len()).into_bytes();
            (tar::EntryType::XHeader, "PaxHeaders/x", record.len() as u64, record)
        };
        let mj = serde_json::to_vec(&manifest(&[("config.db", 4)])).unwrap();
        crafted(&d.join("pax.apb"), vec![regular("manifest.json", mj.len() as u64, mj.clone()), pax(4096), regular("config.db", 4, vec![0u8; 4096])]);
        let err = unpack(&d.join("pax.apb"), None, &d.join("pax")).unwrap_err();
        assert!(err.to_string().contains("damaged"), "{err:#}");
        assert!(!d.join("pax").join("config.db").exists());
        let mut long = mj.clone();
        long.resize(2 << 20, b' ');
        crafted(&d.join("pax-manifest.apb"), vec![pax(2 << 20), regular("manifest.json", mj.len() as u64, long)]);
        let err = unpack(&d.join("pax-manifest.apb"), None, &d.join("pax-manifest")).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err:#}");
        // Only plain files: no sparse files, links or directories.
        for kind in [tar::EntryType::GNUSparse, tar::EntryType::Directory, tar::EntryType::Symlink] {
            crafted(&d.join("kind.apb"), vec![regular("manifest.json", mj.len() as u64, mj.clone()), (kind, "config.db", 4, vec![0u8; 4])]);
            let err = unpack(&d.join("kind.apb"), None, &d.join("kind")).unwrap_err();
            assert!(err.to_string().contains("unexpected entry in backup: config.db"), "{kind:?}: {err:#}");
            assert!(!d.join("kind").join("config.db").exists());
        }
    }

    #[test]
    fn newer_or_foreign_backups_are_refused_before_anything_is_unpacked() {
        let d = dir("early");
        let newer = Manifest { version: "999.0.0".into(), ..manifest(&[("config.db", 4)]) };
        hand_made(&d.join("x.apb"), &newer, &[("config.db", vec![0u8; 4])]);
        let err = unpack(&d.join("x.apb"), None, &d.join("out")).unwrap_err();
        assert!(err.to_string().contains("newer than this one"), "{err:#}");
        assert!(!d.join("out").join("config.db").exists());
        let foreign = Manifest { app: "other".into(), ..manifest(&[("config.db", 4)]) };
        hand_made(&d.join("y.apb"), &foreign, &[("config.db", vec![0u8; 4])]);
        let err = unpack(&d.join("y.apb"), None, &d.join("out2")).unwrap_err();
        assert!(err.to_string().contains("not an apctl backup"), "{err:#}");
        assert!(!d.join("out2").join("config.db").exists());
        // A second manifest cannot change what the first one said.
        let m = manifest(&[("config.db", 4)]);
        hand_made(&d.join("z.apb"), &m, &[("manifest.json", serde_json::to_vec(&manifest(&[("config.db", 5)])).unwrap())]);
        let err = unpack(&d.join("z.apb"), None, &d.join("out3")).unwrap_err();
        assert!(err.to_string().contains("two manifests"), "{err:#}");
    }

    #[test]
    fn sessions_never_travel_even_with_all_history() {
        let src = data("sessions");
        let b = Backups::new(src.to_path_buf(), None);
        let m = create(&b, &src, Kind::Manual, -1).unwrap();
        let out = dir("sessions-out");
        unpack(&b.dir().join(&m.name), None, &out).unwrap();
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM sessions"), 0);
        // Not even in the pages the delete freed.
        let raw = fs::read(out.join("config.db")).unwrap();
        assert!(!raw.windows(23).any(|w| w == b"5e55107-hash-of-a-token"));
        assert_eq!(count(&out.join("config.db"), "SELECT COUNT(*) FROM events"), 2, "all history kept");
    }

    #[test]
    fn contents_far_larger_than_the_file_are_refused() {
        let d = dir("bomb");
        // A 4 GiB database claimed by a file of a few hundred bytes.
        hand_made(&d.join("x.apb"), &manifest(&[("config.db", 4 << 30)]), &[]);
        let err = unpack(&d.join("x.apb"), None, &d.join("out")).unwrap_err();
        assert!(err.to_string().contains("far larger"), "{err:#}");
    }

    #[test]
    fn with_a_key_only_sealed_backups_are_restored() {
        let src = data("plain");
        let plain = create(&Backups::new(src.to_path_buf(), None), &src, Kind::Manual, 0).unwrap();
        let b = Backups::new(src.to_path_buf(), Some([5u8; 32]));
        let err = unpack(&b.dir().join(&plain.name), b.key.as_ref(), &dir("plain-out")).unwrap_err();
        assert!(err.to_string().contains("not encrypted"), "{err:#}");
    }

    #[test]
    fn a_manifest_cannot_name_files_outside_the_data_directory() {
        let d = dir("names");
        // Listed, but never in the archive: the name alone must be refused.
        for name in ["../../config.db", "/tmp/x.db", "other.db"] {
            hand_made(&d.join("x.apb"), &manifest(&[(name, 1)]), &[]);
            let err = unpack(&d.join("x.apb"), None, &d.join("out")).unwrap_err();
            assert!(err.to_string().contains("unexpected file"), "{name}: {err:#}");
        }
        // Nor can a staged manifest, when the restore is applied.
        let src = data("names-apply");
        let b = Backups::new(src.to_path_buf(), None);
        fs::create_dir_all(b.staging().join("r1")).unwrap();
        fs::write(b.staging().join("r1").join("manifest.json"), serde_json::to_vec(&manifest(&[("../config.db", 1)])).unwrap()).unwrap();
        fs::write(b.staging().join("pending"), "r1").unwrap();
        apply_pending(&b);
        assert!(fs::read_to_string(b.staging().join("pending.failed")).unwrap().contains("unexpected file"));
    }

    #[tokio::test]
    async fn a_restore_request_dropped_mid_way_still_restarts_apctl() {
        use futures_util::FutureExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let m = create(&s.backups, &s.backups.data_dir, Kind::Manual, 0).unwrap();
        let request = restore(State(s.clone()), Json(RestoreBody { name: Some(m.name), staged: None }));
        // Begun, and dropped before the backup is unpacked (the tab closed, a proxy's timeout).
        assert!(request.now_or_never().is_none());
        let status = tokio::time::timeout(Duration::from_secs(30), s.exit.requested()).await.expect("the exit is asked for all the same");
        assert_eq!(status, 75);
        assert!(pending(&s.backups).unwrap().is_some_and(|id| valid_id(&id)), "the restore is marked");
    }

    #[tokio::test]
    async fn an_upload_cut_off_leaves_nothing_behind() {
        let d = dir("upload-cut");
        let p = d.join("upload-1-x.apb");
        let chunks: Vec<Result<&'static [u8], io::Error>> = vec![Ok(b"APCTLBK1"), Err(io::Error::other("connection reset"))];
        let err = receive(Body::from_stream(futures_util::stream::iter(chunks)), TempFile(Some(p.clone()))).await.err().expect("refused");
        assert!(err.1.contains("upload interrupted"), "{}", err.1);
        assert!(!p.exists());
        // A whole one is kept for staging, until it is dropped.
        let tmp = receive(Body::from("APCTLBK1"), TempFile(Some(p.clone()))).await.ok().expect("kept");
        assert_eq!(fs::read(&p).unwrap(), b"APCTLBK1");
        drop(tmp);
        assert!(!p.exists());
    }

    #[test]
    fn left_over_staging_is_cleared() {
        let src = dir("clean");
        let b = Backups::new(src.to_path_buf(), None);
        fs::create_dir_all(b.staging().join("r1")).unwrap();
        fs::create_dir_all(b.staging().join("r2")).unwrap();
        fs::write(b.staging().join("upload-1-x.apb"), "x").unwrap();
        fs::write(b.staging().join("pending"), "r2").unwrap();
        fs::create_dir_all(b.staging().join("r3")).unwrap();
        fs::create_dir_all(b.staging().join("new")).unwrap();
        fs::create_dir_all(b.staging().join("ahead")).unwrap();
        let now = std::time::SystemTime::now();
        let old = now - Duration::from_secs(2 * 3600);
        for n in ["r1", "r2", "upload-1-x.apb"] {
            File::open(b.staging().join(n)).unwrap().set_modified(old).unwrap();
        }
        // Left behind while the clock was ahead, then put right.
        File::open(b.staging().join("r3")).unwrap().set_modified(now + Duration::from_secs(86400)).unwrap();
        // Written just after the clock stepped back a little: still being written, so kept.
        File::open(b.staging().join("ahead")).unwrap().set_modified(now + Duration::from_secs(1)).unwrap();
        clean_staging(&b);
        let mut left: Vec<String> = fs::read_dir(b.staging()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, ["ahead", "new", "pending", "r2"]);
    }

    #[test]
    fn a_bad_backup_is_the_requests_fault_a_full_disk_is_not() {
        let status = |e: anyhow::Error| refused(e).0;
        assert_eq!(status(anyhow!("the backup is damaged")), StatusCode::BAD_REQUEST);
        assert_eq!(status(anyhow::Error::from(io::Error::from(io::ErrorKind::InvalidData)).context("reading")), StatusCode::BAD_REQUEST);
        assert_eq!(status(io::Error::new(io::ErrorKind::NotFound, "no such backup").into()), StatusCode::NOT_FOUND);
        let full = refused(anyhow::Error::from(io::Error::from(io::ErrorKind::StorageFull)).context("writing /data/restore/r1/config.db"));
        assert_eq!(full.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!full.1.contains("/data"), "paths stay in the log: {}", full.1);
    }

    #[test]
    fn newer_backups_are_refused() {
        assert!(version_ok("0.8.0", "0.8.0"));
        assert!(version_ok("0.7.9", "0.8.0"));
        assert!(!version_ok("0.9.0", "0.8.0"));
        assert!(!version_ok("0.10.0", "0.9.5"));
        // Pre-releases come before their release.
        assert!(version_ok("0.16.0-rc1", "0.16.0"));
        assert!(!version_ok("0.16.0", "0.16.0-rc1"));
        assert!(!version_ok("0.16.1-rc1", "0.16.0"));
    }

    #[test]
    fn schedules() {
        let daily = Settings::default();
        // 2026-10-13 is a Tuesday. 03:30 UTC that day:
        let t = 1_791_862_200; // 2026-10-13 03:30:00 UTC
        assert_eq!(stamp(t), "20261013-033000");
        assert_eq!(daily.last_due(t + 60), t);
        assert_eq!(daily.last_due(t - 60), t - 86400);
        let weekly = Settings { frequency: Frequency::Weekly, weekday: 0, ..Settings::default() }; // Mondays
        assert_eq!(weekly.last_due(t + 60), t - 86400);
        let monthly = Settings { frequency: Frequency::Monthly, monthday: 1, ..Settings::default() };
        assert_eq!(stamp(monthly.last_due(t)), "20261001-033000");
        assert_eq!(daily.next_due(t - 60), t);
        assert_eq!(daily.next_due(t), t + 86400);
        assert_eq!(stamp(monthly.next_due(t)), "20261101-033000");
        assert!(Settings { keep: 0, ..Settings::default() }.validate().is_err());
        // The settings and backup descriptions keep their JSON form.
        assert_eq!(serde_json::to_value(&monthly).unwrap()["frequency"], "monthly");
        assert_eq!(serde_json::to_value(Kind::PreRestore).unwrap(), "pre-restore");
        assert_eq!(serde_json::from_str::<Kind>("\"auto\"").unwrap(), Kind::Auto);
        let before = json!({ "name": "apctl-x.apb", "kind": "auto", "version": "0.1.0", "created": 1, "days": 0, "size": 1, "encrypted": false });
        assert!(serde_json::from_value::<Meta>(before).unwrap().files.is_empty(), "described before the files were");
    }

    #[test]
    fn unreadable_settings_are_an_error_not_the_defaults() {
        let d = dir("settings");
        let (store, writer) = store::Store::open(&d).unwrap();
        let b = Backups::new(d.to_path_buf(), None);
        let put = |json: &str| {
            writer.exec(Db::Config, "INSERT OR REPLACE INTO backup_settings (id, json) VALUES (1, ?1)", vec![rusqlite::types::Value::Text(json.into())]);
            crate::model::tests::flushed(&writer);
        };
        // Stored before a field was added: the new field takes its default.
        put(r#"{"enabled":false,"frequency":"weekly","minute_utc":60,"weekday":2,"monthday":1,"keep":100}"#);
        assert_eq!(load_settings(&store).unwrap(), Settings { enabled: false, frequency: Frequency::Weekly, minute_utc: 60, weekday: 2, keep: 100, ..Settings::default() });
        // Not readable at all: no defaults for the schedule to act on.
        put("not json");
        assert!(b.settings(&store).is_err());
        put("[]");
        assert_eq!(load_settings(&store).unwrap_err().to_string(), "the stored backup settings are not an object");
        // The API's body names every field.
        assert!(serde_json::from_value::<Settings>(json!({ "enabled": true })).is_err());
    }
}
