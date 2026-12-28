//! Reads a backup of the official controller (a `.unf` file, from its Settings > System >
//! Backups) into a settings snapshot: the collections and fields of [`apcfg::snapshot`].
//!
//! The file, as the official controller writes it: AES-128-CBC under a fixed key and IV
//! (the same for every installation, so it hides nothing from whoever has the file;
//! it holds the APs' keys and the Wi-Fi passphrases, so it is a secret). Inside, a zip
//! whose central directory is often cut short, as the official reads it back without
//! the padding it wrote; so the entries are read one after the other from their local
//! headers. The entries: `format` (`bson`; newer versions may write `postgres_v1`,
//! which is not read here), `version` (the controller's), `db.gz` (the settings
//! database: a gzipped stream of BSON documents, each collection's preceded by a
//! `{"__cmd": "select", "collection": <name>}` document), and `db_stat.gz` (the
//! statistics, not read).
//!
//! BSON values become JSON as a MongoDB driver's relaxed Extended JSON writes them
//! (ObjectIds as `{"$oid": <hex>}` and so on), which is what the settings are kept in.
//! Nothing apctl reads holds a date, a binary or a decimal, but each comes through all
//! the same.

use std::io::Read;
use std::path::Path;

use aes::Aes128;
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::NoPadding};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};

/// The official controller's backup cipher: a fixed key and IV.
const KEY: &[u8; 16] = b"bcyangkmluohmars";
const IV: &[u8; 16] = b"ubntenterpriseap";

/// The most an upload may hold, as the API takes it (in memory): a settings-only backup
/// ("Download Settings Only Backup") is tens of kilobytes; one with statistics can be
/// far larger, and only its settings are read.
pub const MAX_FILE: usize = 64 << 20;

/// The most a backup may inflate to, its zip's entries (read and skipped) and then
/// `db.gz`'s settings database between them: a bomb stops here, after a few seconds'
/// work (what is inflated is not kept, beyond `db.gz` itself and [`MAX_KEPT`]). An
/// upload of at most [`MAX_FILE`] that is a real backup inflates to far less.
const MAX_INFLATED: u64 = 1 << 30;

/// The most the documents an import keeps may take between them, as kept (their names
/// and values, see [`measure`]): a settings-only backup's are some kilobytes, a large
/// site's a few megabytes.
const MAX_KEPT: u64 = 64 << 20;

/// The most fields (values, in documents and arrays) one document may hold when it is
/// read, and those an import keeps between them. Read, a field takes about 100 bytes
/// however small it is in BSON, so these hold a document to some 10 MB and what is kept
/// to some 100 MB. An SSID's document has a few hundred, an AP's with its statistics
/// some thousands.
const MAX_DOC_FIELDS: usize = 100_000;
const MAX_KEPT_FIELDS: usize = 1_000_000;

/// The most `db.gz` may inflate to, inside the zip (it is kept in memory).
const MAX_DB_GZ: u64 = MAX_FILE as u64;

/// The largest BSON document read (MongoDB's own limit is 16 MiB).
const MAX_DOC: usize = 32 << 20;

/// How deep documents and arrays may nest.
const MAX_DEPTH: usize = 100;

/// What a backup held besides the snapshot, for the person importing it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Info {
    /// The version of the controller that wrote it, when it says.
    pub version: Option<String>,
    pub counts: Counts,
}

/// Per snapshot collection: the documents read, and how many of them were kept.
pub type Counts = Vec<(&'static str, usize, usize)>;

/// Reads a settings file named on the command line: a `.unf` backup, or a snapshot (or
/// any other JSON file), told apart by the name as the web UI does.
pub fn settings_file(path: &Path) -> Result<Value> {
    let name = path.display();
    let bytes = std::fs::read(path).with_context(|| format!("reading {name}"))?;
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("unf")) {
        return Ok(read(bytes).with_context(|| format!("reading {name}"))?.0);
    }
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {name}"))
}

/// Reads a `.unf` backup into a settings snapshot (decrypting it in place).
pub fn read(mut zip: Vec<u8>) -> Result<(Value, Info)> {
    ensure!(!zip.is_empty() && zip.len().is_multiple_of(16), "not a backup of the UniFi Network Application (a .unf file)");
    cbc::Decryptor::<Aes128>::new(KEY.into(), IV.into())
        .decrypt_padded::<NoPadding>(&mut zip)
        .map_err(|_| anyhow::anyhow!("not a backup of the UniFi Network Application (a .unf file)"))?;
    ensure!(zip.starts_with(LOCAL_HEADER), "not a backup of the UniFi Network Application (a .unf file): it does not decrypt to a zip");
    let entries = entries(&zip)?;
    if let Some(format) = &entries.format {
        ensure!(format == "bson", "this backup is in the `{format}` format, which apctl cannot read yet; a backup from a Network Application that writes the `bson` format can be imported");
    }
    let db = entries.db.context("not a backup of the UniFi Network Application: it holds no settings database (db.gz)")?;
    let (snapshot, counts) = snapshot(flate2::read::MultiGzDecoder::new(&db[..]), MAX_INFLATED - entries.inflated)?;
    // Every backup holds its controller's sites: without any, nothing was read that an
    // import could replace apctl's settings with (an empty database, or one laid out
    // as a later Network Application may lay it out).
    ensure!(snapshot["sites"].as_array().is_some_and(|s| !s.is_empty()), "the backup holds no sites: it is not a settings backup that apctl can read");
    Ok((snapshot, Info { version: entries.version, counts }))
}

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";
const CENTRAL_HEADER: &[u8] = b"PK\x01\x02";

/// The entries read from a backup's zip.
#[derive(Default)]
struct Entries {
    format: Option<String>,
    version: Option<String>,
    /// `db.gz`, still gzipped.
    db: Option<Vec<u8>>,
    /// What the entries inflated to, of [`MAX_INFLATED`].
    inflated: u64,
}

/// Reads the zip's entries from their local headers, up to the first that isn't one
/// (the central directory, or what is left of it).
fn entries(zip: &[u8]) -> Result<Entries> {
    let mut found = Entries::default();
    let mut at = 0;
    let mut inflated = 0u64;
    while zip.get(at..at + 4) == Some(LOCAL_HEADER) {
        let header = zip.get(at..at + 30).context("the backup's zip ends in an entry's header")?;
        let u16_at = |i: usize| u16::from_le_bytes([header[i], header[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
        let (flags, method, size) = (u16_at(6), u16_at(8), u32_at(18) as usize);
        let (name_len, extra_len) = (u16_at(26) as usize, u16_at(28) as usize);
        let name = zip.get(at + 30..at + 30 + name_len).context("the backup's zip ends in an entry's name")?;
        let name = String::from_utf8_lossy(name).into_owned();
        let start = at + 30 + name_len + extra_len;
        ensure!(start <= zip.len(), "the backup's zip ends in an entry's extra field");
        ensure!(flags & 1 == 0, "the backup's zip entry {name} is encrypted");
        // Only db.gz is kept; the small text entries are read too, the rest skipped.
        let keep = match name.as_str() {
            "db.gz" => MAX_DB_GZ,
            "format" | "version" => 1024,
            _ => 0,
        };
        let described = flags & 8 != 0;
        let (data, end) = match method {
            0 if !described => {
                let data = zip.get(start..start + size).with_context(|| format!("the backup's zip ends in {name}"))?;
                (data.to_vec(), start + size)
            }
            8 => {
                let (data, used) = inflate(&zip[start..], keep, &mut inflated).with_context(|| format!("reading {name} in the backup"))?;
                (data, start + used)
            }
            _ => bail!("the backup's zip entry {name} uses a compression apctl does not read ({method})"),
        };
        if keep > 0 && data.len() as u64 > keep {
            bail!("{name} in the backup is larger than apctl reads");
        }
        match name.as_str() {
            "db.gz" => found.db = Some(data),
            "format" => found.format = Some(String::from_utf8_lossy(&data).trim().to_string()),
            "version" => found.version = Some(String::from_utf8_lossy(&data).trim().to_string()),
            _ => {}
        }
        at = if described { past_descriptor(zip, end).with_context(|| format!("the backup's zip entry {name} has no data descriptor"))? } else { end };
    }
    found.inflated = inflated;
    Ok(found)
}

/// Where the next entry starts after an entry's data descriptor at `at`: its signature
/// is optional and its sizes are 4 or (zip64) 8 bytes, so each layout is tried
/// against what must follow, another entry or the central directory.
fn past_descriptor(zip: &[u8], at: usize) -> Option<usize> {
    let signed = zip.get(at..at + 4) == Some(DESCRIPTOR);
    let base = at + if signed { 4 } else { 0 };
    [base + 12, base + 20].into_iter().find(|&next| {
        let next_sig = zip.get(next..next + 4);
        next_sig == Some(LOCAL_HEADER) || next_sig == Some(CENTRAL_HEADER) || (next >= zip.len() && next - zip.len() < 16)
    }).or_else(|| (base + 12 <= zip.len()).then_some(base + 12))
}

/// Inflates the raw deflate stream at the start of `data`: what it holds (no more than
/// `keep` bytes are kept; past that, the length tells it was more) and how many bytes
/// of `data` it took. `inflated` counts what every entry inflates to.
fn inflate(data: &[u8], keep: u64, inflated: &mut u64) -> Result<(Vec<u8>, usize)> {
    let mut d = flate2::Decompress::new(false);
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        let (before_in, before_out) = (d.total_in(), d.total_out());
        let status = d.decompress(&data[before_in as usize..], &mut chunk, flate2::FlushDecompress::None)?;
        let produced = (d.total_out() - before_out) as usize;
        *inflated += produced as u64;
        ensure!(*inflated <= MAX_INFLATED, "the backup inflates to more than apctl reads");
        if keep > 0 && out.len() as u64 <= keep {
            out.extend_from_slice(&chunk[..produced]);
        }
        match status {
            flate2::Status::StreamEnd => return Ok((out, d.total_in() as usize)),
            _ if d.total_in() == before_in && produced == 0 => bail!("the deflate stream is cut short"),
            _ => {}
        }
    }
}

/// Builds the snapshot from the settings database's BSON stream.
/// The database may inflate to at most `budget` bytes (what is left of [`MAX_INFLATED`]).
fn snapshot(mut db: impl Read, budget: u64) -> Result<(Value, Counts)> {
    let mut collections: Vec<(&'static str, Vec<Value>, usize)> = apcfg::COLLECTIONS.iter().map(|&c| (c, Vec::new(), 0)).collect();
    // The snapshot collection the documents now read belong to, if one is read.
    let mut current: Option<usize> = None;
    let mut doc = Vec::new();
    // What the database inflated to, and what of it is kept, in bytes and fields.
    let (mut inflated, mut kept, mut kept_fields) = (0u64, 0u64, 0usize);
    while read_doc(&mut db, &mut doc)? {
        inflated += doc.len() as u64;
        ensure!(inflated <= budget, "the backup inflates to more than apctl reads");
        let cmd = is_cmd(&doc);
        let Some(at) = current.filter(|_| !cmd) else {
            if cmd {
                let name = parse(&doc)?["collection"].as_str().unwrap_or_default().to_string();
                current = apcfg::COLLECTIONS.iter().position(|&c| apcfg::snapshot::source(c) == name);
            }
            continue;
        };
        let value = parse(&doc)?;
        let (name, docs, read) = &mut collections[at];
        *read += 1;
        if let Some(d) = apcfg::snapshot::keep(name, value) {
            // As kept: of a device, say, only the few fields rendering reads, not its statistics.
            let (fields, bytes) = measure(&d);
            kept += bytes;
            ensure!(kept <= MAX_KEPT, "the backup holds more settings than apctl reads ({} MiB)", MAX_KEPT >> 20);
            kept_fields += fields;
            ensure!(kept_fields <= MAX_KEPT_FIELDS, "the backup holds more settings than apctl reads ({MAX_KEPT_FIELDS} fields)");
            docs.push(d);
        }
    }
    let counts = collections.iter().map(|(c, docs, read)| (*c, *read, docs.len())).collect();
    let mut snapshot = Map::new();
    snapshot.insert("source".into(), json!(apcfg::snapshot::SOURCE));
    for (c, docs, _) in collections {
        snapshot.insert(c.to_string(), Value::Array(docs));
    }
    Ok((Value::Object(snapshot), counts))
}

/// Whether a document is a `__cmd` marker: its first field is `__cmd` (as the
/// official writes them), checked before parsing anything else.
fn is_cmd(doc: &[u8]) -> bool {
    doc.get(4..11) == Some(b"\x02__cmd\0")
}

/// Reads the next BSON document of the stream into `buf`; `false` at its end.
fn read_doc(r: &mut impl Read, buf: &mut Vec<u8>) -> Result<bool> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]).context("reading the backup's settings database")? {
            0 if got == 0 => return Ok(false),
            0 => bail!("the backup's settings database ends in a document"),
            n => got += n,
        }
    }
    let n = i32::from_le_bytes(len);
    ensure!((5..=MAX_DOC as i32).contains(&n), "the backup's settings database holds a document of {n} bytes");
    buf.clear();
    buf.extend_from_slice(&len);
    buf.resize(n as usize, 0);
    r.read_exact(&mut buf[4..]).context("the backup's settings database ends in a document")?;
    Ok(true)
}

/// The fields under a value (as [`parse_counted`] counts them) and the bytes of their
/// names and values: a string's or a name's length, 8 for any other value.
fn measure(v: &Value) -> (usize, u64) {
    let add = |(f, b): (usize, u64), (f2, b2): (usize, u64)| (f + f2, b + b2);
    match v {
        Value::Object(o) => o.iter().map(|(k, v)| add((1, k.len() as u64), measure(v))).fold((0, 0), add),
        Value::Array(a) => a.iter().map(|v| add((1, 0), measure(v))).fold((0, 0), add),
        Value::String(s) => (0, s.len() as u64),
        _ => (0, 8),
    }
}

/// A whole BSON document as relaxed Extended JSON.
fn parse(doc: &[u8]) -> Result<Value> {
    Ok(parse_counted(doc)?.0)
}

/// The same, with how many fields it holds (at most [`MAX_DOC_FIELDS`]).
fn parse_counted(doc: &[u8]) -> Result<(Value, usize)> {
    let mut c = Cursor { b: doc, at: 0, fields: 0 };
    let v = c.document(0, false)?;
    ensure!(c.at == doc.len(), "a BSON document is followed by {} stray bytes", doc.len() - c.at);
    Ok((v, c.fields))
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
    /// The fields read so far.
    fields: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n).context("BSON length overflows")?).context("a BSON value runs past its document")?;
        self.at += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn cstring(&mut self) -> Result<String> {
        let rest = &self.b[self.at..];
        let end = rest.iter().position(|&b| b == 0).context("a BSON name runs past its document")?;
        let s = String::from_utf8_lossy(&rest[..end]).into_owned();
        self.at += end + 1;
        Ok(s)
    }

    fn string(&mut self) -> Result<String> {
        let n = self.i32()?;
        ensure!(n >= 1, "a BSON string of {n} bytes");
        let s = self.take(n as usize)?;
        ensure!(s[s.len() - 1] == 0, "a BSON string without its terminator");
        Ok(String::from_utf8_lossy(&s[..s.len() - 1]).into_owned())
    }

    /// A document (or, `array`, an array: a document keyed "0", "1", ...).
    fn document(&mut self, depth: usize, array: bool) -> Result<Value> {
        ensure!(depth < MAX_DEPTH, "BSON documents nest deeper than {MAX_DEPTH}");
        let start = self.at;
        let n = self.i32()?;
        ensure!(n >= 5, "a BSON document of {n} bytes");
        let end = start.checked_add(n as usize).filter(|&e| e <= self.b.len()).context("a BSON document runs past its parent")?;
        let (mut fields, mut items) = (Map::new(), Vec::new());
        loop {
            let kind = self.u8()?;
            if kind == 0 {
                break;
            }
            self.fields += 1;
            ensure!(self.fields <= MAX_DOC_FIELDS, "a document in the backup holds more than {MAX_DOC_FIELDS} fields");
            let name = self.cstring()?;
            let value = self.value(kind, depth)?;
            if array {
                items.push(value);
            } else {
                fields.insert(name, value);
            }
        }
        ensure!(self.at == end, "a BSON document's length does not match its fields");
        Ok(if array { Value::Array(items) } else { Value::Object(fields) })
    }

    fn value(&mut self, kind: u8, depth: usize) -> Result<Value> {
        Ok(match kind {
            0x01 => {
                let v = f64::from_le_bytes(self.take(8)?.try_into().unwrap());
                match serde_json::Number::from_f64(v) {
                    Some(n) => Value::Number(n),
                    None if v.is_nan() => json!({ "$numberDouble": "NaN" }),
                    None => json!({ "$numberDouble": if v > 0.0 { "Infinity" } else { "-Infinity" } }),
                }
            }
            0x02 => Value::String(self.string()?),
            0x03 => self.document(depth + 1, false)?,
            0x04 => self.document(depth + 1, true)?,
            0x05 => {
                let n = self.i32()?;
                ensure!(n >= 0, "a BSON binary of {n} bytes");
                let mut subtype = self.u8()?;
                let mut bytes = self.take(n as usize)?.to_vec();
                // The old binary subtype repeats the length inside.
                if subtype == 2 && bytes.len() >= 4 {
                    bytes.drain(..4);
                }
                // A UUID in the legacy Java order (the backup's), each half's bytes
                // reversed: as the standard UUID the database holds it as.
                if subtype == 3 && bytes.len() == 16 {
                    bytes[..8].reverse();
                    bytes[8..].reverse();
                    subtype = 4;
                }
                use base64::Engine as _;
                json!({ "$binary": { "base64": base64::engine::general_purpose::STANDARD.encode(&bytes), "subType": format!("{subtype:02x}") } })
            }
            0x06 => json!({ "$undefined": true }),
            0x07 => json!({ "$oid": hex::encode(self.take(12)?) }),
            0x08 => Value::Bool(self.u8()? != 0),
            0x09 => date(self.i64()?),
            0x0A => Value::Null,
            0x0B => {
                let pattern = self.cstring()?;
                let mut options: Vec<char> = self.cstring()?.chars().collect();
                options.sort_unstable();
                json!({ "$regularExpression": { "pattern": pattern, "options": options.into_iter().collect::<String>() } })
            }
            0x0C => {
                let namespace = self.string()?;
                json!({ "$dbPointer": { "$ref": namespace, "$id": { "$oid": hex::encode(self.take(12)?) } } })
            }
            0x0D => json!({ "$code": self.string()? }),
            0x0E => json!({ "$symbol": self.string()? }),
            0x0F => {
                self.i32()?;
                let code = self.string()?;
                json!({ "$code": code, "$scope": self.document(depth + 1, false)? })
            }
            0x10 => json!(self.i32()?),
            0x11 => {
                let (increment, time) = (self.i32()? as u32, self.i32()? as u32);
                json!({ "$timestamp": { "t": time, "i": increment } })
            }
            0x12 => json!(self.i64()?),
            // Written as its bytes: no field apctl reads holds a decimal.
            0x13 => json!({ "$numberDecimalBytes": hex::encode(self.take(16)?) }),
            0xFF => json!({ "$minKey": 1 }),
            0x7F => json!({ "$maxKey": 1 }),
            k => bail!("a BSON value of an unknown type ({k:#04x})"),
        })
    }
}

/// A BSON date (milliseconds since the epoch): RFC 3339 in UTC from 1970 to 9999, as
/// relaxed Extended JSON writes it, else the number of milliseconds.
fn date(ms: i64) -> Value {
    const MAX_MS: i64 = 253_402_300_800_000; // 10000-01-01
    if !(0..MAX_MS).contains(&ms) {
        return json!({ "$date": { "$numberLong": ms.to_string() } });
    }
    let (days, rest) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let (y, m, d) = civil(days);
    let (h, min, s, milli) = (rest / 3_600_000, rest / 60_000 % 60, rest / 1000 % 60, rest % 1000);
    let fraction = if milli == 0 { String::new() } else { format!(".{milli:03}").trim_end_matches('0').to_string() };
    json!({ "$date": format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}{fraction}Z") })
}

/// The date of a day number (days since 1970-01-01), in the proleptic Gregorian calendar.
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockModeEncrypt;
    use std::io::Write;

    /// A BSON document of these fields, encoded by hand.
    fn bson(fields: &[(&str, Bson)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, value) in fields {
            body.push(value.kind());
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            value.write(&mut body);
        }
        body.push(0);
        let mut doc = ((body.len() + 4) as i32).to_le_bytes().to_vec();
        doc.extend(body);
        doc
    }

    enum Bson {
        Str(&'static str),
        Int(i32),
        Long(i64),
        Double(f64),
        Bool(bool),
        Oid([u8; 12]),
        Date(i64),
        Doc(Vec<u8>),
        Array(Vec<u8>),
        Null,
    }

    impl Bson {
        fn kind(&self) -> u8 {
            match self {
                Bson::Double(_) => 1,
                Bson::Str(_) => 2,
                Bson::Doc(_) => 3,
                Bson::Array(_) => 4,
                Bson::Oid(_) => 7,
                Bson::Bool(_) => 8,
                Bson::Date(_) => 9,
                Bson::Null => 0x0A,
                Bson::Int(_) => 0x10,
                Bson::Long(_) => 0x12,
            }
        }

        fn write(&self, out: &mut Vec<u8>) {
            match self {
                Bson::Double(v) => out.extend_from_slice(&v.to_le_bytes()),
                Bson::Str(s) => {
                    out.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
                    out.extend_from_slice(s.as_bytes());
                    out.push(0);
                }
                Bson::Doc(d) | Bson::Array(d) => out.extend_from_slice(d),
                Bson::Oid(o) => out.extend_from_slice(o),
                Bson::Bool(b) => out.push(u8::from(*b)),
                Bson::Date(ms) | Bson::Long(ms) => out.extend_from_slice(&ms.to_le_bytes()),
                Bson::Null => {}
                Bson::Int(v) => out.extend_from_slice(&v.to_le_bytes()),
            }
        }
    }

    fn select(collection: &'static str) -> Vec<u8> {
        bson(&[("__cmd", Bson::Str("select")), ("collection", Bson::Str(collection))])
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// A zip as Java's ZipOutputStream writes one: deflated entries with data
    /// descriptors, then a central directory (left out: the reader never gets there).
    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            let deflated = e.finish().unwrap();
            out.extend_from_slice(LOCAL_HEADER);
            out.extend_from_slice(&[20, 0, 8, 0, 8, 0, 0, 0, 0, 0]); // version, flags (descriptor), deflate, time, date
            out.extend_from_slice(&[0; 12]); // crc and sizes: in the descriptor
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&deflated);
            out.extend_from_slice(DESCRIPTOR);
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(CENTRAL_HEADER);
        out
    }

    /// Encrypted as the official controller writes a backup, padded to whole blocks.
    fn unf(zip: &[u8]) -> Vec<u8> {
        let mut buf = zip.to_vec();
        buf.resize(zip.len().div_ceil(16) * 16, 0);
        let len = buf.len();
        cbc::Encryptor::<Aes128>::new(KEY.into(), IV.into()).encrypt_padded::<NoPadding>(&mut buf, len).unwrap();
        buf
    }

    fn backup() -> Vec<u8> {
        let oid = |n: u8| Bson::Oid([n; 12]);
        let mut db = Vec::new();
        for doc in [
            select("site"),
            bson(&[("_id", oid(1)), ("name", Bson::Str("default")), ("desc", Bson::Str("Default"))]),
            select("stat_5minutes"),
            bson(&[("_id", oid(9)), ("bytes", Bson::Long(1))]),
            select("admin"),
            bson(&[("_id", oid(8)), ("name", Bson::Str("root")), ("x_shadow", Bson::Str("$6$secret"))]),
            select("setting"),
            bson(&[("_id", oid(2)), ("key", Bson::Str("mgmt")), ("site_id", Bson::Str("s")), ("x_ssh_password", Bson::Str("pw"))]),
            bson(&[("_id", oid(3)), ("key", Bson::Str("super_smtp")), ("x_password", Bson::Str("mail"))]),
            select("device"),
            bson(&[
                ("_id", oid(4)),
                ("mac", Bson::Str("02:00:00:00:00:01")),
                ("x_authkey", Bson::Str("00112233445566778899aabbccddeeff")),
                ("x_ssh_password", Bson::Str("left out")),
                ("radio_table", Bson::Array(bson(&[("0", Bson::Doc(bson(&[("radio", Bson::Str("na")), ("channel", Bson::Int(36))])))]))),
                ("adopted", Bson::Bool(true)),
                ("ip", Bson::Null),
            ]),
            select("user"),
            bson(&[("_id", oid(5)), ("mac", Bson::Str("02:00:00:00:00:02")), ("name", Bson::Str("TV")), ("first_seen", Bson::Date(0))]),
            bson(&[("_id", oid(6)), ("mac", Bson::Str("02:00:00:00:00:03")), ("hostname", Bson::Str("phone"))]),
            select("wlanconf"),
            bson(&[("_id", oid(7)), ("name", Bson::Str("Home")), ("minrate_ng_data_rate_kbps", Bson::Double(1000.5))]),
        ] {
            db.extend(doc);
        }
        unf(&zip(&[("db.gz", &gzip(&db)), ("db_stat.gz", &gzip(&[7; 1000])), ("sites/", b""), ("format", b"bson"), ("version", b"10.6.106")]))
    }

    #[test]
    fn a_backup_reads_as_a_snapshot() {
        let (s, info) = read(backup()).unwrap();
        assert_eq!(info.version.as_deref(), Some("10.6.106"));
        assert_eq!(s["source"], "unifi-network-application");
        let keys: Vec<&str> = s.as_object().unwrap().keys().map(String::as_str).filter(|k| *k != "source").collect();
        let mut expected = apcfg::COLLECTIONS.to_vec();
        expected.sort_unstable();
        assert_eq!(keys, expected, "every collection, empty or not");
        assert_eq!(s["sites"], json!([{ "_id": { "$oid": "01".repeat(12) }, "name": "default", "desc": "Default" }]));
        assert_eq!(s["setting"], json!([{ "_id": { "$oid": "02".repeat(12) }, "key": "mgmt", "site_id": "s", "x_ssh_password": "pw" }]), "settings apctl reads, only");
        let d = &s["devices"][0];
        assert_eq!(d["x_authkey"], "00112233445566778899aabbccddeeff");
        assert_eq!((d["radio_table"].clone(), d["adopted"].clone(), d["ip"].clone()), (json!([{ "radio": "na", "channel": 36 }]), json!(true), Value::Null));
        assert!(d.get("x_ssh_password").is_none(), "{d}");
        assert_eq!(s["clients"], json!([{ "_id": { "$oid": "05".repeat(12) }, "mac": "02:00:00:00:00:02", "name": "TV" }]));
        assert_eq!(s["wlanconf"][0]["minrate_ng_data_rate_kbps"], 1000.5);
        assert!(!s.to_string().contains("$6$secret") && !s.to_string().contains("mail"), "admins and other settings are never read");
        let count = |c: &str| info.counts.iter().find(|x| x.0 == c).map(|x| (x.1, x.2));
        assert_eq!((count("clients"), count("setting"), count("wlanconf"), count("apgroup")), (Some((2, 1)), Some((2, 1)), Some((1, 1)), Some((0, 0))));
        crate::dryrun::validate_state(&s).unwrap();
    }

    #[test]
    fn the_command_line_takes_a_backup_or_a_json_file() {
        let dir = std::env::temp_dir().join(format!("apctl-settings-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            std::fs::write(dir.join(name), bytes).unwrap();
            settings_file(&dir.join(name)).map_err(|e| format!("{e:#}"))
        };
        let (unf, upper) = (file("site.unf", &backup()), file("SITE.UNF", &backup()));
        let map = file("keys.json", br#"{ "02:00:00:00:00:09": "00112233445566778899aabbccddeeff" }"#);
        let (bad, misnamed, gone) = (file("bad.json", b"{"), file("site.json", &backup()), settings_file(&dir.join("none.unf")));
        std::fs::remove_dir_all(&dir).ok();
        let unf = unf.unwrap();
        assert_eq!(unf, read(backup()).unwrap().0);
        assert_eq!(upper.unwrap(), unf);
        // What `--keys` takes from each.
        let keys = |v: &Value| wire::keys::KeyStore::from_value(v).len();
        assert_eq!((keys(&unf), keys(&map.unwrap())), (1, 1));
        assert!(bad.unwrap_err().contains("bad.json") && misnamed.is_err() && gone.is_err());
    }

    #[test]
    fn other_files_and_formats_are_refused_with_a_reason() {
        let e = |b: &[u8]| read(b.to_vec()).unwrap_err().to_string();
        assert!(e(b"").contains("not a backup"));
        assert!(e(b"{\"sites\": []}").contains("not a backup"));
        assert!(e(&[0; 64]).contains("does not decrypt to a zip"));
        let postgres = unf(&zip(&[("format", b"postgres_v1"), ("version", b"10.9.0")]));
        assert!(e(&postgres).contains("`postgres_v1` format"), "{}", e(&postgres));
        let no_db = unf(&zip(&[("format", b"bson")]));
        assert!(e(&no_db).contains("no settings database"));
        let cut = backup();
        assert!(read(cut[..cut.len() / 2 / 16 * 16].to_vec()).is_err(), "a backup cut short");
        // A header whose extra field runs past the end.
        let mut header = zip(&[("db.gz", b"x")])[..30 + 5].to_vec();
        header[28..30].copy_from_slice(&1000u16.to_le_bytes());
        assert!(e(&unf(&header)).contains("ends in an entry's extra field"), "{}", e(&unf(&header)));
        // A settings database without the controller's sites.
        let empty = unf(&zip(&[("db.gz", &gzip(&[])), ("format", b"bson")]));
        assert!(e(&empty).contains("holds no sites"), "{}", e(&empty));
    }

    /// `n` copies of `doc` after `head`, read without holding them all.
    struct Repeated {
        head: std::io::Cursor<Vec<u8>>,
        doc: Vec<u8>,
        left: usize,
        at: usize,
    }

    impl Read for Repeated {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.head.read(buf)?;
            if n > 0 || self.left == 0 {
                return Ok(n);
            }
            let n = buf.len().min(self.doc.len() - self.at);
            buf[..n].copy_from_slice(&self.doc[self.at..self.at + n]);
            self.at += n;
            if self.at == self.doc.len() {
                (self.at, self.left) = (0, self.left - 1);
            }
            Ok(n)
        }
    }

    /// A backup that holds more of the collections an import keeps than any site has
    /// is refused before it fills memory; as much of the others is only read past.
    #[test]
    fn what_a_backup_may_keep_is_bounded() {
        let big = bson(&[("name", Bson::Str(Box::leak("x".repeat(1 << 20).into_boxed_str())))]);
        let docs = |collection, n| Repeated { head: std::io::Cursor::new(select(collection)), doc: big.clone(), left: n, at: 0 };
        let e = snapshot(docs("wlanconf", 70), MAX_INFLATED).unwrap_err().to_string();
        assert!(e.contains("more settings than apctl reads"), "{e}");
        let (s, _) = snapshot(docs("stat_5minutes", 70), MAX_INFLATED).unwrap();
        // The budget left after the zip's entries holds for the database too.
        let e = snapshot(docs("stat_5minutes", 70), 60 << 20).unwrap_err().to_string();
        assert!(e.contains("inflates to more than apctl reads"), "{e}");
        assert_eq!(s["wlanconf"], json!([]));
    }

    /// Small fields take far more memory read than in BSON: a document is held to
    /// [`MAX_DOC_FIELDS`] of them, and what is kept to [`MAX_KEPT_FIELDS`].
    #[test]
    fn what_a_backup_may_keep_is_bounded_in_fields_too() {
        // BSON of `n` booleans, each of its own name.
        let flags = |n: usize| {
            let mut body = Vec::new();
            for i in 0..n {
                body.push(0x08);
                body.extend_from_slice(format!("{i}").as_bytes());
                body.extend_from_slice(&[0, 1]);
            }
            let mut doc = ((body.len() + 5) as i32).to_le_bytes().to_vec();
            doc.extend(body);
            doc.push(0);
            doc
        };
        let e = parse(&flags(MAX_DOC_FIELDS + 1)).unwrap_err().to_string();
        assert!(e.contains("more than 100000 fields"), "{e}");
        assert_eq!(parse_counted(&flags(MAX_DOC_FIELDS)).unwrap().1, MAX_DOC_FIELDS);
        // Ten such documents' worth kept, and one more.
        let docs = |collection, n| Repeated { head: std::io::Cursor::new(select(collection)), doc: flags(MAX_DOC_FIELDS), left: n, at: 0 };
        assert_eq!(snapshot(docs("wlanconf", 10), MAX_INFLATED).unwrap().0["wlanconf"].as_array().unwrap().len(), 10);
        let e = snapshot(docs("wlanconf", 11), MAX_INFLATED).unwrap_err().to_string();
        assert!(e.contains("1000000 fields"), "{e}");
        // Devices, of which only a few fields are kept: as many count as what is kept.
        let (s, _) = snapshot(docs("device", 11), MAX_INFLATED).unwrap();
        assert_eq!(s["devices"].as_array().unwrap().len(), 11);
    }

    #[test]
    fn bson_values_read_as_relaxed_extended_json() {
        let doc = bson(&[
            ("i", Bson::Int(-3)),
            ("l", Bson::Long(1 << 40)),
            ("d", Bson::Double(f64::NAN)),
            ("t", Bson::Date(1_796_150_577_730)),
            ("e", Bson::Date(-1)),
        ]);
        let v = parse(&doc).unwrap();
        assert_eq!(v, json!({ "i": -3, "l": 1_099_511_627_776i64, "d": { "$numberDouble": "NaN" }, "t": { "$date": "2026-12-01T18:42:57.73Z" }, "e": { "$date": { "$numberLong": "-1" } } }));
        // A legacy Java UUID becomes the standard one the database holds.
        let mut uuid = vec![0x05];
        uuid.extend_from_slice(b"u\0");
        uuid.extend_from_slice(&16i32.to_le_bytes());
        uuid.push(3);
        uuid.extend_from_slice(&[0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88]);
        uuid.push(0);
        let mut with_uuid = ((uuid.len() + 4) as i32).to_le_bytes().to_vec();
        with_uuid.extend(uuid);
        assert_eq!(parse(&with_uuid).unwrap(), json!({ "u": { "$binary": { "base64": "ABEiM0RVZneImaq7zN3u/w==", "subType": "04" } } }));
        let mut bad = doc.clone();
        bad[4] = 0x42;
        assert!(parse(&bad).is_err(), "an unknown type");
        assert!(parse(&doc[..doc.len() - 1]).is_err(), "cut short");
    }

    #[test]
    fn dates_follow_the_calendar() {
        assert_eq!(date(0), json!({ "$date": "1970-01-01T00:00:00Z" }));
        assert_eq!(date(951_782_400_000), json!({ "$date": "2000-02-29T00:00:00Z" }));
        assert_eq!(date(253_402_300_799_999), json!({ "$date": "9999-12-31T23:59:59.999Z" }));
    }
}
