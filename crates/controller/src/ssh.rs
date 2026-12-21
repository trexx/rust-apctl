//! SSH to the APs: adopting one ("adopt by IP"), for an AP that informs
//! somewhere else (e.g. a reset AP whose "unifi" DNS name points at another
//! controller), and the sessions a terminal runs its shell in (see `terminal.rs`).
//!
//! Adoption, as the official controller does it: log in with the given credentials
//! (else the site's device credentials, else the factory ones), and run
//! `/usr/bin/syswrapper.sh set-adopt <inform url> <key>`: the AP then informs
//! here with its new key. apctl first reads the AP's MAC (and model) so it can
//! create its record and key. The host key is accepted the first time and
//! kept (`x_ssh_hostkey_fingerprint`, which adoption also fills from the
//! fingerprint an AP's inform reports). For an AP apctl already knows at that
//! address, the key it expects ([`expected_host_key`]) is checked before any
//! password is sent. That fingerprint is of the AP's RSA host key, so apctl asks
//! for RSA first, and tries the AP's other host keys before calling it a mismatch.
//!
//! apctl has an SSH key of its own ([`OwnKey`]): with the site's `apctl_ssh_key` on, the
//! APs' config lists it beside the site's keys, and apctl logs in with it before any
//! password, so its SSH works with password logins off.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use axum::extract::State;
use axum::http::StatusCode;
use inform::Mac;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, Json};
use crate::clock;
use crate::engine::{Event, EventKind};

/// The URL APs should inform to: `--inform-url`, else the one the managed APs use.
pub fn inform_url(s: &AppState) -> Option<String> {
    if let Some(u) = &s.inform_url {
        return Some(u.clone());
    }
    let live = s.live.read().unwrap();
    live.state.as_deref()?["devices"].as_array()?.iter().find_map(|d| d["inform_url"].as_str().filter(|u| u.starts_with("http")).map(str::to_string))
}

/// What adopting over SSH would point the AP to: none when apctl doesn't know
/// (it then cannot adopt this way; it also needs active mode, which the page
/// learns from /api/status).
pub fn available(s: &AppState) -> Value {
    json!({ "inform_url": inform_url(s) })
}

/// apctl's own SSH key, kept in the data folder.
pub(crate) const KEY_FILE: &str = "ssh-key";

/// apctl's own SSH key: an Ed25519 key made once and kept in the data folder (`ssh-key`,
/// in OpenSSH's format, readable by apctl's user only). Backups leave it out: a data
/// folder without it gets a new one, and the next config pushed to each AP lists that.
pub struct OwnKey {
    key: Arc<russh::keys::PrivateKey>,
    /// The public key as the APs' config lists it: its type and key (`ssh-ed25519 AAAA…`).
    public: String,
}

impl OwnKey {
    /// The key in `data_dir`, made there now if there is none.
    pub fn load_or_create(data_dir: &Path) -> anyhow::Result<OwnKey> {
        use russh::keys::ssh_key::LineEnding;
        let path = data_dir.join(KEY_FILE);
        let key = match crate::capture_tls::read_private(&path) {
            Ok(text) => russh::keys::PrivateKey::from_openssh(text.as_bytes()).with_context(|| format!("reading {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let seed = crate::random_bytes::<32>();
                let mut key = russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed));
                key.set_comment("apctl");
                let text = key.to_openssh(LineEnding::LF).context("encoding apctl's SSH key")?;
                crate::capture_tls::write_private(&path, text.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
                tracing::info!("made apctl's own SSH key ({})", path.display());
                key
            }
            Err(e) => return Err(anyhow::Error::new(e).context(format!("reading {}", path.display()))),
        };
        Self::from_key(key)
    }

    fn from_key(key: russh::keys::PrivateKey) -> anyhow::Result<OwnKey> {
        let line = key.public_key().to_openssh().context("encoding apctl's SSH public key")?;
        // Its comment is the config's own line (see `apcfg::Controller::ssh_key`).
        let public = line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        Ok(OwnKey { key: Arc::new(key), public })
    }

    /// The public key: its type and key, as the APs' config lists it.
    pub fn public(&self) -> &str {
        &self.public
    }

    /// The public key's SHA-256 fingerprint, as `ssh-keygen -l` shows it.
    pub fn fingerprint(&self) -> String {
        self.key.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string()
    }
}

/// Where and how apctl logs in to an AP it knows (for a terminal, or a command of its
/// own). No Debug: it holds passwords.
pub(crate) struct Target {
    pub ip: String,
    pub port: u16,
    /// The host key's fingerprint: always known. No password goes to, and no command runs
    /// on, a host taken on trust.
    pub expected: String,
    pub logins: Vec<Login>,
}

/// Whether apctl can log in to the AP for `what` (as "a terminal needs"), and how: in
/// active mode, to an AP online, with a known host key, on a site that lets it in.
pub(crate) fn target(s: &AppState, mac: &Mac, what: &str) -> Result<Target, String> {
    crate::api::require_active(s, what).map_err(|e| e.1)?;
    let live = s.live.read().unwrap();
    let d = live.devices.get(mac).ok_or("unknown AP (or it hasn't reported since apctl started)")?;
    if !d.online {
        return Err("the AP is offline".into());
    }
    let ip = d.snapshot.ap.ip.clone().ok_or("the AP hasn't reported its address")?;
    let state = live.state.as_deref();
    let own = s.ssh_key.as_deref();
    if let Some(why) = ssh_refused(state.map_or(&Value::Null, |st| crate::settings::setting(st, "mgmt")), own) {
        return Err(why.into());
    }
    let expected = expected_host_key(&live, state.unwrap_or(&Value::Null), mac)
        .ok_or("apctl doesn't know the AP's SSH host key yet: it learns it from the AP's reports")?;
    Ok(Target { ip, port: 22, expected, logins: logins(state, None, own) })
}

/// Why the site's `mgmt` settings keep apctl's SSH off its APs, read as the APs'
/// config is rendered: SSH off (sshd then listens on the AP itself only), or password
/// logins off without apctl's own key listed (see [`own_key_on`]).
pub(crate) fn ssh_refused(mgmt: &Value, own: Option<&OwnKey>) -> Option<&'static str> {
    if !apcfg::flag(mgmt, "x_ssh_enabled", true) {
        return Some("SSH to the APs is off in the site's settings (SSH access to the APs)");
    }
    if !apcfg::flag(mgmt, "x_ssh_auth_password_enabled", true) && !own_key_on(mgmt, own) {
        return Some("password logins to the APs are off, and apctl's own key isn't on, in the site's settings (SSH access to the APs)");
    }
    None
}

/// Whether apctl logs in to the site's APs with its own key: the site has it on
/// (`mgmt.apctl_ssh_key`) and apctl has a key.
pub(crate) fn own_key_on(mgmt: &Value, own: Option<&OwnKey>) -> bool {
    own.is_some() && apcfg::flag(mgmt, "apctl_ssh_key", false)
}

struct Client {
    /// The fingerprint the server must present, if known.
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    /// The kind of host key the server presented.
    kind: Arc<Mutex<Option<russh::keys::Algorithm>>>,
}

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let (fp, kind) = match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => (key.fingerprint(russh::keys::HashAlg::Sha256).to_string(), key.algorithm()),
            // APs present plain keys; a certificate is identified by its public key.
            russh::keys::PublicKeyOrCertificate::Certificate(c) => (c.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string(), c.algorithm()),
        };
        *self.seen.lock().unwrap() = Some(fp.clone());
        *self.kind.lock().unwrap() = Some(kind);
        Ok(self.expected.as_ref().is_none_or(|e| *e == fp))
    }
}

/// Why an SSH adoption failed, as the official controller tells them apart, or a terminal (`Shell`).
#[derive(Debug, PartialEq)]
pub(crate) enum Failure {
    /// Nothing sent: no session, or none opened on it.
    Unreachable(String),
    /// The session ended under a command sent, before the AP said how it ended.
    Cut,
    Login,
    HostKey,
    Command(String),
    /// A command that didn't finish in its time: the AP, or the way to it, may be gone.
    TimedOut,
    Shell(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Unreachable(e) => write!(f, "could not reach the AP over SSH: {e}"),
            Failure::Cut => write!(f, "could not reach the AP over SSH: the session ended before the command did"),
            Failure::Login => write!(f, "the AP refused the logins apctl tried"),
            Failure::HostKey => write!(f, "the AP's SSH host key isn't the one apctl knows for it"),
            Failure::Command(e) => write!(f, "the command failed on the AP: {e}"),
            Failure::TimedOut => write!(f, "the AP didn't finish the command in time"),
            Failure::Shell(e) => write!(f, "could not start a shell on the AP: {e}"),
        }
    }
}

/// An SSH session to an AP.
pub(crate) struct Session {
    handle: russh::client::Handle<Client>,
    fingerprint: Option<String>,
}

/// How long connecting may take: an address with no AP answers late or never.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long each later step (a login attempt, a command) may take.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// How long starting a shell may take, once logged in.
const SHELL_TIMEOUT: Duration = Duration::from_secs(15);
/// The most a command may print: what the AP prints is short, and another
/// host at that address could send anything.
const MAX_OUTPUT: usize = 64 << 10;

/// A connection, and the fingerprint of the host key it was made with.
type Conn = (russh::client::Handle<Client>, Arc<Mutex<Option<String>>>);

/// The host-key algorithms apctl accepts, RSA first: the fingerprint an AP's
/// inform reports (and the official controller keeps) is its RSA key's, while
/// dropbear also has an Ed25519 key, which russh would otherwise pick.
fn host_key_order() -> Vec<russh::keys::Algorithm> {
    let all = russh::Preferred::DEFAULT.key;
    let rsa = |a: &&russh::keys::Algorithm| matches!(a, russh::keys::Algorithm::Rsa { .. });
    all.iter().filter(rsa).chain(all.iter().filter(|a| !rsa(a))).cloned().collect()
}

/// Whether two host-key algorithms use the same key (RSA's hashes all sign with one).
fn same_key(a: &russh::keys::Algorithm, b: &russh::keys::Algorithm) -> bool {
    matches!((a, b), (russh::keys::Algorithm::Rsa { .. }, russh::keys::Algorithm::Rsa { .. })) || a == b
}

/// A connection with the host key checked, and the key's fingerprint. A server
/// has a key of each kind: when the one it presents isn't the `expected` one,
/// it is asked again for the kinds not tried yet, and the host key is wrong
/// only when none of its keys is.
async fn open(config: fn() -> russh::client::Config, ip: &str, port: u16, expected: Option<&str>) -> Result<Conn, Failure> {
    let mut kinds = host_key_order();
    let mut mismatched = false;
    loop {
        let (seen, kind) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        let client = Client { expected: expected.map(str::to_string), seen: seen.clone(), kind: kind.clone() };
        let config = Arc::new(russh::client::Config { preferred: russh::Preferred { key: kinds.clone().into(), ..Default::default() }, ..config() });
        match tokio::time::timeout(CONNECT_TIMEOUT, russh::client::connect(config, (ip, port), client)).await {
            Err(_) => return Err(Failure::Unreachable("timed out".into())),
            Ok(Err(russh::Error::UnknownKey)) => {
                let tried = kind.lock().unwrap().take().ok_or(Failure::HostKey)?;
                kinds.retain(|k| !same_key(k, &tried));
                if kinds.is_empty() {
                    return Err(Failure::HostKey);
                }
                mismatched = true;
            }
            // The server has no other kind of key.
            Ok(Err(russh::Error::NoCommonAlgo { kind: russh::AlgorithmKind::Key, .. })) if mismatched => return Err(Failure::HostKey),
            Ok(Err(e)) => return Err(Failure::Unreachable(e.to_string())),
            Ok(Ok(h)) => return Ok((h, seen)),
        }
    }
}

/// For running commands: a session quiet for 20 s has lost its AP.
fn command_config() -> russh::client::Config {
    russh::client::Config { inactivity_timeout: Some(Duration::from_secs(20)), ..Default::default() }
}

/// For apctl's own commands ([`crate::sshrun`]): kept open between them (the runner closes
/// it when idle); keepalives notice an AP that went away.
pub(crate) fn runner_config() -> russh::client::Config {
    shell_config()
}

/// For a shell: kept open while nothing is typed; keepalives notice an AP that went away.
pub(crate) fn shell_config() -> russh::client::Config {
    russh::client::Config { keepalive_interval: Some(Duration::from_secs(30)), keepalive_max: 3, ..Default::default() }
}

/// Notes that the AP presented another host key than the one apctl knows for
/// it (an event), and says so.
pub(crate) async fn host_key_mismatch(s: &AppState, mac: Mac, ip: &str) -> Failure {
    s.note(Event::device(clock::now_ts(), EventKind::ApHostKeyMismatch, mac, json!({ "ip": ip }))).await;
    Failure::HostKey
}

/// A way to log in to an AP: a user name with a password, or with apctl's own key.
/// No Debug: it holds a password.
#[derive(Clone)]
pub(crate) enum Login {
    Password(String, String),
    Key(String, Arc<russh::keys::PrivateKey>),
}

/// Logs in with each login in turn, on one connection while the AP keeps it open
/// after a refusal (a new one when it doesn't).
pub(crate) async fn connect(config: fn() -> russh::client::Config, ip: &str, port: u16, logins: &[Login], expected: Option<String>) -> Result<Session, Failure> {
    let login = |(mut handle, seen): Conn, login: Login| async move {
        let attempt = async {
            match login {
                Login::Password(user, pass) => handle.authenticate_password(user, pass).await,
                // Ed25519: no hash to choose.
                Login::Key(user, key) => handle.authenticate_publickey(user, russh::keys::PrivateKeyWithHashAlg::new(key, None)).await,
            }
        };
        let r = match tokio::time::timeout(STEP_TIMEOUT, attempt).await {
            Ok(Ok(r)) => Ok(r.success()),
            Ok(Err(e)) => Err(Failure::Unreachable(e.to_string())),
            Err(_) => Err(Failure::Unreachable("timed out".into())),
        };
        ((handle, seen), r)
    };
    let (handle, seen) = try_logins(logins, || open(config, ip, port, expected.as_deref()), login).await?;
    let fingerprint = seen.lock().unwrap().clone();
    Ok(Session { handle, fingerprint })
}

/// Tries each login in turn (true: accepted), on the last connection while it
/// stays open. One that fails on a connection already used (the AP may have
/// closed it after a refusal) is tried once more on a new one, so a refusal is
/// not reported as an AP that cannot be reached.
async fn try_logins<C, T: Clone, O, L>(logins: &[T], mut open: impl FnMut() -> O, mut login: impl FnMut(C, T) -> L) -> Result<C, Failure>
where
    O: Future<Output = Result<C, Failure>>,
    L: Future<Output = (C, Result<bool, Failure>)>,
{
    let mut last = Failure::Login;
    let mut conn = None;
    for each in logins {
        let mut reused = conn.is_some();
        loop {
            let c = match conn.take() {
                Some(c) => c,
                None => open().await?,
            };
            match login(c, each.clone()).await {
                (c, Ok(true)) => return Ok(c),
                (c, Ok(false)) => {
                    last = Failure::Login;
                    conn = Some(c);
                }
                (_, Err(_)) if reused => {
                    reused = false;
                    continue;
                }
                (_, Err(f)) => last = f,
            }
            break;
        }
    }
    Err(last)
}

/// How a command on the AP ended: an exit status, or the signal that killed it.
#[derive(Debug)]
enum Exit {
    Status(u32),
    Signal(String),
}

impl Session {
    /// Runs a command and returns what it printed; an error if the AP refused
    /// it (a forced command, a restricted login), or it exited non-zero, was
    /// killed by a signal or didn't finish in time.
    pub(crate) async fn run(&self, cmd: &str) -> Result<String, Failure> {
        let (out, err, exit) = self.exec(cmd, STEP_TIMEOUT).await?;
        outcome(&out, &err, exit)
    }

    /// [`run`](Self::run), given `limit` to finish in, and done only once the AP says how it
    /// ended: output cut short by the session ending (its server restarted, the link lost)
    /// is the session's failure, not a result.
    pub(crate) async fn run_finished(&self, cmd: &str, limit: Duration) -> Result<String, Failure> {
        let (out, err, exit) = self.exec(cmd, limit).await?;
        if exit.is_none() {
            return Err(Failure::Cut);
        }
        outcome(&out, &err, exit)
    }

    /// Runs a command: what it printed on stdout and stderr, and how it ended, if the AP said.
    async fn exec(&self, cmd: &str, limit: Duration) -> Result<(Vec<u8>, Vec<u8>, Option<Exit>), Failure> {
        // What it printed on stdout and on stderr, together at most MAX_OUTPUT.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut exit = None;
        let run = async {
            // Refused here, the session is gone (the AP ended it, or went away): nothing sent.
            let mut ch = self.handle.channel_open_session().await.map_err(|e| Failure::Unreachable(e.to_string()))?;
            ch.exec(true, cmd).await.map_err(|e| Failure::Command(e.to_string()))?;
            // The exit status comes after the end of the output, so read until the channel closes.
            while let Some(msg) = ch.wait().await {
                let (stderr, data) = match msg {
                    russh::ChannelMsg::Data { data } => (false, data),
                    russh::ChannelMsg::ExtendedData { data, ext: 1 } => (true, data),
                    russh::ChannelMsg::ExitStatus { exit_status } => {
                        exit = Some(Exit::Status(exit_status));
                        continue;
                    }
                    russh::ChannelMsg::ExitSignal { signal_name, .. } => {
                        exit = Some(Exit::Signal(match signal_name {
                            russh::Sig::Custom(name) => name,
                            sig => format!("{sig:?}"),
                        }));
                        continue;
                    }
                    russh::ChannelMsg::Close => break,
                    // (Its yes needs nothing: the output follows it.)
                    russh::ChannelMsg::Failure => return Err(Failure::Command("the AP refused to run it".into())),
                    _ => continue,
                };
                if out.len() + err.len() + data.len() > MAX_OUTPUT {
                    return Err(Failure::Command(format!("more than {MAX_OUTPUT} bytes of output")));
                }
                let buf = if stderr { &mut err } else { &mut out };
                buf.extend_from_slice(&data);
            }
            Ok(())
        };
        tokio::time::timeout(limit, run).await.map_err(|_| Failure::TimedOut)??;
        Ok((out, err, exit))
    }

    /// Starts a shell in an `xterm-256color` PTY of this size, once the AP has
    /// said yes to both: it may refuse either (no PTY free, a forced command).
    pub(crate) async fn shell(&self, cols: u32, rows: u32) -> Result<russh::Channel<russh::client::Msg>, Failure> {
        let failed = |e: russh::Error| Failure::Shell(e.to_string());
        let start = async {
            let mut ch = self.handle.channel_open_session().await.map_err(failed)?;
            ch.request_pty(true, "xterm-256color", cols, rows, 0, 0, &[]).await.map_err(failed)?;
            granted(&mut ch, "a terminal (PTY)").await?;
            ch.request_shell(true).await.map_err(failed)?;
            granted(&mut ch, "a shell").await?;
            Ok(ch)
        };
        tokio::time::timeout(SHELL_TIMEOUT, start).await.unwrap_or_else(|_| Err(Failure::Shell("timed out".into())))
    }

    /// Whether the session has ended (the AP closed it, or it went away).
    pub(crate) fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Ends the session, telling the AP (unless it takes too long to listen).
    pub(crate) async fn close(self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.handle.disconnect(russh::Disconnect::ByApplication, "", "en")).await;
    }
}

/// The AP's answer to the request just made on a channel (`what` it asked for).
async fn granted(ch: &mut russh::Channel<russh::client::Msg>, what: &str) -> Result<(), Failure> {
    loop {
        match ch.wait().await {
            Some(russh::ChannelMsg::Success) => return Ok(()),
            Some(russh::ChannelMsg::Failure) => return Err(Failure::Shell(format!("it refused {what}"))),
            Some(russh::ChannelMsg::Close | russh::ChannelMsg::Eof) | None => return Err(Failure::Shell("it closed the channel".into())),
            // (Window sizes and the like: nothing a shell not started yet prints.)
            Some(_) => {}
        }
    }
}

/// What a command's run comes to: its output, or for a non-zero exit status or a
/// signal a failure that says what it printed (stdout, else stderr). A channel
/// closed without either counts as done: the AP may drop the session as set-adopt
/// takes effect.
fn outcome(out: &[u8], err: &[u8], exit: Option<Exit>) -> Result<String, Failure> {
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
    let said = || Some(text(out)).filter(|t| !t.is_empty()).unwrap_or_else(|| text(err));
    match exit {
        Some(Exit::Status(code)) if code != 0 => Err(Failure::Command(format!("exit status {code}: {}", said()))),
        Some(Exit::Signal(sig)) => Err(Failure::Command(format!("killed by signal {sig}: {}", said()))),
        _ => Ok(String::from_utf8_lossy(out).into_owned()),
    }
}

/// A word for the AP's shell, in single quotes.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The fingerprint of the host key an AP of the settings must present: the one
/// its informs report (`fingerprint`, sent under its own key; the official
/// controller keeps its record up to date with it), else the one its record kept.
/// An empty one, reported or kept, is none.
pub(crate) fn expected_host_key(live: &crate::engine::Live, state: &Value, mac: &Mac) -> Option<String> {
    let reported = live.raw_informs.get(mac).and_then(|p| p["fingerprint"].as_str());
    let kept = || crate::adopt::device_doc(state, mac)?["x_ssh_hostkey_fingerprint"].as_str().filter(|f| !f.is_empty());
    reported.filter(|f| !f.is_empty()).or_else(kept).map(str::to_string)
}

/// The host key apctl expects of an AP it knows at this address, and that AP:
/// the AP informing from it, else one whose record has this IP (written at
/// adoption, never refreshed) unless it informs from another address now.
fn known_host_key(live: &crate::engine::Live, ip: &str) -> Option<(Mac, String)> {
    let state = live.state.as_deref()?;
    let fingerprint = |mac: &Mac| expected_host_key(live, state, mac);
    // The AP there now is the one to check against: its key, or none known.
    if let Some(mac) = live.by_ip.get(ip) {
        return Some((*mac, fingerprint(mac)?));
    }
    let moved = |mac: &Mac| live.by_ip.values().any(|m| m == mac);
    let by_record = state["devices"].as_array()?.iter().filter(|d| d["ip"].as_str() == Some(ip)).filter_map(|d| crate::settings::doc_mac(&d["mac"]));
    by_record.filter(|mac| !moved(mac)).find_map(|mac| Some((mac, fingerprint(&mac)?)))
}

/// A MAC as the AP prints it (`/sys/class/net/eth0/address`, `board.hwaddr`):
/// with or without separators, and a line end.
fn parse_mac(text: &str) -> Option<Mac> {
    text.trim().parse().ok()
}

/// The address typed for the AP, written as apctl writes addresses (the APs'
/// records, `by_ip`): an IPv4-mapped IPv6 one as IPv4, IPv6 in its short form.
fn canonical_ip(text: &str) -> Option<String> {
    text.trim().parse::<std::net::IpAddr>().ok().map(|ip| ip.to_canonical().to_string())
}

/// `key=value` lines (as in /etc/board.info).
fn board_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('=')).map(str::trim).filter(|v| !v.is_empty())
}

/// The login typed in the form: both a user name and a password, or neither
/// (then [`logins`] tries the site's, then the factory ones). Half a login is
/// refused rather than silently replaced by those.
fn given_login(username: Option<String>, password: Option<String>) -> Result<Option<(String, String)>, &'static str> {
    match (username.filter(|u| !u.is_empty()), password.filter(|p| !p.is_empty())) {
        (Some(u), Some(p)) => Ok(Some((u, p))),
        (None, None) => Ok(None),
        _ => Err("enter both the user name and the password, or neither"),
    }
}

/// The logins to try: the user name and password given, else apctl's own key when the
/// site lists it ([`own_key_on`]), then the site's device login (its password), each
/// with the user the APs get ([`apcfg::ssh_username`]), then the factory ones.
pub(crate) fn logins(state: Option<&Value>, given: Option<(String, String)>, own: Option<&OwnKey>) -> Vec<Login> {
    if let Some((u, p)) = given {
        return vec![Login::Password(u, p)];
    }
    let mut out = Vec::new();
    let mgmt = state.map_or(&Value::Null, |st| crate::settings::setting(st, "mgmt"));
    // A stored empty user name reaches the APs as it is, but no SSH login has it.
    let user = Some(apcfg::ssh_username(mgmt)).filter(|u| !u.is_empty());
    if let (Some(u), Some(k)) = (user, own.filter(|k| own_key_on(mgmt, Some(k)))) {
        out.push(Login::Key(u.to_string(), k.key.clone()));
    }
    let mut passwords: Vec<(String, String)> = Vec::new();
    if let (Some(u), Some(p)) = (user, mgmt["x_ssh_password"].as_str()) {
        passwords.push((u.to_string(), p.to_string()));
    }
    for (u, p) in [("ubnt", "ubnt"), ("ui", "ui")] {
        let login = (u.to_string(), p.to_string());
        if !passwords.contains(&login) {
            passwords.push(login);
        }
    }
    out.extend(passwords.into_iter().map(|(u, p)| Login::Password(u, p)));
    out
}

/// What [`ssh_record`] did to the AP's record.
#[derive(Clone, Copy, Debug)]
struct Made {
    /// This edit made the record, so a failed adoption removes what it added,
    /// and only that: the settings may have changed in the time the SSH
    /// commands took.
    created: bool,
    /// The record's key, read as informs read it: what `set-adopt` sends.
    key: [u8; 16],
}

/// The edit that readies an AP's record for adoption over SSH: a new record
/// (and key) unless apctl has one, the URL it is to inform to, and the session's
/// host key (`fingerprint`): always when it was `verified` against the key
/// expected of the AP ([`expected_host_key`]), else only into a record that has
/// none (trusted the first time). A kept record without a usable key takes the
/// key file's (`file_key`), which its informs open with (see `adopt::device_key`);
/// without one it is refused, unchanged.
fn ssh_record(st: &mut Value, mac: &Mac, payload: &Value, fingerprint: Option<&str>, verified: bool, file_key: Option<[u8; 16]>) -> Result<(String, Made), String> {
    // A known AP keeps its key: it reaches the AP over SSH, and is never sealed
    // with the factory key (see `Adopting::kept_key`).
    let created = crate::adopt::device_doc(st, mac).is_none();
    if !created && record_key(st, mac).is_none() {
        let k = file_key.ok_or_else(|| format!("{mac}: neither its record (x_authkey) nor the key file has a usable key; forget the AP and adopt it again"))?;
        crate::adopt::device_doc_mut(st, mac).ok_or("no record")?["x_authkey"] = json!(hex::encode(k));
    }
    let what = if created { format!("{} over SSH", crate::adopt::adopt_device(st, mac, payload)?) } else { format!("adopting {mac} over SSH") };
    let key = record_key(st, mac).ok_or("the new record has no key")?;
    let d = crate::adopt::device_doc_mut(st, mac).ok_or("no record")?;
    d["inform_url"] = payload["inform_url"].clone();
    if let Some(fp) = fingerprint
        && (verified || d["x_ssh_hostkey_fingerprint"].as_str().is_none_or(str::is_empty))
    {
        d["x_ssh_hostkey_fingerprint"] = json!(fp);
    }
    Ok((what, Made { created, key }))
}

/// The record's `x_authkey`, as `inform::parse_key` reads it (trimmed, 16 bytes of hex).
fn record_key(st: &Value, mac: &Mac) -> Option<[u8; 16]> {
    inform::parse_key(crate::adopt::device_doc(st, mac)?["x_authkey"].as_str()?).ok()
}

#[derive(Deserialize)]
pub struct AdoptBody {
    ip: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

/// POST /api/devices/adopt-ssh {ip, port?, username?, password?}. Run as a
/// task of its own: a request dropped mid-way (the page left, the proxy giving
/// up) must not stop it between its record edit and what follows (`set-adopt`,
/// and undoing the record if that fails).
pub async fn adopt(State(s): State<AppState>, Json(b): Json<AdoptBody>) -> Result<Json<Value>, ApiError> {
    tokio::spawn(adopt_over_ssh(s, b)).await?
}

/// [`adopt`]'s work.
async fn adopt_over_ssh(s: AppState, b: AdoptBody) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "adoption needs")?;
    let url = inform_url(&s).ok_or_else(|| ApiError::conflict("apctl doesn't know the URL APs should inform to: set --inform-url"))?;
    let ip = canonical_ip(&b.ip).ok_or_else(|| ApiError::bad("enter the AP's IP address"))?;
    // The record goes into the settings: none imported yet, no SSH login at all.
    let state = crate::api::current_state(&s)?;
    let given = given_login(b.username, b.password).map_err(ApiError::bad)?;
    let bad = |f: Failure| ApiError(StatusCode::BAD_GATEWAY, f.to_string());
    // A known AP keeps its host key, checked before any password is sent; a new one is trusted the first time.
    let expected = known_host_key(&s.live.read().unwrap(), &ip);
    let connected = connect(command_config, &ip, b.port.unwrap_or(22), &logins(Some(&state), given, s.ssh_key.as_deref()), expected.as_ref().map(|e| e.1.clone())).await;
    let session = match (connected, &expected) {
        (Err(Failure::HostKey), Some((mac, _))) => return Err(bad(host_key_mismatch(&s, *mac, &ip).await)),
        (r, _) => r.map_err(bad)?,
    };
    let board = session.run("cat /etc/board.info").await.unwrap_or_default();
    let eth0 = session.run("cat /sys/class/net/eth0/address").await;
    let Some(mac) = eth0.as_deref().ok().and_then(parse_mac).or_else(|| board_value(&board, "board.hwaddr").and_then(parse_mac)) else {
        // Why the read failed (refused, timed out, too long), else output no AP gives.
        return Err(eth0.err().map_or_else(|| ApiError(StatusCode::BAD_GATEWAY, "could not read the AP's MAC address: is this a UniFi AP?".into()), bad));
    };
    // An AP apctl knows by its MAC but not at this address: check its key too.
    let known = expected_host_key(&s.live.read().unwrap(), &state, &mac);
    let verified = known.is_some();
    if let (Some(k), Some(seen)) = (known, &session.fingerprint)
        && k != *seen
    {
        return Err(bad(host_key_mismatch(&s, mac, &ip).await));
    }
    // Its record (and key), unless apctl has it already.
    let payload = json!({
        "mac": mac.to_string(), "ip": ip, "model": board_value(&board, "board.shortname").or(board_value(&board, "board.name")),
        "hostname": board_value(&board, "board.name"), "inform_url": url,
    });
    let fingerprint = session.fingerprint.clone();
    let file_key = s.keys.get(&mac).copied();
    // Held until the adoption is expected: no other adoption gives the AP a new key meanwhile.
    let claim = crate::adopt::Claim::take(&s.live, mac)?;
    let cell = Arc::new(Mutex::new(None));
    let made = cell.clone();
    let edit = move |st: &mut Value| {
        let (what, m) = ssh_record(st, &mac, &payload, fingerprint.as_deref(), verified, file_key)?;
        *made.lock().unwrap() = Some(m);
        Ok(what)
    };
    crate::actions::apply_edit(&s, Box::new(edit)).await?;
    let Made { created, key: made_key } = cell.lock().unwrap().ok_or_else(|| ApiError::internal("the record edit said nothing of its key"))?;
    let key = hex::encode(made_key);
    // Expected from now on: the AP may inform with its key before the command returns.
    let since = clock::now_ts();
    let adopting = crate::adopt::Adopting { since, started: clock::Boot::now(), kept_key: !created };
    {
        let mut live = s.live.write().unwrap();
        live.adoption.adopting.insert(mac, adopting);
        claim.release(&mut live);
    }
    // Noted as soon as it is expected, as a UI adoption is: before the AP's first inform with its key
    // notes it adopted. A set-adopt that fails ends the adoption at once (and removes a record made for
    // it); its ApAdopting event stays, as a UI adoption's does when it times out.
    s.note(Event::device(since, EventKind::ApAdopting, mac, json!({ "ip": ip, "via": "ssh" }))).await;
    let out = match session.run(&format!("/usr/bin/syswrapper.sh set-adopt {} {}", shell_quote(&url), shell_quote(&key))).await {
        Ok(out) => out,
        // Tested and taken in one write: an AP back with its key already has ended the adoption, so it worked.
        Err(f) if s.live.write().unwrap().adoption.adopting.remove(&mac).is_none() => {
            tracing::warn!("{mac}: set-adopt reported a failure, but the AP informs with its key: {f}");
            String::new()
        }
        Err(f) => {
            // Not adopted after all: a record made for it would make it look like one of ours. Left
            // alone if it is no longer this adoption's (another gave it a new key), or the AP informed
            // with its key after all (from now on it is no longer expected): removing it would strand
            // the AP until it is reset.
            if created {
                let live = s.live.clone();
                let undo = move |st: &mut Value| {
                    let heard = live.read().unwrap().devices.get(&mac).is_some_and(|d| d.last_seen >= since);
                    if heard || record_key(st, &mac) != Some(made_key) {
                        return Ok(format!("{mac}: adopting it over SSH failed, but its record stays"));
                    }
                    crate::adopt::remove_device(st, &mac).map(|what| format!("{what}: adopting it over SSH failed"))
                };
                let _ = crate::actions::apply_edit(&s, Box::new(undo)).await;
            }
            return Err(bad(f));
        }
    };
    tracing::info!("{mac}: set-adopt {url} sent over SSH ({})", out.trim());
    Ok(Json(json!({ "mac": mac })))
}

/// The rounds of the SSH password hashes apctl makes unless the site's settings
/// say otherwise: ten times crypt(3)'s default 5000, which the official
/// controller uses. A U6-Mesh (musl, 8.8.16) checks about 70 000 rounds a
/// second, so a login there takes about 0.7 s, and its firmware copies a
/// `rounds=` hash into /etc/shadow whole. Each guess at a leaked hash costs ten
/// times as much.
pub const SSH_HASH_ROUNDS: u32 = 50_000;

/// The rounds the site's settings take: no fewer than crypt(3)'s default, and few
/// enough that a slower AP still answers a login within apctl's 15 s. 100 000 is
/// about 1.4 s on a U6-Mesh; older 32-bit MIPS APs, doing SHA-512's 64-bit
/// arithmetic in pairs of 32-bit steps, are likely several times slower (not
/// measured).
pub const SSH_HASH_ROUNDS_RANGE: std::ops::RangeInclusive<u32> = 5_000..=100_000;

/// A SHA-512 crypt(3) hash (`$6$rounds=N$salt$hash`, 8-character salt, `rounds=`
/// always written): what the AP config carries for the SSH password.
pub fn sha512_crypt(password: &str, rounds: u32) -> String {
    use sha_crypt::{Algorithm, Params, PasswordHasher, ShaCrypt};
    let hasher = ShaCrypt::new(Algorithm::Sha512Crypt, Params::new(rounds).expect("rounds within crypt's range"));
    hasher.hash_password_with_salt(password.as_bytes(), &crate::random_bytes::<6>()).expect("SHA-512 crypt").to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn ssh_password_hashes_are_standard_sha512_crypt() {
        use sha_crypt::{PasswordVerifier, ShaCrypt};
        // The test vector from the SHA-crypt specification checks the verifier reads this form.
        ShaCrypt::SHA512.verify_password(b"Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1").unwrap();
        let h = super::sha512_crypt("correct horse", super::SSH_HASH_ROUNDS);
        let parts: Vec<&str> = h.split('$').collect();
        assert_eq!((parts[1], parts[2], parts[3].len(), parts[4].len()), ("6", "rounds=50000", 8, 86), "{h}");
        // crypt(3)'s default is written too, so a hash says what it was made with.
        assert!(super::sha512_crypt("correct horse", 5_000).starts_with("$6$rounds=5000$"));
        ShaCrypt::SHA512.verify_password(b"correct horse", h.as_str()).unwrap();
        // The same form as glibc's crypt(3) makes it (mkpasswd -m sha-512 -R 50000), which the APs' musl reads.
        ShaCrypt::SHA512.verify_password(b"correct horse", "$6$rounds=50000$abcdefghijklmnop$.G.mVLr3GKVFJ6qaxBifdrRnQkinTiASCWuM3RRZ04cRlJkMW5DLIG3DUcBgEfxazGKwJXvNDcssGXcTbFnZ/.").unwrap();
        assert!(ShaCrypt::SHA512.verify_password(b"wrong", h.as_str()).is_err());
    }

    use super::*;

    /// A login as `user:password`, or `user:key` for a key.
    fn said(l: &Login) -> String {
        match l {
            Login::Password(u, p) => format!("{u}:{p}"),
            Login::Key(u, _) => format!("{u}:key"),
        }
    }

    #[test]
    fn credentials_are_tried_given_then_site_then_factory() {
        let state = json!({ "devices": [{ "site_id": "s1" }], "setting": [{ "key": "mgmt", "site_id": "s1", "x_ssh_username": "admin", "x_ssh_password": "pw" }] });
        let own = OwnKey::from_key(ed25519_key()).unwrap();
        let given = logins(Some(&state), Some(("me".into(), "mine".into())), Some(&own));
        assert_eq!(given.iter().map(said).collect::<Vec<_>>(), ["me:mine"], "given: only that");
        let users: Vec<String> = logins(Some(&state), None, None).iter().map(said).collect();
        assert_eq!(users, ["admin:pw", "ubnt:ubnt", "ui:ui"]);
        assert_eq!(logins(None, None, None).len(), 2);
        // The site's login may be a factory one: each is tried once.
        let state = json!({ "devices": [{ "site_id": "s1" }], "setting": [{ "key": "mgmt", "site_id": "s1", "x_ssh_username": "ui", "x_ssh_password": "ui" }] });
        let users: Vec<String> = logins(Some(&state), None, None).iter().map(said).collect();
        assert_eq!(users, ["ui:ui", "ubnt:ubnt"]);
        // A site with only a password set: the APs' user is ubnt, with that password.
        let state = json!({ "devices": [{ "site_id": "s1" }], "setting": [{ "key": "mgmt", "site_id": "s1", "x_ssh_password": "pw" }] });
        assert_eq!(logins(Some(&state), None, None)[..2].iter().map(said).collect::<Vec<_>>(), ["ubnt:pw", "ubnt:ubnt"]);
        // apctl's own key goes first, as the site's user, once the site lists it; not while it doesn't.
        assert_eq!(logins(Some(&state), None, Some(&own)).iter().map(said).collect::<Vec<_>>(), ["ubnt:pw", "ubnt:ubnt", "ui:ui"]);
        let state = json!({ "devices": [{ "site_id": "s1" }], "setting": [{ "key": "mgmt", "site_id": "s1", "x_ssh_username": "admin", "apctl_ssh_key": true, "x_ssh_auth_password_enabled": false }] });
        assert_eq!(logins(Some(&state), None, Some(&own)).iter().map(said).collect::<Vec<_>>(), ["admin:key", "ubnt:ubnt", "ui:ui"]);
        assert_eq!(logins(Some(&state), None, None).iter().map(said).collect::<Vec<_>>(), ["ubnt:ubnt", "ui:ui"], "on, but apctl has no key");
        // The form's login: both or neither; half of one is refused, not replaced by the others.
        let some = |x: &str| Some(x.to_string());
        assert_eq!(given_login(some("me"), some("mine")), Ok(Some(("me".into(), "mine".into()))));
        assert_eq!((given_login(None, None), given_login(some(""), some(""))), (Ok(None), Ok(None)));
        for (u, p) in [(None, some("mine")), (some("me"), None), (some("me"), some("")), (some(""), some("mine"))] {
            assert!(given_login(u, p).unwrap_err().contains("both"));
        }
    }

    /// `try_logins` against an AP that accepts `password` and closes a
    /// connection after `refusals` refused logins on it: the connections
    /// opened, and the outcome (the connection logged in on).
    async fn logins_against(password: &str, refusals: usize, tries: &[&str]) -> (usize, Result<usize, Failure>) {
        use std::cell::RefCell;
        // Per connection: how many logins it refused.
        let refused = RefCell::new(Vec::<usize>::new());
        let conns = &refused;
        let logins: Vec<(String, String)> = tries.iter().map(|p| ("ubnt".to_string(), p.to_string())).collect();
        let open = move || async move {
            conns.borrow_mut().push(0);
            Ok::<usize, Failure>(conns.borrow().len() - 1)
        };
        let login = move |c: usize, (_user, pass): (String, String)| async move {
            let mut conns = conns.borrow_mut();
            if conns[c] >= refusals {
                return (c, Err(Failure::Unreachable("disconnected".into())));
            }
            if pass == password {
                return (c, Ok(true));
            }
            conns[c] += 1;
            (c, Ok(false))
        };
        let r = try_logins(&logins, open, login).await;
        (refused.borrow().len(), r)
    }

    #[tokio::test]
    async fn a_login_is_tried_again_when_the_ap_closed_the_connection() {
        // The AP closes the connection after each refusal: each login gets a new one.
        assert_eq!(logins_against("ui", 1, &["admin", "ubnt", "ui"]).await, (3, Ok(2)));
        assert_eq!(logins_against("x", 1, &["admin", "ubnt", "ui"]).await, (3, Err(Failure::Login)), "refused, not unreachable");
        // One that keeps it open: one connection for all.
        assert_eq!(logins_against("ui", 5, &["admin", "ubnt", "ui"]).await, (1, Ok(0)));
        assert_eq!(logins_against("ui", 2, &["admin", "ubnt", "ui"]).await, (2, Ok(1)));
    }

    /// An SSH server that logs anyone in and refuses every command, then
    /// leaves the channel open (for the user `closes`, closes it).
    struct Refusing {
        user: String,
        /// Channels opened on the session ("one-channel" opens no second, as a session the
        /// AP has dropped, not yet seen closed).
        channels: u32,
        /// The one key it takes, refusing every password; none: any password, no key.
        key_only: Option<russh::keys::PublicKey>,
    }

    impl russh::server::Handler for Refusing {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, _: &str) -> Result<russh::server::Auth, Self::Error> {
            if self.key_only.is_some() {
                return Ok(russh::server::Auth::reject());
            }
            self.user = user.to_string();
            Ok(russh::server::Auth::Accept)
        }

        async fn auth_publickey(&mut self, user: &str, key: russh::server::VerifiedPublicKey<'_>) -> Result<russh::server::Auth, Self::Error> {
            if self.key_only.as_ref().is_some_and(|k| k.key_data() == key.public_key.key_data()) {
                self.user = user.to_string();
                return Ok(russh::server::Auth::Accept);
            }
            Ok(russh::server::Auth::reject())
        }

        async fn channel_open_session(&mut self, _: russh::Channel<russh::server::Msg>, reply: russh::server::ChannelOpenHandle, _: &mut russh::server::Session) -> Result<(), Self::Error> {
            self.channels += 1;
            if self.user == "one-channel" && self.channels > 1 {
                reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
            } else {
                reply.accept().await;
            }
            Ok(())
        }

        async fn exec_request(&mut self, ch: russh::ChannelId, cmd: &[u8], session: &mut russh::server::Session) -> Result<(), Self::Error> {
            // "runs" and "drops" run it (saying what they ran); "drops" then ends the session,
            // as an AP restarting its SSH server does. "hangs", or a command "hang", starts and never ends.
            if self.user == "hangs" || cmd == b"hang" {
                return session.channel_success(ch);
            }
            // "cuts", or a command "cut", prints half and closes, saying nothing of how it ended.
            if self.user == "cuts" || cmd == b"cut" {
                session.channel_success(ch)?;
                session.data(ch, b"Node Level Stats: 02:00".to_vec())?;
                return session.close(ch);
            }
            if matches!(self.user.as_str(), "runs" | "drops" | "one-channel") {
                session.channel_success(ch)?;
                session.data(ch, format!("ran {}", String::from_utf8_lossy(cmd)).into_bytes())?;
                session.exit_status_request(ch, 0)?;
                session.close(ch)?;
                if self.user == "drops" {
                    session.disconnect(russh::Disconnect::ByApplication, "restarting", "en")?;
                }
                return Ok(());
            }
            session.channel_failure(ch)?;
            if self.user == "closes" { session.close(ch) } else { Ok(()) }
        }
    }

    /// The port of a [`Refusing`] server on localhost.
    async fn refusing() -> u16 {
        serve_refusing(vec![ed25519_key()]).await
    }

    pub(crate) fn ed25519_key() -> russh::keys::PrivateKey {
        russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]))
    }

    /// The OS's random numbers, for making an RSA key.
    struct OsRng;

    impl russh::keys::ssh_key::rand_core::TryRng for OsRng {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(getrandom::u32().unwrap())
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(getrandom::u64().unwrap())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dst).unwrap();
            Ok(())
        }
    }

    impl russh::keys::ssh_key::rand_core::TryCryptoRng for OsRng {}

    /// A [`Refusing`] server with `keys` as its host keys, on localhost.
    async fn serve_refusing(keys: Vec<russh::keys::PrivateKey>) -> u16 {
        serve(keys, None).await
    }

    /// A [`Refusing`] server with `keys` as its host keys, taking only `key_only` when given, on localhost.
    async fn serve(keys: Vec<russh::keys::PrivateKey>, key_only: Option<russh::keys::PublicKey>) -> u16 {
        serve_counting(keys, key_only).await.0
    }

    /// [`serve`], and how many connections it took.
    pub(crate) async fn serve_counting(keys: Vec<russh::keys::PrivateKey>, key_only: Option<russh::keys::PublicKey>) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let config = Arc::new(russh::server::Config { keys, ..Default::default() });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = taken.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let (config, key_only) = (config.clone(), key_only.clone());
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, tcp, Refusing { user: String::new(), channels: 0, key_only }).await {
                        let _ = session.await;
                    }
                });
            }
        });
        (port, taken)
    }

    #[tokio::test]
    async fn any_of_the_aps_host_keys_can_be_the_known_one() {
        // As dropbear on an AP: an Ed25519 and an RSA key, and informs report the RSA one's fingerprint.
        let rsa = russh::keys::PrivateKey::from(russh::keys::ssh_key::private::RsaKeypair::random(&mut OsRng, 2048).unwrap());
        let fp = |k: &russh::keys::PrivateKey| k.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string();
        let (rsa_fp, ed_fp) = (fp(&rsa), fp(&ed25519_key()));
        let both = serve_refusing(vec![ed25519_key(), rsa.clone()]).await;
        let login = [Login::Password("ubnt".to_string(), "ubnt".to_string())];
        for expected in [&rsa_fp, &ed_fp] {
            let ssh = connect(command_config, "127.0.0.1", both, &login, Some(expected.clone())).await.unwrap_or_else(|e| panic!("{expected}: {e}"));
            assert_eq!(ssh.fingerprint.as_ref(), Some(expected));
        }
        let unknown = Some("SHA256:not-this-ap".to_string());
        assert_eq!(connect(command_config, "127.0.0.1", both, &login, unknown.clone()).await.err(), Some(Failure::HostKey), "none of its keys");
        // With one key only, the second try finds no common kind: still a wrong host key, not an unreachable AP.
        let ed_only = serve_refusing(vec![ed25519_key()]).await;
        assert_eq!(connect(command_config, "127.0.0.1", ed_only, &login, unknown).await.err(), Some(Failure::HostKey));
        let rsa_only = serve_refusing(vec![rsa]).await;
        assert_eq!(connect(command_config, "127.0.0.1", rsa_only, &login, Some(ed_fp)).await.err(), Some(Failure::HostKey));
        // With nothing known, the RSA key is the one seen (and kept), as the AP's informs report.
        let first = connect(command_config, "127.0.0.1", both, &login, None).await.unwrap();
        assert_eq!(first.fingerprint, Some(rsa_fp));
    }

    #[tokio::test]
    async fn apctl_logs_in_with_its_own_key_before_any_password() {
        let dir = crate::model::tests::TestDir::new("ssh-own-key-login");
        let own = OwnKey::load_or_create(&dir).unwrap();
        // As an AP with password logins off and apctl's key listed.
        let port = serve(vec![ed25519_key()], Some(own.key.public_key().clone())).await;
        let state = json!({ "devices": [{ "site_id": "s1" }], "setting": [{ "key": "mgmt", "site_id": "s1", "x_ssh_username": "admin", "x_ssh_password": "pw", "apctl_ssh_key": true }] });
        let ssh = connect(command_config, "127.0.0.1", port, &logins(Some(&state), None, Some(&own)), None).await;
        assert!(ssh.is_ok(), "the key, first");
        // Without it, every password is refused.
        let off = json!({ "devices": [{ "site_id": "s1" }], "setting": [{ "key": "mgmt", "site_id": "s1", "x_ssh_username": "admin", "x_ssh_password": "pw" }] });
        let refused = connect(command_config, "127.0.0.1", port, &logins(Some(&off), None, Some(&own)), None).await;
        assert_eq!(refused.err(), Some(Failure::Login));
    }

    #[test]
    fn the_site_may_keep_terminals_off_its_aps() {
        assert_eq!(ssh_refused(&Value::Null, None), None, "both on unless set");
        assert_eq!(ssh_refused(&json!({ "x_ssh_enabled": true, "x_ssh_auth_password_enabled": "true" }), None), None);
        assert!(ssh_refused(&json!({ "x_ssh_enabled": "false" }), None).unwrap().starts_with("SSH to the APs is off"));
        assert!(ssh_refused(&json!({ "x_ssh_auth_password_enabled": false }), None).unwrap().starts_with("password logins"));
        // With password logins off, apctl's own key, listed and made, still logs in.
        let dir = crate::model::tests::TestDir::new("terminal-own-key");
        let own = OwnKey::load_or_create(&dir).unwrap();
        let keyed = json!({ "x_ssh_auth_password_enabled": false, "apctl_ssh_key": true });
        assert_eq!(ssh_refused(&keyed, Some(&own)), None);
        assert!(ssh_refused(&keyed, None).is_some(), "listed, but apctl has no key");
        assert!(ssh_refused(&json!({ "x_ssh_enabled": false, "apctl_ssh_key": true }), Some(&own)).is_some(), "SSH off");
    }

    #[test]
    fn apctls_own_key_is_made_once_and_kept() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::model::tests::TestDir::new("ssh-own-key");
        // What a first write cut short leaves: the half-written file beside the key's name.
        let tmp = dir.join(format!("{KEY_FILE}.new"));
        std::fs::write(&tmp, "-----BEGIN OPENSSH PRIV").unwrap();
        let made = OwnKey::load_or_create(&dir).unwrap();
        assert!(!tmp.exists(), "replaced, then renamed into place");
        let path = dir.join(KEY_FILE);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        // Its public half as the APs' config lists it: type and key, no comment.
        let parts: Vec<&str> = made.public().split(' ').collect();
        assert_eq!((parts.len(), parts[0]), (2, "ssh-ed25519"), "{}", made.public());
        assert!(made.fingerprint().starts_with("SHA256:"));
        // Read back the next time, not made again.
        let again = OwnKey::load_or_create(&dir).unwrap();
        assert_eq!((again.public(), again.fingerprint()), (made.public(), made.fingerprint()));
        // Copied in readable by others: made apctl's only again.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(OwnKey::load_or_create(&dir).unwrap().public(), made.public());
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // A file that isn't a key stops apctl's own SSH rather than being replaced.
        std::fs::write(&path, "not a key").unwrap();
        assert!(OwnKey::load_or_create(&dir).is_err());
    }

    #[tokio::test]
    async fn a_refused_command_fails_at_once() {
        let port = refusing().await;
        // Neither waits out the step's time, nor counts as done (as a channel closed after set-adopt does).
        for user in ["ubnt", "closes"] {
            let ssh = connect(command_config, "127.0.0.1", port, &[Login::Password(user.to_string(), "ubnt".to_string())], None).await.unwrap();
            let run = tokio::time::timeout(Duration::from_secs(2), ssh.run("cat /etc/board.info")).await.expect("at once");
            assert_eq!(run, Err(Failure::Command("the AP refused to run it".into())), "{user}");
        }
    }

    /// An adoption over SSH, as active mode with `--inform-url` and these settings
    /// does it, of the AP on localhost at `port`.
    async fn adopt_at(port: u16, state: Option<Value>) -> ApiError {
        let (mut s, _engine, _dir) = crate::api::tests::state();
        s.get_mut().active = true;
        s.get_mut().inform_url = Some("http://192.0.2.1:8080/inform".into());
        s.live.write().unwrap().state = state.map(Arc::new);
        let b = AdoptBody { ip: "127.0.0.1".into(), port: Some(port), username: None, password: None };
        tokio::time::timeout(Duration::from_secs(5), adopt_over_ssh(s, b)).await.expect("at once").err().expect("not adopted")
    }

    #[tokio::test]
    async fn an_adoption_without_settings_is_refused_before_any_login() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = adopt_at(listener.local_addr().unwrap().port(), None).await;
        assert_eq!((e.0, e.1.as_str()), (StatusCode::CONFLICT, "no settings imported yet"));
        assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "no connection to the AP");
    }

    #[tokio::test]
    async fn an_adoption_says_why_the_aps_mac_could_not_be_read() {
        let e = adopt_at(refusing().await, Some(json!({ "devices": [] }))).await;
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_GATEWAY, "the command failed on the AP: the AP refused to run it"));
    }

    #[test]
    fn board_info_values() {
        let text = "board.sysid=0xa611\nboard.name=U6-Mesh\nboard.shortname=U6M\nboard.hwaddr=02:00:00:00:00:09\n";
        assert_eq!((board_value(text, "board.shortname"), board_value(text, "board.name")), (Some("U6M"), Some("U6-Mesh")));
        assert_eq!(board_value(text, "board.missing"), None);
        assert_eq!(parse_mac("02AB0000009A").map(|m| m.to_string()).as_deref(), Some("02:ab:00:00:00:9a"));
        assert_eq!(parse_mac("02:ab:00:00:00:9a\n").map(|m| m.to_string()).as_deref(), Some("02:ab:00:00:00:9a"));
        assert!(parse_mac("cat: no such file").is_none());
        assert!(parse_mac("02:ab-00:00:00:9a").is_none(), "one separator throughout");
    }

    #[test]
    fn the_record_edit_says_whether_it_made_the_record() {
        let mac: Mac = "02:00:00:00:00:09".parse().unwrap();
        let payload = json!({ "mac": mac.to_string(), "ip": "192.0.2.9", "model": "U6M", "inform_url": "http://192.0.2.1:8080/inform" });
        let mut st = json!({ "devices": [{ "mac": "02:00:00:00:00:01", "site_id": "s1" }] });
        let (what, made) = ssh_record(&mut st, &mac, &payload, Some("SHA256:abc"), false, None).unwrap();
        assert!(what.starts_with("adopted AP U6M") && made.created);
        let d = crate::adopt::device_doc(&st, &mac).unwrap();
        assert_eq!((d["inform_url"].as_str(), d["x_ssh_hostkey_fingerprint"].as_str(), d["x_authkey"].as_str().map(str::len)), (Some("http://192.0.2.1:8080/inform"), Some("SHA256:abc"), Some(32)));
        assert_eq!(d["x_authkey"].as_str(), Some(hex::encode(made.key).as_str()));
        // A record already there (made meanwhile, say) is not this edit's: a rollback leaves it, and its key.
        let key = d["x_authkey"].clone();
        let (what, made) = ssh_record(&mut st, &mac, &payload, Some("SHA256:other"), false, None).unwrap();
        assert_eq!((what, made.created), (format!("adopting {mac} over SSH"), false));
        let d = crate::adopt::device_doc(&st, &mac).unwrap();
        assert_eq!((&d["x_authkey"], d["x_ssh_hostkey_fingerprint"].as_str()), (&key, Some("SHA256:abc")), "the first host key is kept");
        // A session checked against the key the AP's informs report replaces the stale one; an empty one is none.
        ssh_record(&mut st, &mac, &payload, Some("SHA256:reported"), true, None).unwrap();
        assert_eq!(crate::adopt::device_doc(&st, &mac).unwrap()["x_ssh_hostkey_fingerprint"], "SHA256:reported");
        crate::adopt::device_doc_mut(&mut st, &mac).unwrap()["x_ssh_hostkey_fingerprint"] = json!("");
        ssh_record(&mut st, &mac, &payload, Some("SHA256:abc"), false, None).unwrap();
        assert_eq!(crate::adopt::device_doc(&st, &mac).unwrap()["x_ssh_hostkey_fingerprint"], "SHA256:abc");
        // A kept key is sent as informs read it: trimmed. One that does not read is refused, the record unchanged.
        let padded = format!(" {}\n", key.as_str().unwrap().to_uppercase());
        crate::adopt::device_doc_mut(&mut st, &mac).unwrap()["x_authkey"] = json!(padded);
        assert_eq!(hex::encode(ssh_record(&mut st, &mac, &payload, None, false, None).unwrap().1.key), key.as_str().unwrap());
        crate::adopt::device_doc_mut(&mut st, &mac).unwrap()["x_authkey"] = json!("not hex");
        let before = st.clone();
        assert!(ssh_record(&mut st, &mac, &json!({ "inform_url": "http://192.0.2.2:8080/inform" }), None, false, None).unwrap_err().contains("nor the key file"));
        assert_eq!(st, before);
        // Unless the key file has the AP's key, which its informs open with: the record takes it.
        let (_, made) = ssh_record(&mut st, &mac, &payload, None, false, Some([7; 16])).unwrap();
        assert_eq!((made.key, crate::adopt::device_doc(&st, &mac).unwrap()["x_authkey"].as_str()), ([7; 16], Some("07".repeat(16).as_str())));
    }

    #[test]
    fn a_failed_command_says_why() {
        assert_eq!(outcome(b"ok\n", b"", Some(Exit::Status(0))), Ok("ok\n".into()));
        assert_eq!(outcome(b"", b"set-adopt: bad key\n", Some(Exit::Status(1))), Err(Failure::Command("exit status 1: set-adopt: bad key".into())), "stderr when stdout is empty");
        assert_eq!(outcome(b"usage\n", b"error", Some(Exit::Status(2))), Err(Failure::Command("exit status 2: usage".into())));
        assert_eq!(outcome(b"", b"", Some(Exit::Signal("KILL".into()))), Err(Failure::Command("killed by signal KILL: ".into())), "killed: no success");
        assert_eq!(outcome(b"", b"", None), Ok(String::new()), "closed without a status");
    }

    #[test]
    fn shell_words_are_quoted() {
        assert_eq!(shell_quote("http://192.0.2.1:8080/inform"), "'http://192.0.2.1:8080/inform'");
        assert_eq!(shell_quote("http://x/$(reboot);a'b"), r"'http://x/$(reboot);a'\''b'");
    }

    #[test]
    fn host_keys_of_aps_known_at_an_address() {
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let state = json!({ "devices": [
            { "mac": "02:00:00:00:00:01", "ip": "192.0.2.5", "x_ssh_hostkey_fingerprint": "SHA256:abc" },
            { "mac": "02:00:00:00:00:02", "ip": "192.0.2.6" },
        ] });
        let mut live = crate::engine::Live { state: Some(std::sync::Arc::new(state)), ..Default::default() };
        assert_eq!(known_host_key(&live, "192.0.2.5"), Some((ap, "SHA256:abc".into())));
        assert_eq!(known_host_key(&live, "192.0.2.6"), None, "no key kept yet");
        assert_eq!(known_host_key(&live, "192.0.2.7"), None);
        // An AP that informs from another address than its record says.
        live.by_ip.insert("192.0.2.7".into(), ap);
        assert_eq!(known_host_key(&live, "192.0.2.7"), Some((ap, "SHA256:abc".into())));
        // Its record's address is no longer its own (DHCP moved it): another AP there is not checked against its key.
        assert_eq!(known_host_key(&live, "192.0.2.5"), None);
        // Nor when the AP informing from an address has no key kept, whatever a stale record says.
        live.by_ip.clear();
        live.by_ip.insert("192.0.2.5".into(), "02:00:00:00:00:02".parse().unwrap());
        assert_eq!(known_host_key(&live, "192.0.2.5"), None);
        // The key an AP's informs report goes before the record's: kept or not, it is the one expected.
        live.raw_informs.insert("02:00:00:00:00:02".parse().unwrap(), std::sync::Arc::new(json!({ "fingerprint": "SHA256:new" })));
        assert_eq!(known_host_key(&live, "192.0.2.5"), Some(("02:00:00:00:00:02".parse().unwrap(), "SHA256:new".into())));
        live.raw_informs.insert(ap, std::sync::Arc::new(json!({ "fingerprint": "SHA256:changed" })));
        let state = live.state.clone().unwrap();
        assert_eq!(expected_host_key(&live, &state, &ap).as_deref(), Some("SHA256:changed"));
        live.raw_informs.insert(ap, std::sync::Arc::new(json!({ "fingerprint": "" })));
        assert_eq!(expected_host_key(&live, &state, &ap).as_deref(), Some("SHA256:abc"), "none reported: the record's");
        // A record that kept an empty one has none: an AP there is trusted the first time, as one with no key.
        let state = json!({ "devices": [{ "mac": "02:00:00:00:00:01", "ip": "192.0.2.5", "x_ssh_hostkey_fingerprint": "" }] });
        let live = crate::engine::Live { state: Some(std::sync::Arc::new(state)), ..Default::default() };
        assert_eq!(known_host_key(&live, "192.0.2.5"), None);
    }

    #[test]
    fn a_typed_address_is_written_as_the_records_write_it() {
        assert_eq!(canonical_ip(" 192.0.2.5 ").as_deref(), Some("192.0.2.5"));
        assert_eq!(canonical_ip("::ffff:192.0.2.5").as_deref(), Some("192.0.2.5"));
        assert_eq!(canonical_ip("2001:DB8:0:0::0:5").as_deref(), Some("2001:db8::5"));
        assert_eq!(canonical_ip("ap.example"), None);
        // So the kept host key of an AP is found however its address is typed.
        let state = json!({ "devices": [{ "mac": "02:00:00:00:00:01", "ip": "2001:db8::5", "x_ssh_hostkey_fingerprint": "SHA256:abc" }] });
        let live = crate::engine::Live { state: Some(std::sync::Arc::new(state)), ..Default::default() };
        let typed = canonical_ip("2001:0db8::0005").unwrap();
        assert_eq!(known_host_key(&live, &typed).map(|k| k.1).as_deref(), Some("SHA256:abc"));
    }
}
