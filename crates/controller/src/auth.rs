//! Built-in login: one account, kept as a `username:argon2-hash` line, and cookie
//! sessions. The line comes from one of three places ([`Source`]): apctl's own
//! accounts file in the data directory, which the UI keeps (the account is made
//! with a one-time setup code printed at the start); a users file kept by hand
//! (`--users-file`), which the UI cannot change; or none (`--no-login`), and then
//! the API is read-only for anyone.
//!
//! Session tokens are 256 random bits. Only their SHA-256 is kept (in memory
//! and in `config.db`), so a copy of the database cannot be used to log in.
//! Sessions slide: using one extends it, and its cookie, to 30 days from then
//! (at most once a day). A session lasts no longer than the line of the users
//! file it was made under: a start after the line changed (a new password) or
//! went ends it.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rusqlite::types::Value as Sql;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinError;

use crate::api::{ApiError, AppState, Json};
use crate::clock;
use crate::model::Ts;
use crate::store::{Db, Store, Writer};

pub const COOKIE: &str = "apctl_session";
const SESSION_SECS: Ts = 30 * 86400;
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Ts = 300;
/// How often windows that have passed are swept out.
const FAILURE_PRUNE_SECS: Ts = 10;
/// The most addresses counted at once.
const MAX_THROTTLED: usize = 10_000;

/// Hashes a password for the users file (Argon2id, random salt).
pub fn hash_password(password: &str) -> Result<String> {
    Ok(Argon2::default().hash_password(password.as_bytes()).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

/// Where the account comes from, and so whether the UI may change it.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Source {
    /// None (`--no-login`): nobody logs in, and the API is read-only.
    #[default]
    NoLogin,
    /// A users file kept by hand (`--users-file`): the UI cannot change it.
    File(PathBuf),
    /// apctl's own accounts file, in the data directory, kept by the UI.
    Managed(PathBuf),
}

/// The name of apctl's own accounts file, in the data directory.
pub const ACCOUNTS_FILE: &str = "accounts";

/// The account that logs in: apctl has one, from its own accounts file or a users file.
#[derive(Default)]
pub struct Users {
    /// Its name and Argon2 hash; None before it is made (or without login).
    account: Option<(String, String)>,
    source: Source,
}

impl Users {
    /// apctl's own account, from its file in `data_dir` (none yet without one).
    pub fn managed(data_dir: &Path) -> Result<Users> {
        let path = data_dir.join(ACCOUNTS_FILE);
        let mut users = if path.exists() { Users::load(&path)? } else { Users::default() };
        users.source = Source::Managed(path);
        Ok(users)
    }

    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The account's username.
    pub fn name(&self) -> Option<&str> {
        self.account.as_ref().map(|(name, _)| name.as_str())
    }

    /// The accounts file's text.
    fn text(&self) -> String {
        let mut text = String::from("# apctl's account, kept by its web UI (Settings > Account): username:argon2-hash\n");
        if let Some((name, hash)) = &self.account {
            text.push_str(&format!("{name}:{hash}\n"));
        }
        text
    }

    /// Reads the account: the first `username:hash` line that can log in (blank lines
    /// and `#` comments aside). A line that is not `username:hash` stops the start.
    /// Lines that could never log in (no username, a hash other than Argon2) are skipped
    /// with a warning, as `--keys` does with its entries, and any account after the
    /// first is ignored, with one warning; a file left without an account then
    /// is an error, not read-only mode.
    pub fn load(path: &Path) -> Result<Users> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading users from {}", path.display()))?;
        let mut users = Users { source: Source::File(path.to_path_buf()), ..Users::default() };
        let (mut skipped, mut used, mut others) = (0, 0, false);
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = format!("{}:{}", path.display(), n + 1);
            let Some((user, hash)) = line.split_once(':') else { bail!("{at}: expected username:hash") };
            let parsed = PasswordHash::new(hash).map_err(|e| anyhow::anyhow!("{at}: invalid hash: {e}"))?;
            let why = if user.is_empty() {
                "a line with no username".to_string()
            } else if argon2::Algorithm::try_from(parsed.algorithm.as_str()).is_err() {
                format!("{user:?}, not an Argon2 hash (see apctl hash-password)")
            } else if users.is_empty() {
                users.account = Some((user.to_string(), hash.to_string()));
                used = n + 1;
                continue;
            } else {
                // Warned of once, below.
                others = true;
                continue;
            };
            tracing::warn!("{at}: skipped {why}");
            skipped += 1;
        }
        if let (Some(name), true) = (users.name(), others) {
            tracing::warn!("{}: using {name:?} (line {used}); the other accounts are ignored", path.display());
        }
        if users.is_empty() && skipped > 0 {
            bail!("{}: no account can log in (see the warnings above)", path.display());
        }
        Ok(users)
    }

    pub fn is_empty(&self) -> bool {
        self.account.is_none()
    }

    /// A fingerprint of the account's hash line, stored with each session made under it
    /// (see `Auth::new`): the first 16 hex characters of its SHA-256. None for any
    /// other user.
    fn cred(&self, user: &str) -> Option<String> {
        self.account.as_ref().filter(|(name, _)| name == user).map(|(_, h)| hex::encode(&Sha256::digest(h.as_bytes())[..8]))
    }

    /// Checks a password, as a login does.
    #[cfg(test)]
    pub fn verify(&self, user: &str, password: &str) -> bool {
        let (hash, known) = self.check_against(user);
        known && password_matches(&hash, password)
    }

    /// What a login as `user` is checked against, and whether it is the account: copied,
    /// so that the slow check runs without the lock. Any other name is checked against
    /// the account's hash too, which it cannot pass, so that timing does not reveal the
    /// username.
    fn check_against(&self, user: &str) -> (String, bool) {
        match &self.account {
            Some((name, hash)) => (hash.clone(), name == user),
            None => (String::new(), false),
        }
    }
}

/// Whether `password` is the one `hash` (a PHC string) was made from.
fn password_matches(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// Login attempts per address in the current window (the count, and when
/// the window started), and when windows that had passed were last swept out.
#[derive(Default)]
struct Failures {
    by_ip: HashMap<IpAddr, (u32, Ts)>,
    pruned: Ts,
}

#[derive(Clone)]
struct Session {
    user: String,
    expires: Ts,
}

pub struct Auth {
    users: RwLock<Users>,
    /// Whether the API needs a login (not `--no-login`): fixed while apctl runs, so
    /// that a request need not wait for the account while it changes.
    enabled: bool,
    /// While apctl's own accounts file has no account: the code that makes it.
    setup_code: Mutex<Option<String>>,
    /// Held while the account changes, so that changes (and two setups) do not race.
    changing: tokio::sync::Mutex<()>,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<Failures>,
    writer: Writer,
    proxies: Arc<Proxies>,
    /// Told of every logout, so the open sockets (the live one, terminals) check their session at once.
    logouts: tokio::sync::watch::Sender<()>,
}

pub type SharedAuth = Arc<Auth>;

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

impl Auth {
    pub fn new(users: Users, store: &Store, writer: Writer, proxies: Arc<Proxies>) -> Result<Auth> {
        let now = clock::now_ts();
        let rows = store.read(Db::Config, |c| {
            let mut stmt = c.prepare("SELECT token_hash, username, expires, cred FROM sessions WHERE expires > ?1")?;
            let rows = stmt
                .query_map([now], |r| Ok((r.get::<_, String>(0)?, Session { user: r.get(1)?, expires: r.get(2)? }, r.get::<_, Option<String>>(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })?;
        // A session is kept only under the hash line it was made under: one whose
        // user has a new line since (a changed password) or is no longer in the file
        // ends here, and its row goes, so that putting the line back does not bring
        // it back. A row from before sessions carried this (no fingerprint) ends too.
        let mut sessions = HashMap::new();
        let mut ended = 0;
        for (hash, session, cred) in rows {
            if cred.is_some() && cred == users.cred(&session.user) {
                sessions.insert(hash, session);
            } else {
                ended += 1;
                writer.exec(Db::Config, "DELETE FROM sessions WHERE token_hash = ?1", vec![Sql::Text(hash)]);
            }
        }
        if ended > 0 {
            tracing::info!("ended {ended} session(s) made under a line of the users file that has changed or gone since, or before sessions were tied to one: those browsers log in again");
        }
        let setup_code = (matches!(users.source, Source::Managed(_)) && users.is_empty()).then(new_setup_code);
        Ok(Auth {
            enabled: users.source != Source::NoLogin,
            users: RwLock::new(users),
            setup_code: Mutex::new(setup_code),
            changing: Default::default(),
            sessions: Mutex::new(sessions),
            failures: Mutex::default(),
            writer,
            proxies,
            logouts: tokio::sync::watch::Sender::new(()),
        })
    }

    /// Whether the API needs a login: unless `--no-login`.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The code that makes the account, while apctl's own accounts file has none.
    pub fn setup_code(&self) -> Option<String> {
        self.setup_code.lock().unwrap().clone()
    }

    /// Whether `code` is the setup code (as typed: any case, with or without dashes),
    /// compared in constant time.
    fn setup_code_matches(&self, code: &str) -> bool {
        let Some(want) = self.setup_code() else { return false };
        let norm = |c: &str| -> Vec<u8> { c.bytes().filter(u8::is_ascii_alphanumeric).map(|b| b.to_ascii_uppercase()).collect() };
        let (want, got) = (norm(&want), norm(code));
        want.len() == got.len() && want.iter().zip(&got).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }

    /// Writes apctl's account as `user` with `hash`, then takes it on. Only apctl's own
    /// account can change.
    fn store(&self, user: &str, hash: String) -> Result<(), ApiError> {
        let (path, next) = {
            let users = self.users.read().unwrap();
            let Source::Managed(path) = &users.source else { return Err(ApiError::conflict(not_managed(&users.source))) };
            (path.clone(), Users { account: Some((user.to_string(), hash)), source: users.source.clone() })
        };
        write_private(&path, next.text().as_bytes()).map_err(|e| {
            tracing::error!("writing {}: {e:#}", path.display());
            ApiError::internal("the account could not be saved")
        })?;
        *self.users.write().unwrap() = next;
        Ok(())
    }

    /// Ends `user`'s sessions, all but `keep` (a session's hash), which is tied to
    /// the user's hash line as it is now (see [`Users::cred`]).
    fn end_sessions(&self, user: &str, keep: Option<&str>) {
        let ended = {
            let mut sessions = self.sessions.lock().unwrap();
            let before = sessions.len();
            sessions.retain(|hash, s| s.user != user || Some(hash.as_str()) == keep);
            before - sessions.len()
        };
        let keep = keep.unwrap_or_default().to_string();
        self.writer.exec(Db::Config, "DELETE FROM sessions WHERE username = ?1 AND token_hash != ?2", vec![Sql::Text(user.into()), Sql::Text(keep.clone())]);
        self.writer.exec(Db::Config, "UPDATE sessions SET cred = ?1 WHERE token_hash = ?2", vec![self.users.read().unwrap().cred(user).into(), Sql::Text(keep)]);
        if ended > 0 {
            self.logouts.send_replace(());
        }
    }

    pub(crate) fn create(&self, user: &str) -> String {
        self.start(user, None).expect("a session not tied to a checked password always starts")
    }

    /// A session for `user`, whose password was checked against the hash `checked` names
    /// (its [`Users::cred`]); `None` if the password has changed since. The accounts stay
    /// as they are until the session is in: a change after it ends it ([`Self::end_sessions`]).
    fn start(&self, user: &str, checked: Option<&Option<String>>) -> Option<String> {
        let users = self.users.read().unwrap();
        let cred = users.cred(user);
        if checked.is_some_and(|c| *c != cred) {
            return None;
        }
        let token = crate::random_hex::<32>();
        let now = clock::now_ts();
        let session = Session { user: user.to_string(), expires: now + SESSION_SECS };
        let hash = token_hash(&token);
        self.writer.exec(
            Db::Config,
            "INSERT OR REPLACE INTO sessions (token_hash, username, created, expires, cred) VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![Sql::Text(hash.clone()), Sql::Text(user.to_string()), Sql::Integer(now), Sql::Integer(session.expires), cred.into()],
        );
        let mut sessions = self.sessions.lock().unwrap();
        // Expired sessions are otherwise only dropped when presented. Every
        // session starts here, so this keeps the map to the live ones.
        sessions.retain(|_, s| s.expires > now);
        sessions.insert(hash, session);
        drop((sessions, users));
        Some(token)
    }

    /// Returns the session of a valid session token (with its user), extending it,
    /// and whether it was extended (the browser's cookie then needs the new expiry too).
    fn check(&self, token: &str) -> Option<(SessionId, bool)> {
        let hash = token_hash(token);
        let now = clock::now_ts();
        let mut sessions = self.sessions.lock().unwrap();
        let s = sessions.get_mut(&hash)?;
        if s.expires <= now {
            sessions.remove(&hash);
            return None;
        }
        // Extended (in the database and the cookie) at most about once a day per session.
        let extend = now + SESSION_SECS - s.expires > 86400;
        if extend {
            s.expires = now + SESSION_SECS;
            self.writer.exec(Db::Config, "UPDATE sessions SET expires = ?1 WHERE token_hash = ?2", vec![Sql::Integer(s.expires), Sql::Text(hash.clone())]);
        }
        let user = s.user.clone();
        Some((SessionId { hash, user }, extend))
    }

    /// The session of a token, as `require_login` hands it on.
    #[cfg(test)]
    pub(crate) fn session_of(&self, token: &str) -> Option<SessionId> {
        self.check(token).map(|(session, _)| session)
    }

    /// Makes a session look `secs` older (its expiry that much nearer).
    #[cfg(test)]
    pub(crate) fn age_session(&self, token: &str, secs: Ts) {
        self.sessions.lock().unwrap().get_mut(&token_hash(token)).unwrap().expires -= secs;
    }

    /// Changes at every logout.
    pub(crate) fn logouts(&self) -> tokio::sync::watch::Receiver<()> {
        self.logouts.subscribe()
    }

    /// Whether a session (by its hash) is still there: not logged out, not expired.
    pub(crate) fn alive(&self, hash: &str) -> bool {
        self.sessions.lock().unwrap().get(hash).is_some_and(|s| s.expires > clock::now_ts())
    }

    /// Whether a WebSocket handshake comes from a page of this server. CORS
    /// does not cover WebSockets, and the SameSite=Lax cookie is sent from
    /// any page of the same site (a sibling subdomain), so the browser's
    /// Origin must name the host the request was sent to: the Host header, or
    /// X-Forwarded-Host from a trusted proxy. A handshake without an Origin
    /// is not from a browser page, and is let through.
    fn same_origin(&self, headers: &HeaderMap, peer: Option<IpAddr>, authority: Option<&str>) -> bool {
        let Some(origin) = headers.get(header::ORIGIN) else { return true };
        let host = self.proxies.forwarded(headers, peer, "x-forwarded-host").or_else(|| headers.get(header::HOST)?.to_str().ok()).or(authority);
        origin.to_str().ok().zip(host).is_some_and(|(o, h)| origin_matches(o, h))
    }

    /// Ends a session; false when there was none. Anyone can send a cookie,
    /// so only a session that was there wakes the open sockets (the live one,
    /// terminals) and queues a write.
    pub(crate) fn revoke(&self, token: &str) -> bool {
        let hash = token_hash(token);
        if self.sessions.lock().unwrap().remove(&hash).is_none() {
            return false;
        }
        self.logouts.send_replace(());
        self.writer.exec(Db::Config, "DELETE FROM sessions WHERE token_hash = ?1", vec![Sql::Text(hash)]);
        true
    }

    /// Counts a login attempt from `ip`, before the password is checked, so
    /// parallel requests cannot all get in under the limit. False when the
    /// address has used up its attempts for this window.
    fn attempt(&self, ip: IpAddr) -> bool {
        let now = clock::now_ts();
        let mut f = self.failures.lock().unwrap();
        let Failures { by_ip, pruned } = &mut *f;
        // Forget windows that have passed, every few seconds rather than at every attempt.
        if now - *pruned >= FAILURE_PRUNE_SECS {
            by_ip.retain(|_, (_, since)| now - *since < FAILURE_WINDOW);
            *pruned = now;
        }
        let key = sender(ip);
        if by_ip.len() >= MAX_THROTTLED && !by_ip.contains_key(&key) {
            // Full (a flood of addresses): make room by forgetting an address
            // with the fewest attempts, never one that is held off; with every
            // address held off, a new one waits too.
            let Some(evict) = by_ip.iter().filter(|(_, e)| e.0 < MAX_FAILURES).min_by_key(|(_, e)| (e.0, e.1)).map(|(k, _)| *k) else { return false };
            by_ip.remove(&evict);
        }
        let e = by_ip.entry(key).or_insert((0, now));
        if now - e.1 >= FAILURE_WINDOW {
            *e = (0, now);
        }
        if e.0 >= MAX_FAILURES {
            return false;
        }
        e.0 += 1;
        true
    }

    /// An attempt that does not count against the address: a successful
    /// login, or one never checked.
    fn refund(&self, ip: IpAddr) {
        if let Some(e) = self.failures.lock().unwrap().by_ip.get_mut(&sender(ip)) {
            e.0 = e.0.saturating_sub(1);
        }
    }
}

/// The key a sender is counted under (its login attempts; the APs pending
/// adoption it sends for): its address, or for IPv6 its /64 (one host usually
/// has a whole /64 to pick addresses from).
pub(crate) fn sender(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

/// Reverse proxies whose X-Forwarded-For, -Host and -Proto headers are believed
/// (`--trusted-proxies`; see `client_ip`, `Auth::same_origin`, `cookie`).
#[derive(Debug, Default)]
pub struct Proxies(Vec<(IpAddr, u8)>);

impl Proxies {
    /// Addresses (`10.0.0.1`) and CIDR ranges (`10.42.0.0/16`, `fd00::/8`). An
    /// IPv4-mapped one (`::ffff:10.42.0.3`, `::ffff:10.42.0.0/112`) is kept as the
    /// IPv4 address or range it maps, as the peers it is compared with are.
    pub fn parse(list: &[String]) -> Result<Proxies> {
        let mut out = Vec::new();
        for item in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let (addr, len) = item.split_once('/').map_or((item, None), |(a, l)| (a, Some(l)));
            let addr: IpAddr = addr.parse().with_context(|| format!("trusted proxy {item:?}: not an IP address"))?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            let len = match len {
                Some(l) => l.parse::<u8>().ok().filter(|l| *l <= max).with_context(|| format!("trusted proxy {item:?}: bad prefix length"))?,
                None => max,
            };
            let (addr, len) = match addr.to_canonical() {
                IpAddr::V4(v4) if addr.is_ipv6() => (IpAddr::V4(v4), len.checked_sub(96).with_context(|| format!("trusted proxy {item:?}: an IPv4-mapped range needs a prefix of at least /96"))?),
                _ => (addr, len),
            };
            out.push((addr, len));
        }
        Ok(Proxies(out))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|&(net, len)| match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => len == 0 || (u32::from(n) ^ u32::from(a)) >> (32 - u32::from(len)) == 0,
            (IpAddr::V6(n), IpAddr::V6(a)) => len == 0 || (u128::from(n) ^ u128::from(a)) >> (128 - u32::from(len)) == 0,
            _ => false,
        })
    }

    /// The client's address. X-Forwarded-For counts only on a connection from
    /// a trusted proxy, and then its right-most hop that is not itself a
    /// trusted proxy: hops further left were written by the client and can
    /// be anything. A hop may carry a port (`203.0.113.7:4711`, `[2001:db8::1]:4711`).
    pub fn client_ip(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.contains(peer) {
            return peer;
        }
        let mut client = peer;
        for hop in forwarded_values(headers, "x-forwarded-for").rev() {
            let Some(ip) = wire::hop_ip(hop) else {
                // Skipping it would believe the hops left of it, which the
                // client wrote: the last proxy's address is kept instead, so
                // the clients behind it share their login attempts, and the APs
                // behind it their pending adoptions. Said once, whichever caller
                // meets it first, as it is the proxy's setup that needs fixing.
                static SAID: std::sync::Once = std::sync::Once::new();
                SAID.call_once(|| {
                    tracing::warn!("X-Forwarded-For hop {hop:?} from {client} is not an address: clients behind that proxy count as one (one login throttle, one allowance of pending APs)")
                });
                break;
            };
            client = ip.to_canonical();
            if !self.contains(client) {
                break;
            }
        }
        client
    }

    /// What the nearest proxy says in X-Forwarded-Host or -Proto: the right-most
    /// value, as it is the hop next to apctl that writes it, and only when `peer`
    /// is a trusted proxy.
    fn forwarded<'h>(&self, headers: &'h HeaderMap, peer: Option<IpAddr>, name: &str) -> Option<&'h str> {
        peer.filter(|p| self.contains(*p)).and_then(|_| forwarded_values(headers, name).next_back())
    }
}

/// The values of a forwarded header, over all its lines, left to right, trimmed: a
/// proxy may append its own line or its own comma-separated value, so the left ones
/// may be the client's. A line that is not text is one value that is nothing (`?`),
/// not left out, so the values left of it are not taken in its place.
fn forwarded_values<'h>(headers: &'h HeaderMap, name: &str) -> impl DoubleEndedIterator<Item = &'h str> {
    headers.get_all(name).iter().map(|v| v.to_str().unwrap_or("?")).flat_map(|v| v.split(',')).map(str::trim)
}

/// Whether an Origin (`https://apctl.example:8443`) names this host (`apctl.example:8443`),
/// a port the scheme implies being the same as none.
fn origin_matches(origin: &str, host: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else { return false };
    let default = match scheme.to_ascii_lowercase().as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => return false,
    };
    let bare = |a: &str| {
        let a = a.trim().to_ascii_lowercase();
        a.strip_suffix(default).map(str::to_string).unwrap_or(a)
    };
    !authority.is_empty() && bare(authority) == bare(host)
}

/// Every session cookie a request carries, in order. There can be several: a
/// sibling subdomain can set one for the parent domain, with a longer Path
/// that browsers send before apctl's own.
fn session_tokens(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .filter(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v)
}

/// The session cookie, Secure when the browser used HTTPS: apctl serves
/// plain HTTP, so that is only known from X-Forwarded-Proto, believed (as
/// the other forwarded headers are) only from a trusted proxy.
fn cookie(auth: &Auth, headers: &HeaderMap, peer: Option<IpAddr>, value: &str, max_age: Ts) -> String {
    let https = auth.proxies.forwarded(headers, peer, "x-forwarded-proto").is_some_and(|p| p.eq_ignore_ascii_case("https"));
    format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}", if https { "; Secure" } else { "" })
}

/// The address a request came from (the proxy's, behind one), when the server passes it on.
fn peer_of(extensions: &axum::http::Extensions) -> Option<IpAddr> {
    extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

/// The session a request was let in with: `require_login` puts it in the
/// request's extensions, for the sockets that keep checking it (the live one,
/// terminals) and say who opened them. None in read-only mode, which has no sessions.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionId {
    /// Its token's hash, as [`Auth::alive`] takes it.
    pub hash: String,
    pub user: String,
}

/// The request's first valid session, if any; and the cookie to send again
/// when using it extended it (see `renewed`).
fn session(auth: &Auth, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<(SessionId, Option<String>)> {
    let (token, (session, extended)) = session_tokens(headers).find_map(|t| Some((t, auth.check(t)?)))?;
    Some((session, extended.then(|| cookie(auth, headers, peer, token, SESSION_SECS))))
}

/// For the routes that hand out secrets (Wi-Fi passphrases, and backups, which
/// hold the APs' keys and the passphrases): read-only mode does not serve
/// them, and no browser or proxy may keep their answers (`no-store`). Set on the
/// route itself, so a new one cannot be missed.
pub async fn withhold_in_read_only(State(s): State<AppState>, req: Request, next: Next) -> Result<Response, ApiError> {
    if !s.auth.enabled() {
        return Err(ApiError::forbidden("this needs a login: no users are configured (see --users-file)"));
    }
    let mut res = next.run(req).await;
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// For the WebSockets (the live one, terminals): only pages of this server
/// may open them (see [`Auth::same_origin`]). Set on their router, so a new
/// one cannot be missed.
pub async fn pages_only(State(s): State<AppState>, req: Request, next: Next) -> Result<Response, ApiError> {
    if !s.auth.same_origin(req.headers(), peer_of(req.extensions()), req.uri().authority().map(|a| a.as_str())) {
        return Err(ApiError::forbidden("this socket is only for pages of this server"));
    }
    Ok(next.run(req).await)
}

/// For the reads that act on an AP (an SSH login to it, a command run there): the CSRF
/// header, as a change has (see [`csrf_ok`]), so a link from another site, which a
/// browser follows with the session cookie, doesn't make apctl log in to an AP.
pub async fn asked_by_page(req: Request, next: Next) -> Result<Response, ApiError> {
    if !csrf_ok(req.headers()) {
        return Err(csrf_refused());
    }
    Ok(next.run(req).await)
}

/// Whether a request carries the header every change must have. Browsers
/// cannot add custom headers to cross-site requests without a CORS preflight,
/// which this server never approves, so another website cannot make a
/// visitor's browser change data.
fn csrf_ok(headers: &HeaderMap) -> bool {
    headers.get("x-requested-with").and_then(|v| v.to_str().ok()) == Some("apctl")
}

fn csrf_refused() -> ApiError {
    ApiError::forbidden("missing X-Requested-With: apctl header")
}

/// Guards every API route except login/logout/me; changes (anything but GET,
/// HEAD and OPTIONS) also need the CSRF header.
pub async fn require_login(State(s): State<AppState>, mut req: Request, next: Next) -> Result<Response, ApiError> {
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !s.auth.enabled() {
        // Without users apctl is read-only, and keeps its secrets (the
        // routes that hold them have `withhold_in_read_only`).
        if mutating {
            return Err(ApiError::forbidden("read-only: no users are configured (see --users-file)"));
        }
        return Ok(next.run(req).await);
    }
    match session(&s.auth, req.headers(), peer_of(req.extensions())) {
        Some(_) if mutating && !csrf_ok(req.headers()) => Err(csrf_refused()),
        Some((session, cookie)) => {
            req.extensions_mut().insert(session);
            Ok(renewed(next.run(req).await, cookie))
        }
        None => Err(ApiError::unauthorized("login required")),
    }
}

#[derive(Deserialize)]
pub struct LoginBody {
    username: String,
    password: String,
}

pub async fn login(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Result<Response, ApiError> {
    let auth = s.auth.clone();
    if !auth.enabled() {
        return Err(ApiError::not_found("login is not enabled"));
    }
    let ip = auth.proxies.client_ip(&headers, peer.ip());
    if !auth.attempt(ip) {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts, try again in a few minutes".into()));
    }
    // Argon2 is deliberately slow and takes about 19 MiB per check: keep it off
    // the async workers, and run at most two at a time. A queue kept full (by
    // many addresses) makes the others wait a few seconds at most, and a login
    // turned away unchecked does not count against its address.
    let verifier = auth.clone();
    // With the hash the password was checked against: a session starts only if it is still the user's.
    // The lock is held only to copy them: an account change does not wait for a check, nor
    // the requests that wait for the change.
    let check = move || {
        let ((hash, known), cred) = {
            let users = verifier.users.read().unwrap();
            (users.check_against(&body.username), users.cred(&body.username))
        };
        (known && password_matches(&hash, &body.password), cred, body.username)
    };
    let Some(checked) = in_slot(&ARGON2, Duration::from_secs(5), check).await else {
        auth.refund(ip);
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "too many logins at once, try again shortly".into()));
    };
    let (ok, cred, user) = checked?;
    if !ok {
        // The name is the client's, up to the whole body: the log gets its start.
        let shown = &user[..user.floor_char_boundary(64)];
        tracing::warn!("failed login for {shown:?}{} from {ip}", if shown.len() < user.len() { "…" } else { "" });
        return Err(ApiError::unauthorized("wrong username or password"));
    }
    auth.refund(ip);
    let Some(token) = auth.start(&user, Some(&cred)) else {
        // The password changed while it was checked.
        return Err(ApiError::unauthorized("wrong username or password"));
    };
    tracing::info!("{user} logged in from {ip}");
    Ok(([(header::SET_COOKIE, cookie(&auth, &headers, Some(peer.ip()), &token, SESSION_SECS))], Json(json!({ "user": user }))).into_response())
}

/// Argon2 checks and hashes running at once (each takes about 19 MiB).
static ARGON2: Semaphore = Semaphore::const_new(2);

/// Hashes a new password off the async workers, as a login checks one.
async fn hash_in_slot(password: String) -> Result<String, ApiError> {
    match in_slot(&ARGON2, Duration::from_secs(5), move || hash_password(&password)).await {
        None => Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "too busy, try again shortly".into())),
        Some(hashed) => hashed?.map_err(|e| ApiError::internal(format!("hashing the password: {e:#}"))),
    }
}

/// A one-time setup code: 16 characters (80 bits) from an alphabet without the ones
/// that are easy to confuse (0/O, 1/I), in groups of four.
fn new_setup_code() -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let chars: Vec<char> = crate::random_bytes::<16>().iter().map(|b| ALPHABET[usize::from(b & 31)] as char).collect();
    chars.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

/// Writes a file only its owner can read, in full or not at all: a temporary
/// file beside it, synced, renamed over it. An error leaves the file as it was.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    // The mode above only applies to a new file: one left over keeps its own.
    #[cfg(unix)]
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600)).with_context(|| format!("making {} private", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    // Renamed, it is the file now: a directory that does not sync (some network or
    // overlay filesystems) leaves only the rename to a power cut, not the change undone.
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all())
    {
        tracing::warn!("syncing {} after writing {}: {e}: the change may not survive a power cut", dir.display(), path.display());
    }
    Ok(())
}

/// Why accounts from `source` cannot change in the UI.
fn not_managed(source: &Source) -> String {
    match source {
        Source::File(p) => format!("the accounts come from the users file ({}): change them there and restart apctl", p.display()),
        _ => "apctl runs without login (--no-login): there are no accounts".into(),
    }
}

/// A username a users file can hold: 1 to 64 characters, no colon, space or control
/// character, and not starting with `#` (the file's comments).
fn check_username(name: &str) -> Result<(), ApiError> {
    let ok = (1..=64).contains(&name.chars().count()) && !name.starts_with('#') && !name.chars().any(|c| c == ':' || c.is_whitespace() || c.is_control());
    if ok { Ok(()) } else { Err(ApiError::bad("a username has 1 to 64 characters, does not start with #, and has no colon, space or control character")) }
}

/// A password as `apctl hash-password` takes one: at least 8 characters (and not huge).
fn check_password(password: &str) -> Result<(), ApiError> {
    if password.chars().count() < 8 {
        Err(ApiError::bad("use a password of at least 8 characters"))
    } else if password.len() > 1024 {
        Err(ApiError::bad("use a password of at most 1024 bytes"))
    } else {
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct SetupBody {
    code: String,
    username: String,
    password: String,
}

/// Makes apctl's own account, with the setup code from its log, and
/// logs it in. Throttled as logins are, as it is one: a guess at the code.
pub async fn setup(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<SetupBody>,
) -> Result<Response, ApiError> {
    if !csrf_ok(&headers) {
        return Err(csrf_refused());
    }
    let auth = s.auth.clone();
    if auth.setup_code().is_none() {
        return Err(ApiError::conflict("apctl has an account already: log in"));
    }
    check_username(&body.username)?;
    check_password(&body.password)?;
    let ip = auth.proxies.client_ip(&headers, peer.ip());
    if !auth.attempt(ip) {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts, try again in a few minutes".into()));
    }
    if !auth.setup_code_matches(&body.code) {
        tracing::warn!("wrong setup code from {ip}");
        return Err(ApiError::unauthorized("wrong setup code: apctl prints it in its log at each start"));
    }
    auth.refund(ip);
    let hash = hash_in_slot(body.password).await?;
    let _changing = auth.changing.lock().await;
    // Another browser may have made it meanwhile.
    if auth.setup_code().is_none() {
        return Err(ApiError::conflict("apctl has an account already: log in"));
    }
    auth.store(&body.username, hash)?;
    *auth.setup_code.lock().unwrap() = None;
    let token = auth.create(&body.username);
    tracing::info!("{} made the account from {ip}", body.username);
    Ok(([(header::SET_COOKIE, cookie(&auth, &headers, Some(peer.ip()), &token, SESSION_SECS))], Json(json!({ "user": body.username }))).into_response())
}

/// The account, where it comes from, and whether the UI may change its password.
pub async fn accounts(State(s): State<AppState>) -> Json<serde_json::Value> {
    let users = s.auth.users.read().unwrap();
    let file = match &users.source {
        Source::File(p) => Some(p.display().to_string()),
        _ => None,
    };
    Json(json!({ "managed": matches!(users.source, Source::Managed(_)), "file": file, "user": users.name() }))
}

#[derive(Deserialize)]
pub struct PasswordBody {
    current: String,
    password: String,
}

/// Changes the signed-in account's password, given its current one: a session alone (a
/// cookie left signed in, or taken) cannot lock the owner out. The current password is
/// checked, and throttled, as a login's is. The account's other sessions end; this one stays.
pub async fn set_password(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: Option<axum::Extension<SessionId>>,
    Json(body): Json<PasswordBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = s.auth.clone();
    let Some(axum::Extension(session)) = session else { return Err(ApiError::unauthorized("log in to change your password")) };
    {
        let users = auth.users.read().unwrap();
        if !matches!(users.source, Source::Managed(_)) {
            return Err(ApiError::conflict(not_managed(&users.source)));
        }
    }
    check_password(&body.password)?;
    let ip = auth.proxies.client_ip(&headers, peer.ip());
    if !auth.attempt(ip) {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts, try again in a few minutes".into()));
    }
    let (verifier, user) = (auth.clone(), session.user.clone());
    // As a login's check: on copies, with the hash checked against.
    let check = move || {
        let ((hash, known), cred) = {
            let users = verifier.users.read().unwrap();
            (users.check_against(&user), users.cred(&user))
        };
        (known && password_matches(&hash, &body.current), cred, body.password)
    };
    let Some(checked) = in_slot(&ARGON2, Duration::from_secs(5), check).await else {
        auth.refund(ip);
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "too busy, try again shortly".into()));
    };
    let (ok, cred, password) = checked?;
    let user = session.user;
    if !ok {
        // Not a 401: the session is fine, and the page keeps it.
        tracing::warn!("wrong current password for {user} from {ip}");
        return Err(ApiError::forbidden("wrong current password"));
    }
    auth.refund(ip);
    let hash = hash_in_slot(password).await?;
    let _changing = auth.changing.lock().await;
    if auth.users.read().unwrap().cred(&user) != cred {
        return Err(ApiError::conflict("the password changed meanwhile: try again"));
    }
    auth.store(&user, hash)?;
    auth.end_sessions(&user, Some(&session.hash));
    tracing::info!("{user} changed their password from {ip}");
    Ok(Json(json!({ "ok": true })))
}

/// Runs `check` on a blocking thread while it holds one of `slots`, or None
/// when no slot comes free within `wait`. The permit goes into the blocking
/// closure: a client that hangs up drops its handler, but not the check
/// already running, which must keep its slot until it ends.
async fn in_slot<T: Send + 'static>(slots: &'static Semaphore, wait: Duration, check: impl FnOnce() -> T + Send + 'static) -> Option<Result<T, JoinError>> {
    let permit = tokio::time::timeout(wait, slots.acquire()).await.ok()?.expect("the semaphore is never closed");
    Some(
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            check()
        })
        .await,
    )
}

/// A change like any other, so it needs the CSRF header too: another site
/// cannot log a visitor out.
pub async fn logout(State(s): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let headers = req.headers();
    if !csrf_ok(headers) {
        return Err(csrf_refused());
    }
    for t in session_tokens(headers) {
        s.auth.revoke(t);
    }
    Ok(([(header::SET_COOKIE, cookie(&s.auth, headers, peer_of(req.extensions()), "", 0))], Json(json!({ "ok": true }))).into_response())
}

/// Who is logged in, and whether login is needed at all.
pub async fn me(State(s): State<AppState>, req: Request) -> Response {
    if !s.auth.enabled() {
        return Json(json!({ "auth": false, "user": null, "read_only": true })).into_response();
    }
    match session(&s.auth, req.headers(), peer_of(req.extensions())) {
        Some((session, cookie)) => renewed(Json(json!({ "auth": true, "user": session.user, "read_only": false })).into_response(), cookie),
        // `setup`: no account yet, so the page offers to make it.
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "auth": true, "user": null, "setup": s.auth.setup_code().is_some() }))).into_response(),
    }
}

/// A response with the session's cookie sent again, when the session was
/// extended: the browser forgets the cookie when its own Max-Age (counted
/// from when it was last sent) runs out, however often it was used.
fn renewed(mut res: Response, cookie: Option<String>) -> Response {
    if let Some(v) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::{TestDir, TestStore};

    #[test]
    fn users_file_and_verification() {
        let dir = TestDir::new("users");
        let file = dir.join("users");
        let (first, second) = (hash_password("correct horse").unwrap(), hash_password("second").unwrap());
        std::fs::write(&file, format!("# admins\nadmin:{first}\n\n")).unwrap();
        let users = Users::load(&file).unwrap();
        assert_eq!(users.name(), Some("admin"));
        assert!(users.verify("admin", "correct horse"));
        assert!(!users.verify("admin", "wrong"));
        assert!(!users.verify("nobody", "correct horse"));
        assert_eq!(users.check_against("nobody"), (first.clone(), false), "another name costs what the account does");
        // Lines that could never log in are skipped, and any account after the first.
        let pbkdf2 = "$pbkdf2-sha256$i=600000$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
        std::fs::write(&file, format!(":{second}\nold:{pbkdf2}\nadmin:{first}\n# more\nguest:{second}\nadmin:{second}\n")).unwrap();
        let users = Users::load(&file).unwrap();
        assert_eq!(users.name(), Some("admin"));
        assert!(users.verify("admin", "correct horse") && !users.verify("admin", "second") && !users.verify("guest", "second"));
        // A line that is not one stops the start, as does a file nobody can log in with.
        for (text, why) in [
            ("admin:not-a-hash\n".to_string(), "users:1: invalid hash"),
            ("admin\n".into(), "users:1: expected username:hash"),
            (format!("old:{pbkdf2}\n"), "no account can log in"),
        ] {
            std::fs::write(&file, text).unwrap();
            let e = format!("{:#}", Users::load(&file).map(|_| ()).unwrap_err());
            assert!(e.contains(why), "{e}");
        }
        std::fs::write(&file, "# nobody yet\n").unwrap();
        assert!(Users::load(&file).unwrap().is_empty());
    }

    /// Renamed into place, the file is written: a directory that does not sync after
    /// (here, one that cannot be opened to) is only warned of.
    #[cfg(unix)]
    #[test]
    fn a_file_renamed_into_place_is_written_though_its_directory_does_not_sync() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new("write-private");
        let sub = dir.join("data");
        std::fs::create_dir(&sub).unwrap();
        // Writable and searchable, so the rename works; not readable, so it cannot be opened.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o300)).unwrap();
        let written = write_private(&sub.join(ACCOUNTS_FILE), b"admin:hash\n");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        written.unwrap();
        assert_eq!(std::fs::read_to_string(sub.join(ACCOUNTS_FILE)).unwrap(), "admin:hash\n");
    }

    #[test]
    fn sessions_are_hashed_checked_and_revoked() {
        let t = TestStore::new("sessions");
        let users = Users { account: Some(("admin".into(), hash_password("x").unwrap())), ..Users::default() };
        let auth = Auth::new(users, &t.store, t.writer, Default::default()).unwrap();
        let token = auth.create("admin");
        assert_eq!(token.len(), 64);
        assert_eq!(auth.check(&token), Some((SessionId { hash: token_hash(&token), user: "admin".into() }, false)), "new: not extended yet");
        assert!(!auth.sessions.lock().unwrap().contains_key(&token), "only the hash is stored");
        assert_eq!(auth.check("forged"), None);
        // Only a session that was there is announced to the open sockets.
        let logouts = auth.logouts();
        assert!(!auth.revoke("forged"));
        assert!(!logouts.has_changed().unwrap(), "a made-up cookie wakes nobody");
        assert!(auth.revoke(&token));
        assert!(logouts.has_changed().unwrap());
        assert_eq!(auth.check(&token), None);
        assert!(!auth.revoke(&token), "already gone");
        // An expired session nobody presents again is dropped at the next login.
        let old = auth.create("admin");
        auth.sessions.lock().unwrap().get_mut(&token_hash(&old)).unwrap().expires = 0;
        auth.create("admin");
        assert!(!auth.sessions.lock().unwrap().contains_key(&token_hash(&old)));
        assert_eq!(auth.sessions.lock().unwrap().len(), 1);
    }

    /// A login whose password was checked against a hash the user no longer has (it
    /// changed while the slow check ran) gets no session: the change ended them all.
    #[test]
    fn a_login_checked_against_a_replaced_password_gets_no_session() {
        let t = TestStore::new("sessions-race");
        let users = Users { account: Some(("admin".into(), hash_password("old password").unwrap())), ..Users::default() };
        let auth = Auth::new(users, &t.store, t.writer, Default::default()).unwrap();
        let checked = auth.users.read().unwrap().cred("admin");
        auth.users.write().unwrap().account = Some(("admin".into(), hash_password("new password").unwrap()));
        assert_eq!(auth.start("admin", Some(&checked)), None);
        assert!(auth.sessions.lock().unwrap().is_empty());
        let now = auth.users.read().unwrap().cred("admin");
        assert!(auth.start("admin", Some(&now)).is_some());
    }

    #[test]
    fn a_start_keeps_only_the_sessions_made_under_the_accounts_current_hash_line() {
        use crate::model::tests::flushed;
        let t = TestStore::new("sessions-cred");
        // A start reads what the run before it stored.
        let start = |account: Option<(&str, &str)>| {
            flushed(&t.writer);
            let users = Users { account: account.map(|(user, hash)| (user.to_string(), hash.to_string())), ..Users::default() };
            Auth::new(users, &t.store, t.writer.clone(), Default::default()).unwrap()
        };
        let stored = || -> Vec<(String, Option<String>)> {
            flushed(&t.writer);
            let c = t.db(Db::Config);
            let mut stmt = c.prepare("SELECT username, cred FROM sessions ORDER BY username").unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        let (first, second) = ("$argon2id$v=19$m=19456,t=2,p=1$c2FsdDE$aGFzaDE", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdDI$aGFzaDI");
        let auth = start(Some(("admin", first)));
        let admin = auth.create("admin");
        let cred = |hash: &str| Some(hex::encode(&Sha256::digest(hash.as_bytes())[..8]));
        assert_eq!(stored(), [("admin".into(), cred(first))], "16 hex characters of the line's SHA-256");
        // The same file at the next start: it goes on.
        let auth = start(Some(("admin", first)));
        assert!(auth.check(&admin).is_some());
        // A row from before sessions carried a fingerprint, and one already expired.
        let far = clock::now_ts() + SESSION_SECS;
        for (token, expires) in [("made-before", far), ("expired", 5)] {
            t.writer.exec(Db::Config, "INSERT INTO sessions (token_hash, username, created, expires) VALUES (?1, 'admin', 0, ?2)", vec![Sql::Text(token_hash(token)), Sql::Integer(expires)]);
        }
        // admin has a new line (the same password hashed again is one).
        let auth = start(Some(("admin", second)));
        assert!(auth.check(&admin).is_none() && auth.check("made-before").is_none());
        assert_eq!(stored(), [("admin".into(), None)], "their rows are deleted; the expired one is the hourly retention's");
        let again = auth.create("admin");
        // Renamed with the same hash: the old name's session does not carry over.
        let auth = start(Some(("root", second)));
        assert!(auth.check(&again).is_none());
        // With no account at all (read-only), no session is left.
        start(None);
        assert_eq!(stored(), [("admin".into(), None)]);
    }

    #[test]
    fn throttles_after_repeated_failures() {
        let t = TestStore::new("throttle");
        let auth = Auth::new(Users::default(), &t.store, t.writer, Default::default()).unwrap();
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(auth.attempt(ip));
        }
        assert!(!auth.attempt(ip));
        assert!(auth.attempt("10.0.0.10".parse().unwrap()));
        // Windows that have passed are forgotten.
        auth.failures.lock().unwrap().by_ip.get_mut(&ip).unwrap().1 -= FAILURE_WINDOW;
        auth.failures.lock().unwrap().pruned -= FAILURE_PRUNE_SECS;
        assert!(auth.attempt("10.0.0.11".parse().unwrap()));
        assert!(!auth.failures.lock().unwrap().by_ip.contains_key(&ip));
        // A window that has passed starts again even before it is swept out.
        for _ in 0..MAX_FAILURES {
            assert!(auth.attempt(ip));
        }
        auth.failures.lock().unwrap().by_ip.get_mut(&ip).unwrap().1 -= FAILURE_WINDOW;
        assert!(auth.attempt(ip));
        // IPv6 counts by /64: a host cannot step through its own addresses.
        for i in 0..MAX_FAILURES {
            assert!(auth.attempt(format!("2001:db8:1:2::{i:x}").parse().unwrap()));
        }
        assert!(!auth.attempt("2001:db8:1:2:ffff::1".parse().unwrap()));
        assert!(auth.attempt("2001:db8:1:3::1".parse().unwrap()));
    }

    #[test]
    fn a_flood_of_addresses_does_not_forget_one_that_is_held_off() {
        let t = TestStore::new("throttle-flood");
        let auth = Auth::new(Users::default(), &t.store, t.writer, Default::default()).unwrap();
        let attacker: IpAddr = "10.0.0.9".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(auth.attempt(attacker));
        }
        for i in 0..MAX_THROTTLED as u32 + 100 {
            assert!(auth.attempt(IpAddr::V4((0x0b00_0000 + i).into())));
        }
        assert_eq!(auth.failures.lock().unwrap().by_ip.len(), MAX_THROTTLED);
        assert!(!auth.attempt(attacker), "still held off");
    }

    #[test]
    fn forwarded_for_is_only_believed_from_trusted_proxies() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6, 203.0.113.7, 10.42.0.3".parse().unwrap());
        // No proxies configured: the header is ignored.
        assert_eq!(Proxies::default().client_ip(&h, ip("10.42.0.5")), ip("10.42.0.5"));
        let proxies = Proxies::parse(&["10.42.0.0/16".into(), " 192.0.2.1 ".into()]).unwrap();
        // From a trusted proxy: the right-most hop that is not a proxy, whatever the client put first.
        assert_eq!(proxies.client_ip(&h, ip("10.42.0.5")), ip("203.0.113.7"));
        assert_eq!(proxies.client_ip(&h, ip("::ffff:10.42.0.5")), ip("203.0.113.7"), "IPv4-mapped peer");
        // From anyone else: the peer.
        assert_eq!(proxies.client_ip(&h, ip("198.51.100.1")), ip("198.51.100.1"));
        assert_eq!(proxies.client_ip(&HeaderMap::new(), ip("192.0.2.1")), ip("192.0.2.1"));
        // Hops with ports, and over several headers (the last one is right-most).
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", "6.6.6.6".parse().unwrap());
        h.append("x-forwarded-for", "203.0.113.7:4711, 10.42.0.3".parse().unwrap());
        assert_eq!(proxies.client_ip(&h, ip("10.42.0.5")), ip("203.0.113.7"));
        h.insert("x-forwarded-for", "[2001:db8::7]:4711".parse().unwrap());
        assert_eq!(proxies.client_ip(&h, ip("10.42.0.5")), ip("2001:db8::7"));
        h.insert("x-forwarded-for", "[2001:db8::8]".parse().unwrap());
        assert_eq!(proxies.client_ip(&h, ip("10.42.0.5")), ip("2001:db8::8"));
        // A hop that is no address: the client's own hops left of it are not believed.
        h.insert("x-forwarded-for", "6.6.6.6, unknown, 10.42.0.3".parse().unwrap());
        assert_eq!(proxies.client_ip(&h, ip("10.42.0.5")), ip("10.42.0.3"));
        // Nor past a line that is not text, which a proxy may have appended to.
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", "6.6.6.6".parse().unwrap());
        h.append("x-forwarded-for", axum::http::HeaderValue::from_bytes(b"\xff, 10.42.0.3").unwrap());
        assert_eq!(proxies.client_ip(&h, ip("10.42.0.5")), ip("10.42.0.5"));
        assert!(Proxies::parse(&["10.0.0.0/33".into()]).is_err());
        assert!(Proxies::parse(&["proxy.example".into()]).is_err());
        assert!(Proxies::parse(&["fd00::/8".into()]).unwrap().contains(ip("fd12::1")));
        // Written IPv4-mapped, as dual-stack tools show peers: matches the IPv4 peer.
        let mapped = Proxies::parse(&["::ffff:10.42.0.3".into(), "::ffff:192.0.2.0/120".into()]).unwrap();
        assert!(mapped.contains(ip("10.42.0.3")) && mapped.contains(ip("::ffff:10.42.0.3")) && mapped.contains(ip("192.0.2.200")));
        assert!(!mapped.contains(ip("10.42.0.4")) && !mapped.contains(ip("192.0.3.1")));
        assert!(Proxies::parse(&["::ffff:10.0.0.0/95".into()]).is_err());
    }

    #[test]
    fn sockets_are_only_for_pages_of_this_server() {
        let t = TestStore::new("origin");
        let proxies = Arc::new(Proxies::parse(&["10.42.0.0/16".into()]).unwrap());
        let auth = Auth::new(Users::default(), &t.store, t.writer, proxies).unwrap();
        let ok = |origin: Option<&str>, host: &str, forwarded: Option<&str>, peer: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, host.parse().unwrap());
            if let Some(o) = origin {
                h.insert(header::ORIGIN, o.parse().unwrap());
            }
            if let Some(f) = forwarded {
                h.insert("x-forwarded-host", f.parse().unwrap());
            }
            auth.same_origin(&h, Some(peer.parse().unwrap()), None)
        };
        let lan = "192.168.1.20";
        assert!(ok(Some("http://apctl.lan:8080"), "apctl.lan:8080", None, lan));
        assert!(ok(Some("https://APCTL.example"), "apctl.example:443", None, lan), "default port, any case");
        assert!(ok(None, "apctl.lan:8080", None, lan), "not a browser page");
        assert!(!ok(Some("https://other.example"), "apctl.example", None, lan), "a sibling site");
        assert!(!ok(Some("http://apctl.lan:8081"), "apctl.lan:8080", None, lan));
        assert!(!ok(Some("null"), "apctl.lan", None, lan));
        // Behind a trusted proxy the host the browser used is X-Forwarded-Host.
        assert!(ok(Some("https://apctl.example"), "apctl:8080", Some("apctl.example"), "10.42.0.3"));
        assert!(!ok(Some("https://other.example"), "apctl:8080", Some("apctl.example"), "10.42.0.3"));
        // From anyone else it is not believed.
        assert!(!ok(Some("https://evil.example"), "apctl.lan", Some("evil.example"), lan));
        // A proxy that appends: its own value, the right-most, is the one believed.
        assert!(ok(Some("https://apctl.example"), "apctl:8080", Some("evil.example, apctl.example"), "10.42.0.3"));
        assert!(!ok(Some("https://evil.example"), "apctl:8080", Some("evil.example, apctl.example"), "10.42.0.3"));
    }

    #[test]
    fn the_cookie_is_secure_as_the_nearest_trusted_proxy_says() {
        let t = TestStore::new("proto");
        let proxies = Arc::new(Proxies::parse(&["10.42.0.0/16".into()]).unwrap());
        let auth = Auth::new(Users::default(), &t.store, t.writer, proxies).unwrap();
        let secure = |lines: &[&[u8]], peer: &str| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append("x-forwarded-proto", axum::http::HeaderValue::from_bytes(l).unwrap());
            }
            cookie(&auth, &h, Some(peer.parse().unwrap()), "v", 60).ends_with("; Secure")
        };
        const PROXY: &str = "10.42.0.3";
        assert!(secure(&[b"https"], PROXY));
        assert!(secure(&[b"HTTPS"], PROXY), "any case");
        assert!(!secure(&[b"http"], PROXY) && !secure(&[], PROXY));
        // Its own line or value after one the client sent is the one believed.
        assert!(secure(&[b"http", b"https"], PROXY) && secure(&[b"http, https"], PROXY));
        assert!(!secure(&[b"https", b"http"], PROXY) && !secure(&[b"https, http"], PROXY));
        assert!(!secure(&[b"https", b"\xff"], PROXY), "a line that is not text is no scheme");
        assert!(!secure(&[b"https"], "192.168.1.20"), "only from a trusted proxy");
    }

    #[tokio::test]
    async fn a_check_keeps_its_slot_when_the_client_hangs_up() {
        static SLOTS: Semaphore = Semaphore::const_new(2);
        let (started, has_started) = std::sync::mpsc::channel();
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let handler = tokio::spawn(in_slot(&SLOTS, Duration::from_secs(5), move || {
            started.send(()).unwrap();
            may_finish.recv().ok();
        }));
        tokio::task::spawn_blocking(move || has_started.recv().unwrap()).await.unwrap();
        // The client hangs up: its handler is dropped, the check runs on.
        handler.abort();
        assert!(handler.await.unwrap_err().is_cancelled());
        assert_eq!(SLOTS.available_permits(), 1, "the running check keeps its slot");
        // Both slots taken: turned away once the wait is over.
        let other = SLOTS.acquire().await.unwrap();
        assert!(in_slot(&SLOTS, Duration::from_millis(10), || ()).await.is_none());
        drop(other);
        // The check ends, and only then gives its slot back.
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while SLOTS.available_permits() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the slot is given back when the check ends");
    }

    #[test]
    fn parses_the_session_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; apctl_session=abc; b=2".parse().unwrap());
        assert_eq!(session_tokens(&h).collect::<Vec<_>>(), ["abc"]);
        h.append(header::COOKIE, "apctl_session=def".parse().unwrap());
        assert_eq!(session_tokens(&h).collect::<Vec<_>>(), ["abc", "def"]);
    }
}
