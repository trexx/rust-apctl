//! Packet captures: an AP captures on the interfaces apctl names, then uploads its files to
//! apctl, which offers them for download as the AP sent them (one pcap per interface, in a
//! tar) for Wireshark.
//!
//! As the official controller does it (its `pcap-start` command): the AP's own firmware
//! captures (`packetdump` on each interface named; for a Wi-Fi network, also over the air
//! on its radio, through a monitor interface it makes), stops at the duration or the size
//! cap, and posts the files as one tar (gzipped, or plain on some platforms) to the URL the
//! command gives, with the token it gives as a bearer token. The firmware takes only an
//! https:// URL and does not check the certificate (curl `--insecure`), so apctl answers
//! TLS on its inform port (see [`crate::capture_tls`]) with a certificate it makes itself;
//! firmware 8.9.5 and later also checks the key against `pinned_pubkey`, which apctl sends
//! (the official controller sends none). Each capture has a token of its own, good for its
//! one upload (the official uses the site's management token for every capture).
//!
//! The AP goes on informing while it captures (mcad starts the script without waiting for
//! it, unlike a full scan). It says how the capture goes in custom alerts (`pcap-start`,
//! `pcap-done`, `pcap-upload`, each with an `rc`), which move the capture on here; one
//! with an rc other than 0 fails it. The upload itself is what makes it done.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use inform::Mac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::engine::{Event, EventKind, Live};
use crate::model::Ts;

/// `fw2_caps`: the firmware takes `pcap-start` (as the official controller tells it).
const CAP_PCAP: u64 = 0x40_0000;
/// The durations a capture may have (s), as the official controller allows.
pub const DURATIONS: std::ops::RangeInclusive<i64> = 10..=300;
/// The size caps a capture may have (KB of packet data): the official's most.
pub const SIZES_KB: std::ops::RangeInclusive<i64> = 1024..=51_200;
/// The most APs capturing at once, as the official controller allows.
pub const AT_ONCE: usize = 5;
/// The captures kept of each AP, and for how long (s): their files are on the data volume.
pub const KEEP_PER_AP: usize = 5;
pub const KEEP_FOR: Ts = 7 * 86_400;
/// After its duration, the time an AP has to upload its capture (the files are tarred and
/// sent over the LAN: seconds, even at the size cap).
const UPLOAD_GRACE: Ts = 120;
/// A capture whose command has not gone out this long after it was asked for is given up:
/// each inform takes one queued command, so only an AP that stopped informing waits so long.
const NOT_SENT: Ts = 300;
/// The data volume keeps this much free besides the captures' room (bytes): its databases grow.
const RESERVE: u64 = 256 << 20;

/// The free space (bytes) a capture of up to `max_kb` needs on the data volume: room for its
/// file, and for those of the captures under way (which may all upload), and [`RESERVE`].
pub fn room_needed(captures: &Captures, max_kb: i64) -> u64 {
    let promised: u64 = captures.list.iter().filter(|c| !c.state.over()).map(|c| upload_cap(c.max_kb)).sum();
    upload_cap(max_kb) + promised + RESERVE
}

/// The most an upload may hold for a capture with this size cap (bytes). The firmware runs one
/// capture for all its interfaces, its cap the packet data of them all together (it stops one
/// that fills its memory); the files' record headers add at most an eighth, the tar a little:
/// twice the cap, and a MB, is room enough.
pub fn upload_cap(max_kb: i64) -> u64 {
    u64::try_from(max_kb).unwrap_or(0) * 1024 * 2 + (1 << 20)
}

/// The free space (bytes) on the volume holding `dir`, if it can be told.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a NUL-terminated string and `st` a statvfs the call only writes.
    if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the call succeeded, so it filled `st`.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::useless_conversion, reason = "narrower than u64 on 32-bit targets")]
    let (blocks, size) = (u64::from(st.f_bavail), u64::from(st.f_frsize));
    Some(blocks.saturating_mul(size))
}

/// Why a capture whose file did not come in time failed.
const LATE: &str = "no file came";
/// The path uploads come to, on the inform port (over TLS only).
pub const UPLOAD_PATH: &str = "/capture";

/// What an AP captures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// Every Wi-Fi network of these bands ("ng", "na"), and the air on their radios.
    Wifi { bands: Vec<String> },
    /// One Wi-Fi network (by name) on every band it is on, and the air on those radios.
    Ssid { essid: String },
    /// The wired uplink.
    Uplink,
}

/// Where a capture is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Its command waits for the AP's next inform.
    Asked,
    /// Its command went out.
    Sent,
    /// The AP says it is capturing.
    Capturing,
    /// The AP says the capture ended and is uploading it.
    Uploading,
    /// Its file came.
    Done,
    Failed,
}

impl State {
    pub fn over(self) -> bool {
        matches!(self, State::Done | State::Failed)
    }
}

/// One capture of one AP. Kept as JSON beside its file once its file came (see [`load`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Capture {
    /// Its number, also its file's name: the time it was asked for (ms), made unique.
    pub id: u64,
    pub mac: Mac,
    pub asked: Ts,
    pub target: Target,
    pub duration: i64,
    pub max_kb: i64,
    pub interfaces: Vec<String>,
    pub state: State,
    pub sent: Option<Ts>,
    pub ended: Option<Ts>,
    /// Why it failed, or how it ended early (the AP's words, as "Capture stopped at low memory").
    pub reason: Option<String>,
    /// The size of its upload (bytes), and whether it is gzipped.
    pub bytes: Option<u64>,
    #[serde(default)]
    pub gzip: bool,
    /// Its upload's bearer token (hex): known to apctl and the AP only.
    #[serde(skip, default)]
    pub token: String,
    /// Stop was asked for: the AP ends the capture and uploads what it has.
    #[serde(default)]
    pub stopping: bool,
    /// Its upload is being received: a second one at once is refused (see [`claim`]).
    #[serde(skip, default)]
    pub receiving: bool,
}

/// The captures apctl knows of, oldest first.
#[derive(Default, Debug)]
pub struct Captures {
    pub list: VecDeque<Capture>,
}

impl Captures {
    fn get_mut(&mut self, id: u64) -> Option<&mut Capture> {
        self.list.iter_mut().find(|c| c.id == id)
    }

    /// The AP's capture under way, if any (an AP runs one at a time).
    fn current_mut(&mut self, mac: &Mac) -> Option<&mut Capture> {
        self.list.iter_mut().rev().find(|c| c.mac == *mac && !c.state.over())
    }

    pub fn capturing(&self, mac: &Mac) -> bool {
        self.list.iter().any(|c| c.mac == *mac && !c.state.over())
    }

    /// The APs capturing now.
    pub fn under_way(&self) -> usize {
        self.list.iter().filter(|c| !c.state.over()).count()
    }
}

/// The AP's client networks (VAPs) in an inform: its own and its guest networks, not its mesh links.
fn client_vaps(inform: &Value) -> impl Iterator<Item = &Value> {
    inform["vap_table"].as_array().into_iter().flatten().filter(|v| matches!(v["usage"].as_str().unwrap_or("user"), "user" | "guest"))
}

/// What the firmware names the interfaces apctl asks for: each Wi-Fi network's (its VAP's
/// `name` in the inform, as `wifi1ap0`; mesh links are left out), and the uplink's.
pub fn interfaces(inform: &Value, target: &Target) -> Vec<String> {
    let vaps = client_vaps(inform);
    let mut out: Vec<String> = match target {
        Target::Wifi { bands } => vaps.filter(|v| v["radio"].as_str().is_some_and(|r| bands.iter().any(|b| b == r))).filter_map(|v| v["name"].as_str().map(str::to_string)).collect(),
        Target::Ssid { essid } => vaps.filter(|v| v["essid"].as_str() == Some(essid)).filter_map(|v| v["name"].as_str().map(str::to_string)).collect(),
        // The firmware puts a mesh uplink in eth0's place itself.
        Target::Uplink => vec![inform["uplink"].as_str().filter(|u| !u.is_empty()).unwrap_or("eth0").to_string()],
    };
    out.sort();
    out.dedup();
    out
}

/// Why the AP cannot capture now, whatever it captures, if it cannot.
pub fn refusal(live: &Live, mac: &Mac) -> Option<&'static str> {
    if !live.devices.get(mac).is_some_and(|d| d.online) {
        return Some("offline");
    }
    let Some(p) = live.raw_informs.get(mac) else { return Some("no report from it yet") };
    if p["fw2_caps"].as_u64().unwrap_or(0) & CAP_PCAP == 0 {
        return Some("its firmware cannot capture");
    }
    if live.captures.capturing(mac) {
        return Some("capturing already");
    }
    // A scan takes the radios off their channels (and one stuck applies nothing sent to it).
    if live.scans.contains_key(mac) || crate::fullscan::scanning(live, mac) || crate::fullscan::under_way(live, mac) || crate::fullscan::stuck(live, mac) {
        return Some("scanning");
    }
    // Its read and the capture would each take the radio.
    if crate::spectral::in_use(live, mac) {
        return Some("the spectrum analyser is open on it");
    }
    // Its upgrade's restart would cut the capture short.
    if live.firmware.has(mac) {
        return Some("updating firmware");
    }
    if live.captures.under_way() >= AT_ONCE {
        return Some("five APs are capturing already");
    }
    None
}

/// A new token: 128 random bits, as hex.
fn token() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the OS has randomness");
    hex::encode(b)
}

/// The command that starts a capture: its files go to `url` (https), with `token`.
pub fn command(duration: i64, url: &str, token: &str, interfaces: &[String], max_kb: i64, pin: &str) -> Value {
    json!({
        "_type": "cmd", "cmd": "pcap-start", "duration": duration, "upload_url": url, "auth_token": token,
        "target_interfaces": interfaces, "max_size": max_kb, "pinned_pubkey": pin,
    })
}

/// Where a capture's files go: `base` is `https://host:port`, as the AP reaches apctl.
pub fn upload_url(base: &str, id: u64) -> String {
    format!("{base}{UPLOAD_PATH}/{id}")
}

/// A capture's request, as the UI sends it.
#[derive(Debug, Deserialize)]
pub struct Request {
    pub target: Target,
    pub duration: i64,
    pub max_kb: i64,
}

impl Request {
    /// Why the request is wrong, if it is.
    pub fn invalid(&self) -> Option<String> {
        if !DURATIONS.contains(&self.duration) {
            return Some(format!("the duration is {}-{} s", DURATIONS.start(), DURATIONS.end()));
        }
        if !SIZES_KB.contains(&self.max_kb) {
            return Some(format!("the size cap is {}-{} KB", SIZES_KB.start(), SIZES_KB.end()));
        }
        match &self.target {
            Target::Wifi { bands } if bands.is_empty() || bands.iter().any(|b| b != "ng" && b != "na") => Some("the bands are ng and na".into()),
            Target::Ssid { essid } if essid.is_empty() => Some("no network named".into()),
            _ => None,
        }
    }
}

/// A host as it goes in a URL: an IPv6 address in brackets (once).
pub fn url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() }
}

/// Where an AP uploads to (`https://host:port`): the host and port of the inform URL it
/// reports, which reach apctl's inform port from it; `fallback` when it reports none.
pub fn upload_base(inform: &Value, fallback: &str) -> String {
    let reported = inform["inform_url"].as_str().and_then(|u| u.parse::<axum::http::Uri>().ok()).and_then(|u| {
        let host = u.host().filter(|h| !h.is_empty())?;
        Some(format!("https://{}:{}", url_host(host), u.port_u16().unwrap_or(80)))
    });
    reported.unwrap_or_else(|| fallback.to_string())
}

/// A capture asked for at `now`: its command is queued. Its upload goes where the AP informs
/// to (see [`upload_base`]; `base` when the AP does not say), its key pinned to `pin`. Refused
/// (with why) when the AP cannot, or has nothing of that kind.
pub fn start(live: &mut Live, mac: Mac, now: Ts, req: &Request, base: &str, pin: &str) -> Result<Capture, &'static str> {
    if let Some(why) = refusal(live, &mac) {
        return Err(why);
    }
    let interfaces = interfaces(&live.raw_informs[&mac], &req.target);
    if interfaces.is_empty() {
        return Err(match req.target {
            Target::Wifi { .. } => "no Wi-Fi network on that band",
            Target::Ssid { .. } => "that network is not on it",
            Target::Uplink => "no uplink",
        });
    }
    // Numbered by the time, after the last one.
    let id = live.captures.list.back().map_or(0, |c| c.id + 1).max(u64::try_from(now).unwrap_or(0) * 1000);
    let token = token();
    let base = upload_base(&live.raw_informs[&mac], base);
    crate::actions::queue(live, mac, command(req.duration, &upload_url(&base, id), &token, &interfaces, req.max_kb, pin));
    let c = Capture {
        id, mac, asked: now, target: req.target.clone(), duration: req.duration, max_kb: req.max_kb, interfaces, state: State::Asked,
        sent: None, ended: None, reason: None, bytes: None, gzip: false, token, stopping: false, receiving: false,
    };
    live.captures.list.push_back(c.clone());
    Ok(c)
}

/// The capture a command's upload URL names: its path ends with it (the host may hold
/// "/capture" too, as `https://capture-box:8080/capture/1`).
fn id_of(cmd: &Value) -> Option<u64> {
    let url = cmd["upload_url"].as_str()?;
    url[url.rfind(UPLOAD_PATH)? + UPLOAD_PATH.len()..].strip_prefix('/')?.parse().ok()
}

/// Takes the capture's command back out of the AP's queue, if it is still there: a capture
/// given up before its command went out must not start when the AP is next heard from.
fn take_back(commands: &mut std::collections::HashMap<Mac, VecDeque<Value>>, mac: &Mac, id: u64) {
    if let Some(q) = commands.get_mut(mac) {
        q.retain(|q| !(q["cmd"] == "pcap-start" && id_of(q) == Some(id)));
        if q.is_empty() {
            commands.remove(mac);
        }
    }
}

/// A command went out to the AP now (`ts`), with a reply: a capture's starts its wait.
pub fn sent(live: &mut Live, cmd: &Value, ts: Ts) {
    if cmd["cmd"] == "pcap-start"
        && let Some(c) = id_of(cmd).and_then(|id| live.captures.get_mut(id)).filter(|c| c.state == State::Asked)
    {
        c.sent = Some(ts);
        c.state = State::Sent;
    }
}

/// The event saying how a capture ended.
fn event(kind: EventKind, ts: Ts, c: &Capture) -> Event {
    Event::device(ts, kind, c.mac, json!({ "capture": c.id, "reason": c.reason, "bytes": c.bytes }))
}

fn fail(c: &mut Capture, ts: Ts, why: impl Into<String>) -> Event {
    c.state = State::Failed;
    c.ended = Some(ts);
    c.reason = Some(why.into());
    event(EventKind::ApCaptureFailed, ts, c)
}

/// One of the AP's alerts about its capture (`pcap-start`, `pcap-done`, `pcap-upload`, as
/// the notification's `event_string`, with `rc` and `reason`): moves its capture on; one
/// with an rc other than 0 fails it. Returns the event to note, if it ended.
pub fn alert(captures: &mut Captures, mac: &Mac, ts: Ts, n: &Value) -> Option<Event> {
    let kind = n["event_string"].as_str()?;
    // The script sends every value as text.
    let rc = n["rc"].as_str().and_then(|r| r.trim().parse::<i64>().ok()).or_else(|| n["rc"].as_i64()).unwrap_or(0);
    // "pcap-done: Capture finished": the AP's own words, after the prefix.
    let reason = n["reason"].as_str().map(|r| r.split_once(": ").map_or(r, |(_, m)| m).to_string());
    // An upload apctl took: the capture it was for is done already, and the alert, coming
    // after that, must not be taken for a newer capture's.
    if kind == "pcap-upload" && rc == 0 && reason.as_deref().is_some_and(|r| r.ends_with("http code 200")) {
        return None;
    }
    // The alerts name no capture: each is taken as the AP's capture's only at the step it
    // follows (its start once the command went out, its end while it captures, its upload's
    // outcome while it uploads), and after the command went out, so that a late one from an
    // older capture (one given up and still running on the AP) cannot move a newer one on or
    // fail it. One lost leaves its capture where it is, for `check` to give up in time.
    let follows = match kind {
        "pcap-start" => State::Sent,
        "pcap-done" => State::Capturing,
        "pcap-upload" => State::Uploading,
        _ => return None,
    };
    let c = captures.current_mut(mac).filter(|c| c.state == follows && c.sent.is_some_and(|s| ts >= s))?;
    // The upload is marked done before apctl answers it, so an AP that says it uploaded,
    // its capture still under way here, was refused (curl went through: rc 0, the HTTP code
    // in the reason) or never got through (curl's rc).
    if kind == "pcap-upload" {
        let said = reason.as_deref().unwrap_or("");
        return Some(fail(c, ts, if rc == 0 { format!("its upload failed ({said})") } else { format!("its upload failed (curl error {rc}; {said})") }));
    }
    if rc != 0 {
        return Some(fail(c, ts, reason.unwrap_or_else(|| format!("{kind} failed ({rc})"))));
    }
    if kind == "pcap-start" {
        c.state = State::Capturing;
    } else {
        c.state = State::Uploading;
        // Why it ended early, if it did ("Capture stopped at low memory").
        c.reason = reason.filter(|r| r != "Capture finished");
    }
    None
}

/// The AP went offline: a capture whose command it never got fails, the command taken back.
/// One it began is left to [`check`]: an AP can be quiet for a while and capture on (and
/// upload), and one that restarted uploads nothing, so it is given up when its file is late
/// (an upgrade waits as long).
pub fn went_offline(live: &mut Live, mac: &Mac, ts: Ts) -> Option<Event> {
    let c = live.captures.current_mut(mac).filter(|c| c.sent.is_none())?;
    let id = c.id;
    let ev = fail(c, ts, "the AP went offline");
    take_back(&mut live.commands, mac, id);
    Some(ev)
}

/// Captures given up at `now`: a command that never went out (taken back), or no upload in time.
pub fn check(live: &mut Live, now: Ts) -> Vec<Event> {
    let mut out = Vec::new();
    let mut unsent = Vec::new();
    // One whose upload is coming in is left to it (an upload has `UPLOAD_TIME`; one that fails
    // releases it, and the next check gives it up).
    for c in live.captures.list.iter_mut().filter(|c| !c.state.over() && !c.receiving) {
        match c.sent {
            None if now - c.asked >= NOT_SENT => {
                unsent.push((c.mac, c.id));
                out.push(fail(c, now, "its command never went out"));
            }
            Some(s) if now - s >= c.duration + UPLOAD_GRACE => out.push(fail(c, now, LATE)),
            _ => {}
        }
    }
    for (mac, id) in unsent {
        take_back(&mut live.commands, &mac, id);
    }
    out
}

/// A step of the wall clock (`by` seconds, for the times `moved` tells): the captures'
/// times move with it, so that one is not given up early or late.
pub fn shift(captures: &mut Captures, by: Ts, moved: impl Fn(Ts) -> bool) {
    for c in &mut captures.list {
        for t in [Some(&mut c.asked), c.sent.as_mut(), c.ended.as_mut()].into_iter().flatten() {
            if moved(*t) {
                *t += by;
            }
        }
    }
}

/// Stop asked for a capture: one not sent yet is taken back; the AP ends one under way and
/// uploads what it has. Err when there is no such capture, or it is over.
pub fn stop(live: &mut Live, id: u64) -> Result<(), &'static str> {
    let c = live.captures.get_mut(id).ok_or("no such capture")?;
    if c.state.over() {
        return Err("it is over");
    }
    let (mac, asked) = (c.mac, c.state == State::Asked);
    if asked {
        c.state = State::Failed;
        c.ended = c.sent;
        c.reason = Some("stopped before it began".into());
        take_back(&mut live.commands, &mac, id);
    } else if !c.stopping {
        c.stopping = true;
        crate::actions::queue(live, mac, json!({ "_type": "cmd", "cmd": "pcap-stop" }));
    }
    Ok(())
}

/// Why an upload is refused (see [`claim`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// No capture of that id waits for a file with that token.
    Unknown,
    /// One of its uploads is being received.
    Busy,
}

/// Takes the upload for this capture, with this token, if it is welcome (the capture is under
/// way: one given up takes none, so that the room counted for captures is theirs, see
/// [`room_needed`]), and no other is being received:
/// the most it may hold (see [`upload_cap`]). Until [`uploaded`] or [`release`], a second
/// upload is refused. The token is compared in constant time.
pub fn claim(captures: &mut Captures, id: u64, token: &str) -> Result<u64, Refused> {
    let c = captures.get_mut(id).ok_or(Refused::Unknown)?;
    let same = !c.token.is_empty() && c.token.len() == token.len() && c.token.bytes().zip(token.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0;
    if !same || c.state.over() {
        return Err(Refused::Unknown);
    }
    if c.receiving {
        return Err(Refused::Busy);
    }
    c.receiving = true;
    Ok(upload_cap(c.max_kb))
}

/// An upload [`claim`]ed did not come whole: another may be taken.
pub fn release(captures: &mut Captures, id: u64) {
    if let Some(c) = captures.get_mut(id) {
        c.receiving = false;
    }
}

/// The capture as it will be once its file came (`bytes` long, gzipped or not), at `ts`: what
/// is kept beside the file, written before [`uploaded`] makes it so. None if it is over.
pub fn finished(captures: &Captures, id: u64, ts: Ts, bytes: u64, gzip: bool) -> Option<Capture> {
    let c = captures.list.iter().find(|c| c.id == id && !c.state.over())?;
    Some(Capture { state: State::Done, ended: Some(ts), bytes: Some(bytes), gzip, receiving: false, ..c.clone() })
}

/// The capture's file came (see [`finished`]): it is done. Its event, and the capture as it
/// is now; None if it is over (or gone) meanwhile.
pub fn uploaded(captures: &mut Captures, id: u64, ts: Ts, bytes: u64, gzip: bool) -> Option<(Event, Capture)> {
    let done = finished(captures, id, ts, bytes, gzip)?;
    let c = captures.get_mut(id)?;
    *c = done;
    Some((event(EventKind::ApCaptureDone, ts, c), c.clone()))
}

/// The captures to forget at `now`: older than [`KEEP_FOR`], or past an AP's [`KEEP_PER_AP`]
/// newest done (with a file) or failed, each counted apart: failures never push a file out.
/// One under way is kept. Removed from the list; their files are the caller's to delete.
pub fn prune(captures: &mut Captures, now: Ts) -> Vec<u64> {
    let mut per_ap: std::collections::HashMap<(Mac, bool), usize> = Default::default();
    let mut gone = Vec::new();
    // Newest first, so each AP's newest are counted first.
    for c in captures.list.iter().rev() {
        let n = per_ap.entry((c.mac, c.state == State::Done)).or_default();
        *n += 1;
        if c.state.over() && (*n > KEEP_PER_AP || now - c.asked > KEEP_FOR) {
            gone.push(c.id);
        }
    }
    captures.list.retain(|c| !gone.contains(&c.id));
    gone.reverse();
    gone
}

/// The file a capture's upload is kept in (a tar, gzipped or not: see [`Capture::gzip`]).
pub fn file(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id}.tar"))
}

/// What the capture is, kept beside its file.
pub fn sidecar(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id}.json"))
}

/// The description as it is written, before it takes [`sidecar`]'s place.
pub fn sidecar_temp(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id}.json.tmp"))
}

/// The file an upload is written to as it comes.
pub fn partial(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id}.part"))
}

/// Deletes a capture's files.
pub fn remove_files(dir: &Path, id: u64) {
    for p in [file(dir, id), sidecar(dir, id), sidecar_temp(dir, id), partial(dir, id)] {
        if let Err(e) = std::fs::remove_file(&p)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("cannot delete {}: {e}", p.display());
        }
    }
}

/// The captures whose files came, from `dir` (at start): what else is there (an upload cut
/// short by the restart, a file without its description) is deleted. A description that
/// cannot be read keeps its files, unlisted: they are not deleted for a read failing, or a
/// description written by another version.
pub fn load(dir: &Path) -> Captures {
    let mut list = Vec::new();
    let mut kept = std::collections::HashSet::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Captures::default(),
        Err(e) => {
            tracing::warn!("cannot read the captures in {}: {e}", dir.display());
            return Captures::default();
        }
    };
    let names: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    for p in names.iter().filter(|p| p.extension().is_some_and(|x| x == "json")) {
        match std::fs::read(p).map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice::<Capture>(&b)?)) {
            Ok(c) if c.state == State::Done && file(dir, c.id).exists() => {
                kept.insert(c.id);
                list.push(c);
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("cannot read {}, so its capture is not listed (its files are kept): {e:#}", p.display());
                if let Some(id) = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()) {
                    kept.insert(id);
                }
            }
        }
    }
    for p in &names {
        let id = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok());
        if !id.is_some_and(|id| kept.contains(&id)) {
            let _ = std::fs::remove_file(p);
        }
    }
    list.sort_by_key(|c| c.id);
    Captures { list: list.into() }
}

// The API: an AP's page starts, follows, stops, downloads and deletes its captures.

use axum::Json;
use axum::extract::Path as UrlPath;
use axum::response::{IntoResponse, Response};

use crate::api::{ApiError, AppState, MacPath};

/// The Wi-Fi networks an AP has, each with the bands it is on (for the page's choice).
fn networks(inform: &Value) -> Vec<Value> {
    let mut by_name: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
    for v in client_vaps(inform) {
        if let (Some(essid), Some(radio)) = (v["essid"].as_str(), v["radio"].as_str()) {
            let bands = by_name.entry(essid).or_default();
            if !bands.contains(&radio) {
                bands.push(radio);
            }
        }
    }
    by_name.into_iter().map(|(essid, bands)| json!({ "essid": essid, "bands": bands })).collect()
}

/// Why no capture can be started on this AP now, if none can.
fn unavailable(s: &AppState, live: &Live, mac: &Mac) -> Option<&'static str> {
    if !s.active {
        return Some("needs active mode");
    }
    if s.uploads.is_none() {
        return Some("apctl has no upload certificate (see its log)");
    }
    refusal(live, mac)
}

/// GET /api/devices/{mac}/captures: the AP's captures, newest first; why it cannot start one
/// now (null when it can); and its networks.
pub async fn list(axum::extract::State(s): axum::extract::State<AppState>, MacPath(mac): MacPath) -> Json<Value> {
    let live = s.live.read().unwrap();
    let captures: Vec<&Capture> = live.captures.list.iter().rev().filter(|c| c.mac == mac).collect();
    let networks = live.raw_informs.get(&mac).map(|p| networks(p)).unwrap_or_default();
    Json(json!({ "captures": captures, "unavailable": unavailable(&s, &live, &mac), "networks": networks }))
}

/// POST /api/devices/{mac}/captures {target, duration, max_kb}: starts one.
pub async fn create(axum::extract::State(s): axum::extract::State<AppState>, MacPath(mac): MacPath, Json(req): Json<Request>) -> Result<Json<Capture>, ApiError> {
    crate::api::require_active(&s, "packet capture needs")?;
    let uploads = s.uploads.clone().ok_or_else(|| ApiError::conflict("apctl has no upload certificate (see its log)"))?;
    if let Some(why) = req.invalid() {
        return Err(ApiError::bad(why));
    }
    // Room for its file, the databases' room kept (the volume is theirs too).
    let data = uploads.dir.parent().unwrap_or(&uploads.dir).to_path_buf();
    let free = tokio::task::spawn_blocking(move || free_bytes(&data)).await.map_err(|e| ApiError::internal(e.to_string()))?;
    let now = crate::clock::now_ts();
    let c = {
        let mut live = s.live.write().unwrap();
        // Checked with the captures as they are when this one joins them.
        if let Some(free) = free.filter(|f| *f < room_needed(&live.captures, req.max_kb)) {
            let under_way = if live.captures.under_way() > 0 { " with the captures under way" } else { "" };
            return Err(ApiError::conflict(format!("apctl's data volume has {} MB free: too little for a capture of up to {} MB{under_way}", free >> 20, req.max_kb / 1024)));
        }
        start(&mut live, mac, now, &req, &uploads.base, &uploads.pin).map_err(|why| ApiError::conflict(format!("the AP cannot capture now: {why}")))?
    };
    let data = json!({ "capture": c.id, "interfaces": c.interfaces, "duration": c.duration, "max_kb": c.max_kb });
    s.note(Event::device(now, EventKind::ApCaptureRequested, mac, data)).await;
    Ok(Json(c))
}

/// POST /api/captures/{id}/stop: the AP ends it and uploads what it has.
pub async fn stop_one(axum::extract::State(s): axum::extract::State<AppState>, UrlPath(id): UrlPath<u64>) -> Result<Json<Value>, ApiError> {
    match stop(&mut s.live.write().unwrap(), id) {
        Ok(()) => Ok(Json(json!({}))),
        Err(why @ "no such capture") => Err(ApiError::not_found(why)),
        Err(why) => Err(ApiError::conflict(why)),
    }
}

/// DELETE /api/captures/{id}: forgets one that is over, and deletes its file.
pub async fn delete(axum::extract::State(s): axum::extract::State<AppState>, UrlPath(id): UrlPath<u64>) -> Result<Json<Value>, ApiError> {
    {
        let mut live = s.live.write().unwrap();
        let c = live.captures.list.iter().find(|c| c.id == id).ok_or_else(|| ApiError::not_found("no such capture"))?;
        if !c.state.over() {
            return Err(ApiError::conflict("it is under way: stop it first"));
        }
        live.captures.list.retain(|c| c.id != id);
    }
    if let Some(u) = s.uploads.clone() {
        tokio::task::spawn_blocking(move || remove_files(&u.dir, id)).await.map_err(|e| ApiError::internal(e.to_string()))?;
    }
    Ok(Json(json!({})))
}

/// GET /api/captures/{id}/file: the AP's upload as it sent it, a tar of one pcap per
/// interface, named for the AP and the time it was asked for.
pub async fn download(axum::extract::State(s): axum::extract::State<AppState>, UrlPath(id): UrlPath<u64>) -> Result<Response, ApiError> {
    use axum::http::header;
    let (c, name) = {
        let live = s.live.read().unwrap();
        let c = live.captures.list.iter().find(|c| c.id == id && c.state == State::Done).cloned().ok_or_else(|| ApiError::not_found("no such capture"))?;
        let name = crate::series::ap_name_of(&live, &c.mac).unwrap_or_else(|| c.mac.to_string().replace(':', ""));
        (c, name)
    };
    let dir = s.uploads.as_ref().map(|u| u.dir.clone()).ok_or_else(|| ApiError::not_found("no such capture"))?;
    let file = tokio::fs::File::open(file(&dir, id)).await.map_err(|_| ApiError::not_found("its file is gone"))?;
    let len = file.metadata().await?.len();
    let (y, mo, d, h, mi, sec) = wire::civil_from_secs(c.asked);
    // Only letters, digits and dashes in the name the browser saves it under.
    let name: String = name.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' }).collect();
    let fname = format!("{name}-{y:04}{mo:02}{d:02}-{h:02}{mi:02}{sec:02}.{}", if c.gzip { "tar.gz" } else { "tar" });
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(file, 1 << 20));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        body,
    )
        .into_response())
}

/// Forgets old captures (see [`prune`]) now and every hour, deleting their files.
pub fn spawn_prune(s: AppState) {
    let Some(u) = s.uploads.clone() else { return };
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            every.tick().await;
            let gone = prune(&mut s.live.write().unwrap().captures, crate::clock::now_ts());
            if !gone.is_empty() {
                let dir = u.dir.clone();
                let _ = tokio::task::spawn_blocking(move || gone.iter().for_each(|id| remove_files(&dir, *id))).await;
            }
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn mac() -> Mac {
        "02:00:00:00:00:01".parse().unwrap()
    }

    pub(crate) fn inform() -> Value {
        json!({
            "fw2_caps": CAP_PCAP, "uplink": "eth0",
            "vap_table": [
                { "name": "wifi1ap1", "radio": "na", "essid": "Home", "usage": "user" },
                { "name": "wifi0ap0", "radio": "ng", "essid": "IoT", "usage": "user" },
                { "name": "wifi0ap1", "radio": "ng", "essid": "Guests", "usage": "guest" },
                { "name": "wifi1ap2", "radio": "na", "essid": "Mesh", "usage": "downlink" },
            ],
        })
    }

    /// The AP heard from, online, with this inform.
    pub(crate) fn heard(live: &mut Live, mac: Mac, mut p: Value) {
        p["mac"] = json!(mac.to_string());
        let snapshot = crate::model::parse(1000, &p).unwrap();
        live.devices.insert(mac, crate::engine::DeviceView { snapshot, online: true, last_seen: 1000, interval: 10, last_full_inform: 1000, last_config_push: None });
        live.raw_informs.insert(mac, std::sync::Arc::new(p));
    }

    fn live_with(macs: &[Mac]) -> Live {
        let mut live = Live::default();
        for m in macs {
            heard(&mut live, *m, inform());
        }
        live
    }

    fn req(target: Target) -> Request {
        Request { target, duration: 60, max_kb: 10_240 }
    }

    const BASE: &str = "https://ctl:8080";

    #[test]
    fn an_aps_interfaces_are_its_networks_and_its_uplink() {
        let p = inform();
        assert_eq!(interfaces(&p, &Target::Wifi { bands: vec!["na".into(), "ng".into()] }), ["wifi0ap0", "wifi0ap1", "wifi1ap1"], "guest networks too");
        assert_eq!(interfaces(&p, &Target::Ssid { essid: "Guests".into() }), ["wifi0ap1"]);
        assert_eq!(interfaces(&p, &Target::Wifi { bands: vec!["na".into()] }), ["wifi1ap1"], "a mesh link is not a network");
        assert_eq!(interfaces(&p, &Target::Ssid { essid: "IoT".into() }), ["wifi0ap0"]);
        assert_eq!(interfaces(&p, &Target::Uplink), ["eth0"]);
    }

    #[test]
    fn an_ap_that_cannot_capture_says_why() {
        let mut live = live_with(&[mac()]);
        assert_eq!(start(&mut live, mac(), 1000, &req(Target::Ssid { essid: "Guest".into() }), BASE, "x").unwrap_err(), "that network is not on it");
        assert_eq!(refusal(&live, &mac()), None);
        let mut p = inform();
        p["fw2_caps"] = json!(0);
        live.raw_informs.insert(mac(), std::sync::Arc::new(p));
        assert_eq!(refusal(&live, &mac()), Some("its firmware cannot capture"));
        live.devices.get_mut(&mac()).unwrap().online = false;
        assert_eq!(refusal(&live, &mac()), Some("offline"));
    }

    #[test]
    fn a_capture_goes_from_its_command_to_its_file() {
        let mut live = live_with(&[mac()]);
        let c = start(&mut live, mac(), 1000, &req(Target::Wifi { bands: vec!["na".into()] }), BASE, "sha256//pin").unwrap();
        let cmd = live.commands[&mac()].back().unwrap().clone();
        assert_eq!(cmd["cmd"], "pcap-start");
        assert_eq!(cmd["target_interfaces"], json!(["wifi1ap1"]));
        assert_eq!((cmd["duration"].as_i64(), cmd["max_size"].as_i64()), (Some(60), Some(10_240)));
        assert_eq!(cmd["upload_url"], format!("https://ctl:8080/capture/{}", c.id));
        assert_eq!(cmd["pinned_pubkey"], "sha256//pin");
        let token = cmd["auth_token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 32);
        // A second one is refused: the AP captures one at a time.
        assert_eq!(start(&mut live, mac(), 1001, &req(Target::Uplink), BASE, "x").unwrap_err(), "capturing already");
        sent(&mut live, &cmd, 1010);
        assert_eq!(live.captures.list[0].state, State::Sent);
        let started = json!({ "event_string": "pcap-start", "rc": "0", "reason": "pcap-start: Capture started" });
        assert!(alert(&mut live.captures, &mac(), 1011, &started).is_none());
        assert_eq!(live.captures.list[0].state, State::Capturing);
        let done = json!({ "event_string": "pcap-done", "rc": "0", "reason": "pcap-done: Capture stopped at low memory" });
        alert(&mut live.captures, &mac(), 1071, &done);
        assert_eq!((live.captures.list[0].state, live.captures.list[0].reason.as_deref()), (State::Uploading, Some("Capture stopped at low memory")));
        assert_eq!(claim(&mut live.captures, c.id, &"0".repeat(32)), Err(Refused::Unknown), "another token");
        assert_eq!(claim(&mut live.captures, c.id, &token), Ok(upload_cap(10_240)));
        assert_eq!(claim(&mut live.captures, c.id, &token), Err(Refused::Busy), "one at a time");
        release(&mut live.captures, c.id);
        assert_eq!(claim(&mut live.captures, c.id, &token), Ok(upload_cap(10_240)), "another once that one failed");
        let (ev, _) = uploaded(&mut live.captures, c.id, 1073, 4096, true).unwrap();
        assert_eq!(ev.kind, EventKind::ApCaptureDone);
        assert_eq!(claim(&mut live.captures, c.id, &token), Err(Refused::Unknown), "one upload");
        // The AP's alert that its upload went through is not taken for a newer capture's.
        let c2 = start(&mut live, mac(), 1100, &req(Target::Uplink), BASE, "x").unwrap();
        let cmd = live.commands[&mac()].back().unwrap().clone();
        sent(&mut live, &cmd, 1101);
        let ok = json!({ "event_string": "pcap-upload", "rc": "0", "reason": "pcap-upload: Finished with http code 200" });
        assert!(alert(&mut live.captures, &mac(), 1102, &ok).is_none());
        assert_eq!(live.captures.list[1].state, State::Sent);
        assert_eq!(live.captures.list[1].id, c2.id);
        assert!(live.captures.list[0].state.over());
    }

    #[test]
    fn a_capture_the_ap_refuses_or_never_uploads_fails() {
        let mut live = live_with(&[mac()]);
        start(&mut live, mac(), 1000, &req(Target::Uplink), BASE, "x").unwrap();
        let busy = json!({ "event_string": "pcap-start", "rc": "8", "reason": "pcap-start: packet capture already running" });
        assert!(alert(&mut live.captures, &mac(), 1005, &busy).is_none(), "its command waits: not its alert");
        let cmd = crate::actions::next(&mut live, &mac()).unwrap();
        sent(&mut live, &cmd, 1008);
        let ev = alert(&mut live.captures, &mac(), 1010, &busy).unwrap();
        assert_eq!((ev.kind, ev.data["reason"].as_str()), (EventKind::ApCaptureFailed, Some("packet capture already running")));
        // Its upload refused, or not through.
        for (rc, said, why) in [("0", "Finished with http code 401", "its upload failed (Finished with http code 401)"), ("90", "Finished with http code 000", "its upload failed (curl error 90; Finished with http code 000)")] {
            start(&mut live, mac(), 1100, &req(Target::Uplink), BASE, "x").unwrap();
            let cmd = crate::actions::next(&mut live, &mac()).unwrap();
            sent(&mut live, &cmd, 1105);
            let up = json!({ "event_string": "pcap-upload", "rc": rc, "reason": format!("pcap-upload: {said}") });
            assert!(alert(&mut live.captures, &mac(), 1106, &up).is_none(), "not while it captures: an older capture's");
            let step = |kind: &str| json!({ "event_string": kind, "rc": "0", "reason": format!("{kind}: x") });
            assert!(alert(&mut live.captures, &mac(), 1107, &step("pcap-done")).is_none());
            assert_eq!(live.captures.current_mut(&mac()).unwrap().state, State::Sent, "its end only once it captures");
            alert(&mut live.captures, &mac(), 1107, &step("pcap-start"));
            alert(&mut live.captures, &mac(), 1108, &step("pcap-done"));
            assert_eq!(alert(&mut live.captures, &mac(), 1110, &up).unwrap().data["reason"], why);
        }
        // Sent, then nothing.
        start(&mut live, mac(), 2000, &req(Target::Uplink), BASE, "x").unwrap();
        let cmd = crate::actions::next(&mut live, &mac()).unwrap();
        sent(&mut live, &cmd, 2010);
        assert!(check(&mut live, 2010 + 60 + UPLOAD_GRACE - 1).is_empty());
        assert_eq!(check(&mut live, 2010 + 60 + UPLOAD_GRACE)[0].data["reason"], "no file came");
        // Never sent: given up, and its command taken back, so that it never starts.
        start(&mut live, mac(), 3000, &req(Target::Uplink), BASE, "x").unwrap();
        assert_eq!(check(&mut live, 3000 + NOT_SENT)[0].data["reason"], "its command never went out");
        assert!(!live.commands.contains_key(&mac()), "taken back");
        // Gone offline before its command went out: the same.
        start(&mut live, mac(), 4000, &req(Target::Uplink), BASE, "x").unwrap();
        assert_eq!(went_offline(&mut live, &mac(), 4005).unwrap().data["reason"], "the AP went offline");
        assert!(!live.commands.contains_key(&mac()), "taken back");
        assert!(went_offline(&mut live, &mac(), 4006).is_none(), "once");
        // One it began goes on through a quiet spell, and is given up only when its file is late.
        start(&mut live, mac(), 5000, &req(Target::Uplink), BASE, "x").unwrap();
        let cmd = crate::actions::next(&mut live, &mac()).unwrap();
        sent(&mut live, &cmd, 5001);
        assert!(went_offline(&mut live, &mac(), 5030).is_none());
        assert!(live.captures.capturing(&mac()), "an upgrade still waits for it");
        assert_eq!(check(&mut live, 5001 + 60 + UPLOAD_GRACE)[0].data["reason"], "no file came");
    }

    #[test]
    fn stopping_takes_back_a_command_not_sent_and_asks_the_ap_to_end_one_running() {
        let mut live = live_with(&[mac()]);
        let id = start(&mut live, mac(), 1000, &req(Target::Uplink), BASE, "x").unwrap().id;
        stop(&mut live, id).unwrap();
        assert!(live.commands.get(&mac()).is_none_or(|q| q.is_empty()), "taken back");
        assert_eq!(live.captures.list[0].state, State::Failed);
        assert_eq!(stop(&mut live, id), Err("it is over"));
        let id = start(&mut live, mac(), 2000, &req(Target::Uplink), BASE, "x").unwrap().id;
        let cmd = crate::actions::next(&mut live, &mac()).unwrap();
        sent(&mut live, &cmd, 2010);
        stop(&mut live, id).unwrap();
        stop(&mut live, id).unwrap();
        let stops = live.commands[&mac()].iter().filter(|c| c["cmd"] == "pcap-stop").count();
        assert_eq!(stops, 1, "asked once");
    }

    #[test]
    fn five_aps_capture_at_once_at_most() {
        let macs: Vec<Mac> = (1..=6).map(|i| format!("02:00:00:00:00:0{i}").parse().unwrap()).collect();
        let mut live = live_with(&macs);
        for m in &macs[..AT_ONCE] {
            start(&mut live, *m, 1000, &req(Target::Uplink), BASE, "x").unwrap();
        }
        assert_eq!(start(&mut live, macs[5], 1000, &req(Target::Uplink), BASE, "x").unwrap_err(), "five APs are capturing already");
    }

    #[test]
    fn old_captures_and_those_past_an_aps_newest_five_are_forgotten() {
        let mut live = live_with(&[mac()]);
        let mut ids = Vec::new();
        for i in 0..7 {
            let c = start(&mut live, mac(), 1000 + i * 100, &req(Target::Uplink), BASE, "x").unwrap();
            uploaded(&mut live.captures, c.id, 1050 + i * 100, 10, false);
            ids.push(c.id);
        }
        assert_eq!(prune(&mut live.captures, 2000), ids[..2]);
        assert_eq!(live.captures.list.len(), KEEP_PER_AP);
        // Failures are counted apart: they push out older failures, never a file.
        let mut failed = Vec::new();
        for i in 0..6 {
            let c = start(&mut live, mac(), 1800 + i, &req(Target::Uplink), BASE, "x").unwrap();
            stop(&mut live, c.id).unwrap();
            failed.push(c.id);
        }
        assert_eq!(prune(&mut live.captures, 2000), failed[..1]);
        assert_eq!(live.captures.list.iter().filter(|c| c.state == State::Done).count(), KEEP_PER_AP);
        live.captures.list.retain(|c| c.state == State::Done);
        assert_eq!(prune(&mut live.captures, 1600 + KEEP_FOR).len(), KEEP_PER_AP - 1, "the newest is a week old, not more");
        assert_eq!(prune(&mut live.captures, 1601 + KEEP_FOR).len(), 1);
    }

    #[test]
    fn an_ap_uploads_to_where_it_informs() {
        let at = |url: Value| upload_base(&json!({ "inform_url": url }), "https://unifi:8080");
        assert_eq!(at(json!("http://192.168.1.5:8080/inform")), "https://192.168.1.5:8080");
        assert_eq!(at(json!("http://ctl.example:9080/inform")), "https://ctl.example:9080");
        assert_eq!(at(json!("http://[fd00::1]:8080/inform")), "https://[fd00::1]:8080", "brackets once");
        assert_eq!(at(json!("http://ctl.example/inform")), "https://ctl.example:80");
        assert_eq!(at(Value::Null), "https://unifi:8080", "none reported");
        assert_eq!(at(json!("")), "https://unifi:8080");
        assert_eq!((url_host("fd00::1"), url_host("[fd00::1]"), url_host("unifi")), ("[fd00::1]".into(), "[fd00::1]".into(), "unifi".into()));
    }

    #[test]
    fn a_description_that_cannot_be_read_keeps_its_files_and_an_older_one_reads() {
        let dir = crate::model::tests::TestDir::new("capture-load");
        for (id, json) in [(1, "{ not json"), (2, &serde_json::to_string(&json!({
            "id": 2, "mac": "02:00:00:00:00:01", "asked": 1000, "target": { "kind": "uplink" }, "duration": 60, "max_kb": 1024,
            "interfaces": ["eth0"], "state": "done", "sent": 1001, "ended": 1070, "reason": null, "bytes": 10,
        })).unwrap())] {
            std::fs::write(sidecar(&dir, id), json).unwrap();
            std::fs::write(file(&dir, id), b"tar").unwrap();
        }
        std::fs::write(file(&dir, 3), b"no description").unwrap();
        let loaded = load(&dir);
        assert_eq!(loaded.list.iter().map(|c| c.id).collect::<Vec<_>>(), [2], "one without the fields added since");
        assert!(file(&dir, 1).exists() && sidecar(&dir, 1).exists(), "kept, though not listed");
        assert!(!file(&dir, 3).exists(), "a file without a description goes");
    }

    #[test]
    fn a_capture_whose_upload_is_coming_in_is_not_given_up_and_one_given_up_takes_none() {
        let mut live = live_with(&[mac()]);
        let c = start(&mut live, mac(), 1000, &req(Target::Uplink), BASE, "x").unwrap();
        let cmd = crate::actions::next(&mut live, &mac()).unwrap();
        sent(&mut live, &cmd, 1001);
        claim(&mut live.captures, c.id, &c.token).unwrap();
        assert!(check(&mut live, 1001 + 60 + UPLOAD_GRACE).is_empty(), "its upload has time of its own");
        release(&mut live.captures, c.id);
        assert_eq!(check(&mut live, 1001 + 60 + UPLOAD_GRACE + 1).len(), 1);
        assert_eq!(claim(&mut live.captures, c.id, &c.token), Err(Refused::Unknown), "given up: its room is no longer counted");
    }

    #[test]
    fn a_scan_and_a_capture_do_not_run_together_and_channel_ai_leaves_a_capturing_ap_alone() {
        let mut live = live_with(&[mac()]);
        live.scans.insert(mac(), crate::channelai::Scan { band: "na", started: 1000, seen_scanning: false });
        assert_eq!(refusal(&live, &mac()), Some("scanning"));
        live.scans.clear();
        start(&mut live, mac(), 1000, &req(Target::Uplink), BASE, "x").unwrap();
        assert_eq!(crate::fullscan::refusal(&live, &mac()), Some("capturing packets"));
        assert!(crate::channelai::pinned(&live, "na").contains(&mac()), "its channel kept");
        // Nor a capture and the spectrum analyser.
        let mut live = live_with(&[mac()]);
        live.spectral.insert(mac(), None);
        assert_eq!(refusal(&live, &mac()), Some("the spectrum analyser is open on it"));
        live.spectral.insert(mac(), Some(std::time::Instant::now() - std::time::Duration::from_secs(60)));
        assert_eq!(refusal(&live, &mac()), None);
    }

    #[test]
    fn a_capture_needs_room_for_the_files_of_those_under_way_too() {
        let macs: Vec<Mac> = (1..=2).map(|i| format!("02:00:00:00:00:0{i}").parse().unwrap()).collect();
        let mut live = live_with(&macs);
        assert_eq!(room_needed(&live.captures, 51_200), upload_cap(51_200) + RESERVE);
        let c = start(&mut live, macs[0], 1000, &Request { target: Target::Uplink, duration: 60, max_kb: 51_200 }, BASE, "x").unwrap();
        assert_eq!(room_needed(&live.captures, 1024), upload_cap(1024) + upload_cap(51_200) + RESERVE);
        uploaded(&mut live.captures, c.id, 1100, 10, false);
        assert_eq!(room_needed(&live.captures, 1024), upload_cap(1024) + RESERVE, "its file is on the volume already");
    }

    #[test]
    fn a_commands_capture_is_read_from_the_end_of_its_url() {
        let cmd = |url: &str| json!({ "cmd": "pcap-start", "upload_url": url });
        assert_eq!(id_of(&cmd("https://capture-box:8080/capture/123")), Some(123));
        assert_eq!(id_of(&cmd("https://[fd00::1]:8080/capture/7")), Some(7));
        assert_eq!(id_of(&cmd("https://unifi:8080/inform")), None);
    }

    #[test]
    fn a_request_out_of_bounds_says_why() {
        let r = |duration, max_kb, target| Request { target, duration, max_kb }.invalid();
        assert_eq!(r(60, 10_240, Target::Uplink), None);
        assert!(r(5, 10_240, Target::Uplink).is_some());
        assert!(r(60, 99_999, Target::Uplink).is_some());
        assert!(r(60, 10_240, Target::Wifi { bands: vec!["6e".into()] }).is_some());
        assert!(r(60, 10_240, Target::Ssid { essid: String::new() }).is_some());
    }
}
