//! Adopting and forgetting APs (active mode).
//!
//! As the official controller does it:
//!
//! - An AP apctl doesn't manage informs with the well-known factory key. It is
//!   answered 404 and listed as pending (also an AP apctl knows that was reset
//!   and uses the factory key again: "adoption required").
//! - Adopt creates the AP's record in the settings with a fresh per-AP key.
//!   Its next inform (still with the factory key) gets a `setparam` with only
//!   `mgmt_cfg`, which carries `authkey=<new key>`; from then on it informs with
//!   its own key and gets its full config like any other AP.
//! - An AP that informs elsewhere can be adopted over SSH: `syswrapper.sh
//!   set-adopt <inform url> <key>` points it here with its key (see `ssh`).
//! - Forget removes the AP from the settings. An AP still reporting gets
//!   `{"_type":"setdefault"}` with its next inform and resets itself.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use axum::extract::State;
use inform::Mac;
use serde::Serialize;
use serde_json::{Value, json};
use wire::keys::KeyStore;

use crate::api::{ApiError, AppState, Json, MacPath};
use crate::clock;
use crate::engine::{Event, EventKind, Input, Live};
use crate::model::Ts;
use crate::settings::doc_mac;

/// How long an AP has to come back with its new key, by the monotonic clock (see [`Adopting::current`]).
pub const ADOPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// How long a forgotten AP has to report once more (and reset itself): the longest
/// inform interval apctl asks for, twice (one inform may be missed), and 30 s for the
/// spawn loop's tick and a late inform. It stays under the engine's offline limit at
/// that longest interval (4 × 90 s) only: on a site with shorter intervals the engine
/// lists a silent AP offline first. The alert watcher leaves an AP being forgotten
/// out, so the wait raises no offline alert.
pub const FORGET_TIMEOUT: Ts = 2 * crate::active::MAX_INFORM_INTERVAL + 30;
/// At most this many pending APs are listed (the official controller's default).
const MAX_PENDING: usize = 100;
/// At most this many of them from one address (an IPv6 /64): anyone can send
/// informs with the factory key, under any MAC.
const MAX_PENDING_PER_SOURCE: usize = 4;
/// A pending AP not heard from for this long is no longer listed.
const PENDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
/// A pending AP not heard from for this long may give its place to a new one.
const PENDING_QUIET: std::time::Duration = std::time::Duration::from_secs(120);
/// A source holding all its places, none gone quiet, gives one to a new AP from it at most this
/// often, since the last of them was taken (see `turn`): made-up APs informing more often than
/// [`PENDING_QUIET`] cannot keep a real one behind the same address unlisted for good, and the
/// places turn no faster than that.
const PENDING_TURN: std::time::Duration = PENDING_QUIET;
/// The longest string kept of a pending AP's inform (its model, hostname...).
const MAX_PENDING_TEXT: usize = 64;

/// An AP waiting to be adopted.
#[derive(Clone, Debug)]
pub struct Pending {
    pub mac: Mac,
    /// apctl had this AP before: it was reset (or lost its key).
    pub known: bool,
    /// When it was first heard from, by the wall clock (as listed).
    pub first_seen: Ts,
    /// When it was last heard from, by the monotonic clock, which its silence is measured by
    /// ([`PENDING_QUIET`], [`PENDING_TIMEOUT`]), as an adoption's time is: a jump of the wall
    /// clock (the host suspended, the clock set) neither drops it nor keeps it longer.
    pub heard: std::time::Instant,
    /// When it took its place, by the monotonic clock (see [`PENDING_TURN`]).
    pub listed: std::time::Instant,
    /// Where its informs come from (see `auth::sender`).
    pub source: IpAddr,
    /// Its last inform (as `pending_inform` keeps it), to build its record
    /// from and to show it by.
    pub payload: Arc<Value>,
}

/// A pending AP as the adoption page lists it: its details from its inform.
#[derive(Serialize)]
struct PendingView<'a> {
    mac: Mac,
    known: bool,
    first_seen: Ts,
    ip: Option<&'a str>,
    model: Option<&'a str>,
    model_display: Option<&'a str>,
    version: Option<&'a str>,
    hostname: Option<&'a str>,
}

impl Pending {
    /// How long it has not been heard from at `at`.
    fn quiet(&self, at: std::time::Instant) -> std::time::Duration {
        at.saturating_duration_since(self.heard)
    }

    /// Whether it is still listed at `at`: heard from within [`PENDING_TIMEOUT`].
    fn current(&self, at: std::time::Instant) -> bool {
        self.quiet(at) < PENDING_TIMEOUT
    }

    fn view(&self) -> PendingView<'_> {
        let s = |k: &str| self.payload[k].as_str();
        PendingView {
            mac: self.mac,
            known: self.known,
            first_seen: self.first_seen,
            ip: s("ip"),
            model: s("model"),
            model_display: s("model_display"),
            version: s("version"),
            hostname: s("hostname"),
        }
    }
}

/// The APs apctl is adopting or forgetting, and the pending ones.
#[derive(Default, Debug)]
pub struct Adoption {
    pub pending: BTreeMap<Mac, Pending>,
    /// Adopt pressed: the AP should come back with its own key.
    pub adopting: HashMap<Mac, Adopting>,
    /// Forget pressed at: the AP gets `setdefault` with its next inform.
    pub forgetting: HashMap<Mac, Ts>,
    /// APs whose adoption's record edit is under way (see [`Claim`]).
    pub starting: HashSet<Mac>,
    /// The jumps of the wall clock the engine has handled (`Engine::clock_jumped`). The forget
    /// loop waits for it after a jump ahead (see [`Rounds`]), and the alert watcher's status
    /// checks after a jump either way (`alerts::ApWatch::judges`).
    pub jumps_handled: JumpsHandled,
}

/// How many jumps of the wall clock, either way, the engine has moved the times with
/// (`Engine::clock_jumped`), and the clocks as it read them at the last.
#[derive(Default, Debug, Clone, Copy)]
pub struct JumpsHandled {
    pub count: u64,
    pub last: Option<clock::Reading>,
}

impl JumpsHandled {
    /// The engine handled a jump at the clocks read at `read`.
    pub fn note(&mut self, read: Option<clock::Reading>) {
        (self.count, self.last) = (self.count + 1, read);
    }

    /// The wall clock's reading at the last (0 if the engine never handled one).
    pub fn wall(&self) -> Ts {
        self.last.map_or(0, |r| r.wall)
    }

    /// Whether the engine has handled a jump since it had handled `count`, at a reading on the
    /// clock as `found` read it: no jump between the two, whichever came first ([`clock::jump`]).
    /// Then a jump found at `found` is handled, by itself or with others in one. A jump before
    /// it that the engine handled late (while busy) it handled on the clock as it was before
    /// this one, whichever way either went, so that is never taken for it.
    pub fn since(&self, count: u64, found: clock::Reading) -> bool {
        let same = |r: clock::Reading| if r.at <= found.at { clock::jump(r, found) } else { clock::jump(found, r) }.is_none();
        self.count > count && self.last.is_some_and(same)
    }
}

/// An adoption's record edit under way: while it is held, another adoption
/// of the AP is refused. A second edit would give the AP a new key after the
/// first one's key may have been handed out, which strands it. Released with
/// [`Claim::release`] inside the write that marks the AP as being adopted, or
/// when dropped (which takes the `Live` lock: not while holding it).
pub struct Claim<'a> {
    live: &'a RwLock<Live>,
    mac: Mac,
    released: bool,
}

impl Claim<'_> {
    /// Claims the AP, unless another adoption holds it: one whose record edit
    /// is under way, or one under way (Adopt pressed, or over SSH) that has not
    /// timed out. The same rule for both ways of adopting.
    pub fn take(live: &RwLock<Live>, mac: Mac) -> Result<Claim<'_>, ApiError> {
        let mut l = live.write().unwrap();
        let a = &mut l.adoption;
        if a.adopting.get(&mac).is_some_and(|x| x.current(std::time::Instant::now())) || !a.starting.insert(mac) {
            return Err(ApiError::conflict("this AP is being adopted already"));
        }
        Ok(Claim { live, mac, released: false })
    }

    /// Releases the claim within a write of `Live` the caller holds.
    pub fn release(mut self, live: &mut Live) {
        live.adoption.starting.remove(&self.mac);
        self.released = true;
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.live.write().unwrap().adoption.starting.remove(&self.mac);
        }
    }
}

/// An adoption under way.
#[derive(Clone, Copy, Debug)]
pub struct Adopting {
    /// When it started, by the wall clock (as listed).
    pub since: Ts,
    /// When it started, by the monotonic clock, which its time is up by: a jump of the
    /// wall clock (the host suspended, the clock set) neither ends it nor makes it longer.
    pub started: std::time::Instant,
    /// Adopted over SSH with the key its record had: the key reaches the AP
    /// over SSH, and is never handed out sealed with the factory key (anyone
    /// could ask for it under the AP's MAC, and read what earlier pushes sent
    /// under it). Every other adoption hands out a new key.
    pub kept_key: bool,
}

impl Adopting {
    /// One starting now.
    pub fn new(kept_key: bool) -> Self {
        Adopting { since: clock::now_ts(), started: std::time::Instant::now(), kept_key }
    }

    /// Whether it is still under way at `at`: the AP has [`ADOPT_TIMEOUT`] to come back with its key.
    pub fn current(&self, at: std::time::Instant) -> bool {
        at.saturating_duration_since(self.started) < ADOPT_TIMEOUT
    }
}

/// The AP's record in the settings, whatever its site (see
/// [`crate::settings::site_id`]).
pub fn device_doc<'a>(state: &'a Value, mac: &Mac) -> Option<&'a Value> {
    state["devices"].as_array()?.iter().find(|d| doc_mac(&d["mac"]) == Some(*mac))
}

/// The AP's record in the settings, to change it.
pub fn device_doc_mut<'a>(state: &'a mut Value, mac: &Mac) -> Option<&'a mut Value> {
    state["devices"].as_array_mut()?.iter_mut().find(|d| doc_mac(&d["mac"]) == Some(*mac))
}

/// The key an AP apctl manages informs with: its record's `x_authkey`, else
/// the key file (keys exported from the other controller). `None` when apctl
/// doesn't manage it; before any settings are imported, the key file decides.
/// With it, whether the record pins AES-GCM (`x_aes_gcm`): one lookup of the
/// record serves both, for every inform.
pub fn device_key(state: Option<&Value>, keys: &KeyStore, mac: &Mac) -> Option<([u8; 16], bool)> {
    match state {
        Some(state) => {
            let d = device_doc(state, mac)?;
            let key = d["x_authkey"].as_str().and_then(|k| inform::parse_key(k).ok()).or_else(|| keys.get(mac).copied())?;
            Some((key, d["x_aes_gcm"].as_bool() == Some(true)))
        }
        None => keys.get(mac).map(|k| (*k, false)),
    }
}

/// Every syslog key known, the settings' before the key file's (an AP
/// encrypts with its record's `syslog_key`, which apctl makes at adoption).
pub fn syslog_keys(state: Option<&Value>, keys: &KeyStore) -> Vec<(Mac, [u8; 32])> {
    let devices = state.and_then(|s| s["devices"].as_array()).into_iter().flatten();
    let stored = devices.filter_map(|d| Some((doc_mac(&d["mac"])?, inform::parse_key(d["syslog_key"].as_str()?).ok()?)));
    stored.chain(keys.syslog_keys().map(|(m, k)| (*m, *k))).collect()
}

/// What adoption reads of a pending AP's inform (`new_device`, `radio_table`,
/// the listing): kept instead of the whole inform, which anyone can send.
/// Only short strings, numbers and flags.
pub fn pending_inform(payload: &Value) -> Value {
    let small = |v: &Value| match v {
        Value::String(s) => Some(Value::String(s[..s.floor_char_boundary(MAX_PENDING_TEXT)].to_string())),
        Value::Number(_) | Value::Bool(_) => Some(v.clone()),
        _ => None,
    };
    let pick = |v: &Value, keys: &[&str]| Value::Object(keys.iter().filter_map(|&k| Some((k.to_string(), small(v.get(k)?)?))).collect());
    let mut out = pick(payload, &["mac", "model", "model_display", "version", "serial", "ip", "hostname", "fingerprint"]);
    if let Some(radios) = payload["radio_table"].as_array() {
        out["radio_table"] = radios.iter().take(8).map(|r| pick(r, &RADIO_KEYS)).collect();
    }
    out
}

/// Records an inform from an AP waiting for adoption (see `pending_inform`),
/// sent from `source` and heard at `now` by the wall clock and at `at` by the
/// monotonic one; true the first time it is listed. When its source's
/// allowance or the list is full, a new AP makes room only by dropping one that
/// has gone quiet (not heard from for [`PENDING_QUIET`]), the one heard from
/// longest ago: of its source's, else of all; or, of its source's, as they turn
/// (see `turn`); or, in a full list, one of a source that holds more than its
/// share (see `fair_share`). Otherwise it stays unlisted (false: nothing to tell
/// of) until a listed one is adopted, goes quiet or its place turns, so APs
/// behind one address do not push each other out with every inform.
pub fn note_pending(live: &mut Live, payload: Value, known: bool, now: Ts, at: std::time::Instant, source: IpAddr) -> bool {
    let Some(mac) = payload["mac"].as_str().and_then(|m| m.parse::<Mac>().ok()) else { return false };
    let source = crate::auth::sender(source);
    let pending = &mut live.adoption.pending;
    let new = !pending.contains_key(&mac);
    if new {
        let quiet = |of_source: bool| pending.values().filter(|p| !of_source || p.source == source).min_by_key(|p| p.heard).filter(|p| p.quiet(at) >= PENDING_QUIET).map(|p| p.mac);
        let full = if pending.values().filter(|p| p.source == source).count() >= MAX_PENDING_PER_SOURCE {
            Some(quiet(true).or_else(|| turn(pending, source, known, at)))
        } else if pending.len() >= MAX_PENDING {
            Some(quiet(false).or_else(|| fair_share(pending, source)))
        } else {
            None
        };
        match full {
            Some(Some(m)) => drop(pending.remove(&m)),
            Some(None) => return false,
            None => {}
        }
    }
    let (first_seen, listed) = pending.get(&mac).map_or((now, at), |p| (p.first_seen, p.listed));
    pending.insert(mac, Pending { mac, known, first_seen, heard: at, listed, source, payload: Arc::new(payload) });
    new
}

/// When `source` holds its [`MAX_PENDING_PER_SOURCE`] places and none has gone quiet, the place
/// a new AP from it heard at `at` takes, the one heard from longest ago: of those the settings
/// have no record of, at once, for an AP they have (`known`: reset, or it lost its key); else of
/// all, once none of the source's places was taken within [`PENDING_TURN`]. So places held by
/// APs informing every minute turn, slowly; an AP of the site's waits for no stranger; and APs
/// the settings have, behind one address, do not push each other out.
fn turn(pending: &BTreeMap<Mac, Pending>, source: IpAddr, known: bool, at: std::time::Instant) -> Option<Mac> {
    let own = || pending.values().filter(|p| p.source == source);
    let stalest = |strangers: bool| own().filter(|p| !strangers || !p.known).min_by_key(|p| p.heard).map(|p| p.mac);
    let turned = || own().all(|p| at.saturating_duration_since(p.listed) >= PENDING_TURN);
    known.then(|| stalest(true)).flatten().or_else(|| turned().then(|| stalest(false)).flatten())
}

/// In a full pending list with none gone quiet, the place a new AP from `source` takes: the
/// entry heard from longest ago of the source that holds the most, if `source` holds at
/// least two fewer. So no sources can keep the list from another (each holds at most
/// [`MAX_PENDING_PER_SOURCE`], and a source with fewer takes places until the shares are
/// within one), and a place only ever moves towards an even share, never back: the AP it
/// drops, informing again, cannot take one in turn.
fn fair_share(pending: &BTreeMap<Mac, Pending>, source: IpAddr) -> Option<Mac> {
    let mut held: HashMap<IpAddr, (usize, &Pending)> = HashMap::new();
    for p in pending.values() {
        let (n, stalest) = held.entry(p.source).or_insert((0, p));
        *n += 1;
        if p.heard < stalest.heard {
            *stalest = p;
        }
    }
    let own = held.get(&source).map_or(0, |(n, _)| *n);
    let (most, stalest) = held.into_values().max_by_key(|(n, p)| (*n, std::cmp::Reverse(p.heard)))?;
    (own + 2 <= most).then_some(stalest.mac)
}

/// Forgets pending APs not heard from for a while, and adoptions that timed
/// out, both by the monotonic clock. Forgets that timed out are finished by [`spawn`].
pub fn expire(live: &mut Live, now: clock::Reading) {
    live.adoption.pending.retain(|_, p| p.current(now.at));
    live.adoption.adopting.retain(|_, a| a.current(now.at));
}

/// What `radio_table` reads of each radio in an inform's `radio_table`.
const RADIO_KEYS: [&str; 16] = [
    "name", "radio", "radio_caps", "radio_caps2", "has_dfs", "has_fccdfs", "has_ht160", "has_eht240", "has_eht320", "is_11ac", "is_11ax", "nss", "min_txpower",
    "max_txpower", "builtin_antenna", "builtin_ant_gain",
];

/// The radio settings of a new AP, from the radios its inform lists: auto
/// channel, the site's default width, auto power. An inform's radio has no `ht`,
/// so its [`crate::settings::radio_width`] is the site's default for the band
/// (else the band's own), capped by the band and the radio, as the official
/// controller sets it on adoption.
pub fn radio_table(state: &Value, payload: &Value) -> Vec<Value> {
    payload["radio_table"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let band = r["radio"].as_str()?;
            let mut v = json!({
                "name": r["name"], "radio": band, "channel": "auto", "ht": crate::settings::radio_width(state, r), "tx_power_mode": "auto",
                "min_rssi_enabled": false, "hard_noise_floor_enabled": false, "antenna_gain": r["builtin_ant_gain"],
            });
            // The rest of what it reports, as it reports it.
            for k in RADIO_KEYS.iter().filter(|k| !matches!(**k, "name" | "radio")) {
                if !r[k].is_null() {
                    v[k] = r[k].clone();
                }
            }
            Some(v)
        })
        .collect()
}

/// A new AP's record (but for its `site_id`): its details from its inform, a
/// fresh key (32 hex characters) and syslog key (64), a cfgversion, and its radios.
pub fn new_device(state: &Value, payload: &Value, mac: &Mac) -> Value {
    let other = crate::settings::docs(state, "devices").next().unwrap_or(&Value::Null);
    let mut d = json!({
        "mac": mac.to_string(), "adopted": true, "type": "uap", "x_authkey": crate::random_hex::<16>(), "syslog_key": crate::random_hex::<32>(),
        "cfgversion": crate::random_hex::<8>(), "config_network": { "type": "dhcp" }, "adopted_at": clock::now_ts(),
        "radio_table": radio_table(state, payload),
    });
    fill_from_inform(&mut d, payload);
    // The management network and WLAN groups of the site's other APs.
    for k in ["mgmt_network_id", "wlangroup_id_ng", "wlangroup_id_na"] {
        if !other[k].is_null() {
            d[k] = other[k].clone();
        }
    }
    d
}

/// Fills an AP's record with its details from an inform: its model, version,
/// serial and address, its SSH host key's fingerprint ([`keep_host_key`]),
/// and its hostname as its name unless it has one.
pub fn fill_from_inform(d: &mut Value, payload: &Value) {
    for k in ["model", "version", "serial", "ip"] {
        if !payload[k].is_null() {
            d[k] = payload[k].clone();
        }
    }
    keep_host_key(d, payload);
    if d["name"].is_null()
        && let Some(n) = payload["hostname"].as_str()
    {
        d["name"] = json!(n);
    }
}

/// Keeps the fingerprint of the SSH host key an inform reports in the AP's
/// record (`x_ssh_hostkey_fingerprint`), as the official controller does: an
/// adoption over SSH checks the AP against it.
fn keep_host_key(d: &mut Value, payload: &Value) {
    if let Some(fp) = payload["fingerprint"].as_str().filter(|f| !f.is_empty()) {
        d["x_ssh_hostkey_fingerprint"] = json!(fp);
    }
}

/// Has a new AP join the IoT channel locks of the SSIDs it is to broadcast,
/// as the APs there when a lock was switched on did; `what` says what else
/// changed. The official controller applies a lock only then, and leaves an
/// AP adopted later on auto, which its device editor then refuses to move
/// (and Channel AI leaves locked APs alone): apctl keeps every AP of a locked
/// SSID on channel 6. An AP's radios are known once its inform lists them
/// (at once for one adopted from the UI, later for one adopted over SSH).
pub fn join_channel_locks(state: &mut Value, mac: &Mac, what: String) -> String {
    let channels = crate::settings::apply_channel_locks(state, &[*mac], &[]);
    if channels.is_empty() { what } else { format!("{what}; {}", channels.join("; ")) }
}

/// An AP as adoption's messages name it: its label, with the MAC after a name.
fn ap_name(d: &Value, mac: &Mac) -> String {
    let (label, mac) = (crate::settings::device_label(d, mac), mac.to_string());
    if label == mac { label } else { format!("{label} ({mac})") }
}

/// Adds a pending AP to the settings, from its inform. An AP apctl knew
/// keeps its record, with new keys: the adoption hands the AP its key sealed
/// with the public factory key, so whoever saw that would otherwise read what
/// was sent to the AP under the old one (its Wi-Fi passwords).
pub fn adopt_device(state: &mut Value, mac: &Mac, payload: &Value) -> Result<String, String> {
    if let Some(d) = device_doc_mut(state, mac) {
        d["x_authkey"] = json!(crate::random_hex::<16>());
        d["syslog_key"] = json!(crate::random_hex::<32>());
        // The AES-GCM pin, which the reset AP takes up again (as it is cleared
        // by the official controller when an AP informs reset).
        if let Some(o) = d.as_object_mut() {
            o.remove("x_aes_gcm");
        }
        // A reset AP may have a new host key.
        keep_host_key(d, payload);
        return Ok(format!("re-adopting AP {} with new keys", ap_name(d, mac)));
    }
    let d = new_device(state, payload, mac);
    crate::settings::push_doc(state, "devices", d);
    let what = format!("adopted AP {} ({mac})", payload["hostname"].as_str().or(payload["model"].as_str()).unwrap_or("new"));
    Ok(join_channel_locks(state, mac, what))
}

/// Removes an AP from the settings and everything that names it.
pub fn remove_device(state: &mut Value, mac: &Mac) -> Result<String, String> {
    let same = |v: &Value| doc_mac(v) == Some(*mac);
    let devices = state["devices"].as_array_mut().ok_or("the settings have no APs")?;
    let before = devices.len();
    let name = devices.iter().find(|d| same(&d["mac"])).map_or_else(|| mac.to_string(), |d| ap_name(d, mac));
    devices.retain(|d| !same(&d["mac"]));
    if devices.len() == before {
        return Err("this AP is not in the settings".into());
    }
    if let Some(m) = state["config_meta"].as_array_mut() {
        m.retain(|d| !same(&d["mac"]));
    }
    for g in state["apgroup"].as_array_mut().into_iter().flatten() {
        if let Some(l) = g["device_macs"].as_array_mut() {
            l.retain(|m| !same(m));
        }
    }
    for w in state["wlanconf"].as_array_mut().into_iter().flatten() {
        if let Some(l) = w["broadcasting_aps"].as_array_mut() {
            l.retain(|m| !same(m));
        }
        // An mDNS rule left with no AP applies nowhere, as it did; the editor
        // asks for its APs when the SSID is edited next.
        for r in w["mdns_proxy_custom"].as_array_mut().into_iter().flatten() {
            if let Some(l) = r.get_mut("ap_macs").and_then(Value::as_array_mut) {
                l.retain(|m| !same(m));
            }
        }
    }
    for c in state["clients"].as_array_mut().into_iter().flatten() {
        if same(&c["fixed_ap_mac"]) {
            c["fixed_ap_enabled"] = json!(false);
        }
    }
    for s in state["setting"].as_array_mut().into_iter().flatten() {
        if let Some(l) = s["exclude_devices"].as_array_mut() {
            l.retain(|m| !same(m));
        }
    }
    Ok(format!("forgot AP {name}"))
}

/// Finishes forgets of APs that didn't report again in time (active mode).
pub fn spawn(s: AppState) {
    if !s.active {
        return;
    }
    tokio::spawn(async move {
        let mut rounds = Rounds::new(clock::Reading::now());
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            let read = clock::Reading::now();
            let overdue = rounds.run(&mut s.live.write().unwrap(), read);
            for mac in overdue {
                complete_forget(&s.engine, &s.live, mac, false).await;
            }
        }
    });
}

/// How long the forget loop waits, after a jump of the wall clock, for the engine to
/// handle it before it judges by the times as they are.
const JUMP_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The forget loop's rounds. After a jump ahead of the wall clock that a round finds
/// ([`clock::jump`]), the forgets are not judged until the engine has given them the time
/// back (`Engine::clock_jumped`, which it does at its next input, within a tick or as long
/// as it is busy): until the wall clock's reading at the engine's last ([`JumpsHandled::wall`])
/// is later than the latest the clock can have read before this jump. A jump the engine
/// handled before this one (an earlier one, handled late, either way) it handled at a reading
/// before this jump, which never is. After [`JUMP_WAIT`] the loop judges anyway, and says so.
/// A step back is not waited for: until the engine moves their times back, the forgets look
/// newer than they are, so none is judged early. The pending APs and the adoptions go by
/// the monotonic clock, so a jump cannot fool them: every round drops those timed out,
/// waiting or not ([`Rounds::run`]).
pub(crate) struct Rounds {
    last: clock::Reading,
    /// The jump waited for: the latest the wall clock read before it, and when it was found.
    waiting: Option<(Ts, std::time::Instant)>,
}

impl Rounds {
    pub(crate) fn new(read: clock::Reading) -> Self {
        Rounds { last: read, waiting: None }
    }

    /// Whether the round at `read` judges, with `handled` the engine's [`JumpsHandled::wall`].
    pub(crate) fn judge(&mut self, read: clock::Reading, handled: Ts) -> bool {
        if let Some(j) = clock::jump(std::mem::replace(&mut self.last, read), read).filter(|j| j.by > 0) {
            self.waiting = Some((read.wall - j.by, read.at));
        }
        let Some((before, found)) = self.waiting else { return true };
        // A second for the rounding of the readings to whole seconds, as the engine's.
        if handled > before + 1 {
            self.waiting = None;
        } else if read.at.saturating_duration_since(found) >= JUMP_WAIT {
            tracing::warn!("the engine has not handled the clock's jump in {} s: the forgets are judged by their times as they are", JUMP_WAIT.as_secs());
            self.waiting = None;
        }
        self.waiting.is_none()
    }

    /// The round at `read`: drops the pending APs and adoptions timed out ([`expire`]), and, if
    /// it judges ([`Rounds::judge`]), takes the forgets overdue out of `forgetting` ([`overdue`]).
    pub(crate) fn run(&mut self, live: &mut Live, read: clock::Reading) -> Vec<Mac> {
        if self.judge(read, live.adoption.jumps_handled.wall()) {
            overdue(live, read)
        } else {
            expire(live, read);
            Vec::new()
        }
    }
}

/// Drops the adoptions and pending APs timed out at `now` (see [`expire`]), and takes the
/// forgets overdue out of `forgetting`, so an inform arriving meanwhile doesn't finish the
/// same forget a second time: each is to be finished without the reset.
pub(crate) fn overdue(live: &mut Live, now: clock::Reading) -> Vec<Mac> {
    expire(live, now);
    let overdue: Vec<Mac> = live.adoption.forgetting.iter().filter(|(_, t)| now.wall - **t >= FORGET_TIMEOUT).map(|(m, _)| *m).collect();
    for m in &overdue {
        live.adoption.forgetting.remove(m);
    }
    overdue
}

/// Finishes a forget accepted for an AP that was online, taken out of `forgetting`:
/// at its inform, which is told to reset (`reset`), or when it didn't report again in
/// time. Its record may have left the settings another way meanwhile (an import
/// without it); the forget was accepted, so an AP apctl still lists is forgotten as
/// [`ToForget::Listed`] is. Logs the outcome.
pub(crate) async fn complete_forget(engine: &tokio::sync::mpsc::Sender<Input>, live: &RwLock<Live>, mac: Mac, reset: bool) {
    let how = if reset { "told to reset" } else { "without reporting again" };
    let Err(e) = finish_forget(engine, mac, reset).await else {
        tracing::info!("{mac}: forgotten, {how}");
        return;
    };
    let listed = ToForget::of(&live.read().unwrap(), &mac).ok() == Some(ToForget::Listed);
    if e.0 == axum::http::StatusCode::NOT_FOUND && listed {
        forgotten(engine, mac, reset).await;
        tracing::info!("{mac}: forgotten, {how} (its record had left the settings already)");
    } else if e.0 == axum::http::StatusCode::NOT_FOUND {
        tracing::info!("{mac}: not forgotten: {}", e.1);
    }
}

// ---- API ------------------------------------------------------------------

/// GET /api/devices/pending
pub async fn pending(State(s): State<AppState>) -> Json<Value> {
    // Before taking the lock below: it reads the settings too.
    let ssh = crate::ssh::available(&s);
    // What `expire` would drop is left out (it runs every ten seconds), and
    // the lists are serialised after the lock is released.
    // `forgetting`: how many APs are being forgotten (the page polls faster meanwhile).
    let (pending, adopting, forgetting) = {
        let live = s.live.read().unwrap();
        let a = &live.adoption;
        let at = std::time::Instant::now();
        let pending: Vec<Pending> = a.pending.values().filter(|p| p.current(at)).cloned().collect();
        let adopting: Vec<(Mac, Ts)> = a.adopting.iter().filter(|(_, a)| a.current(at)).map(|(m, a)| (*m, a.since)).collect();
        (pending, adopting, a.forgetting.len())
    };
    let adopting: Vec<Value> = adopting.into_iter().map(|(m, t)| json!({ "mac": m, "since": t })).collect();
    let pending: Vec<PendingView> = pending.iter().map(Pending::view).collect();
    Json(json!({ "pending": pending, "adopting": adopting, "forgetting": forgetting, "ssh": ssh }))
}

/// POST /api/devices/{mac}/adopt: adopt a pending AP. Run as a task of its
/// own: a request dropped mid-way (the page left, the proxy giving up) must not
/// stop it between its record edit and what follows (listing it as being
/// adopted, or as pending again).
pub async fn adopt(State(s): State<AppState>, MacPath(mac): MacPath) -> Result<Json<Value>, ApiError> {
    tokio::spawn(adopt_pending(s, mac)).await?
}

/// [`adopt`]'s work.
async fn adopt_pending(s: AppState, mac: Mac) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "adoption needs")?;
    // Taken out of the list before the edit, so that a second Adopt (or one
    // over SSH) does not give the AP another key meanwhile.
    let claim = Claim::take(&s.live, mac)?;
    let pending = s.live.write().unwrap().adoption.pending.remove(&mac);
    let pending = pending.ok_or_else(|| ApiError::not_found("this AP is not waiting for adoption"))?;
    let payload = pending.payload.clone();
    let inform = payload.clone();
    let edited = crate::actions::apply_edit(&s, Box::new(move |state: &mut Value| adopt_device(state, &mac, &inform))).await;
    {
        let mut live = s.live.write().unwrap();
        if edited.is_ok() {
            live.adoption.adopting.insert(mac, Adopting::new(false));
            // Listed again by an inform during the edit: it is no longer waiting.
            live.adoption.pending.remove(&mac);
        } else {
            live.adoption.pending.entry(mac).or_insert(pending);
        }
        claim.release(&mut live);
    }
    edited?;
    s.note(Event::device(clock::now_ts(), EventKind::ApAdopting, mac, json!({ "model": payload["model"], "ip": payload["ip"] }))).await;
    Ok(Json(json!({ "adopting": true })))
}

/// POST /api/devices/{mac}/forget: remove an AP; if it reports again it resets itself.
/// Run as a task of its own, as [`adopt`] is: a request dropped mid-way must not
/// stop an offline AP's forget between its record edit and the engine forgetting it.
pub async fn forget(State(s): State<AppState>, MacPath(mac): MacPath) -> Result<Json<Value>, ApiError> {
    tokio::spawn(forget_ap(s, mac)).await?
}

/// What a forget has to do for an AP.
#[derive(Debug, PartialEq)]
enum ToForget {
    /// Remove its record: at once when it is offline, else when it reports (and is told to reset).
    Record { online: bool },
    /// Its record left the settings another way (an import without it), but
    /// apctl still lists it: only apctl's own records of it are left.
    Listed,
}

impl ToForget {
    fn of(live: &Live, mac: &Mac) -> Result<ToForget, ApiError> {
        if live.state.as_deref().and_then(|st| device_doc(st, mac)).is_some() {
            Ok(ToForget::Record { online: live.devices.get(mac).is_some_and(|d| d.online) })
        } else if live.devices.contains_key(mac) || live.known_devices.contains_key(mac) {
            Ok(ToForget::Listed)
        } else {
            Err(ApiError::not_found("apctl does not know this AP"))
        }
    }
}

/// [`forget`]'s work.
async fn forget_ap(s: AppState, mac: Mac) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "adoption needs")?;
    let to_forget = ToForget::of(&s.live.read().unwrap(), &mac)?;
    match to_forget {
        ToForget::Record { online: true } => {
            let mut live = s.live.write().unwrap();
            live.adoption.forgetting.insert(mac, clock::now_ts());
            crate::stun::poke(&live, &mac);
            return Ok(Json(json!({ "forgetting": true })));
        }
        ToForget::Record { online: false } => finish_forget(&s.engine, mac, false).await?,
        ToForget::Listed => forgotten(&s.engine, mac, false).await,
    }
    Ok(Json(json!({ "forgotten": true })))
}

/// Removes a forgotten AP from the settings and apctl's records. An error
/// when it removed nothing: the record was gone (404, for the caller to tell),
/// or the engine has stopped (logged here).
async fn finish_forget(engine: &tokio::sync::mpsc::Sender<Input>, mac: Mac, reset: bool) -> Result<(), ApiError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let edit: crate::engine::StateEdit = Box::new(move |state: &mut Value| remove_device(state, &mac));
    let _ = engine.send(Input::EditState { ts: clock::now_ts(), edit, done: tx }).await;
    // Only the forget that removed the record tells of it: another may have
    // got there first, or an import since left the AP out.
    match rx.await {
        Ok(Ok(_)) => {
            forgotten(engine, mac, reset).await;
            Ok(())
        }
        Ok(Err(e)) => Err(ApiError::not_found(e)),
        Err(_) => {
            tracing::warn!("{mac}: not forgotten: the engine has stopped");
            Err(ApiError::engine_stopped())
        }
    }
}

/// Has the engine drop apctl's records of an AP, and tells of it.
async fn forgotten(engine: &tokio::sync::mpsc::Sender<Input>, mac: Mac, reset: bool) {
    let _ = engine.send(Input::Forget { ts: clock::now_ts(), mac }).await;
    let _ = engine.send(Input::Note(Event::device(clock::now_ts(), EventKind::ApForgotten, mac, json!({ "reset": reset })))).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ap_being_adopted_cannot_be_claimed_again() {
        let live = RwLock::new(Live::default());
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        live.write().unwrap().adoption.adopting.insert(mac, Adopting::new(false));
        assert!(Claim::take(&live, mac).is_err(), "Adopt pressed: an adoption over SSH is refused too");
        // One that timed out is no adoption under way.
        live.write().unwrap().adoption.adopting.insert(mac, Adopting { started: std::time::Instant::now().checked_sub(ADOPT_TIMEOUT).unwrap(), ..Adopting::new(false) });
        let Ok(claim) = Claim::take(&live, mac) else { panic!("a timed-out adoption holds no claim") };
        assert!(Claim::take(&live, mac).is_err(), "its record edit is under way");
        // Released within the caller's write: no second lock is taken.
        claim.release(&mut live.write().unwrap());
        assert!(live.read().unwrap().adoption.starting.is_empty());
        assert!(Claim::take(&live, mac).is_ok());
        assert!(live.read().unwrap().adoption.starting.is_empty(), "or when dropped");
    }

    fn state() -> Value {
        json!({
            "devices": [{ "mac": "02:00:00:00:00:01", "site_id": "s1", "x_authkey": "000102030405060708090a0b0c0d0e0f", "mgmt_network_id": "n1" }],
            "setting": [{ "key": "radio_ai", "site_id": "s1", "radios_configuration": [{ "radio": "na", "channel_width": 40 }] }],
            "apgroup": [{ "_id": "g1", "for_wlanconf": true, "device_macs": ["02:00:00:00:00:01", "02:00:00:00:00:02"] }],
            "wlanconf": [{ "name": "Home", "broadcasting_aps": ["02:00:00:00:00:01"] }],
            "clients": [{ "mac": "aa:bb:cc:00:00:01", "fixed_ap_enabled": true, "fixed_ap_mac": "02:00:00:00:00:01" }],
            "config_meta": [{ "mac": "02:00:00:00:00:01" }],
        })
    }

    fn inform() -> Value {
        json!({
            "mac": "02:00:00:00:00:09", "model": "U6M", "version": "8.8.11", "ip": "192.0.2.9", "hostname": "U6-Mesh", "default": true,
            "radio_table": [
                { "name": "wifi0", "radio": "ng", "nss": 2, "max_txpower": 22, "min_txpower": 6, "radio_caps": 16404, "builtin_ant_gain": 3 },
                { "name": "wifi1", "radio": "na", "nss": 4, "has_ht160": true, "is_11ax": true, "builtin_ant_gain": 5 },
            ],
        })
    }

    #[test]
    fn keys_come_from_the_settings_then_the_key_file() {
        let s = state();
        let keys = KeyStore::default();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        assert_eq!(device_key(Some(&s), &keys, &ap), Some(([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], false)));
        assert_eq!(device_key(Some(&s), &keys, &"02:00:00:00:00:09".parse().unwrap()), None, "not in the settings: not ours");
        let mut file = KeyStore::default();
        file.insert("02:00:00:00:00:09", "ffffffffffffffffffffffffffffffff").unwrap();
        assert!(device_key(Some(&s), &file, &"02:00:00:00:00:09".parse().unwrap()).is_none(), "a key alone does not make an AP ours");
        assert!(device_key(None, &file, &"02:00:00:00:00:09".parse().unwrap()).is_some(), "before an import, the key file decides");
        let mut padded = state();
        let key = device_doc(&padded, &ap).unwrap()["x_authkey"].as_str().unwrap().to_string();
        device_doc_mut(&mut padded, &ap).unwrap()["x_authkey"] = json!(format!(" {key}\n"));
        assert_eq!(device_key(Some(&padded), &keys, &ap), device_key(Some(&s), &keys, &ap), "whitespace around a stored key is ignored");
        device_doc_mut(&mut padded, &ap).unwrap()["x_aes_gcm"] = json!(true);
        assert_eq!(device_key(Some(&padded), &keys, &ap).map(|k| k.1), Some(true), "the record's AES-GCM pin comes with it");
    }

    #[test]
    fn one_adoption_edit_at_a_time_per_ap() {
        let live = RwLock::new(Live::default());
        let (ap, other): (Mac, Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        let claim = Claim::take(&live, ap).ok().unwrap();
        assert!(Claim::take(&live, ap).is_err(), "a second adoption waits for the first's edit");
        let _other = Claim::take(&live, other).ok().unwrap();
        drop(claim);
        assert!(!live.read().unwrap().adoption.starting.contains(&ap));
        assert!(Claim::take(&live, ap).is_ok());
    }

    #[test]
    fn a_forgotten_ap_may_miss_an_inform_before_its_forget_is_finished() {
        let longest = crate::active::MAX_INFORM_INTERVAL;
        assert!(FORGET_TIMEOUT > 2 * longest && FORGET_TIMEOUT < longest * crate::engine::OFFLINE_INTERVALS, "{FORGET_TIMEOUT}");
    }

    #[tokio::test]
    async fn only_the_forget_that_removed_the_record_tells_of_it() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let mut s = state();
        // A stand-in for the engine: edits apply to `s`, everything else is passed on.
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(i) = rx.recv().await {
                match i {
                    Input::EditState { edit, done, .. } => drop(done.send(edit(&mut s))),
                    Input::Forget { .. } => seen_tx.send("forget").unwrap(),
                    Input::Note(e) => seen_tx.send(e.kind.as_str()).unwrap(),
                    _ => {}
                }
            }
        });
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        assert!(finish_forget(&tx, mac, false).await.is_ok());
        assert_eq!(finish_forget(&tx, mac, false).await.err().map(|e| e.0), Some(axum::http::StatusCode::NOT_FOUND));
        drop(tx);
        let mut got = Vec::new();
        while let Some(x) = seen.recv().await {
            got.push(x);
        }
        assert_eq!(got, ["forget", "ap_forgotten"], "the second forget found no record");
    }

    #[tokio::test]
    async fn a_forget_whose_record_left_meanwhile_still_ends_at_the_timeout_or_inform() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        // An import since left the AP out, but apctl still lists it.
        let mut s = json!({ "devices": [], "setting": [] });
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let live = RwLock::new(Live { state: Some(Arc::new(s.clone())), ..Live::default() });
        live.write().unwrap().known_devices.insert(mac, crate::engine::KnownDevice { last_seen: 2, ..Default::default() });
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(i) = rx.recv().await {
                match i {
                    Input::EditState { edit, done, .. } => drop(done.send(edit(&mut s))),
                    Input::Forget { .. } => seen_tx.send("forget".to_string()).unwrap(),
                    Input::Note(e) => seen_tx.send(format!("{}:{}", e.kind.as_str(), e.data["reset"])).unwrap(),
                    _ => {}
                }
            }
        });
        complete_forget(&tx, &live, mac, false).await;
        // Once forgotten (the engine's forget drops the listing), a second finish tells of nothing.
        live.write().unwrap().known_devices.remove(&mac);
        complete_forget(&tx, &live, mac, false).await;
        // At the inform the same: told of as reset.
        live.write().unwrap().known_devices.insert(mac, crate::engine::KnownDevice { last_seen: 2, ..Default::default() });
        complete_forget(&tx, &live, mac, true).await;
        drop(tx);
        let mut got = Vec::new();
        while let Some(x) = seen.recv().await {
            got.push(x);
        }
        assert_eq!(got, ["forget", "ap_forgotten:false", "forget", "ap_forgotten:true"]);
    }

    #[test]
    fn an_ap_listed_without_a_record_can_be_forgotten() {
        let mut live = Live { state: Some(Arc::new(state())), ..Live::default() };
        let (ours, gone): (Mac, Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        assert_eq!(ToForget::of(&live, &ours).ok(), Some(ToForget::Record { online: false }));
        assert_eq!(ToForget::of(&live, &gone).err().map(|e| e.0), Some(axum::http::StatusCode::NOT_FOUND), "not known at all");
        // Stored from an earlier run, its record since left out by an import.
        let known = crate::engine::KnownDevice { last_seen: 2, offline: true, ..Default::default() };
        live.known_devices.insert(gone, known);
        assert_eq!(ToForget::of(&live, &gone).ok(), Some(ToForget::Listed));
    }

    #[test]
    fn a_new_radio_starts_at_the_sites_width_capped_by_the_radio() {
        let radios = json!({ "radio_table": [
            { "name": "wifi0", "radio": "ng", "is_11ax": true },
            { "name": "wifi1", "radio": "na", "is_11ac": true },
            { "name": "wifi2", "radio": "6e", "has_ht160": true, "is_11ax": true },
        ] });
        let widths = |s: &Value| radio_table(s, &radios).iter().map(|r| r["ht"].as_i64().unwrap()).collect::<Vec<_>>();
        // None configured: each band's own default, at most what the radio does.
        assert_eq!(widths(&json!({})), [20, 80, 160]);
        // Imports keep the site's widths as strings.
        let s = json!({ "setting": [{ "key": "radio_ai", "radios_configuration": [{ "radio": "ng", "channel_width": "40" }, { "radio": "na", "channel_width": "160" }, { "radio": "6e", "channel_width": 80 }] }] });
        assert_eq!(widths(&s), [40, 80, 80], "an 802.11ac radio does 80 MHz at most");
        // A Wi-Fi 7 radio keeps its 320 MHz flag in the record, which the render caps its width by.
        let wifi7 = json!({ "radio_table": [{ "name": "wifi2", "radio": "6e", "has_ht160": true, "has_eht320": true, "is_11ax": true }] });
        let r = &radio_table(&json!({ "setting": [{ "key": "radio_ai", "radios_configuration": [{ "radio": "6e", "channel_width": 320 }] }] }), &wifi7)[0];
        assert_eq!((r["ht"].as_i64(), r["has_eht320"].as_bool()), (Some(320), Some(true)));
    }

    #[test]
    fn adopting_creates_a_record_with_a_new_key_and_radios() {
        let mut s = state();
        adopt_device(&mut s, &"02:00:00:00:00:09".parse().unwrap(), &inform()).unwrap();
        let d = device_doc(&s, &"02:00:00:00:00:09".parse().unwrap()).unwrap().clone();
        assert_eq!(d["x_authkey"].as_str().unwrap().len(), 32);
        assert_ne!(d["x_authkey"], s["devices"][0]["x_authkey"]);
        assert_eq!(d["syslog_key"].as_str().unwrap().len(), 64);
        assert_eq!((d["site_id"].as_str(), d["mgmt_network_id"].as_str(), d["name"].as_str()), (Some("s1"), Some("n1"), Some("U6-Mesh")));
        assert_eq!(d["radio_table"][1]["ht"], 40, "the site's default width");
        assert_eq!(d["radio_table"][0]["ht"], 20, "none set for 2.4 GHz: its own default");
        assert_eq!((d["radio_table"][0]["channel"].as_str(), d["radio_table"][1]["has_ht160"].as_bool()), (Some("auto"), Some(true)));
        // Adopting again keeps the record, with new keys (the old one went out under the factory key).
        let mac: Mac = "02:00:00:00:00:09".parse().unwrap();
        adopt_device(&mut s, &mac, &inform()).unwrap();
        assert_eq!(s["devices"].as_array().unwrap().len(), 2);
        let again = device_doc(&s, &mac).unwrap();
        assert_eq!((again["name"].as_str(), again["x_authkey"].as_str().unwrap().len()), (Some("U6-Mesh"), 32));
        assert!(again["x_authkey"] != d["x_authkey"] && again["syslog_key"] != d["syslog_key"]);
        // A reset AP takes up AES-GCM again, as with the official controller.
        device_doc_mut(&mut s, &mac).unwrap()["x_aes_gcm"] = json!(true);
        adopt_device(&mut s, &mac, &inform()).unwrap();
        assert!(device_doc(&s, &mac).unwrap().get("x_aes_gcm").is_none());
        // The SSH host key an inform reports is kept, and a reset AP's new one replaces it.
        let reporting = |fp: &str| {
            let mut p = inform();
            p["fingerprint"] = json!(fp);
            pending_inform(&p)
        };
        let mac2: Mac = "02:00:00:00:00:0a".parse().unwrap();
        adopt_device(&mut s, &mac2, &reporting("SHA256:first")).unwrap();
        assert_eq!(device_doc(&s, &mac2).unwrap()["x_ssh_hostkey_fingerprint"], "SHA256:first");
        adopt_device(&mut s, &mac2, &reporting("SHA256:after-reset")).unwrap();
        assert_eq!(device_doc(&s, &mac2).unwrap()["x_ssh_hostkey_fingerprint"], "SHA256:after-reset");
        adopt_device(&mut s, &mac2, &inform()).unwrap();
        assert_eq!(device_doc(&s, &mac2).unwrap()["x_ssh_hostkey_fingerprint"], "SHA256:after-reset", "none reported: the kept one stays");
    }

    #[test]
    fn an_ap_adopted_into_settings_without_aps_gets_the_sites_record_and_config() {
        let mut s = json!({
            "sites": [{ "_id": "s0", "name": "super" }, { "_id": "s1", "name": "default" }],
            "devices": [], "wlanconf": [], "networkconf": [], "apgroup": [],
            "setting": [{ "key": "super_mgmt" }, { "key": "mgmt", "site_id": "s1" }, { "key": "radio_ai", "site_id": "s1", "radios_configuration": [{ "radio": "na", "channel_width": 40 }] }],
        });
        let mac: Mac = "02:00:00:00:00:09".parse().unwrap();
        adopt_device(&mut s, &mac, &inform()).unwrap();
        let d = device_doc(&s, &mac).unwrap();
        assert_eq!((d["site_id"].as_str(), d["radio_table"][1]["ht"].as_i64()), (Some("s1"), Some(40)), "the site its settings name, and its width");
        let input = apcfg::Input { state: &s, device_mac: "02:00:00:00:00:09", inform: Some(&inform()), cfgversion: "1", controller: &Default::default() };
        assert!(apcfg::render_mgmt(&input, Some("0123456789abcdef0123456789abcdef")).unwrap().contains("\nauthkey="));
        // With no settings naming a site: the only site that is not `super`, else `default`.
        let bare = |sites: Value| crate::settings::site_id(&json!({ "sites": sites, "devices": [] })).map(str::to_string);
        assert_eq!(bare(json!([{ "_id": "s0", "name": "super" }, { "_id": { "$oid": "s2" }, "name": "Home" }])).as_deref(), Some("s2"));
        assert_eq!(bare(json!([{ "_id": "s0", "name": "super" }, { "_id": "s3", "name": "Home" }, { "_id": "s1", "name": "default" }])).as_deref(), Some("s1"));
        assert_eq!(bare(json!([{ "_id": "s0", "name": "super" }])), None);
    }

    #[test]
    fn a_record_takes_its_details_from_an_inform_but_keeps_its_name() {
        let mut d = json!({ "name": "Hall" });
        fill_from_inform(&mut d, &inform());
        assert_eq!((d["name"].as_str(), d["model"].as_str(), d["ip"].as_str()), (Some("Hall"), Some("U6M"), Some("192.0.2.9")));
        let mut d = json!({});
        fill_from_inform(&mut d, &json!({ "hostname": null, "serial": null }));
        assert_eq!(d, json!({}), "nothing written for what the inform leaves out");
    }

    #[test]
    fn a_new_ap_joins_the_channel_locks_of_its_ssids() {
        let wlan = |groups: Value| json!({ "name": "Things", "wlan_bands": ["2g"], "iot_channel_lock": true, "ap_group_ids": groups, "site_id": "s1" });
        let mut s = state();
        s["devices"][0]["radio_table"] = json!([{ "radio": "ng", "channel": 1 }]);
        s["apgroup"] = json!([{ "_id": "all", "attr_hidden_id": "default", "site_id": "s1" }, { "_id": "g1", "for_wlanconf": true, "device_macs": ["02:00:00:00:00:01"], "site_id": "s1" }]);
        // A locked SSID on every AP: the new one goes to 6, and the others are left as they are.
        s["wlanconf"] = json!([wlan(json!(["all"]))]);
        let mac: Mac = "02:00:00:00:00:09".parse().unwrap();
        let what = adopt_device(&mut s, &mac, &inform()).unwrap();
        assert!(what.ends_with("; AP U6-Mesh: 2.4 GHz channel 6"), "{what}");
        let d = device_doc(&s, &mac).unwrap();
        assert_eq!((d["radio_table"][0]["channel"].as_str(), d["radio_table"][1]["channel"].as_str()), (Some("6"), Some("auto")));
        assert_eq!(s["devices"][0]["radio_table"][0]["channel"], 1);
        // One on other APs only: the new one stays on auto.
        let mut s = state();
        s["apgroup"] = json!([{ "_id": "g1", "for_wlanconf": true, "device_macs": ["02:00:00:00:00:01"], "site_id": "s1" }]);
        s["wlanconf"] = json!([wlan(json!(["g1"]))]);
        adopt_device(&mut s, &mac, &inform()).unwrap();
        assert_eq!(device_doc(&s, &mac).unwrap()["radio_table"][0]["channel"], "auto");
    }

    #[test]
    fn forgetting_removes_every_mention() {
        let mut s = state();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        s["devices"][0]["name"] = json!("Hall");
        s["wlanconf"][0]["mdns_proxy_custom"] = json!([{ "ap_scope_mode": "specific", "ap_macs": ["02:00:00:00:00:01", "02:00:00:00:00:02"] }, { "ap_scope_mode": "all" }]);
        assert_eq!(remove_device(&mut s, &ap).unwrap(), "forgot AP Hall (02:00:00:00:00:01)");
        assert!(s["devices"].as_array().unwrap().is_empty());
        assert_eq!(s["apgroup"][0]["device_macs"], json!(["02:00:00:00:00:02"]));
        assert_eq!(s["wlanconf"][0]["broadcasting_aps"], json!([]));
        assert_eq!(s["wlanconf"][0]["mdns_proxy_custom"][0]["ap_macs"], json!(["02:00:00:00:00:02"]));
        assert!(s["wlanconf"][0]["mdns_proxy_custom"][1].get("ap_macs").is_none());
        assert_eq!(s["clients"][0]["fixed_ap_enabled"], false);
        assert!(s["config_meta"].as_array().unwrap().is_empty());
        assert!(remove_device(&mut s, &ap).is_err());
        assert!(device_doc_mut(&mut state(), &ap).is_some());
        assert_eq!(remove_device(&mut state(), &ap).unwrap(), "forgot AP 02:00:00:00:00:01", "no name: the MAC");
    }

    #[test]
    fn pending_aps_are_listed_and_expire() {
        let mut live = Live::default();
        let mut big = inform();
        big["sys_stats"] = json!({ "loadavg_1": "0.1" });
        big["radio_table"][0]["scan_table"] = json!([{ "bssid": "x" }]);
        assert!(note(&mut live, pending_inform(&big), 100, SRC));
        assert!(!note(&mut live, pending_inform(&big), 110, SRC), "only new the first time");
        let p = &live.adoption.pending[&"02:00:00:00:00:09".parse().unwrap()];
        assert_eq!((p.first_seen, p.heard, p.payload["model"].as_str()), (100, mono(110), Some("U6M")));
        // Listed with what the adoption page shows of it.
        let v = serde_json::to_value(p.view()).unwrap();
        assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), ["first_seen", "hostname", "ip", "known", "mac", "model", "model_display", "version"]);
        assert_eq!((&v["mac"], &v["model"], &v["first_seen"]), (&json!("02:00:00:00:00:09"), &json!("U6M"), &json!(100)));
        // Only what adoption reads is kept, and a record built from it is the same.
        assert!(p.payload.get("sys_stats").is_none() && p.payload["radio_table"][0].get("scan_table").is_none());
        let mac = "02:00:00:00:00:09".parse().unwrap();
        let (mut a, mut b) = (new_device(&state(), &p.payload, &mac), new_device(&state(), &inform(), &mac));
        for d in [&mut a, &mut b] {
            for k in ["x_authkey", "syslog_key", "cfgversion", "adopted_at"] {
                d[k] = Value::Null;
            }
        }
        assert_eq!(a, b);
        expire(&mut live, clock::Reading::awake(110 + 599, mono(110 + 599)));
        assert_eq!(live.adoption.pending.len(), 1);
        expire(&mut live, clock::Reading::awake(110 + 600, mono(110 + 600)));
        assert!(live.adoption.pending.is_empty());
    }

    const SRC: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));

    /// The monotonic clock `t` seconds after the tests' first reading of it.
    fn mono(t: Ts) -> std::time::Instant {
        static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(std::time::Instant::now) + std::time::Duration::from_secs(t as u64)
    }

    /// An inform of a pending AP apctl never had, heard at `t` by the wall clock and by [`mono`].
    fn note(live: &mut Live, payload: Value, t: Ts, source: IpAddr) -> bool {
        note_pending(live, payload, false, t, mono(t), source)
    }

    #[tokio::test]
    async fn a_jump_of_the_wall_clock_frees_no_pending_place_and_hides_none() {
        let (s, _engine, _dir) = crate::api::tests::state();
        let ap = |n: u8| {
            let mut p = inform();
            p["mac"] = json!(format!("02:00:00:00:00:{n:02x}"));
            pending_inform(&p)
        };
        // Four listed from one source ten seconds ago, then the wall clock jumps ten minutes ahead
        // (the host suspended, or the clock set): no time passed for them by the monotonic clock.
        let (heard, now) = (std::time::Instant::now().checked_sub(std::time::Duration::from_secs(10)).unwrap(), clock::now_ts());
        let before = now - 600 - 10;
        {
            let mut live = s.live.write().unwrap();
            for n in 0..4 {
                assert!(note_pending(&mut live, ap(n), false, before, heard, SRC));
            }
            // Before the engine's next input a fifth AP of the source informs: it takes no place, so none is pushed out and announced again.
            assert!(!note_pending(&mut live, ap(4), false, now, std::time::Instant::now(), SRC));
            for n in 0..4 {
                assert!(!note_pending(&mut live, ap(n), false, now, std::time::Instant::now(), SRC), "{n}");
            }
            assert_eq!(live.adoption.pending.values().map(|p| p.first_seen).collect::<Vec<_>>(), [before; 4], "listed since before the jump");
        }
        // The page lists all four.
        let Json(v) = pending(State(s)).await;
        let listed: Vec<&str> = v["pending"].as_array().unwrap().iter().map(|p| p["mac"].as_str().unwrap()).collect();
        assert_eq!(listed, ["02:00:00:00:00:00", "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"]);
    }

    #[test]
    fn only_short_values_of_a_pending_inform_are_kept() {
        let mut big = inform();
        big["model"] = json!("é".repeat(100));
        big["hostname"] = json!({ "nested": "x".repeat(1000) });
        big["serial"] = json!(["a", "b"]);
        big["radio_table"][0]["name"] = json!(vec![0; 1000]);
        let p = pending_inform(&big);
        assert_eq!(p["model"].as_str().unwrap(), "é".repeat(32), "cut at 64 bytes, between characters");
        assert!(p.get("hostname").is_none() && p.get("serial").is_none() && p["radio_table"][0].get("name").is_none());
        assert_eq!((p["radio_table"][1]["has_ht160"].as_bool(), p["radio_table"][0]["nss"].as_i64()), (Some(true), Some(2)));
    }

    #[test]
    fn one_address_cannot_fill_the_pending_list() {
        let mut live = Live::default();
        let ap = |n: usize| {
            let mut p = inform();
            p["mac"] = json!(format!("02:00:00:00:{:02x}:{:02x}", n / 256, n % 256));
            pending_inform(&p)
        };
        let v6 = |last: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last));
        let listed = |live: &Live| live.adoption.pending.keys().map(Mac::to_string).collect::<Vec<_>>();
        // Each address of a /64 counts as the same sender: its first few are listed, the rest wait unlisted.
        for n in 0..10 {
            assert_eq!(note(&mut live, ap(n), n as Ts, v6(n as u16)), n < 4, "{n}");
        }
        assert_eq!(listed(&live), ["02:00:00:00:00:00", "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"]);
        // Six APs informing in turn every 10 s from one address: no new one is listed but as a place turns, every
        // PENDING_TURN at most from the last taken (the fourth, at 3), to the next to inform, in the place of the one
        // heard from longest ago.
        let mut turned = Vec::new();
        for t in (10..300).step_by(10) {
            for n in 0..6 {
                if note(&mut live, ap(n), t + n as Ts, v6(n as u16)) {
                    turned.push((t + n as Ts, n));
                }
            }
        }
        assert_eq!(turned, [(124, 4), (245, 5)]);
        assert_eq!(listed(&live), ["02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04", "02:00:00:00:00:05"]);
        assert_eq!(live.adoption.pending[&"02:00:00:00:00:02".parse().unwrap()].first_seen, 2, "listed since its first inform");
        // One adopted (or gone quiet for two minutes): the next to inform takes its place.
        live.adoption.pending.remove(&"02:00:00:00:00:02".parse().unwrap());
        assert!(note(&mut live, ap(0), 300, v6(0)));
        assert!(!note(&mut live, ap(1), 301, v6(1)));
        assert!(note(&mut live, ap(1), 293 + PENDING_QUIET.as_secs() as Ts, v6(1)), "the quietest has not informed since 293");
        assert!(!live.adoption.pending.contains_key(&"02:00:00:00:00:03".parse().unwrap()));
        // A full list makes room only by dropping one gone quiet, the one heard from longest ago.
        let mut live = Live::default();
        for n in 0..MAX_PENDING {
            note(&mut live, ap(n), 1000 + n as Ts, IpAddr::V4(std::net::Ipv4Addr::from(n as u32)));
        }
        assert!(!note(&mut live, ap(MAX_PENDING), 1000 + MAX_PENDING as Ts, SRC), "every one listed is still heard from");
        assert!(note(&mut live, ap(MAX_PENDING), 5000, SRC));
        assert_eq!(live.adoption.pending.len(), MAX_PENDING);
        assert!(!live.adoption.pending.contains_key(&"02:00:00:00:00:00".parse().unwrap()));
    }

    #[test]
    fn made_up_aps_cannot_keep_a_real_one_behind_their_address_unlisted_for_good() {
        let mut live = Live::default();
        let ap = |n: usize| {
            let mut p = inform();
            p["mac"] = json!(format!("02:00:00:00:00:{n:02x}"));
            pending_inform(&p)
        };
        let v6 = |last: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last));
        let real: Mac = "02:00:00:00:00:09".parse().unwrap();
        // Four made up from one /64, each informing every 60 s, then a real AP from it informing every 10 s from 305.
        let (mut turns, mut out, mut longest_out) = (Vec::new(), None, 0);
        for t in 0..3000 {
            let fake = (t % 60 < 4).then_some((t % 60) as usize);
            let from_real = t >= 305 && t % 10 == 5;
            for n in fake.into_iter().chain(from_real.then_some(9)) {
                if note(&mut live, ap(n), t, v6(n as u16 + 1)) {
                    turns.push(t);
                }
            }
            if from_real {
                match (live.adoption.pending.contains_key(&real), out) {
                    (true, Some(since)) => (out, longest_out) = (None, longest_out.max(t - since)),
                    (false, None) => out = Some(t),
                    _ => {}
                }
            }
        }
        // It is listed at its first inform: the four took their places over PENDING_TURN before.
        assert_eq!(turns[..5], [0, 1, 2, 3, 305]);
        // Its place turns with the others' (it can be the one heard from longest ago), but no turn comes within
        // PENDING_TURN of the last, and it is never kept out longer than a turn and its own interval.
        let turn = PENDING_TURN.as_secs() as Ts;
        assert!(turns[4..].windows(2).all(|w| w[1] - w[0] >= turn), "{turns:?}");
        assert!(turns.len() > 10, "{turns:?}");
        assert!(longest_out <= turn + 10, "{longest_out}");
    }

    #[test]
    fn an_ap_the_settings_have_takes_a_strangers_place_at_once_but_not_one_of_theirs() {
        let mut live = Live::default();
        let ap = |n: usize| {
            let mut p = inform();
            p["mac"] = json!(format!("02:00:00:00:00:{n:02x}"));
            pending_inform(&p)
        };
        let has = |live: &Live, n: usize| live.adoption.pending.contains_key(&format!("02:00:00:00:00:{n:02x}").parse().unwrap());
        // Four strangers from one address listed at 0..=3, keeping their places.
        for n in 0..4 {
            assert!(note(&mut live, ap(n), n as Ts, SRC));
        }
        // Six APs of the site's, reset, behind the same address, informing in turn every 20 s, 10 s after the strangers:
        // the first four take the strangers' places at once, the one heard from longest ago each time, and the strangers
        // none back.
        let mut listed = Vec::new();
        for t in (20..140).step_by(20) {
            for n in 0..4 {
                assert!(!note(&mut live, ap(n), t + n as Ts, SRC) || t == 20);
            }
            for n in 10..16 {
                let at = t + n as Ts;
                if note_pending(&mut live, ap(n), true, at, mono(at), SRC) {
                    listed.push((at, n));
                }
            }
        }
        assert_eq!(listed, [(30, 10), (31, 11), (32, 12), (33, 13)]);
        assert!((0..4).all(|n| !has(&live, n)) && (10..14).all(|n| has(&live, n)));
        // The two left wait for a place to turn, as a stranger does: PENDING_TURN after the last was taken.
        let turn = PENDING_TURN.as_secs() as Ts;
        assert!(!note_pending(&mut live, ap(14), true, 33 + turn - 1, mono(33 + turn - 1), SRC));
        assert!(note_pending(&mut live, ap(14), true, 33 + turn, mono(33 + turn), SRC));
        assert!(!note_pending(&mut live, ap(15), true, 34 + turn, mono(34 + turn), SRC));
        assert!(!has(&live, 10), "the one heard from longest ago");
    }

    #[test]
    fn no_sources_can_hold_a_full_pending_list_against_another() {
        let mut live = Live::default();
        let ap = |n: usize| {
            let mut p = inform();
            p["mac"] = json!(format!("02:00:00:00:{:02x}:{:02x}", n / 256, n % 256));
            pending_inform(&p)
        };
        let from = |s: usize| IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, s as u8));
        let held = |live: &Live, s: usize| live.adoption.pending.values().filter(|p| p.source == from(s)).count();
        // 25 sources list four made-up APs each, and keep them heard from: each informs every 60 s.
        let fakes = |live: &mut Live, t: Ts| (0..100).filter(|&n| note(live, ap(n), t + (n / 2) as Ts, from(n / 4))).count();
        assert_eq!(fakes(&mut live, 0), 100);
        assert_eq!(fakes(&mut live, 60), 0);
        // A real AP from a 26th source is listed, in the place of the entry heard from longest ago of a source with four.
        let real = 1000;
        assert!(note(&mut live, ap(real), 100, from(25)));
        assert_eq!((live.adoption.pending.len(), held(&live, 0)), (MAX_PENDING, 3), "the place of 02:00:00:00:00:00, heard from at 60");
        // The AP it dropped, informing again, takes no place back, nor does any other: no churn.
        for t in (120..1200).step_by(60) {
            assert_eq!(fakes(&mut live, t), 0, "at {t}");
            assert!(!note(&mut live, ap(real), t + 30, from(25)));
        }
        assert!(live.adoption.pending.contains_key(&ap(real)["mac"].as_str().unwrap().parse().unwrap()));
        // A flood from one source takes places only until it holds within one of the most, never one of the real AP's.
        let flooded = (2000..2050).filter(|&n| note(&mut live, ap(n), 1200, from(26))).count();
        assert_eq!((flooded, held(&live, 26), held(&live, 25)), (3, 3, 1));
        assert!((0..25).all(|s| held(&live, s) >= 3), "each fake source keeps at least three");
        // In a list of a hundred sources with one each, a new source takes none.
        let mut live = Live::default();
        for n in 0..MAX_PENDING {
            note(&mut live, ap(n), 1000 + n as Ts, from(n));
        }
        assert_eq!((3000..3020).filter(|&n| note(&mut live, ap(n), 1100, SRC)).count(), 0);
    }

    #[test]
    fn the_forget_loop_waits_for_the_engine_after_a_jump_at_most_two_minutes() {
        let base = std::time::Instant::now();
        let at = |wall: Ts, mono: u64| clock::Reading::awake(wall, base + std::time::Duration::from_secs(mono));
        let mut rounds = Rounds::new(at(0, 0));
        assert!(rounds.judge(at(10, 10), 0));
        // Fifteen minutes skipped; the engine never handles it (or handled only an earlier one).
        for mono in [20, 30, 120] {
            assert!(!rounds.judge(at(mono as Ts + 900, mono), 5), "at {mono}");
        }
        assert!(rounds.judge(at(1040, 140), 5), "two minutes after it was found");
        assert!(rounds.judge(at(1050, 150), 5), "and on, without waiting again");
        // A step back is not waited for: the times it leaves only look newer than they are.
        assert!(rounds.judge(at(1060 - 3600, 160), 1050), "set an hour back");
    }

    #[test]
    fn the_forget_loop_does_not_take_the_engines_late_handling_of_an_earlier_jump_for_a_later_one() {
        let base = std::time::Instant::now();
        let at = |wall: Ts, mono: u64| clock::Reading::awake(wall, base + std::time::Duration::from_secs(mono));
        // An earlier jump either way, handled by the engine 5 s after the round that finds it and 2 s before fifteen
        // minutes are skipped; the engine, busy, handles that one 8 s after the round that finds it.
        for first in [900, -3600] {
            let mut rounds = Rounds::new(at(0, 0));
            assert!(rounds.judge(at(10, 10), 0));
            assert_eq!(rounds.judge(at(20 + first, 20), 0), first < 0, "{first}: a step back is not waited for");
            assert!(!rounds.judge(at(30 + first + 900, 30), 25 + first), "{first}: the earlier one's handling does not count");
            assert!(rounds.judge(at(40 + first + 900, 40), 38 + first + 900), "{first}");
        }
    }

    #[test]
    fn while_the_forget_loop_waits_after_a_jump_it_still_drops_the_pending_aps_and_adoptions_timed_out() {
        // The wall clock as the monotonic one ([`mono`]) until a jump of fifteen minutes ahead, which the engine has not handled.
        let at = |wall: Ts, t: Ts| clock::Reading::awake(wall, mono(t));
        let (adopted, forgot): (Mac, Mac) = ("02:00:00:00:00:0a".parse().unwrap(), "02:00:00:00:00:0b".parse().unwrap());
        let mut live = Live::default();
        assert!(note(&mut live, pending_inform(&inform()), 0, SRC));
        live.adoption.adopting.insert(adopted, Adopting { since: 300, started: mono(300), kept_key: false });
        live.adoption.forgetting.insert(forgot, 585);
        let mut rounds = Rounds::new(at(580, 580));
        assert_eq!(rounds.run(&mut live, at(590, 590)), []);
        assert_eq!((live.adoption.pending.len(), live.adoption.adopting.len(), live.adoption.forgetting.len()), (1, 1, 1), "none timed out yet");
        // The next round, the pending AP 600 s and the adoption 300 s on by the monotonic clock.
        assert_eq!(rounds.run(&mut live, at(600 + 900, 600)), [], "the forget, overdue by the wall clock, waits for the engine");
        assert!(live.adoption.pending.is_empty(), "PENDING_TIMEOUT is up");
        assert!(live.adoption.adopting.is_empty(), "ADOPT_TIMEOUT is up");
        assert_eq!(live.adoption.forgetting.get(&forgot), Some(&585));
    }
}
