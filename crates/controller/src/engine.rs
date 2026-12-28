//! Turns decoded informs, controller replies and AP logs into stored metrics,
//! events and the live view the API serves.
//!
//! The engine runs as one task and shares the live view (`Live`) behind a lock.
//! It alone writes what the APs and the imported settings make of it: the devices,
//! clients, aliases, connected set, syslog attribution, last pushed configs and
//! settings. API handlers and active mode also change the per-AP queues in it
//! (commands, reprovision, scans, adoption, firmware jobs) under the same lock, so
//! those can change between two of the engine's reads. The API also subscribes to
//! a broadcast of changes.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use inform::Mac;
use rusqlite::types::Value as Sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;
use wire::cfgdiff;
use wire::keys::KeyStore;

use crate::model::{self, ClientSample, Snapshot, Ts};
use crate::store::{self, Db, PushedConfig, Write, Writer};

/// A client is considered gone once no full inform has listed it for this long.
pub const CLIENT_GRACE_SECS: Ts = 60;
/// An AP is offline after missing this many of its inform intervals.
pub const OFFLINE_INTERVALS: Ts = 4;
/// Nor sooner than this after its last inform, however short its interval.
const MIN_OFFLINE_SECS: Ts = 60;
const DEFAULT_INTERVAL: Ts = 15;
/// How often the engine is ticked by the wall clock (`Input::Tick`).
pub const TICK_SECS: Ts = 5;
const _: () = assert!(crate::clock::JUMP_SECS < MIN_OFFLINE_SECS, "a jump is told before an AP's silence counts");

/// Reads the clocks before each input (see `Engine::read_clock`): the wall clock with
/// the monotonic one, and the engine's time (see [`Engine::set_clock`]).
type ReadClock = Box<dyn Fn() -> (crate::clock::Reading, Option<Ts>) + Send>;

/// A change to the settings, applied by the engine: it edits, then says what
/// it changed in words (for the event and the config history).
pub type StateEdit = Box<dyn FnOnce(&mut Value) -> Result<String, String> + Send>;

pub enum Input {
    Inform { ts: Ts, payload: Value },
    /// Replace the imported controller settings (an `informdump import` snapshot).
    SetState { ts: Ts, state: Value },
    /// Store a new site's settings, only if there are none yet (an import or another
    /// new site may have come first). The stored settings being unreadable, only when
    /// `start_over` says to replace them; and `start_over` only then. `done` gets
    /// whether they were stored, or why not.
    StartSite { ts: Ts, state: Value, start_over: bool, done: tokio::sync::oneshot::Sender<Result<(), &'static str>> },
    /// Active mode: the section numbering a render allocated for an AP.
    SetConfigMeta { mac: Mac, meta: Value },
    /// Active mode: apctl itself sent this reply to an AP (a `setparam`, or a
    /// reply that sets its inform interval).
    Replied { ts: Ts, mac: Mac, payload: Value },
    /// Set or clear clients' aliases and notes (None clears), each within
    /// [`MAX_ALIAS`]/[`MAX_NOTE`] (see [`alias_error`]).
    SetAliases { ts: Ts, entries: Vec<AliasEdit> },
    /// A syslog datagram from an AP: `captured` in shadow mode (its time the capture's), else
    /// received by apctl's syslog listener (its time the wall clock's).
    Datagram { ts: Ts, src_ip: String, payload: Vec<u8>, captured: bool },
    Reply { ts: Ts, mac: Mac, payload: Value },
    Tick(Ts),
    DecodeError,
    /// A suspicious network found for the first time: record it, and report it
    /// as an event unless it was already acknowledged.
    ThreatFound { ts: Ts, kind: crate::threats::Kind, bssid: String, device_mac: Option<Mac>, data: Value, notify: bool },
    /// Record an event raised elsewhere (e.g. active mode sending an upgrade, a
    /// client blocked from the UI, a channel plan applied).
    Note(Event),
    /// Drop everything apctl keeps about a forgotten AP.
    Forget { ts: Ts, mac: Mac },
    /// Change the settings (apctl's copy of the controller settings), store
    /// them, and record the change; `done` gets what changed, or the refusal.
    EditState { ts: Ts, edit: StateEdit, done: tokio::sync::oneshot::Sender<Result<String, String>> },
    /// Change the firmware upgrade queue; `done` gets what changed.
    Firmware { op: crate::firmware::Op, done: tokio::sync::oneshot::Sender<crate::firmware::Changed> },
    /// Nothing to do: wakes an idle engine at exit, to see that it is closing.
    Wake,
}

/// The clock an input's time was read on (see `Engine::on_clock`). Outside shadow mode the two are one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeOn {
    /// The engine's: in shadow mode the capture's.
    Engine,
    Wall,
}

impl Input {
    /// The time it carries, if any (the one `Engine::on_clock` moves across a jump), and the
    /// clock it was read on. On the engine's: what the capture gives (an inform, a reply, a
    /// captured datagram; an inform in active mode is received, on the wall clock, which is
    /// then the engine's) and the ticks (the engine's time, or a replay's). On the wall
    /// clock's: what apctl receives or makes itself, in shadow mode too: the syslog listener's
    /// datagrams, the API's settings, aliases, edits, forgets and notes, the threat checks'
    /// findings, active mode's replies.
    fn ts_mut(&mut self) -> Option<(&mut Ts, TimeOn)> {
        match self {
            Input::Inform { ts, .. } | Input::Reply { ts, .. } | Input::Tick(ts) => Some((ts, TimeOn::Engine)),
            Input::Datagram { ts, captured, .. } => Some((ts, if *captured { TimeOn::Engine } else { TimeOn::Wall })),
            Input::SetState { ts, .. } | Input::StartSite { ts, .. } | Input::Replied { ts, .. } | Input::SetAliases { ts, .. } | Input::ThreatFound { ts, .. } | Input::Forget { ts, .. }
            | Input::EditState { ts, .. } => Some((ts, TimeOn::Wall)),
            Input::Note(e) => Some((&mut e.ts, TimeOn::Wall)),
            Input::SetConfigMeta { .. } | Input::DecodeError | Input::Firmware { .. } | Input::Wake => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogLine {
    pub ts: Ts,
    pub device_mac: Option<Mac>,
    pub src_ip: String,
    pub facility: Option<i64>,
    pub severity: Option<i64>,
    pub program: Option<String>,
    pub msg: String,
}

crate::model::named_enum! {
    /// What an event is about. The names are stored with each event and read
    /// by the UI, so a name never changes once used.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum EventKind {
        ApSeen = "ap_seen", ApOnline = "ap_online", ApOffline = "ap_offline", ApRestarted = "ap_restarted", ApFirmwareChanged = "ap_firmware_changed",
        ApIsolated = "ap_isolated", ApCrash = "ap_crash", ApProcessRestarted = "ap_process_restarted", ApScanDone = "ap_scan_done", ApEvent = "ap_event",
        DfsRadar = "dfs_radar", RogueAp = "rogue_ap", NetworkThreat = "network_threat", RadioChanged = "radio_changed",
        ConfigPushed = "config_pushed", ConfigApplied = "config_applied", DryrunCompared = "dryrun_compared",
        ApUpgradeSent = "ap_upgrade_sent", ApUpgradeStarted = "ap_upgrade_started", ApUpgradeProgress = "ap_upgrade_progress", ApUpgradeFailed = "ap_upgrade_failed",
        ApUpgraded = "ap_upgraded", ApInformFailed = "ap_inform_failed",
        ApPending = "ap_pending", ApAdopting = "ap_adopting", ApAdopted = "ap_adopted", ApForgotten = "ap_forgotten", ApHostKeyMismatch = "ap_host_key_mismatch",
        ApRestartRequested = "ap_restart_requested", ApProvisionRequested = "ap_provision_requested", ApTerminalOpened = "ap_terminal_opened",
        ClientConnected = "client_connected", ClientDisconnected = "client_disconnected", ClientConnectFailed = "client_connect_failed", ClientRoamed = "client_roamed",
        ClientRenamed = "client_renamed", ClientKicked = "client_kicked", ClientSteered = "client_steered", ClientWrongPassword = "client_wrong_password",
        ClientExperience = "client_experience", ClientReconnectRequested = "client_reconnect_requested", ClientBlocked = "client_blocked",
        ClientUnblocked = "client_unblocked", ClientRefused = "client_refused",
        SettingsImported = "settings_imported", SettingsChanged = "settings_changed", ChannelPlan = "channel_plan",
        ApFullScanRequested = "ap_full_scan_requested", ApFullScanDone = "ap_full_scan_done", ApFullScanStuck = "ap_full_scan_stuck",
        ApFullScanFailed = "ap_full_scan_failed", ApCaptureRequested = "ap_capture_requested", ApCaptureDone = "ap_capture_done",
        ApCaptureFailed = "ap_capture_failed",
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    pub ts: Ts,
    pub kind: EventKind,
    pub device_mac: Option<Mac>,
    pub client_mac: Option<Mac>,
    pub data: Value,
}

impl Event {
    /// An event about an AP.
    pub fn device(ts: Ts, kind: EventKind, mac: Mac, data: Value) -> Self {
        Event { ts, kind, device_mac: Some(mac), client_mac: None, data }
    }

    /// An event about a client.
    pub fn client(ts: Ts, kind: EventKind, client: Mac, data: Value) -> Self {
        Event { ts, kind, device_mac: None, client_mac: Some(client), data }
    }

    /// An event about a client on an AP.
    pub fn client_on(ts: Ts, kind: EventKind, ap: Mac, client: Mac, data: Value) -> Self {
        Event { ts, kind, device_mac: Some(ap), client_mac: Some(client), data }
    }

    /// An event about the whole site.
    pub fn site(ts: Ts, kind: EventKind, data: Value) -> Self {
        Event { ts, kind, device_mac: None, client_mac: None, data }
    }
}

/// Messages pushed to live subscribers (the UI's WebSocket, serialised once
/// for all of them by `api::live_json`).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveMsg {
    Device { mac: Mac },
    Clients,
    /// An event was stored: `{"type":"event","kind":...,"device_mac":...,"client_mac":...}`.
    /// The UI refetches the event lists that show it, so the rest is not sent along.
    Event(EventHead),
    /// Syslog lines were stored: `{"type":"log","device_mac":...}`, at most
    /// once a second per AP. The UI refetches the lines it shows, so the text
    /// is not sent along.
    Log { device_mac: Option<Mac> },
    /// Boxed: an alert is far larger than the other messages.
    Alert(Box<crate::alerts::AlertMsg>),
}

/// What the UI is told of an event (see `LiveMsg::Event`). Without the data,
/// which can be large (a crash dump), as every subscriber gets its own copy.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct EventHead {
    pub kind: EventKind,
    pub device_mac: Option<Mac>,
    pub client_mac: Option<Mac>,
}

/// An AP as the live view holds it. Its page is sent this, without the fields only the
/// engine and the other modules read (`skip_serializing`).
#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    pub snapshot: Snapshot,
    pub online: bool,
    pub last_seen: Ts,
    /// Inform interval most recently requested by the controller.
    pub interval: Ts,
    /// Time of the last inform that included the client list.
    #[serde(skip_serializing)]
    pub last_full_inform: Ts,
    #[serde(skip_serializing)]
    pub last_config_push: Option<Ts>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientView {
    /// The sample from its AP's last full inform, shared with that AP's snapshot.
    pub sample: Arc<ClientSample>,
    pub connected: bool,
    pub first_seen: Ts,
    pub last_seen: Ts,
    /// When its association started, on the clock that counts a suspend
    /// ([`crate::clock::Boot`]): when the listing that set the view was received
    /// (`Engine::boot_of`) less the client's uptime, so a step of the wall clock either way,
    /// or a suspend of the host while the APs' clocks ran on, leaves it comparable with
    /// another AP's listing (one set while a capture was replayed is moved onto the live
    /// feed's clock when it goes live: `Engine::read_clock`); none without an uptime (as a
    /// view restored from the database). See `left_out`.
    #[serde(skip)]
    pub assoc_start: Option<crate::clock::Boot>,
    /// The TX retry rate between its AP's last two listings of it, as a percentage to a tenth
    /// ([`retry_pct`]; 0 when nothing was sent between them, the last one's when they came in one
    /// second); none before a second listing of the association, and none once the client is let go
    /// (`disconnect`).
    pub tx_retry_pct: Option<f64>,
}

/// Declares `Counters` with one atomic per name, serialised as plain numbers.
macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// Running totals since start. Atomics, shared by the engine and the
        /// live view, so counting a syslog line takes no lock.
        #[derive(Debug, Default)]
        pub struct Counters {
            $(pub $name: AtomicU64,)*
        }

        impl Serialize for Counters {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeStruct;
                let mut out = s.serialize_struct("Counters", [$(stringify!($name)),*].len())?;
                $(out.serialize_field(stringify!($name), &self.$name.load(Ordering::Relaxed))?;)*
                out.end()
            }
        }
    };
}

// `syslog_dropped`: datagrams not taken (the engine's queue was full), and lines of
// taken ones not stored (past `SYSLOG_LINES_MAX`, or plain ones with the writer behind: see `Engine::datagram`).
counters!(informs, notifications, log_errors, replies, config_pushes, decode_errors, logs, events, syslog_dropped);

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// A name and note the user gave a client.
#[derive(Debug, Clone, Default)]
pub struct Alias {
    pub alias: Option<String>,
    pub note: Option<String>,
}

/// A client's new alias and note, as given (trimmed by the engine; empty clears).
#[derive(Debug)]
pub struct AliasEdit {
    pub mac: Mac,
    pub alias: Option<String>,
    pub note: Option<String>,
}

#[derive(Default)]
pub struct Live {
    pub devices: BTreeMap<Mac, DeviceView>,
    /// User-given client names, including clients not seen in this run.
    pub aliases: HashMap<Mac, Alias>,
    pub clients: BTreeMap<Mac, ClientView>,
    /// The MACs of the connected clients, kept by the engine with `clients`,
    /// so that no reader need walk the year of clients to find them.
    pub connected: std::collections::BTreeSet<Mac>,
    /// Also held by the engine, which counts without taking the lock.
    pub counters: Arc<Counters>,
    /// For attributing syslog: an AP's `hash_id` (see `syslog::hash_id`) and IP address.
    pub by_hash_id: HashMap<u64, Mac>,
    pub by_ip: HashMap<String, Mac>,
    /// APs known from the database before their first inform in this process
    /// (never also in `devices`: an AP's first inform moves it there).
    pub known_devices: HashMap<Mac, KnownDevice>,
    /// Imported controller settings (contain secrets: never serialised).
    pub state: Option<Arc<Value>>,
    pub state_imported_at: Option<Ts>,
    /// The stored settings did not parse at start, and this run (in shadow mode)
    /// went on without them (see `Engine::restore`).
    pub settings_unreadable: bool,
    /// Latest full inform per AP (capabilities and radios, for rendering).
    pub raw_informs: HashMap<Mac, Arc<Value>>,
    /// Firmware upgrades queued or in progress (one AP at a time).
    pub firmware: crate::firmware::Jobs,
    /// Commands waiting for each AP's next inform (restart, locate, kick...).
    pub commands: HashMap<Mac, std::collections::VecDeque<Value>>,
    /// APs to send their config again on the next inform.
    pub reprovision: std::collections::HashSet<Mac>,
    /// Quick scans (RF environment) asked of each AP and not finished yet.
    pub scans: HashMap<Mac, crate::channelai::Scan>,
    /// Each AP's latest full scan, kept after it ends (see `fullscan`).
    pub full_scans: HashMap<Mac, crate::fullscan::FullScan>,
    /// Packet captures, under way and done (see `packetcap`).
    pub captures: crate::packetcap::Captures,
    /// The spectrum analyser's reads of each AP: one under way (`None`), or when the last
    /// ended (see [`crate::spectral::in_use`]).
    pub spectral: HashMap<Mac, Option<std::time::Instant>>,
    /// APs waiting for adoption, being adopted or being forgotten.
    pub adoption: crate::adopt::Adoption,
    /// Last config pushed to each AP (by the other controller or by apctl),
    /// unredacted. Only kept in memory; the database has a redacted copy.
    /// Shared, so readers copy a pointer under the lock, not the config.
    pub last_config: HashMap<Mac, Arc<PushedConfig>>,
    /// The STUN socket (active mode), which connection requests are sent from.
    pub stun: Option<Arc<tokio::net::UdpSocket>>,
    /// Active mode: drops what it keeps of a forgotten AP (its config digest
    /// and AES-GCM pin). Called by the engine without the live view's lock.
    pub forget_managed: Option<ForgetFn>,
}

/// See `Live::forget_managed`.
pub type ForgetFn = Arc<dyn Fn(&Mac) + Send + Sync>;

impl Live {
    /// Records the AP's hash_id and address, for attributing syslog. An address
    /// or hash_id the AP no longer has is dropped: plain syslog from whichever
    /// host gets the address next is not the AP's.
    fn attribute(&mut self, a: &crate::model::ApSample) {
        if let Some(h) = a.hash_id.as_deref().and_then(crate::syslog::parse_hash_id) {
            self.set_hash_id(h, a.mac);
        }
        if let Some(ip) = &a.ip
            && self.by_ip.get(ip) != Some(&a.mac)
        {
            self.by_ip.retain(|_, m| *m != a.mac);
            self.by_ip.insert(ip.clone(), a.mac);
        }
    }

    /// Records `h` as the AP's syslog hash_id, its only one: one it had before
    /// is dropped.
    fn set_hash_id(&mut self, h: u64, mac: Mac) {
        if self.by_hash_id.get(&h) != Some(&mac) {
            self.by_hash_id.retain(|_, m| *m != mac);
            self.by_hash_id.insert(h, mac);
        }
    }

    /// The stored settings did not parse at start and no restore or import has
    /// brought any since: this run has no settings.
    pub fn without_settings(&self) -> bool {
        self.settings_unreadable && self.state.is_none()
    }

    /// The connected clients, by MAC.
    pub fn connected_clients(&self) -> impl Iterator<Item = (&Mac, &ClientView)> {
        self.connected.iter().filter_map(|m| self.clients.get_key_value(m)).filter(|(_, c)| c.connected)
    }

    /// Adds or replaces a client, keeping `connected` with it.
    pub fn put_client(&mut self, c: ClientView) {
        if c.connected {
            self.connected.insert(c.sample.mac);
        } else {
            self.connected.remove(&c.sample.mac);
        }
        self.clients.insert(c.sample.mac, c);
    }

    /// Fails unless `connected` holds exactly the clients marked connected.
    #[cfg(test)]
    pub fn assert_connected(&self) {
        let marked: std::collections::BTreeSet<Mac> = self.clients.iter().filter(|(_, c)| c.connected).map(|(m, _)| *m).collect();
        assert_eq!(self.connected, marked, "the connected set is out of step with the clients");
    }

    /// Drops what the live view keeps about a forgotten AP, except its clients
    /// (the engine disconnects those, with events). Every field is named, so a
    /// field added to `Live` has to be decided on here.
    fn forget_ap(&mut self, mac: &Mac) {
        let Live {
            devices, aliases: _, clients: _, connected: _, counters: _, by_hash_id, by_ip, known_devices, state: _, state_imported_at: _, settings_unreadable: _, raw_informs,
            firmware, commands, reprovision, scans, full_scans, spectral, adoption, last_config, stun: _, forget_managed: _,
            // Its captures' files are kept until they are pruned or deleted; one under way is given up in time.
            captures: _,
        } = self;
        devices.remove(mac);
        // Also what was restored from the database, or it could still be reported offline.
        known_devices.remove(mac);
        by_hash_id.retain(|_, m| m != mac);
        by_ip.retain(|_, m| m != mac);
        raw_informs.remove(mac);
        last_config.remove(mac);
        adoption.forgetting.remove(mac);
        adoption.adopting.remove(mac);
        // Nothing queued for it may reach it if it is adopted again.
        firmware.remove(mac);
        commands.remove(mac);
        reprovision.remove(mac);
        scans.remove(mac);
        full_scans.remove(mac);
        spectral.remove(mac);
    }
}

/// What the database remembers about an AP from a previous run: what tells
/// what happened while apctl was away, and what the device list shows of it.
#[derive(Debug, Clone, Default)]
pub struct KnownDevice {
    pub last_seen: Ts,
    pub uptime: Option<i64>,
    pub version: Option<String>,
    pub hostname: Option<String>,
    pub model: Option<String>,
    pub model_display: Option<String>,
    pub ip: Option<String>,
    /// Reported offline (an `ap_offline` event), and not back since.
    pub offline: bool,
}

pub type SharedLive = Arc<RwLock<Live>>;

type McastTypes = BTreeMap<Cow<'static, str>, crate::model::McastCounts>;

/// A sample's multicast counters by traffic type (none if it has none).
fn mcast_types(c: &ClientSample) -> &McastTypes {
    static NONE: McastTypes = BTreeMap::new();
    c.multicast.as_ref().map_or(&NONE, |m| &m.types)
}

/// Channel, width and power of one radio.
type RadioSettings = (Option<i64>, Option<i64>, Option<i64>);

/// An unchanged device, client or neighbour row is written again at most this
/// often, to move its `last_seen` on; a changed one is written at once (for a
/// neighbour, see `same_neighbor`). The database's `last_seen` (read at start,
/// and for APs not reporting since) can so lag the live view by this much.
const REFRESH_SECS: Ts = 60;
/// For a spectrum scan row and its `ts` (when the scan ran, its age taken from the
/// inform's time, so a second or two off from one inform to the next): a scan time
/// this far from the one written is another scan, written though its figures are the same.
const SCAN_TIME_SLACK: Ts = 30;
/// An unchanged spectrum row is written again this often (as any row, so that one a
/// lost batch held comes back), with the `ts` it had: its scan's, or, for a scan
/// reported without its age, the time it was first reported (an old scan so ages).
const SPECTRUM_REFRESH_SECS: Ts = 3600;
/// A spectrum row as written: its scan's time (if the AP gives its age), the `ts` it
/// is dated by (that, or when first reported), its figures, and its key in the table.
type ScanRow = (Option<Ts>, Ts, crate::model::SpectrumSample, ScanKey);

/// A scanned channel's key in the `spectrum` table: one row per channel and width, so a
/// scan measuring a channel at two widths (80 and 160 MHz) keeps both. No width is 20.
type ScanKey = (i64, i64);

fn scan_key(c: &crate::model::SpectrumSample) -> ScanKey {
    (c.channel, c.width.unwrap_or(20))
}

/// One `ap_scan_done` per radio whose scan results are new in this full inform (`new`,
/// at `ts`) since the AP's last one (`old`, at its time): the end of a quick scan,
/// however it was asked for. A full scan's results have their own event (see `fullscan`).
fn scans_renewed(ts: Ts, mac: Mac, (old, old_ts): (&Value, Ts), new: &Value, full_scan: Option<&crate::fullscan::FullScan>) -> Vec<Event> {
    // When each radio's newest results were made (`spectrum_table_time` is their age), a
    // radio listed more than once judged by its newest.
    let made = |p: &Value, at: Ts| {
        let mut out: std::collections::BTreeMap<String, Ts> = std::collections::BTreeMap::new();
        for r in p["radio_table"].as_array().into_iter().flatten() {
            if let (Some(radio), Some(age)) = (r["radio"].as_str(), r["spectrum_table_time"].as_i64()) {
                let e = out.entry(radio.to_string()).or_insert(at - age);
                *e = (*e).max(at - age);
            }
        }
        out
    };
    let before = made(old, old_ts);
    made(new, ts)
        .into_iter()
        .filter(|(radio, now)| before.get(radio).is_none_or(|b| *now > b + SCAN_TIME_SLACK) && !full_scan.is_some_and(|f| f.covers(*now)))
        .map(|(radio, _)| Event::device(ts, EventKind::ApScanDone, mac, json!({ "radio": radio })))
        .collect()
}
/// The longest interval a multicast rate is worked out over: a client's or a
/// network's sample further apart from the one before gives no rate. A raw
/// sample in `mcast_stats` so covers at most this long before it.
pub(crate) const MCAST_GAP: Ts = 120;

/// What was last written of the rows rewritten on every inform, and when.
/// Empty at start, so each row is written on its first inform of a run.
#[derive(Default)]
struct Written {
    devices: HashMap<Mac, Ts>,
    /// Connected clients only: one that reconnects is written anyway.
    clients: HashMap<Mac, Ts>,
    /// Per AP: each neighbour by BSSID.
    neighbors: HashMap<Mac, Rows<String, crate::model::NeighborSample>>,
    /// Per AP and radio, each channel's row as written, with its scan's time (if known).
    spectrum: HashMap<Mac, HashMap<String, Rows<ScanKey, ScanRow>>>,
}

/// Rows by key.
type Rows<K, T> = HashMap<K, Row<T>>;

/// A row as last written with the stamp it was written with, and when it was
/// last reported.
struct Row<T> {
    value: T,
    written: Ts,
    seen: Ts,
}

impl<T> Row<T> {
    fn new(value: T, ts: Ts, stamp: Ts) -> Self {
        Row { value, written: stamp, seen: ts }
    }

    /// Records `value` as reported at `ts`, with `stamp` the time its row
    /// carries (the report's time, or for a neighbour when the scan heard it);
    /// true if it is to be written: it is not the `same` as the one written
    /// (`same(written, value)`), or its stamp moved `every` seconds either way
    /// since it was last written. A neighbour's stamp may come a second
    /// earlier than the last one, from the AP's rounding.
    fn report(&mut self, value: T, ts: Ts, stamp: Ts, every: Ts, same: impl Fn(&T, &T) -> bool) -> bool {
        self.seen = ts;
        if same(&self.value, &value) && (stamp - self.written).abs() < every {
            return false;
        }
        self.value = value;
        self.written = stamp;
        true
    }
}

/// Records `value` as reported under its `key` at `ts` with `stamp` (see
/// `Row::report`): its row if it is to be written, as one new or not the `same`
/// as written, or due again. The row keeps the value written; the key is
/// copied only for a new row.
fn report<K, Q, T>(rows: &mut Rows<K, T>, value: T, key: impl Fn(&T) -> &Q, ts: Ts, stamp: Ts, every: Ts, same: impl Fn(&T, &T) -> bool) -> Option<&T>
where
    K: std::borrow::Borrow<Q> + Eq + std::hash::Hash,
    Q: ToOwned<Owned = K> + Eq + std::hash::Hash + ?Sized,
{
    if rows.contains_key(key(&value)) {
        let row = rows.get_mut(key(&value)).expect("present");
        return row.report(value, ts, stamp, every, same).then_some(&row.value);
    }
    let k = key(&value).to_owned();
    Some(&rows.entry(k).or_insert(Row::new(value, ts, stamp)).value)
}

/// Whether a neighbour as reported `now` is the row last `written`, for `report`.
/// A re-heard neighbour's `signal` (and `noise`) moves by a dB or two at nearly
/// every inform, and nothing reads them that closely: a change of those alone
/// waits for the row's next write. Only a signal stronger than the one written
/// is written at once, so the row's `best_signal` stays exact. Every field is
/// named, so a field added to the sample has to be decided on here.
fn same_neighbor(written: &crate::model::NeighborSample, now: &crate::model::NeighborSample) -> bool {
    let crate::model::NeighborSample { radio, bssid, essid, channel, bw, center_freq, security, signal, noise: _, is_unifi, is_isolated, ap_name, model, serial, age } = now;
    let w = written;
    *signal <= w.signal
        && (radio, bssid, essid, channel, bw, center_freq, security) == (&w.radio, &w.bssid, &w.essid, &w.channel, &w.bw, &w.center_freq, &w.security)
        && (is_unifi, is_isolated, ap_name, model, serial, age) == (&w.is_unifi, &w.is_isolated, &w.ap_name, &w.model, &w.serial, &w.age)
}

/// The value under `k` in `m`, made by `new` when there is none: the key is
/// copied only for a new entry.
fn slot<'m, K, Q, V>(m: &'m mut HashMap<K, V>, k: &Q, new: impl FnOnce() -> V) -> &'m mut V
where
    K: std::borrow::Borrow<Q> + Eq + std::hash::Hash,
    Q: ToOwned<Owned = K> + Eq + std::hash::Hash + ?Sized,
{
    if !m.contains_key(k) {
        m.insert(k.to_owned(), new());
    }
    m.get_mut(k).expect("inserted above")
}

/// Whether a row last written at `at` (if ever) is due again at `ts`.
fn due(at: Option<&Ts>, ts: Ts, every: Ts) -> bool {
    at.is_none_or(|at| ts - at >= every || ts < *at)
}

#[derive(Default)]
struct RadioTrack {
    committed: Option<RadioSettings>,
    /// Differing settings seen once; committed when the next full inform agrees.
    candidate: Option<RadioSettings>,
}

pub struct Engine {
    writer: Writer,
    keys: Arc<KeyStore>,
    renderer: Option<crate::dryrun::RenderFn>,
    live: SharedLive,
    /// The live view's counters, updated without its lock.
    counters: Arc<Counters>,
    tx: broadcast::Sender<LiveMsg>,
    /// Debounced radio settings: right after a restart an AP briefly reports
    /// transient values (e.g. full transmit power) before settling.
    /// Per AP and radio.
    radios: HashMap<Mac, HashMap<String, RadioTrack>>,
    /// Each client's last sample with multicast counters (and the BSSID they came from).
    mcast_prev: HashMap<Mac, (Ts, Arc<ClientSample>)>,
    /// Each BSSID's last "delivered to clients" counters. The AP reports these
    /// per network, repeated identically in every client's block.
    bss_prev: HashMap<String, (Ts, Arc<ClientSample>)>,
    /// Events found in syslog lines.
    logevents: crate::logevents::LogEvents,
    /// When the beacon each AP was last reported isolated for was heard.
    isolated: HashMap<Mac, Ts>,
    /// When long-gone clients were last dropped from the live view.
    last_prune: Ts,
    written: Written,
    /// Syslog hash_ids that none of the keys opened, and when that was tried.
    /// Time or new settings (which may hold new keys) clear an entry. An AP
    /// whose informs gave its hash_id is tried with its own key first, so an
    /// entry (even from a made-up datagram) holds up only an AP not heard yet.
    syslog_unknown: HashMap<u64, Ts>,
    /// The clients refused lately by the APs' MAC filters.
    refusals: crate::refused::Refusals,
    /// The syslog keys, ready to decrypt with.
    syslog_ciphers: crate::syslog::Ciphers,
    /// Per AP: the second its stored syslog lines were last announced, and
    /// whether more came in that second (see `log`).
    logs_announced: HashMap<Option<Mac>, (Ts, bool)>,
    /// The syslog lines the engine dropped since it last said so in its own log (see
    /// `drop_lines`), and when that was, by the monotonic clock.
    lines_dropped: (u64, Option<std::time::Instant>),
    /// Where alert-worthy events go: the alert watcher's own channel.
    alerts: Option<crate::alerts::Sink>,
    /// The time of this run's first tick (the capture's time in shadow mode).
    first_tick: Option<Ts>,
    /// When the wall clock last jumped ahead (see `clock_jumped`), moved back with a step
    /// back; `Ts::MIN` if it never did.
    resumed: Ts,
    /// Each AP's last reported uptime, and when it was reported on the clock its restart is
    /// told by (see `lifecycle_events`): the inform's time less any suspend it waited across in
    /// the queue (`slept`), moved by the step of the wall clock in every jump since
    /// (`Jump::step`), so it counts the time the host was suspended (the AP ran on) and not a
    /// step of the clock either way. From the database at start (`restore`), as last stored.
    uptimes: HashMap<Mac, (i64, Ts)>,
    /// The time of the newest of each AP's failures to reach its controller already made an
    /// event (see `inform_failures`), on the AP's own clock. From the database at start
    /// (`restore`); kept when an AP is forgotten, as its events are.
    inform_failures: HashMap<Mac, Ts>,
    /// How the clocks are read (see `read_clock`), their last reading, and the readings a
    /// jump is told by.
    clock: ReadClock,
    last_read: Option<crate::clock::Reading>,
    jumps: crate::clock::Jumps<()>,
    /// The last jump acted on, for `QUEUED_SECS` after it (see `on_clock`).
    jumped: Option<crate::clock::Jump>,
    /// How long the host was suspended since the input being handled was read (it waited in
    /// the queue across the suspend; see `on_clock`): zero for most.
    slept: std::time::Duration,
    /// How far the engine's time was behind the wall clock at the last reading (a capture's
    /// lag); none while a capture is replayed.
    lag: Option<Ts>,
    /// Each AP's last push as stored before this run (its secrets masked): what
    /// the pushes to it are compared with, each field until a push carries it.
    stored_config: HashMap<Mac, PushedConfig>,
}

/// How long a syslog hash_id no key opened is left untried.
const SYSLOG_RETRY_SECS: Ts = 300;
/// At most this many such hash_ids remembered; past it, new ones are not tried.
const SYSLOG_UNKNOWN_MAX: usize = 10_000;
/// At most this many lines are taken from one syslog datagram: an AP's carry one,
/// netconsole's and multi-line messages a handful, and anyone on the network can
/// send one that is all line ends.
const SYSLOG_LINES_MAX: usize = 64;
/// An input waits in the engine's queue far less than this: past it after a jump, none read
/// before the jump is left (see `Engine::on_clock`).
const QUEUED_SECS: Ts = 300;

impl Engine {
    pub fn new(writer: Writer, keys: Arc<KeyStore>, live: SharedLive, tx: broadcast::Sender<LiveMsg>) -> Self {
        let counters = live.read().unwrap().counters.clone();
        Engine {
            writer, keys, renderer: None, live, counters, tx, radios: HashMap::new(), mcast_prev: HashMap::new(), bss_prev: HashMap::new(),
            logevents: Default::default(), isolated: HashMap::new(), last_prune: 0, written: Default::default(), syslog_unknown: HashMap::new(),
            refusals: Default::default(),
            syslog_ciphers: Default::default(), logs_announced: HashMap::new(), lines_dropped: (0, None), alerts: None, first_tick: None,
            resumed: Ts::MIN, uptimes: HashMap::new(), inform_failures: HashMap::new(), clock: Box::new(|| {
                let read = crate::clock::Reading::now();
                (read, Some(read.wall))
            }),
            last_read: None, jumps: Default::default(), jumped: None, slept: std::time::Duration::ZERO, lag: None, stored_config: HashMap::new(),
        }
    }

    /// Keeps the engine's time by `clock` (see [`crate::shadow::Clock`]), not the wall clock's:
    /// in shadow mode a lagging capture's, and none while a capture is replayed.
    pub fn set_clock(&mut self, clock: Arc<crate::shadow::Clock>) {
        self.clock = Box::new(move || (crate::clock::Reading::now(), clock.now()));
    }

    /// Sends alert-worthy events to the alert watcher.
    pub fn set_alerts(&mut self, sink: crate::alerts::Sink) {
        self.alerts = Some(sink);
    }

    /// Enables dry-run comparisons of every captured config push.
    pub fn set_renderer(&mut self, renderer: crate::dryrun::RenderFn) {
        self.renderer = Some(renderer);
    }

    /// Loads APs and clients remembered from previous runs, so a restart does
    /// not report every client as newly connected, and each AP's last push, so
    /// the first one after it says what it changed, and the settings. Stored
    /// settings that do not parse are left out (`Live::settings_unreadable`) and
    /// returned as the error they are, for the caller to decide on; a failed read
    /// of the database is an error.
    pub fn restore(&mut self, store: &store::Store) -> anyhow::Result<Option<anyhow::Error>> {
        let (devices, clients, aliases, state, pushes, failures) = store.read(Db::Config, |c| {
            // Oldest first: of two stored with one IP (one gone, its address given to the other), the AP seen there last keeps it.
            let mut stmt = c.prepare("SELECT mac, last_seen, uptime, version, hash_id, ip, hostname, model, model_display, offline FROM devices ORDER BY last_seen")?;
            let devices = stmt
                .query_map([], |r| {
                    let known = KnownDevice {
                        last_seen: r.get::<_, Option<i64>>(1)?.unwrap_or(0), uptime: r.get(2)?, version: r.get(3)?,
                        ip: r.get(5)?, hostname: r.get(6)?, model: r.get(7)?, model_display: r.get(8)?, offline: r.get::<_, i64>(9)? != 0,
                    };
                    Ok((r.get::<_, String>(0)?, known, r.get::<_, Option<String>>(4)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut stmt = c.prepare("SELECT mac, hostname, ip, first_seen, last_seen, ap_mac, bssid, essid, radio, connected FROM clients")?;
            // A row whose MACs do not parse is no client to restore.
            let clients = stmt
                .query_map([], |r| {
                    let (Ok(mac), Some(Ok(ap_mac))) = (r.get::<_, String>(0)?.parse::<Mac>(), r.get::<_, Option<String>>(5)?.map(|a| a.parse::<Mac>())) else { return Ok(None) };
                    let sample = ClientSample { mac, ap_mac, hostname: r.get(1)?, ip: r.get(2)?, bssid: r.get::<_, Option<String>>(6)?.unwrap_or_default(), essid: r.get(7)?, radio: r.get(8)?, ..Default::default() };
                    Ok(Some(ClientView {
                        sample: Arc::new(sample), connected: r.get::<_, i64>(9)? != 0, first_seen: r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                        last_seen: r.get::<_, Option<i64>>(4)?.unwrap_or(0), assoc_start: None, tx_retry_pct: None,
                    }))
                })?
                .filter_map(Result::transpose)
                .collect::<rusqlite::Result<Vec<_>>>()?;
            // No row: nothing imported yet. Any other error fails the start rather than
            // running as if the settings were never imported.
            let state: Option<(String, i64)> = match c.query_row("SELECT json, imported_at FROM controller_state WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?))) {
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                r => Some(r?),
            };
            let mut stmt = c.prepare("SELECT mac, alias, note FROM client_aliases")?;
            let aliases = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, Alias { alias: r.get(1)?, note: r.get(2)? })))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut stmt = c.prepare("SELECT device_mac, MAX(COALESCE(json_extract(data, '$.ap_time'), ts)) FROM events WHERE kind = ?1 AND device_mac IS NOT NULL GROUP BY device_mac")?;
            let failures = stmt
                .query_map([EventKind::ApInformFailed.as_str()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Ts>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((devices, clients, aliases, state, store::stored_pushes(c, None)?, failures))
        })?;
        // Parsed before the live view is locked.
        let (state, unreadable) = match state.map(|(json, at)| serde_json::from_str::<Value>(&json).map(|s| (s, at))) {
            Some(Ok(state)) => (Some(state), None),
            Some(Err(e)) => (None, Some(anyhow::Error::new(e).context("the stored controller settings are unreadable"))),
            None => (None, None),
        };
        self.stored_config = pushes;
        self.inform_failures = failures.into_iter().filter_map(|(mac, ts)| Some((mac.parse::<Mac>().ok()?, ts))).collect();
        let mut live = self.live.write().unwrap();
        for (mac, known, hash_id) in devices {
            let Ok(mac) = mac.parse::<Mac>() else { continue };
            if let Some(up) = known.uptime {
                self.uptimes.insert(mac, (up, known.last_seen));
            }
            if let Some(h) = hash_id.as_deref().and_then(crate::syslog::parse_hash_id) {
                live.set_hash_id(h, mac);
            }
            if let Some(ip) = &known.ip {
                live.by_ip.insert(ip.clone(), mac);
            }
            live.known_devices.insert(mac, known);
        }
        let n_clients = clients.len();
        for c in clients {
            live.put_client(c);
        }
        if let Some((state, at)) = state {
            live.state = Some(Arc::new(state));
            live.state_imported_at = Some(at);
        }
        live.settings_unreadable = unreadable.is_some();
        for (mac, alias) in aliases {
            if let Ok(mac) = mac.parse::<Mac>() {
                live.aliases.insert(mac, alias);
            }
        }
        tracing::info!(
            "restored {} APs, {n_clients} clients and {} aliases from the database",
            live.known_devices.len(),
            live.aliases.len()
        );
        // An AP stored as offline is unavailable to the clients locked to it,
        // whatever the settings were saved (or restored from a backup) with.
        let presence = presence(&live);
        drop(live);
        self.set_fixed_ap_available(presence);
        Ok(unreadable)
    }

    pub fn handle(&mut self, mut input: Input) {
        self.read_clock();
        self.slept = std::time::Duration::ZERO;
        if let Some((ts, on)) = input.ts_mut() {
            (*ts, self.slept) = self.on_clock(*ts, on);
        }
        match input {
            Input::Inform { ts, payload } => self.inform(ts, payload),
            Input::Reply { ts, mac, payload } => self.reply(ts, mac, payload, true),
            Input::Replied { ts, mac, payload } => self.reply(ts, mac, payload, false),
            Input::SetConfigMeta { mac, meta } => self.set_config_meta(mac, meta),
            Input::Datagram { ts, src_ip, payload, captured } => self.datagram(ts, &src_ip, &payload, captured),
            Input::Tick(now) => self.tick(now),
            Input::DecodeError => bump(&self.counters.decode_errors),
            Input::SetAliases { ts, entries } => self.set_aliases(ts, entries, false),
            Input::SetState { ts, state } => self.set_state(ts, state),
            Input::ThreatFound { ts, kind, bssid, device_mac, data, notify } => {
                self.writer.exec(
                    Db::Config,
                    "INSERT OR IGNORE INTO network_threats (kind, bssid, first_reported) VALUES (?1, ?2, ?3)",
                    vec![Sql::Text(kind.as_str().into()), Sql::Text(bssid), Sql::Integer(ts)],
                );
                if notify {
                    self.emit(Event { ts, kind: EventKind::NetworkThreat, device_mac, client_mac: None, data });
                }
            }
            Input::Note(e) => self.emit(e),
            Input::Forget { ts, mac } => self.forget(ts, mac),
            Input::EditState { ts, edit, done } => {
                let _ = done.send(self.edit_state(ts, edit));
            }
            Input::StartSite { ts, state, start_over, done } => {
                // The engine is the only writer of the settings: what it finds now holds until it stores.
                let refused = {
                    let live = self.live.read().unwrap();
                    crate::newsite::refusal(live.state.is_some(), live.without_settings(), start_over)
                };
                if refused.is_none() {
                    if start_over {
                        tracing::warn!("starting over: the unreadable stored settings are replaced by a new site");
                    }
                    self.set_state(ts, state);
                }
                let _ = done.send(refused.map_or(Ok(()), Err));
            }
            Input::Firmware { op, done } => {
                let changed = op.apply(&mut self.live.write().unwrap().firmware);
                let _ = done.send(changed);
            }
            Input::Wake => {}
        }
    }

    /// Stores an event and tells the live subscribers (see `record`).
    fn emit(&self, ev: Event) {
        let head = self.record(ev);
        let _ = self.tx.send(LiveMsg::Event(head));
    }

    /// Stores an event without telling the live subscribers, for the caller
    /// to announce (`emit` does); the alert watcher gets the event itself,
    /// last, so it is not copied.
    fn record(&self, ev: Event) -> EventHead {
        bump(&self.counters.events);
        self.writer.exec(
            Db::Config,
            "INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![
                Sql::Integer(ev.ts),
                Sql::Text(ev.kind.as_str().into()),
                ev.device_mac.map(|m| m.to_string()).into(),
                ev.client_mac.map(|m| m.to_string()).into(),
                Sql::Text(ev.data.to_string()),
            ],
        );
        let head = EventHead { kind: ev.kind, device_mac: ev.device_mac, client_mac: ev.client_mac };
        if let Some(a) = &self.alerts {
            a.offer(ev);
        }
        head
    }

    fn inform(&mut self, ts: Ts, payload: Value) {
        // Notifications are short informs sent between regular ones: a config
        // acknowledgement or an event (client connection tracking, radar, scans).
        // They carry no client data and must not update the AP's status.
        if payload["inform_as_notif"].as_bool() == Some(true) {
            self.notification(ts, payload);
            return;
        }
        let (snap, scans) = match model::parse_with_scans(ts, &payload) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("unparseable inform: {e:#}");
                bump(&self.counters.decode_errors);
                return;
            }
        };
        let mac = snap.ap.mac;
        // Only stored, not kept in the live view: the rows written of them own them.
        self.check_isolated(ts, mac, &scans.neighbors);
        // A full scan, followed from the AP's full informs: its events, and the scan as it
        // stands (its times tell which scan rows it measured).
        let (scan_events, full_scan) = if snap.has_vap_table {
            let mut live = self.live.write().unwrap();
            let ev = crate::fullscan::observe(&mut live.full_scans, mac, ts, &payload);
            // Running before its command went out: the command, if still queued, would
            // start a scan no one follows.
            if crate::fullscan::unsent_but_running(&live, &mac) {
                crate::fullscan::drop_command(&mut live, &mac);
            }
            (ev, live.full_scans.get(&mac).cloned())
        } else {
            (Vec::new(), None)
        };
        self.write_metrics(&snap, scans, full_scan.as_ref());
        bump(&self.counters.informs);

        // A handle of its own, so the engine's other fields stay usable while it is locked.
        let shared = self.live.clone();
        // The AP's comings and goings are worked out under the read lock: the
        // engine is the only writer of the devices, so the view read here is
        // the one replaced below.
        let (mut events, came_back) = {
            let live = shared.read().unwrap();
            let prev = live.devices.get(&mac);
            let known = if prev.is_none() { live.known_devices.get(&mac) } else { None };
            self.write_device_if_due(ts, &snap.ap, prev);
            // On the clock of `uptimes`: a suspend the inform waited across in the queue passed after it was read.
            let at = ts - Ts::try_from(self.slept.as_secs()).unwrap_or(0);
            let mut events = lifecycle_events(ts, at, &snap.ap, prev, known, self.uptimes.get(&mac).copied());
            if let Some(up) = snap.ap.uptime {
                self.uptimes.insert(mac, (up, at));
            }
            if let Some(newest) = inform_failures(ts, &snap.ap, self.inform_failures.get(&mac).copied(), &mut events) {
                self.inform_failures.insert(mac, newest);
            }
            (events, prev.is_none_or(|p| !p.online))
        };
        events.extend(scan_events);
        if snap.has_vap_table {
            self.radio_events(ts, &snap, &mut events);
        }
        // Only for a report that lists clients: the UI refetches its client lists on it.
        let has_clients = !snap.clients.is_empty();

        // The write lock is held for the swaps alone. What they replace (the last
        // full inform, the last snapshot, the clients' views) is dropped after it,
        // and the clients' rows and the events are made after it.
        let mut live = shared.write().unwrap();
        let old_inform = if snap.has_vap_table { live.raw_informs.insert(mac, Arc::new(payload)) } else { None };
        live.attribute(&snap.ap);
        let prev = live.devices.remove(&mac);
        if prev.is_none() {
            live.known_devices.remove(&mac);
        }
        if let (Some(old), Some(p), Some(new)) = (&old_inform, &prev, live.raw_informs.get(&mac)) {
            events.extend(scans_renewed(ts, mac, (old, p.last_full_inform), new, full_scan.as_ref()));
        }
        // An upgrade apctl sent has landed: the AP reports the new version. One
        // event says so, not also a firmware change (see `lifecycle_events`).
        if let Some(v) = &snap.ap.version
            && let Some(j) = live.firmware.version_seen(&mac, v)
        {
            events.retain(|e| e.kind != EventKind::ApFirmwareChanged);
            events.push(Event::device(ts, EventKind::ApUpgraded, mac, json!({ "from": j.from, "to": v, "custom": j.custom() })));
        }
        let updated = if snap.has_vap_table { self.update_clients(&mut live, ts, &snap.clients) } else { Vec::new() };
        let (view, old_snapshot) = device_view(ts, snap, prev);
        live.devices.insert(mac, view);
        // A quick scan this inform ends is cleared now, not when the Channel AI status is
        // next read: until then the AP counts as scanning (no full scan may start).
        if live.scans.contains_key(&mac) {
            crate::channelai::check_scans(&mut live, ts);
        }
        drop(live);
        drop((old_inform, old_snapshot));
        self.client_rows(ts, updated, &mut events);

        for e in events {
            self.emit(e);
        }
        if has_clients {
            let _ = self.tx.send(LiveMsg::Clients);
        }
        let _ = self.tx.send(LiveMsg::Device { mac });
        // Online: its first inform of this run, or back from offline.
        if came_back {
            self.set_fixed_ap_available(HashMap::from([(mac, true)]));
        }
    }

    /// Keeps the APs' `fixed_ap_available` in the settings in step with whether
    /// the engine counts them online, as the official controller does for an AP
    /// (a device with radios): a client locked to an AP that is away may use
    /// the others meanwhile (apcfg's `lock2ap`). `aps` maps an AP to whether it
    /// is available; one edit writes them all, and only when a value changes,
    /// as a change of the controller's own, not the user's: no settings event.
    /// The APs are asked to inform now only when a client is locked to one of
    /// them, when the official controller provisions them all; else no AP's
    /// config changes.
    fn set_fixed_ap_available(&mut self, aps: HashMap<Mac, bool>) {
        let locked = self.change_state(|state| {
            if !state["devices"].as_array().is_some_and(|d| d.iter().any(|d| availability_change(d, &aps).is_some())) {
                return false;
            }
            let changed = mark_available(state.to_mut(), &aps);
            state["clients"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| apcfg::flag(c, "fixed_ap_enabled", false) && crate::settings::doc_mac(&c["fixed_ap_mac"]).is_some_and(|m| changed.contains(&m)))
        });
        if locked.is_some_and(|(locked, _)| locked) {
            crate::stun::poke_all(&self.live.read().unwrap());
        }
    }

    /// Settings changes on the AP's radios, debounced (see `radios`).
    fn radio_events(&mut self, ts: Ts, snap: &Snapshot, events: &mut Vec<Event>) {
        let mac = snap.ap.mac;
        let tracks = self.radios.entry(mac).or_default();
        for r in &snap.radios {
            let now = (r.channel, r.bw, r.tx_power);
            if now.0.is_none() {
                continue; // no VAP on this radio, so nothing to compare
            }
            let track = slot(tracks, r.radio.as_str(), RadioTrack::default);
            match track.committed {
                None => track.committed = Some(now),
                Some(c) if c == now => track.candidate = None,
                Some(c) if track.candidate == Some(now) => {
                    track.committed = Some(now);
                    track.candidate = None;
                    events.push(Event::device(ts, EventKind::RadioChanged, mac, json!({
                        "radio": r.radio,
                        "from": { "channel": c.0, "bw": c.1, "tx_power": c.2 },
                        "to": { "channel": now.0, "bw": now.1, "tx_power": now.2 },
                    })));
                }
                Some(_) => track.candidate = Some(now),
            }
        }
    }

    /// The row changes with every inform (uptime, last_seen): written when
    /// something else changed, or the AP came back, and otherwise once a
    /// minute. Uptime and last_seen are always written together, so a
    /// restart while apctl was away is still worked out right.
    fn write_device_if_due(&mut self, ts: Ts, a: &crate::model::ApSample, prev: Option<&DeviceView>) {
        let changed = prev.is_none_or(|p| {
            let o = &p.snapshot.ap;
            !p.online || (&o.hostname, &o.model, &o.model_display, &o.version, &o.ip, &o.serial, &o.hash_id)
                != (&a.hostname, &a.model, &a.model_display, &a.version, &a.ip, &a.serial, &a.hash_id)
        });
        if changed || due(self.written.devices.get(&a.mac), ts, REFRESH_SECS) {
            self.written.devices.insert(a.mac, ts);
            self.write_device(a);
        }
    }

    /// Updates the clients a full inform lists in the live view, under its
    /// lock; returns each with the view it replaced (none for a new one), for
    /// `client_rows` once the lock is released. Another AP's listing that is not
    /// of a newer association than the live view's (see `left_out`) is left out:
    /// the live view, the clients' rows and the speed limits keep the AP the
    /// client is on; its sample is still stored with the AP's metrics.
    fn update_clients(&mut self, live: &mut Live, ts: Ts, clients: &[Arc<ClientSample>]) -> Vec<(Arc<ClientSample>, Option<ClientView>)> {
        use std::collections::btree_map::Entry;
        let mut updated = Vec::with_capacity(clients.len());
        let at = self.boot_of(ts);
        for c in clients {
            let assoc_start = at.zip(c.uptime).and_then(|(at, u)| Some(at - std::time::Duration::from_secs(u64::try_from(u).ok()?)));
            if live.clients.get(&c.mac).is_some_and(|v| left_out(v, c, assoc_start, &live.devices)) {
                continue;
            }
            live.connected.insert(c.mac);
            let view = ClientView { sample: c.clone(), connected: true, first_seen: ts, last_seen: ts, assoc_start, tx_retry_pct: None };
            let old = match live.clients.entry(c.mac) {
                Entry::Occupied(mut e) => {
                    let (first_seen, tx_retry_pct) = (e.get().first_seen, retry_pct(e.get(), c, ts, assoc_start));
                    Some(std::mem::replace(e.get_mut(), ClientView { first_seen, tx_retry_pct, ..view }))
                }
                Entry::Vacant(e) => {
                    e.insert(view);
                    None
                }
            };
            updated.push((c.clone(), old));
        }
        updated
    }

    /// The rows and events of the clients `update_clients` updated: a row
    /// written if it changed (or is due again), and their events added to
    /// `events`.
    fn client_rows(&mut self, ts: Ts, updated: Vec<(Arc<ClientSample>, Option<ClientView>)>, events: &mut Vec<Event>) {
        for (c, old) in updated {
            let (event, changed) = match &old {
                None => (Some(connected_event(ts, &c, true)), true),
                Some(view) => {
                    let p = &view.sample;
                    let event = if !view.connected {
                        Some(connected_event(ts, &c, false))
                    } else if p.ap_mac != c.ap_mac || p.bssid != c.bssid {
                        Some(Event::client_on(ts, EventKind::ClientRoamed, c.ap_mac, c.mac, json!({
                            "from": {
                                "ap": p.ap_mac, "radio": p.radio, "signal": p.signal, "essid": p.essid, "last_seen": view.last_seen,
                                "joined": view.assoc_start.and(joined(view.last_seen, p)),
                            },
                            "to": { "ap": c.ap_mac, "radio": c.radio, "signal": c.signal, "essid": c.essid, "channel": c.channel },
                            "joined": joined(ts, &c),
                        })))
                    } else {
                        None
                    };
                    let changed = !view.connected
                        || (&p.hostname, &p.ip, p.ap_mac, &p.bssid, &p.essid, &p.radio) != (&c.hostname, &c.ip, c.ap_mac, &c.bssid, &c.essid, &c.radio);
                    (event, changed)
                }
            };
            // An unchanged row only to move last_seen on (see `REFRESH_SECS`).
            if changed || due(self.written.clients.get(&c.mac), ts, REFRESH_SECS) {
                self.written.clients.insert(c.mac, ts);
                self.writer.exec(
                    Db::Config,
                    "INSERT INTO clients (mac, hostname, ip, first_seen, last_seen, ap_mac, bssid, essid, radio, connected)
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7, ?8, 1)
                     ON CONFLICT (mac) DO UPDATE SET hostname = COALESCE(excluded.hostname, hostname), ip = COALESCE(excluded.ip, ip),
                       last_seen = excluded.last_seen, ap_mac = excluded.ap_mac, bssid = excluded.bssid, essid = excluded.essid,
                       radio = excluded.radio, connected = 1",
                    vec![
                        Sql::Text(c.mac.to_string()),
                        c.hostname.clone().into(),
                        c.ip.clone().into(),
                        Sql::Integer(ts),
                        Sql::Text(c.ap_mac.to_string()),
                        Sql::Text(c.bssid.clone()),
                        c.essid.clone().into(),
                        c.radio.clone().into(),
                    ],
                );
            }
            events.extend(event);
        }
    }

    /// A reply sent to an AP: by the other controller (shadow mode, compared in
    /// a dry run) or by apctl itself (active mode).
    ///
    /// The diffs and the dry-run render take a while, so the live view is only
    /// locked to read what they need and then to store the results.
    fn reply(&mut self, ts: Ts, mac: Mac, mut p: Value, dry_run: bool) {
        bump(&self.counters.replies);
        // Nearly every reply repeats the interval the AP already has.
        if let Some(interval) = p["interval"].as_i64() {
            let changed = self.live.read().unwrap().devices.get(&mac).is_some_and(|d| d.interval != interval);
            if changed && let Some(d) = self.live.write().unwrap().devices.get_mut(&mac) {
                d.interval = interval;
            }
        }
        if p["_type"].as_str() != Some("setparam") {
            return;
        }
        bump(&self.counters.config_pushes);
        // The push's own configs, moved out rather than copied. One can be
        // management-only (e.g. after an LED change): it carries mgmt_cfg
        // alone, and the AP keeps its last full system_cfg.
        let mut take = |name: &str| match p.get_mut(name).map(Value::take) {
            Some(Value::String(s)) => Some(s),
            _ => None,
        };
        let (new_mgmt, new_system) = (take("mgmt_cfg"), take("system_cfg"));
        let stored = self.stored_config.remove(&mac);
        let (radios, previous, redacted, state, inform) = {
            let live = self.live.read().unwrap();
            // The last push, for the diffs, field by field: the one seen in this run
            // (unredacted), else the one stored before it (secrets masked); empty if
            // there is none.
            let seen = live.last_config.get(&mac).cloned();
            let (previous, redacted) = previous_push(seen, stored);
            let has_system = new_system.as_ref().map_or(!previous.system_cfg.is_empty(), |s| !s.is_empty());
            // For the section labels, which only a push with a system_cfg gets.
            let radios = live.devices.get(&mac).filter(|_| new_system.as_ref().is_some_and(|s| !s.is_empty())).map(|d| d.snapshot.radios.clone()).unwrap_or_default();
            let wanted = dry_run && has_system && self.renderer.is_some();
            let state = live.state.clone().filter(|_| wanted);
            let inform = state.as_ref().and_then(|_| live.raw_informs.get(&mac).cloned());
            (radios, previous, redacted, state, inform)
        };
        let mgmt = new_mgmt.as_deref().unwrap_or(&previous.mgmt_cfg);
        let system = new_system.as_deref().unwrap_or(&previous.system_cfg);
        let mut data = serde_json::Map::new();
        // Each field the push carries as it is stored: secrets masked. A masked
        // previous push is compared with it.
        let [mgmt_stored, system_stored] = [&new_mgmt, &new_system].map(|n| n.as_deref().map(cfgdiff::redact));
        let fields = [("mgmt_cfg", &new_mgmt, &mgmt_stored, &previous.mgmt_cfg, redacted[0]), ("system_cfg", &new_system, &system_stored, &previous.system_cfg, redacted[1])];
        for (field, new, masked, old, redacted) in fields {
            let (Some(new), Some(masked)) = (new, masked) else { continue };
            let summary = if old.is_empty() {
                json!({ "baseline": true, "lines": new.lines().count() })
            } else if redacted {
                cfgdiff::diff(old, masked).summary()
            } else {
                cfgdiff::diff(old, new).summary()
            };
            data.insert(field.into(), summary);
        }
        // Names for numbered sections ("aaa.3" -> "Home WiFi (5 GHz)"), so the
        // config history can say what a change was about. Only a system_cfg has
        // them, so a management-only push gets none. Sections removed by this
        // push are only named in the previous config.
        if let Some(system) = new_system.as_deref().filter(|s| !s.is_empty()) {
            let mut labels = section_labels(&previous.system_cfg, &radios);
            labels.extend(section_labels(system, &radios));
            data.insert("labels".into(), Value::Object(labels));
        }
        // Without one in the push: the one its mgmt_cfg carries (this push's, else
        // the last one's), else the last push's, as the stored copy keeps it
        // (COALESCE below).
        let cfgversion = p["cfgversion"]
            .as_str()
            .map(str::to_string)
            .or_else(|| mgmt.lines().find_map(|l| l.strip_prefix("cfgversion=")).map(str::to_string))
            .or_else(|| previous.cfgversion.clone());
        self.writer.exec(
            Db::Config,
            "INSERT INTO device_config (mac, ts, cfgversion, mgmt_cfg, system_cfg) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (mac) DO UPDATE SET ts = excluded.ts, cfgversion = COALESCE(excluded.cfgversion, cfgversion),
               mgmt_cfg = COALESCE(excluded.mgmt_cfg, mgmt_cfg), system_cfg = COALESCE(excluded.system_cfg, system_cfg)",
            vec![
                Sql::Text(mac.to_string()),
                Sql::Integer(ts),
                cfgversion.clone().into(),
                mgmt_stored.into(),
                system_stored.into(),
            ],
        );
        // Dry run: what would apctl have pushed for the same AP at this moment?
        let dry = match (&self.renderer, &state) {
            (Some(render), Some(state)) => {
                let req = crate::dryrun::RenderRequest {
                    state,
                    device_mac: &mac.to_string(),
                    inform: inform.as_deref(),
                    cfgversion: cfgversion.as_deref().unwrap_or(""),
                    previous_system_cfg: Some(system),
                };
                // Masked when a field the push does not carry is the stored copy's.
                let masked = (redacted[0] && new_mgmt.is_none()) || (redacted[1] && new_system.is_none());
                Some(self.dry_run(render, ts, &req, mgmt, masked))
            }
            _ => None,
        };

        // As in `inform`: the write lock is held for the swap alone, and the old
        // push is dropped and the events emitted after it. A field the push does
        // not carry is the last push's, but only known in full from one seen in
        // this run: else it is left empty, readers go to the stored copy, and so
        // does the next push, which keeps it here until a push carries the field.
        let still_stored = |redacted: bool, new: &Option<String>, old: &String| if redacted && new.is_none() { old.clone() } else { String::new() };
        let left = PushedConfig {
            mgmt_cfg: still_stored(redacted[0], &new_mgmt, &previous.mgmt_cfg),
            system_cfg: still_stored(redacted[1], &new_system, &previous.system_cfg),
            cfgversion: None,
        };
        if !left.mgmt_cfg.is_empty() || !left.system_cfg.is_empty() {
            self.stored_config.insert(mac, left);
        }
        let kept = |redacted: bool, old: &String| if redacted { String::new() } else { old.clone() };
        let pushed = PushedConfig {
            mgmt_cfg: new_mgmt.unwrap_or_else(|| kept(redacted[0], &previous.mgmt_cfg)),
            system_cfg: new_system.unwrap_or_else(|| kept(redacted[1], &previous.system_cfg)),
            cfgversion,
        };
        let mut live = self.live.write().unwrap();
        if let Some(d) = live.devices.get_mut(&mac) {
            d.last_config_push = Some(ts);
        }
        let old_config = live.last_config.insert(mac, Arc::new(pushed));
        drop(live);
        drop((old_config, previous));
        self.emit(Event::device(ts, EventKind::ConfigPushed, mac, Value::Object(data)));
        if let Some(summary) = dry {
            self.emit(Event::device(ts, EventKind::DryrunCompared, mac, summary));
        }
    }

    /// Renders the AP's config for `req` and compares it with the push (its
    /// `mgmt` and `req.previous_system_cfg`, with secrets masked if `redacted`):
    /// stored, and summed up for the event.
    fn dry_run(&self, render: &crate::dryrun::RenderFn, ts: Ts, req: &crate::dryrun::RenderRequest, mgmt: &str, redacted: bool) -> Value {
        let system = req.previous_system_cfg.unwrap_or_default();
        let result = render(req).map(|ours| crate::dryrun::compare(&ours, mgmt, system, redacted, false));
        let (matches, payload) = match &result {
            Ok(c) => (c.matches(), serde_json::to_string(c).expect("a comparison serialises")),
            Err(e) => (false, json!({ "error": format!("{e:#}") }).to_string()),
        };
        self.writer.exec(
            Db::Config,
            "INSERT INTO dryrun_results (ts, mac, matches, comparison) VALUES (?1, ?2, ?3, ?4)",
            vec![Sql::Integer(ts), Sql::Text(req.device_mac.to_string()), Sql::Integer(matches as i64), Sql::Text(payload)],
        );
        // Each field's counts: a mismatch names the field that differs (none
        // counted in either field: only the order of their lines does).
        let counts = |f: &crate::dryrun::FieldComparison| json!({ "added": f.added, "removed": f.removed, "changed": f.changed });
        match &result {
            Ok(c) => json!({ "matches": matches, "mgmt_cfg": counts(&c.mgmt_cfg), "system_cfg": counts(&c.system_cfg) }),
            Err(e) => json!({ "matches": false, "error": format!("{e:#}") }),
        }
    }

    /// Stores an AP's section numbering in the settings, so later renders keep it.
    fn set_config_meta(&self, mac: Mac, meta: Value) {
        let mac_s = mac.to_string();
        let same_mac = |m: &Value| m["mac"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(&mac_s));
        self.change_state(|state| {
            let current = state["config_meta"].as_array().and_then(|a| a.iter().find(|m| same_mac(m)));
            if current == Some(&meta) {
                return;
            }
            let next = state.to_mut();
            if !next["config_meta"].is_array() {
                next["config_meta"] = json!([]);
            }
            let list = next["config_meta"].as_array_mut().unwrap();
            list.retain(|m| !same_mac(m));
            list.push(meta);
        });
    }

    /// Changes the settings: `f` gets them to copy (`to_mut`) only when it
    /// changes them, and a copy is stored, under the time the settings were
    /// imported (an edit is no import). None without settings; else what `f`
    /// returned and whether they were stored. The copy is made and serialised
    /// without the lock.
    fn change_state<R>(&self, f: impl FnOnce(&mut Cow<Value>) -> R) -> Option<(R, bool)> {
        let (current, imported_at) = {
            let live = self.live.read().unwrap();
            live.state.clone().zip(live.state_imported_at)?
        };
        let mut state = Cow::Borrowed(&*current);
        let r = f(&mut state);
        let Cow::Owned(next) = state else { return Some((r, false)) };
        drop(current);
        self.store_state(next, imported_at);
        Some((r, true))
    }

    /// Stores the settings, then swaps them into the live view. Serialised
    /// before the lock is taken; the settings they replace are dropped after it.
    fn store_state(&self, state: Value, imported_at: Ts) {
        self.writer.exec(
            Db::Config,
            "INSERT OR REPLACE INTO controller_state (id, json, imported_at) VALUES (1, ?1, ?2)",
            vec![Sql::Text(state.to_string()), Sql::Integer(imported_at)],
        );
        let mut live = self.live.write().unwrap();
        let old = live.state.replace(Arc::new(state));
        live.state_imported_at = Some(imported_at);
        drop(live);
        drop(old);
    }

    fn set_state(&mut self, ts: Ts, mut state: Value) {
        // The import's `fixed_ap_available` is the other controller's view of
        // the APs; the engine's own replaces it for every AP whose state it knows.
        mark_available(&mut state, &presence(&self.live.read().unwrap()));
        let summary = crate::dryrun::summarize_state(&state);
        let names = imported_names(&state);
        self.store_state(state, ts);
        // The new settings may hold the syslog key of an AP given up on.
        self.syslog_unknown.clear();
        self.emit(Event::site(ts, EventKind::SettingsImported, summary));
        // The other controller's client names become aliases, for the clients
        // not named in apctl: one named here, or by an earlier import, is kept.
        self.set_aliases(ts, names, true);
        // Every AP's config may have changed: as after an edit, they pick it up now.
        crate::stun::poke_all(&self.live.read().unwrap());
    }

    /// The engine is the only writer of the settings, so they cannot change
    /// between reading and swapping them in: the copy, the edit (which may hash
    /// a password) and the serialising run without holding the lock.
    fn edit_state(&mut self, ts: Ts, edit: StateEdit) -> Result<String, String> {
        // A refused edit leaves the settings as they were.
        let (what, stored) = self
            .change_state(|state| {
                let mut next = Value::clone(state);
                let what = edit(&mut next)?;
                if next != **state {
                    *state = Cow::Owned(next);
                }
                Ok::<_, String>(what)
            })
            .ok_or("no settings imported yet")?;
        let what = what?;
        // Saved as they were (e.g. a form sent unchanged): nothing to record or tell the APs.
        if !stored {
            return Ok(what);
        }
        self.syslog_unknown.clear();
        self.emit(Event::site(ts, EventKind::SettingsChanged, json!({ "what": what })));
        // The APs pick the change up now rather than at their next interval.
        crate::stun::poke_all(&self.live.read().unwrap());
        Ok(what)
    }

    fn forget(&mut self, ts: Ts, mac: Mac) {
        self.stored_config.remove(&mac);
        let mut live = self.live.write().unwrap();
        live.forget_ap(&mac);
        let forget_managed = live.forget_managed.clone();
        // Its clients are gone with it, rather than left connected until they go stale.
        let mut events = Vec::new();
        let Live { clients, connected, .. } = &mut *live;
        connected.retain(|cmac| {
            let Some(c) = clients.get_mut(cmac).filter(|c| c.sample.ap_mac == mac) else { return true };
            events.push(disconnect(&self.writer, ts, *cmac, c, "ap_forgotten"));
            self.written.clients.remove(cmac);
            false
        });
        drop(live);
        if let Some(f) = forget_managed {
            f(&mac);
        }
        let had_clients = !events.is_empty();
        for e in events {
            self.emit(e);
        }
        if had_clients {
            let _ = self.tx.send(LiveMsg::Clients);
        }
        self.radios.remove(&mac);
        self.isolated.remove(&mac);
        self.uptimes.remove(&mac);
        self.written.devices.remove(&mac);
        self.written.neighbors.remove(&mac);
        self.written.spectrum.remove(&mac);
        for sql in [
            "DELETE FROM devices WHERE mac = ?1",
            "DELETE FROM managed_devices WHERE mac = ?1",
            "DELETE FROM device_config WHERE mac = ?1",
            // What it heard: other APs' neighbours and scans are kept.
            "DELETE FROM neighbors WHERE ap_mac = ?1",
            "DELETE FROM spectrum WHERE ap_mac = ?1",
        ] {
            self.writer.exec(Db::Config, sql, vec![Sql::Text(mac.to_string())]);
        }
    }

    /// Each rename is its own event (a client's history shows it). The
    /// renames and the client list are announced once for the lot: a bulk
    /// import of thousands of names would otherwise overrun the live
    /// subscribers' queue, and send every browser to refetch everything.
    ///
    /// Only the names are changed under the live view's lock; they are
    /// stored, and the renames recorded, once it is released.
    ///
    /// Values are trimmed, and cut to [`MAX_ALIAS`]/[`MAX_NOTE`] characters:
    /// the API refuses longer ones, so only an import's are cut.
    fn set_aliases(&self, ts: Ts, entries: Vec<AliasEdit>, only_if_unset: bool) {
        let clean = |v: Option<String>, max: usize| v.map(|s| cut(s.trim(), max).to_string()).filter(|s| !s.is_empty());
        // Each change: the client, its new alias and note, and for a rename its old alias and its AP.
        let mut changes = Vec::new();
        let mut live = self.live.write().unwrap();
        for AliasEdit { mac, alias, note } in entries {
            let (alias, note) = (clean(alias, MAX_ALIAS), clean(note, MAX_NOTE));
            let old = live.aliases.get(&mac);
            // An import only adds names: an entry without one, or for a client
            // already named, changes nothing, and a note apctl has is kept.
            let note = if only_if_unset {
                if alias.is_none() || old.is_some_and(|o| o.alias.is_some()) {
                    continue;
                }
                old.and_then(|o| o.note.clone()).or(note)
            } else {
                note
            };
            let old = old.cloned().unwrap_or_default();
            if old.alias == alias && old.note == note {
                continue;
            }
            if alias.is_none() && note.is_none() {
                live.aliases.remove(&mac);
            } else {
                live.aliases.insert(mac, Alias { alias: alias.clone(), note: note.clone() });
            }
            let renamed = (old.alias != alias).then(|| (old.alias, live.clients.get(&mac).map(|c| c.sample.ap_mac)));
            changes.push((mac, alias, note, renamed));
        }
        drop(live);
        let changed = !changes.is_empty();
        let mut renames = Vec::new();
        for (mac, alias, note, renamed) in changes {
            if alias.is_none() && note.is_none() {
                self.writer.exec(Db::Config, "DELETE FROM client_aliases WHERE mac = ?1", vec![Sql::Text(mac.to_string())]);
            } else {
                self.writer.exec(
                    Db::Config,
                    "INSERT OR REPLACE INTO client_aliases (mac, alias, note, updated) VALUES (?1, ?2, ?3, ?4)",
                    vec![Sql::Text(mac.to_string()), alias.clone().into(), note.into(), Sql::Integer(ts)],
                );
            }
            if let Some((from, ap)) = renamed {
                renames.push(self.record(Event { ts, kind: EventKind::ClientRenamed, device_mac: ap, client_mac: Some(mac), data: json!({ "from": from, "to": alias }) }));
            }
        }
        // One rename names its client; more are announced as renames of anyone.
        let head = match renames[..] {
            [] => None,
            [one] => Some(one),
            _ => Some(EventHead { kind: EventKind::ClientRenamed, device_mac: None, client_mac: None }),
        };
        if let Some(head) = head {
            let _ = self.tx.send(LiveMsg::Event(head));
        }
        if changed {
            let _ = self.tx.send(LiveMsg::Clients);
        }
    }

    /// Taken by value: an event's data is moved out of the notification, not copied.
    fn notification(&mut self, ts: Ts, mut p: Value) {
        let Some(mac) = p["mac"].as_str().and_then(|m| m.parse::<Mac>().ok()) else {
            // As an inform without one.
            tracing::debug!("notification without a valid mac");
            bump(&self.counters.decode_errors);
            return;
        };
        bump(&self.counters.notifications);
        // The live view is written for this alone, and only read (or, for an
        // upgrade notice, written) again where the notification needs it.
        let since_push = self.live.write().unwrap().devices.get_mut(&mac).and_then(|d| {
            // Proof of life, but not a status report. An AP reported offline
            // keeps the time it went quiet, which its return reports.
            if d.online {
                d.last_seen = ts;
            }
            d.last_config_push.map(|t| ts - t)
        });
        let n = p["notif_payload"].take();
        match p["notif_reason"].as_str() {
            // The AP confirms it applied a pushed config.
            Some("setparam") => {
                let data = json!({ "seconds_after_push": since_push });
                self.emit(Event::device(ts, EventKind::ConfigApplied, mac, data));
            }
            Some("event") => {
                if n["message_type"].as_str() == Some("STA_ASSOC_TRACKER") {
                    self.connection_event(ts, mac, n);
                } else if let Some(kind) = n["event_string"].as_str() {
                    // AP events: radar (DFS), rogue APs, scan completion, process restarts...
                    let k = match kind {
                        "EVT_AP_RadarDetected" => EventKind::DfsRadar,
                        "EVT_AP_DetectRogueAP" => EventKind::RogueAp,
                        // One a channel (a dozen and more a scan): the scan's end is one event, from
                        // the full inform with its results (see `scans_renewed`).
                        "EVT_AP_QuickScanEvent" => return,
                        "EVT_AP_AcsTriggerComplete" => EventKind::ApScanDone,
                        // "{proc} exited with code {exit_status} and restarted by {caller}"
                        "EVT_AP_RestartProc" => EventKind::ApProcessRestarted,
                        // How a packet capture goes: its end is the event (see `packetcap::alert`).
                        "pcap-start" | "pcap-done" | "pcap-upload" => {
                            let ev = crate::packetcap::alert(&mut self.live.write().unwrap().captures, &mac, ts, &n);
                            if let Some(ev) = ev {
                                self.emit(ev);
                            }
                            return;
                        }
                        "Upgrade" => {
                            // The lock is released at the end of the statement, before the event is emitted.
                            let ev = Self::upgrade_notice(&mut self.live.write().unwrap(), ts, mac, &n);
                            if let Some(ev) = ev {
                                self.emit(ev);
                            }
                            return;
                        }
                        _ => EventKind::ApEvent,
                    };
                    let mut n = n;
                    if k == EventKind::ApProcessRestarted {
                        numeric_exit_status(&mut n);
                    }
                    self.emit(Event::device(ts, k, mac, n));
                }
            }
            // The AP starts an upgrade (ours, or one run on the AP itself).
            Some(r @ ("cmd-upgrade" | "cli-upgrade")) => {
                self.emit(Event::device(ts, EventKind::ApUpgradeStarted, mac, json!({ "by": if r == "cli-upgrade" { "the AP's command line" } else { "the controller" } })));
            }
            // A crash or recovery report: base64 text from the AP's crash store.
            Some(reason @ ("crashlog" | "recovery")) => {
                use base64::Engine as _;
                let raw = n.as_str().unwrap_or_default();
                let text = base64::engine::general_purpose::STANDARD
                    .decode(raw.trim())
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_else(|_| raw.to_string());
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                let tail = &lines[lines.len().saturating_sub(200)..];
                let kind = if reason == "recovery" { "recovered after a crash" } else { "crash report" };
                let mut data = json!({ "kind": kind, "lines": tail });
                if let Some(summary) = crate::logevents::crash_summary(tail) {
                    data["summary"] = json!(summary);
                }
                self.emit(Event::device(ts, EventKind::ApCrash, mac, data));
            }
            _ => {}
        }
    }

    /// A client connection-tracking event (`STA_ASSOC_TRACKER`): association,
    /// success (with association, WPA, IP and DNS timings), soft failure,
    /// roam, leave. The timings are read from `detail`, the whole notification.
    fn connection_event(&mut self, ts: Ts, ap: Mac, mut n: Value) {
        let Some(client) = n["mac"].as_str().and_then(|m| m.parse::<Mac>().ok()) else { return };
        let text = |k: &str| n[k].as_str().map(str::to_string);
        let vap = text("vap");
        // The live view is read for the VAP alone; the row is built without the lock.
        // A notification naming no VAP gets none (not one of the AP's unnamed ones).
        let vap_info = vap.as_deref().and_then(|name| {
            let live = self.live.read().unwrap();
            let vap = live.devices.get(&ap).and_then(|d| d.snapshot.vaps.iter().find(|v| v.name.as_deref() == Some(name)));
            vap.map(|v| (v.essid.clone(), v.radio.clone(), v.channel, v.bw))
        });
        let (essid, radio, at) = match vap_info {
            Some((essid, radio, channel, bw)) => (essid, radio, Some((channel, bw))),
            None => (None, None, None),
        };
        let event_type = text("event_type").unwrap_or_default();
        // The table's columns from `auth_algo` to `reason` are no longer written:
        // `detail` holds their values, as the AP sent them (rows from before it
        // was added are read from them).
        let mut row = vec![
            Sql::Integer(ts),
            Sql::Text(ap.to_string()),
            Sql::Text(client.to_string()),
            vap.into(),
            essid.clone().into(),
            radio.into(),
            Sql::Text(event_type.clone()),
        ];
        // Failed attempts are worth an event, as the connection views count them (a
        // roam, or a soft failure that got traffic and DNS answers, is none); the
        // rest stay in the connection log. Without a reason from the AP, the stage
        // it failed at is the reason.
        let detail = crate::connections::ConnDetail::deserialize(&n).unwrap_or_default();
        let failed = crate::connections::reported_failure(crate::connections::Report::parse(&event_type), &detail).map(|label| {
            let reason = match &n["sta_dc_reason"] {
                Value::Null => json!(label),
                Value::String(r) if r.is_empty() => json!(label),
                r => r.clone(),
            };
            json!({ "essid": essid, "reason": reason, "rssi": crate::connections::rssi(&detail) })
        });
        // So is one the AP's MAC filter refused, which those views leave out.
        let refused = if crate::connections::refused_by_filter(&event_type, &detail) {
            let state = self.live.read().unwrap().state.clone();
            let why = crate::refused::Why::of(state.as_deref(), ap, client, essid.as_deref());
            self.refusals.event(ts, ap, client, essid.as_deref(), why, &detail)
        } else {
            None
        };
        // The whole notification, with the channel and width at the time: timings, failure
        // counters and stage flags for connectivity stats, and the roaming views.
        if let Some((channel, bw)) = at {
            n["x_channel"] = json!(channel);
            n["x_bw"] = json!(bw);
        }
        row.push(Sql::Text(n.to_string()));
        self.writer.exec(
            Db::Config,
            "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            row,
        );
        if let Some(data) = failed {
            self.emit(Event::client_on(ts, EventKind::ClientConnectFailed, ap, client, data));
        }
        if let Some(data) = refused {
            self.emit(Event::client_on(ts, EventKind::ClientRefused, ap, client, data));
        }
    }

    /// Decrypts a datagram from the AP with this `hash_id`: with the key of the
    /// AP known by it, else by trying each key.
    fn decrypt_syslog(&mut self, ts: Ts, payload: &[u8], hash_id: u64, by_hash: Option<Mac>, state: Option<&Arc<Value>>) -> anyhow::Result<(Mac, String)> {
        // Keys come from the settings (APs apctl adopted) and the key file.
        self.syslog_ciphers.refresh(state, &self.keys);
        if let Some(mac) = by_hash
            && let Some(cipher) = self.syslog_ciphers.get(&mac)
            && let Some(text) = crate::syslog::decrypt(payload, cipher)
        {
            return Ok((mac, text));
        }
        // Syslog can arrive before the AP's first inform tells us its hash_id:
        // try each known key (there are few) and remember the one that works.
        // A hash_id no key opened is not tried again for a while: an AP whose
        // key apctl lacks sends a datagram per log line.
        if let Some(at) = self.syslog_unknown.get(&hash_id)
            && (*at..*at + SYSLOG_RETRY_SECS).contains(&ts)
        {
            anyhow::bail!("no syslog key for hash_id {hash_id:016x} (none worked {}s ago)", ts - at);
        }
        // So many unknown hash_ids at once are made up: trying every key on each
        // would keep the engine busy. A real AP is found by its informs meanwhile.
        if self.syslog_unknown.len() >= SYSLOG_UNKNOWN_MAX {
            anyhow::bail!("no syslog key for hash_id {hash_id:016x} (too many unknown senders to try)");
        }
        for (mac, cipher) in self.syslog_ciphers.all() {
            if let Some(text) = crate::syslog::decrypt(payload, cipher) {
                self.syslog_unknown.remove(&hash_id);
                self.live.write().unwrap().set_hash_id(hash_id, mac);
                return Ok((mac, text));
            }
        }
        // Bounded (above) against made-up hash_ids; expired entries go at each tick.
        self.syslog_unknown.insert(hash_id, ts);
        anyhow::bail!("no syslog key for hash_id {hash_id:016x}")
    }

    fn datagram(&mut self, ts: Ts, src_ip: &str, payload: &[u8], captured: bool) {
        // Encrypted datagrams name their sender by hash_id; plain ones are passed through.
        let hash_id = crate::syslog::hash_id(payload);
        let (by_hash, by_ip, state) = {
            let live = self.live.read().unwrap();
            let by_ip = live.by_ip.get(src_ip).copied();
            (hash_id.and_then(|h| live.by_hash_id.get(&h).copied()), by_ip, (hash_id.is_some() || by_ip.is_some()).then(|| live.state.clone()).flatten())
        };
        let result = match hash_id {
            Some(h) => self.decrypt_syslog(ts, payload, h, by_hash, state.as_ref()).map(|(mac, text)| (Some(mac), Cow::Owned(text))),
            None if payload.starts_with(&wire::syslog_frame::MAGIC) => Err(anyhow::anyhow!("encrypted syslog datagram too short ({} bytes)", payload.len())),
            None => Ok((None, String::from_utf8_lossy(payload))),
        };
        match result {
            Ok((mac, text)) => {
                // Netconsole and multi-line messages can carry several lines; those
                // past `SYSLOG_LINES_MAX` are counted as dropped.
                let mut lines = text.lines().filter(|l| !l.trim().is_empty());
                // The writer's queue has no bound, and syslog is the one input any host on the
                // network can send without limit. Once the writer's backlog has stayed over
                // `store::BACKLOG_LIMIT` for `store::SHED_AFTER` (`Writer::shedding`, asked once
                // per plain datagram that may be shed: a moment's maintenance loses nothing), the
                // lines of a plain datagram the listener received are dropped and counted, unread
                // (no event is made of them), so that the queue stays for the metrics, events and
                // settings, which are never dropped. So are those of a plain datagram from the
                // capture whose source is no AP's address: the sidecar captures every host's
                // datagrams to the other controller's syslog port, so any host can flood it as
                // the listener. A datagram opened with an AP's key is always kept: no host without
                // the key can send one, so a flood of plain ones does not silence the APs. So is a
                // captured one from an AP's address, as the capture's informs are: it is what the
                // APs sent the other controller, and the capture comes at its source's pace (a
                // replay's as fast as the engine takes it, which can keep the writer over the
                // limit while it lasts: its lines are no less its record).
                if mac.is_none() && (!captured || by_ip.is_none()) && self.writer.shedding() {
                    self.drop_lines(lines.count() as u64);
                    return;
                }
                // A plain datagram's source address can be forged. It names the
                // AP only if the AP has no syslog key (apctl's APs encrypt their
                // syslog), except for netconsole's lines: the kernel's, plain and
                // without a priority, which are only looked at for crashes.
                let keyed = by_ip.is_some_and(|m| {
                    self.syslog_ciphers.refresh(state.as_ref(), &self.keys);
                    self.syslog_ciphers.get(&m).is_some()
                });
                for line in lines.by_ref().take(SYSLOG_LINES_MAX) {
                    let mut l = crate::syslog::parse(ts, src_ip, mac.or(by_ip.filter(|_| !keyed)), line);
                    if l.device_mac.is_none() && l.facility.is_none() {
                        l.device_mac = by_ip;
                    }
                    self.log(l);
                }
                self.drop_lines(lines.count() as u64);
            }
            Err(e) => {
                tracing::debug!("syslog from {src_ip}: {e:#}");
                bump(&self.counters.log_errors);
            }
        }
    }

    /// Upgrade progress from the AP: downloading, writing, or an error; and
    /// its event, for the caller to emit once the lock is released.
    fn upgrade_notice(live: &mut Live, ts: Ts, mac: Mac, n: &Value) -> Option<Event> {
        let s = |k: &str| n[k].as_str().unwrap_or_default().to_string();
        match (n["up_type"].as_str(), n["up_stage"].as_str()) {
            (Some("UpgradeReady"), stage) => {
                use crate::firmware::JobState;
                let step = match stage {
                    Some("FWDownloading") => JobState::Downloading,
                    Some("FWCheckOK") => JobState::Writing,
                    _ => JobState::Preparing,
                };
                live.firmware.progress(&mac, step, ts);
                Some(Event::device(ts, EventKind::ApUpgradeProgress, mac, json!({ "step": step })))
            }
            (Some("UpgradeError"), _) => {
                let reason = s("reason");
                let detail = upgrade_error_detail(&reason, n);
                live.firmware.upgrade_error(&mac, &detail);
                Some(Event::device(ts, EventKind::ApUpgradeFailed, mac, json!({ "reason": reason, "detail": detail })))
            }
            _ => None,
        }
    }

    /// Another AP's beacon flagged "isolated" (lost its uplink) that belongs to one
    /// of our APs: reported at most once an hour per AP. An entry the AP keeps from
    /// a scan before this run, or from one before the last report, is no news.
    fn check_isolated(&mut self, ts: Ts, heard_by: Mac, neighbors: &[crate::model::NeighborSample]) {
        use crate::model::{hardware_num, same_hardware};
        let started = self.first_tick.unwrap_or(ts);
        let flagged: Vec<&crate::model::NeighborSample> = neighbors.iter().filter(|n| n.is_isolated && n.heard(ts) >= started).collect();
        if flagged.is_empty() {
            return;
        }
        // The APs reporting in this run, and those known from earlier ones that have not
        // reported yet: after a restart, the isolated AP may be unable to (the two are apart).
        let ours: Vec<(Mac, u64)> = {
            let live = self.live.read().unwrap();
            live.devices.keys().chain(live.known_devices.keys()).map(|m| (*m, hardware_num(m))).collect()
        };
        for n in flagged {
            // The AP the beacon names as its own (as the official controller reads it), or
            // without a name, the one of ours its BSSID likely derives from: an AP's BSSIDs
            // are its MAC plus a little, so the nearest at or below it, else the nearest.
            let ap = match n.serial {
                Some(serial) if ours.iter().any(|(m, _)| *m == serial) => serial,
                Some(_) => continue,
                None => {
                    let Ok(b) = n.bssid.parse::<Mac>().map(|m| hardware_num(&m)) else { continue };
                    let near = || ours.iter().filter(|(_, x)| same_hardware(*x, b));
                    let below = near().filter(|(_, x)| *x <= b).max_by_key(|(_, x)| *x);
                    let Some((ap, _)) = below.or_else(|| near().min_by_key(|(_, x)| x.abs_diff(b))) else { continue };
                    *ap
                }
            };
            let heard = n.heard(ts);
            if self.isolated.get(&ap).is_some_and(|t| heard - t < 3600) {
                continue;
            }
            self.isolated.insert(ap, heard);
            let data = json!({ "heard_by": heard_by.to_string() });
            self.emit(Event::device(ts, EventKind::ApIsolated, ap, data));
        }
    }

    /// Counts `n` syslog lines as dropped; `tick` says so in apctl's own log.
    fn drop_lines(&mut self, n: u64) {
        self.counters.syslog_dropped.fetch_add(n, Ordering::Relaxed);
        self.lines_dropped.0 += n;
    }

    /// Stores a syslog line and the events found in it (unless shed: see `datagram`).
    fn log(&mut self, line: LogLine) {
        for e in self.logevents.feed(&line) {
            self.emit(e);
        }
        bump(&self.counters.logs);
        self.writer.exec(
            Db::Logs,
            "INSERT INTO logs (ts, device_mac, src_ip, severity, program, msg) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            vec![
                Sql::Integer(line.ts),
                line.device_mac.map(|m| m.to_string()).into(),
                Sql::Text(line.src_ip),
                line.severity.into(),
                line.program.into(),
                Sql::Text(line.msg),
            ],
        );
        // One message per AP and second: a burst (a crash dump, debug logging)
        // would otherwise flood the sockets and force every browser to resync.
        // Lines later in the same second are announced at the next tick.
        match self.logs_announced.get_mut(&line.device_mac) {
            Some((at, later)) if *at == line.ts => *later = true,
            _ => {
                self.logs_announced.insert(line.device_mac, (line.ts, false));
                let _ = self.tx.send(LiveMsg::Log { device_mac: line.device_mac });
            }
        }
    }

    /// The time on the clock that counts a suspend ([`crate::clock::Boot`]) at which the
    /// engine's clock read `ts`, an inform's time (moved by `on_clock` if it was read before a
    /// jump), by this input's reading of the clocks (see `read_clock`): when the inform was
    /// received, however long it waited, a suspend it waited across included (`slept`). How
    /// long it waited is measured on the engine's clock, the wall clock less the capture's lag
    /// at the reading in shadow mode, so a step of the host's clock that a capture on another's
    /// does not show (`Found::Alone`) moves no association start, and a capture ahead of the
    /// host's clock is no wait of 0 for every inform. A capture replayed (no lag) maps onto it
    /// by the wall clock now: its times keep their spacing, and once it goes live `read_clock`
    /// moves the starts so set by its lag, so they meet the live feed's. A time ahead of the
    /// engine's at the reading is taken as now.
    fn boot_of(&self, ts: Ts) -> Option<crate::clock::Boot> {
        let read = self.last_read?;
        let waited = read.wall - self.lag.unwrap_or(0) - ts;
        Some(read.boot - std::time::Duration::from_secs(u64::try_from(waited).unwrap_or(0)) - self.slept)
    }

    /// An input's time on the clock the engine's own times are on: one read before the last
    /// jump (it waited in the queue across it: a Tick's now, an inform's time, a note's) is
    /// moved by the jump, as `clock_jumped` moved what was set before it, so it is not judged
    /// against the moved times by the clock as it was. It is told on the wall clock (see
    /// [`crate::clock::Jump::queued_before`]): a time read on the engine's clock with the
    /// capture's lag added, by the jump as the engine's time made it (`Jump::on_engine`), one
    /// read on the wall clock as it is; while a capture is replayed none is moved. With it, how
    /// long the host was suspended since the input was read: the jump's sleep for one moved,
    /// else zero.
    fn on_clock(&self, ts: Ts, on: TimeOn) -> (Ts, std::time::Duration) {
        let (Some(j), Some(lag), Some(read)) = (self.jumped, self.lag, self.last_read) else { return (ts, std::time::Duration::ZERO) };
        let (j, t) = if on == TimeOn::Engine { (j.on_engine(), ts.saturating_add(lag)) } else { (j, ts) };
        if j.queued_before(t, read.wall) { (ts + j.by, j.slept) } else { (ts, std::time::Duration::ZERO) }
    }

    /// Reads the clocks before an input is handled: a jump of the wall clock either way
    /// since the last input (see [`crate::clock::jump`]) that the engine's time made too
    /// ([`crate::clock::Jumps::read`]: in shadow mode a capture on the host's clock, at its
    /// next inform) is acted on before any inform is measured across it, and kept for
    /// `on_clock` to move the times of the inputs queued across it. A queue that stalled, or
    /// an input handled late, is no jump, and neither is a step of the host's clock that a
    /// capture on another's never shows: the engine's times are the capture's, which did not
    /// step. While a capture is replayed (the engine has no time of its own) none is acted on.
    ///
    /// The clients' association starts set while a capture is replayed are on the wall clock
    /// (see `boot_of`), early by the capture's lag: when it goes live they are moved by the lag
    /// it then has, onto the engine's clock the live ones are on, and those set live are moved
    /// back by the lag when a replay begins.
    fn read_clock(&mut self) {
        use crate::clock::Found;
        let (read, now) = (self.clock)();
        let lag = now.map(|now| read.wall - now);
        let by = match (self.lag, lag) {
            (None, Some(lag)) if self.last_read.is_some() => lag,
            (Some(lag), None) => -lag,
            _ => 0,
        };
        if by != 0 {
            let d = std::time::Duration::from_secs(by.unsigned_abs());
            let mut live = self.live.write().unwrap();
            live.clients.values_mut().filter_map(|c| c.assoc_start.as_mut()).for_each(|s| *s = if by > 0 { *s + d } else { *s - d });
        }
        self.last_read = Some(read);
        self.lag = lag;
        self.jumped = match (self.jumps.read(read, now, ()), now) {
            (Found::Jump(j, ()), Some(now)) => {
                self.clock_jumped(now, j);
                Some(j)
            }
            (_, None) => None,
            (found, Some(_)) => {
                if let Found::Alone(j) = found {
                    tracing::info!("the host's clock jumped {}s and the capture's did not: the capture's times are kept, nothing is moved", j.by);
                }
                self.jumped.filter(|j| read.wall - j.wall <= QUEUED_SECS)
            }
        };
    }

    /// The wall clock jumped by `j.by` seconds, found at `now` (the engine's time).
    ///
    /// Ahead: while it did nothing was heard because nothing was listening (or no time
    /// passed at all), so the moment counts as a start of the run does: `tick` counts the
    /// silence of the APs and the clients from it.
    ///
    /// Back: every wall time a silence or a timeout is counted from is moved back with the
    /// clock, so none is put off by the step: the APs' and the clients' last contact (and an
    /// AP's last full inform, which a client's is compared with), the start of the run and
    /// the last jump ahead, the last pruning, an isolated AP's last report and the scans
    /// under way. A client's first contact is moved with its last, so it is never shown
    /// first seen after last seen (an AP's live view has no first contact). Nothing stored
    /// is rewritten.
    ///
    /// Either way an upgrade or a forget under way gets the time back (a forget is not
    /// finished without the reset for the time the clock skipped, nor put off by a step
    /// back), and the times of the APs' last reported uptimes (`uptimes`) are moved by the
    /// step of the wall clock in the jump (`Jump::step`): an AP's uptime ran on while the host
    /// was suspended, and made no step of the clock. An adoption, a pending AP's silence
    /// (`Adopting::started`, `Pending::heard`) and the clients' association starts
    /// (`ClientView::assoc_start`) go by the clock that counts a suspend: nothing to move.
    ///
    /// Only what was set before the jump is moved. The jump is found at the input after it
    /// (in shadow mode, at the first after the capture shows it: see `read_clock`), so a forget
    /// pressed, an upgrade command sent or a scan begun in between (by the API, the inform
    /// handler and Channel AI, on the wall clock) already has a time after it, which
    /// `Jump::before` tells. What the engine sets (the live view's
    /// devices and clients, its own times, the upgrade's deadline but for the one its command
    /// sets) it sets only after it reads the clocks: all of that predates the jump. The jump
    /// is counted, with the reading, in `Adoption::jumps_handled`, which the forget loop and
    /// the alert watcher wait for after they find a jump themselves.
    fn clock_jumped(&mut self, now: Ts, j: crate::clock::Jump) {
        let by = j.by;
        let step = j.step();
        self.uptimes.values_mut().for_each(|(_, at)| *at += step);
        if by > 0 {
            tracing::warn!("the clock jumped {by}s ahead (suspended, or set): the APs' and the clients' silence is counted from now");
            self.resumed = now;
        } else {
            tracing::warn!("the clock was set {}s back: the APs' and the clients' silence, and the timeouts under way, are counted back with it", -by);
            if self.resumed != Ts::MIN {
                self.resumed += by;
            }
            self.first_tick.iter_mut().for_each(|t| *t += by);
            self.last_prune += by;
            self.isolated.values_mut().for_each(|t| *t += by);
        }
        let mut live = self.live.write().unwrap();
        if let Some(job) = live.firmware.current.as_mut().filter(|job| job.sent_at.is_none_or(|t| j.before(t))) {
            job.expires.iter_mut().for_each(|e| *e += by);
        }
        let a = &mut live.adoption;
        a.jumps_handled.note(self.last_read);
        a.forgetting.values_mut().filter(|t| j.before(**t)).for_each(|t| *t += by);
        if by < 0 {
            for d in live.devices.values_mut() {
                d.last_seen += by;
                d.last_full_inform += by;
                d.last_config_push.iter_mut().for_each(|t| *t += by);
            }
            live.known_devices.values_mut().for_each(|k| k.last_seen += by);
            live.clients.values_mut().for_each(|c| (c.first_seen, c.last_seen) = (c.first_seen + by, c.last_seen + by));
            live.scans.values_mut().filter(|s| j.before(s.started)).for_each(|s| s.started += by);
        }
        // Either way, by the step of the wall clock alone: a clock set ahead must not make a
        // scan look stuck, nor one asked for look as if it never started; but a suspend is
        // time the AP's scan ran on (its results are dated by their age, in real time), as
        // for the APs' uptimes.
        live.full_scans.values_mut().for_each(|s| s.shift(step, |t| j.before(t)));
        // So that a capture is not given up early, or late.
        crate::packetcap::shift(&mut live.captures, step, |t| j.before(t));
    }

    /// Time-based transitions: APs going quiet and clients disappearing.
    fn tick(&mut self, now: Ts) {
        // A previous multicast sample is only used up to MCAST_GAP old; the margin is for
        // informs received before this tick and still queued behind it.
        let stale = now - 2 * MCAST_GAP;
        self.mcast_prev.retain(|_, (ts, ..)| *ts > stale);
        self.syslog_unknown.retain(|_, at| (*at..*at + SYSLOG_RETRY_SECS).contains(&now));
        self.logs_announced.retain(|device_mac, (at, later)| {
            if std::mem::take(later) {
                let _ = self.tx.send(LiveMsg::Log { device_mac: *device_mac });
            }
            now - *at < 60
        });
        self.bss_prev.retain(|_, (ts, _)| *ts > stale);
        // At most once a minute by the monotonic clock (a replay ticks in its own time), however many were dropped.
        let (dropped, said) = &mut self.lines_dropped;
        if *dropped > 0 && said.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(60)) {
            tracing::warn!("dropped {dropped} syslog line(s): past the {SYSLOG_LINES_MAX} taken from one datagram, or plain ones (but a capture's from an AP's address) while the database writer had been over {} writes behind for {} s", store::BACKLOG_LIMIT, store::SHED_AFTER.as_secs());
            (*dropped, *said) = (0, Some(std::time::Instant::now()));
        }
        for e in self.logevents.tick(now) {
            self.emit(e);
        }
        let mut live = self.live.write().unwrap();
        let mut events = Vec::new();
        if let Some((mac, why)) = live.firmware.expired(now)
            && live.firmware.failed(&mac, why).is_some()
        {
            let data = json!({ "reason": "timed out", "detail": why });
            events.push(Event::device(now, EventKind::ApUpgradeFailed, mac, data));
        }
        // Silence is counted from where the clock last jumped ahead, if it did (see
        // `clock_jumped`); for what is known from before this run, from its start too.
        let resumed = self.resumed;
        let started = (*self.first_tick.get_or_insert(now)).max(resumed);
        let mut offline = Vec::new();
        for (mac, d) in live.devices.iter_mut() {
            let limit = (d.interval.max(5) * OFFLINE_INTERVALS).max(MIN_OFFLINE_SECS);
            if d.online && now - d.last_seen.max(resumed) > limit {
                d.online = false;
                offline.push(*mac);
                events.push(Event::device(now, EventKind::ApOffline, *mac, json!({ "last_seen": d.last_seen })));
            }
        }
        // An AP last recorded online that has not informed in this run, as when it
        // went down while apctl was away: its interval is not known, so it is
        // given the longest one active mode asks for, counted from this run's start too.
        for (mac, k) in live.known_devices.iter_mut() {
            if !k.offline && now - k.last_seen.max(started) > crate::active::MAX_INFORM_INTERVAL * OFFLINE_INTERVALS {
                k.offline = true;
                offline.push(*mac);
                events.push(Event::device(now, EventKind::ApOffline, *mac, json!({ "last_seen": k.last_seen })));
            }
        }
        for mac in &offline {
            crate::actions::drop_online_only(&mut live, mac);
            events.extend(crate::fullscan::went_offline(&mut live.full_scans, *mac, now));
            events.extend(crate::packetcap::went_offline(&mut live, mac, now));
        }
        // Captures whose command never went out, or whose file never came.
        events.extend(crate::packetcap::check(&mut live, now));
        // Quick scans that timed out, or whose AP went offline.
        if !live.scans.is_empty() {
            crate::channelai::check_scans(&mut live, now);
        }
        // A client is gone when its AP has reported a full client list since it was
        // last seen and the grace period has passed, or when its AP went offline.
        // Only the connected ones are looked at, not the year of clients kept.
        let mut changed = false;
        let Live { devices, known_devices, clients, connected, .. } = &mut *live;
        connected.retain(|cmac| {
            let Some(c) = clients.get_mut(cmac).filter(|c| c.connected) else { return false };
            // An AP we have not heard from yet in this run (e.g. right after a
            // restart) is unknown, not offline, until the wait above marks it
            // offline: until then, leave its clients alone.
            let reason = match devices.get(&c.sample.ap_mac) {
                None if known_devices.get(&c.sample.ap_mac).is_some_and(|k| k.offline) => Some("ap_offline"),
                // Its AP never reappeared (e.g. removed): give up after an hour.
                // Counted from this run's start too: after a long outage the
                // APs get time to inform before their clients are written off.
                None => (now - c.last_seen.max(started) > 3600).then_some("stale"),
                Some(d) if !d.online => Some("ap_offline"),
                Some(d) => (now - c.last_seen.max(resumed) > CLIENT_GRACE_SECS && d.last_full_inform > c.last_seen).then_some("not_seen"),
            };
            let Some(reason) = reason else { return true };
            changed = true;
            events.push(disconnect(&self.writer, now, *cmac, c, reason));
            self.written.clients.remove(cmac);
            false
        });
        // Clients gone longer than the database keeps them (see `store::maintenance`).
        if now - self.last_prune >= 3600 {
            self.last_prune = now;
            let cutoff = now - store::CLIENT_RETENTION;
            let Live { clients, connected, aliases, .. } = &mut *live;
            let before = clients.len();
            clients.retain(|mac, c| c.last_seen >= cutoff || aliases.contains_key(mac));
            changed |= clients.len() != before;
            connected.retain(|mac| clients.contains_key(mac));
        }
        drop(live);
        for e in events {
            self.emit(e);
        }
        // Remembered, so that a restart still pairs the AP's return with it.
        for &mac in &offline {
            self.writer.exec(Db::Config, "UPDATE devices SET offline = 1 WHERE mac = ?1", vec![Sql::Text(mac.to_string())]);
            let _ = self.tx.send(LiveMsg::Device { mac });
        }
        if !offline.is_empty() {
            self.set_fixed_ap_available(offline.into_iter().map(|m| (m, false)).collect());
        }
        if changed {
            let _ = self.tx.send(LiveMsg::Clients);
        }
    }

    /// The AP's row in `devices`, as of the inform at `a.ts`: back online, if it
    /// was offline (see `tick`). The table's `name`, `cfgversion` and `online`
    /// columns are no longer used: its config version is in `device_config`.
    fn write_device(&self, a: &crate::model::ApSample) {
        self.writer.exec(
            Db::Config,
            "INSERT INTO devices (mac, hostname, model, model_display, version, ip, serial, hash_id, first_seen, last_seen, uptime)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)
             ON CONFLICT (mac) DO UPDATE SET hostname = excluded.hostname, model = excluded.model, model_display = excluded.model_display,
               version = excluded.version, ip = excluded.ip, serial = excluded.serial, hash_id = excluded.hash_id,
               last_seen = excluded.last_seen, uptime = excluded.uptime, offline = 0",
            vec![
                Sql::Text(a.mac.to_string()),
                a.hostname.clone().into(),
                a.model.clone().into(),
                a.model_display.clone().into(),
                a.version.clone().into(),
                a.ip.clone().into(),
                a.serial.clone().into(),
                a.hash_id.clone().into(),
                Sql::Integer(a.ts),
                a.uptime.into(),
            ],
        );
    }

    /// The inform's metrics, and its scan results (see `Written`).
    fn write_metrics(&mut self, s: &Snapshot, model::Scans { neighbors, spectrum }: model::Scans, full_scan: Option<&crate::fullscan::FullScan>) {
        let ts = s.ap.ts;
        // Formatted once: nearly every row of the inform carries the AP's MAC.
        let mac_text = Sql::Text(s.ap.mac.to_string());
        let mac = || mac_text.clone();
        let a = &s.ap;
        // Its clients: unknown, not none, without a VAP table.
        let num_sta = s.has_vap_table.then_some(s.clients.len() as i64);
        let gw = a.gateway.as_ref();
        self.writer.send(Write::Metric {
            table: &store::AP,
            ts,
            values: vec![
                mac(), a.cpu.into(), a.mem.into(), a.load1.into(), a.load5.into(), a.load15.into(), a.mem_used.into(), a.mem_total.into(), a.uptime.into(), a.satisfaction.into(), num_sta.into(),
                gw.and_then(|g| g.latency_ms).into(), gw.and_then(|g| g.jitter_ms).into(), gw.and_then(|g| g.loss_pct).into(),
            ],
        });
        if let Some(u) = &s.uplink {
            self.writer.send(Write::Metric {
                table: &store::UPLINK,
                ts,
                values: vec![mac(), u.speed.into(), u.rx_bytes.into(), u.tx_bytes.into(), u.rx_packets.into(), u.tx_packets.into(), u.rx_errors.into(), u.tx_errors.into(), u.rx_dropped.into(), u.tx_dropped.into()],
            });
        }
        if !s.has_vap_table {
            return; // no VAP table: radio, VAP and client figures are absent
        }
        for r in &s.radios {
            self.writer.send(Write::Metric {
                table: &store::RADIO,
                ts,
                values: vec![
                    mac(), Sql::Text(r.radio.clone()), r.channel.into(), r.bw.into(), r.tx_power.into(), r.cu_total.into(), r.cu_self_rx.into(),
                    r.cu_self_tx.into(), r.cu_interf.into(), r.noise_floor.into(), Sql::Integer(r.num_sta), r.tx_packets.into(), r.tx_retries.into(),
                    r.tx_timeouts.into(), r.cs_timeouts.into(), r.resets.into(),
                ],
            });
        }
        for v in &s.vaps {
            self.writer.send(Write::Metric {
                table: &store::VAP,
                ts,
                values: vec![
                    Sql::Text(v.bssid.clone()), mac(), v.essid.clone().into(), v.radio.clone().into(),
                    v.num_sta.into(), v.satisfaction.into(), v.avg_client_signal.into(),
                    v.rx_bytes.into(), v.tx_bytes.into(), v.rx_packets.into(), v.tx_packets.into(), v.tx_retries.into(), v.tx_dropped.into(),
                    v.tx_mcast.into(), v.rx_mcast.into(), v.wifi_tx_attempts.into(), v.wifi_tx_dropped.into(), v.tx_bcast.into(), v.rx_bcast.into(),
                    v.mac_filter_rejections.into(),
                ],
            });
        }
        // Scan results repeat in every inform until the next scan: an unchanged
        // neighbour heard again (see `same_neighbor`) is written once a minute (last_seen),
        // a spectrum row when it or its scan is new (`ts` is when the scan ran, so an
        // old scan reported on does not pass for a recent one). What the AP no longer
        // reports is forgotten here.
        let rows = self.written.neighbors.entry(s.ap.mac).or_default();
        for mut n in neighbors {
            // When the scan heard it, which is when it was last seen as it is: an entry
            // the AP keeps reporting from an old scan is no sighting now. Its age
            // grows at every inform, so it is no change of the neighbour, and its
            // row is due again only when it is heard again (so the age is left out of the row).
            let heard = n.heard(ts);
            n.age = None;
            let Some(n) = report(rows, n, |n| n.bssid.as_str(), ts, heard, REFRESH_SECS, same_neighbor) else { continue };
            self.writer.exec(
                Db::Config,
                "INSERT INTO neighbors (bssid, ap_mac, radio, essid, channel, bw, center_freq, security, signal, best_signal, noise, is_unifi, ap_name, model, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
                 ON CONFLICT (bssid, ap_mac) DO UPDATE SET radio = excluded.radio, essid = excluded.essid, channel = excluded.channel,
                   bw = excluded.bw, center_freq = excluded.center_freq, security = excluded.security, signal = excluded.signal,
                   best_signal = MAX(COALESCE(best_signal, -200), COALESCE(excluded.signal, -200)), noise = excluded.noise,
                   is_unifi = excluded.is_unifi, ap_name = excluded.ap_name, model = excluded.model, last_seen = excluded.last_seen",
                vec![
                    Sql::Text(n.bssid.clone()), mac(), n.radio.clone().into(), n.essid.clone().into(), n.channel.into(), n.bw.into(),
                    n.center_freq.into(), n.security.clone().into(), n.signal.into(), n.noise.into(), Sql::Integer(n.is_unifi as i64),
                    n.ap_name.clone().into(), n.model.clone().into(), Sql::Integer(heard),
                ],
            );
        }
        rows.retain(|_, r| r.seen == ts);
        let radios = self.written.spectrum.entry(s.ap.mac).or_default();
        // Per radio, the channels (and widths) the AP lists now, in all its scans of it (see the DELETE below).
        let mut listed: BTreeMap<String, Vec<ScanKey>> = BTreeMap::new();
        for survey in &spectrum {
            listed.entry(survey.radio.clone()).or_default().extend(survey.channels.iter().map(scan_key));
        }
        // A key as the SQL below lists keys: "channel/width".
        let keys = |ks: &mut dyn Iterator<Item = ScanKey>| serde_json::to_string(&ks.map(|(c, w)| format!("{c}/{w}")).collect::<Vec<_>>()).expect("strings");
        // A radio's rows to tidy (see below): one written now, or one whose channels as last
        // reported (or none, after a restart) are not all listed now.
        let mut wrote: std::collections::BTreeSet<String> = listed
            .iter()
            .filter(|(radio, now)| radios.get(radio.as_str()).is_none_or(|rows| rows.keys().any(|ch| !now.contains(ch))))
            .map(|(radio, _)| radio.clone())
            .collect();
        for model::Survey { radio, at, channels } in spectrum {
            let rows = slot(radios, radio.as_str(), Rows::new);
            // Dated by the scan, or, without its age, by the inform that first reported it: a
            // scan is one, so any of its channels changed (or one more listed) makes all of it
            // new. Another scan is a change.
            let same = |(wat, wd, w, _): &ScanRow, (at, d, c, _): &ScanRow| {
                w == c && match (wat, at) {
                    (Some(a), Some(b)) => (a - b).abs() < SCAN_TIME_SLACK,
                    (None, None) => wd == d,
                    _ => false,
                }
            };
            let rescanned = at.is_none() && !rows.is_empty() && channels.iter().any(|c| rows.get(&scan_key(c)).is_none_or(|r| r.value.0.is_some() || r.value.2 != *c));
            // A dated scan measured only some widths: the AP keeps reporting the others
            // from earlier scans under the newest scan's time (a quick scan measures one
            // width, a full scan all). Those keep their own date. In a new scan, a width
            // with a channel that changed was measured; one where nothing changed was not,
            // unless a full scan ran then (it measured them all). A new scan that changed
            // nothing measured the width a quick scan of the band does (Channel AI's), or,
            // without channels at that width, all. The same scan reported again keeps every
            // date. With nothing kept of the radio (after a restart), each channel with
            // the figures the table has keeps the table's date.
            let full = at.is_some_and(|a| full_scan.is_some_and(|f| f.covers(a)));
            let first = rows.is_empty();
            let new_scan = at.is_some_and(|a| rows.values().any(|r| r.value.0.is_none_or(|was| (was - a).abs() >= SCAN_TIME_SLACK)));
            let mut measured: std::collections::HashSet<i64> =
                channels.iter().filter(|c| rows.get(&scan_key(c)).is_none_or(|r| r.value.2 != **c)).map(|c| scan_key(c).1).collect();
            if new_scan && measured.is_empty() {
                let quick = crate::channelai::Band::named(&radio).map(|b| b.scan_width).filter(|w| channels.iter().any(|c| scan_key(c).1 == *w));
                measured = match quick {
                    Some(w) => [w].into(),
                    None => channels.iter().map(|c| scan_key(c).1).collect(),
                };
            }
            let keeps_date = |k: &ScanKey| match at {
                Some(_) => !full && (first || !new_scan || !measured.contains(&k.1)),
                None => !rescanned,
            };
            // With nothing kept of it (after a restart), only the table tells: see below.
            let unknown = (at.is_none() && rows.is_empty()).then(|| keys(&mut channels.iter().map(scan_key)));
            for c in channels {
                let k = scan_key(&c);
                let dated = at.unwrap_or_else(|| rows.get(&k).filter(|r| !rescanned && r.value.0.is_none() && r.value.2 == c).map_or(ts, |r| r.value.1));
                let Some((_, stamp, c, _)) = report(rows, (at, dated, c, k), |(_, _, _, k)| k, ts, ts, SPECTRUM_REFRESH_SECS, same) else { continue };
                let stamp = *stamp;
                // A scan without its age keeps the date the table has for the same figures: what
                // is kept here of it is lost at a restart, the table's is not (?9: undated, and
                // not seen to be another scan); so does a width a dated scan did not measure.
                let keep = keeps_date(&scan_key(c));
                self.writer.exec(
                    Db::Config,
                    "INSERT INTO spectrum (ap_mac, radio, channel, width, utilization, interference, other_bss_count, ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT (ap_mac, radio, channel, width) DO UPDATE SET utilization = excluded.utilization, interference = excluded.interference, \
                     other_bss_count = excluded.other_bss_count, ts = CASE WHEN ?9 AND spectrum.utilization IS excluded.utilization \
                     AND spectrum.interference IS excluded.interference AND spectrum.other_bss_count IS excluded.other_bss_count THEN MIN(spectrum.ts, excluded.ts) ELSE excluded.ts END",
                    vec![mac(), Sql::Text(radio.clone()), Sql::Integer(c.channel), Sql::Integer(scan_key(c).1), c.utilization.into(), c.interference.into(), c.other_bss_count.into(), Sql::Integer(stamp), Sql::Integer(i64::from(keep))],
                );
                wrote.insert(radio.clone());
            }
            // Each channel of a scan without its age kept the table's date for the same figures;
            // if any of them had new ones (dated now), it is another scan, so all of it is new.
            if let Some(listed) = unknown {
                self.writer.exec(
                    Db::Config,
                    "UPDATE spectrum SET ts = ?3 WHERE ap_mac = ?1 AND radio = ?2 AND channel || '/' || width IN (SELECT value FROM json_each(?4)) \
                     AND EXISTS (SELECT 1 FROM spectrum WHERE ap_mac = ?1 AND radio = ?2 AND ts = ?3)",
                    vec![mac(), Sql::Text(radio.clone()), Sql::Integer(ts), Sql::Text(listed)],
                );
            }
        }
        // A scan replaces the one before whole. The AP lists its latest scan of a radio, so a
        // channel it lists no longer is an earlier scan's (rows are by channel, so they would
        // stay, and a plan would mix two scans, an 80 MHz one's and a 20 MHz one's say), or an
        // older apctl's, or one now left out (a placeholder): it goes. Those it lists are written
        // over. All of a radio's scans count (an AP listing the radio twice). A radio with no
        // scan left at all (every channel left out) is no new scan: its rows stay, and age.
        // Rows are by channel and width: one at a width no longer listed goes too.
        for radio in wrote {
            let listed = keys(&mut listed[&radio].iter().copied());
            self.writer.exec(Db::Config, "DELETE FROM spectrum WHERE ap_mac = ?1 AND radio = ?2 AND channel || '/' || width NOT IN (SELECT value FROM json_each(?3))", vec![mac(), Sql::Text(radio), Sql::Text(listed)]);
        }
        radios.retain(|_, rows| {
            rows.retain(|_, r| r.seen == ts);
            !rows.is_empty()
        });
        // Per traffic type: [to clients pps, from clients pps]. "To clients" is counted
        // once per network (BSSID), "from clients" per client; only increases count (a
        // client moving to another network, or a restarted counter, adds nothing rather
        // than its whole total).
        let mut mcast: BTreeMap<&str, [f64; 2]> = BTreeMap::new();
        let rate = |c: i64, p: i64, dt: f64| (c - p).max(0) as f64 / dt;
        let mut bss_done: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for c in &s.clients {
            let m = c.multicast.as_ref();
            let t = m.map(|m| m.total());
            self.writer.send(Write::Metric {
                table: &store::CLIENT,
                ts,
                values: vec![
                    Sql::Text(c.mac.to_string()), mac(), Sql::Text(c.bssid.clone()), c.essid.clone().into(), c.radio.clone().into(), c.wifi_gen.map(str::to_string).into(),
                    c.channel.into(),
                    c.signal.into(), c.noise.into(), c.tx_rate.into(), c.rx_rate.into(), c.satisfaction.into(), c.latency_avg.into(),
                    c.tcp_tx_latency.into(), c.tcp_rx_latency.into(),
                    c.tx_bytes.into(), c.rx_bytes.into(), c.tx_packets.into(), c.rx_packets.into(), c.tx_retries.into(),
                    t.map(|t| t.tx_pkts).into(), t.map(|t| t.rx_pkts).into(), c.wifi_tx_attempts.into(), c.wifi_tx_dropped.into(),
                ],
            });
            let Some(m) = m else { continue };
            // One lookup per map: the last sample is read where it is kept, then replaced.
            if bss_done.insert(c.bssid.as_str()) {
                match self.bss_prev.get_mut(&c.bssid) {
                    Some(last) => {
                        let (pts, prev) = &*last;
                        if ts > *pts && ts - pts <= MCAST_GAP {
                            let dt = (ts - pts) as f64;
                            let prev = mcast_types(prev);
                            for (kind, cur) in &m.types {
                                let p = prev.get(kind).copied().unwrap_or(*cur);
                                mcast.entry(kind.as_ref()).or_default()[0] += rate(cur.tx_pkts, p.tx_pkts, dt);
                            }
                        }
                        *last = (ts, c.clone());
                    }
                    None => {
                        self.bss_prev.insert(c.bssid.clone(), (ts, c.clone()));
                    }
                }
            }
            if let Some((pts, prev)) = self.mcast_prev.insert(c.mac, (ts, c.clone()))
                && prev.bssid == c.bssid
                && ts > pts
                && ts - pts <= MCAST_GAP
            {
                let dt = (ts - pts) as f64;
                let prev = mcast_types(&prev);
                for (kind, cur) in &m.types {
                    let p = prev.get(kind).copied().unwrap_or(*cur);
                    mcast.entry(kind.as_ref()).or_default()[1] += rate(cur.rx_pkts, p.rx_pkts, dt);
                }
            }
        }
        for (kind, [to, from]) in mcast {
            self.writer.send(Write::Metric { table: &store::MCAST, ts, values: vec![mac(), Sql::Text(kind.to_string()), Sql::Real(to), Sql::Real(from)] });
        }
    }
}

/// An AP's last push, field by field: the one `seen` in this run, else the
/// `stored` one, whose fields are flagged (mgmt_cfg, system_cfg) as redacted.
fn previous_push(seen: Option<Arc<PushedConfig>>, stored: Option<PushedConfig>) -> (Arc<PushedConfig>, [bool; 2]) {
    let Some(stored) = stored else { return (seen.unwrap_or_default(), [false; 2]) };
    let Some(seen) = seen else {
        let redacted = [!stored.mgmt_cfg.is_empty(), !stored.system_cfg.is_empty()];
        return (Arc::new(stored), redacted);
    };
    let pick = |seen: &String, stored: String| if seen.is_empty() && !stored.is_empty() { (stored, true) } else { (seen.clone(), false) };
    let (mgmt_cfg, mgmt_redacted) = pick(&seen.mgmt_cfg, stored.mgmt_cfg);
    let (system_cfg, system_redacted) = pick(&seen.system_cfg, stored.system_cfg);
    let cfgversion = seen.cfgversion.clone().or(stored.cfgversion);
    (Arc::new(PushedConfig { mgmt_cfg, system_cfg, cfgversion }), [mgmt_redacted, system_redacted])
}

/// Human names for numbered config sections: SSIDs (with band) for `aaa.N` and
/// `wireless.N`, the band for `radio.N`.
pub(crate) fn section_labels(cfg: &str, radios: &[crate::model::RadioSample]) -> serde_json::Map<String, Value> {
    let kv: HashMap<&str, &str> = cfg.lines().filter_map(|l| l.split_once('=')).collect();
    let band_of_phy = |phy: &str| {
        radios.iter().find(|r| r.name.as_deref() == Some(phy)).map(|r| crate::settings::band_name(&r.radio))
    };
    // Interface (e.g. wifi1ap1) -> band, from the wireless sections' parent radio.
    let mut band_of_dev: HashMap<&str, &str> = HashMap::new();
    for (k, v) in &kv {
        if let Some(n) = k.strip_prefix("wireless.").and_then(|r| r.strip_suffix(".devname"))
            && let Some(b) = kv.get(format!("wireless.{n}.parent").as_str()).and_then(|p| band_of_phy(p))
        {
            band_of_dev.insert(v, b);
        }
    }
    let mut out = serde_json::Map::new();
    for (k, v) in &kv {
        for section in ["aaa.", "wireless."] {
            if let Some(n) = k.strip_prefix(section).and_then(|r| r.strip_suffix(".ssid")) {
                let band = kv.get(format!("{section}{n}.devname").as_str()).and_then(|d| band_of_dev.get(d));
                let label = match band {
                    Some(b) => format!("{v} ({b})"),
                    None => v.to_string(),
                };
                out.insert(format!("{section}{n}"), json!(label));
            }
        }
        if let Some(n) = k.strip_prefix("radio.").and_then(|r| r.strip_suffix(".phyname"))
            && let Some(b) = band_of_phy(v)
        {
            out.insert(format!("radio.{n}"), json!(format!("{b} radio")));
        }
    }
    out
}

/// An AP's comings and goings, from its inform at `ts` and what was known of it:
/// `prev` from this run, else `known` from the database, and its last reported
/// uptime with when it was reported (`Engine::uptimes`), against this inform's
/// time on the same clock, `at`.
fn lifecycle_events(ts: Ts, at: Ts, a: &crate::model::ApSample, prev: Option<&DeviceView>, known: Option<&KnownDevice>, uptime: Option<(i64, Ts)>) -> Vec<Event> {
    let mac = a.mac;
    let mut events = Vec::new();
    // What was last known of the AP: its version.
    let version = match (prev, known) {
        (None, None) => {
            events.push(Event::device(ts, EventKind::ApSeen, mac, json!({ "ip": a.ip, "model": a.model, "version": a.version })));
            return events;
        }
        (Some(p), _) => {
            if !p.online {
                events.push(Event::device(ts, EventKind::ApOnline, mac, json!({ "offline_for": ts - p.last_seen })));
            }
            &p.snapshot.ap.version
        }
        (None, Some(k)) => {
            // Reported offline before a restart: its return is reported now.
            if k.offline {
                events.push(Event::device(ts, EventKind::ApOnline, mac, json!({ "offline_for": ts - k.last_seen })));
            }
            &k.version
        }
    };
    // Only what can be proved to have changed, in this run or while apctl was
    // away: up for less than it was then plus the time since (with a minute's
    // slack), and a version other than a known one. The time since leaves out
    // the steps of the wall clock, which the AP's uptime did not make, and
    // counts the time the host was suspended, which it did.
    if let (Some((old, then)), Some(up)) = (uptime, a.uptime)
        && up.saturating_add(60) < old.saturating_add(at - then)
    {
        events.push(Event::device(ts, EventKind::ApRestarted, mac, json!({ "uptime": up })));
    }
    if version.is_some() && a.version.is_some() && *version != a.version {
        events.push(Event::device(ts, EventKind::ApFirmwareChanged, mac, json!({ "from": version, "to": a.version })));
    }
    events
}

/// How long after the newest failure already reported an AP must have started for a failure
/// it recorded before its clock was set to be another: such a failure is placed at its start,
/// worked out from each inform (its time less the AP's uptime), which moves by a second or two
/// from one inform to the next.
const BOOT_SLACK: Ts = 60;

/// The failures to reach its controller the AP lists in its inform at `ts` (`last_error_conns`,
/// its last few) that are newer than `seen`, the newest already made an event, as
/// `ap_inform_failed` events (pushed onto `events`); and the newest of them, if any.
///
/// Each is placed at the time the AP recorded it, though no later than the inform that
/// reports it (an AP's clock may run a little ahead: its own time is kept as `ap_time`). One recorded before the AP's clock was
/// set has no time: it is taken to be from the AP's present start, is placed there, and is new
/// only if the AP started after `seen`.
fn inform_failures(ts: Ts, a: &crate::model::ApSample, seen: Option<Ts>, events: &mut Vec<Event>) -> Option<Ts> {
    let start = a.uptime.map(|up| ts - up);
    let mut newest = None;
    // Oldest first, as they happened.
    for e in a.inform_errors.iter().rev() {
        let (at, new) = match (e.at, start) {
            (Some(at), _) => (at, seen.is_none_or(|s| at > s)),
            (None, Some(start)) => (start, seen.is_none_or(|s| start > s + BOOT_SLACK)),
            (None, None) => continue,
        };
        if !new {
            continue;
        }
        let mut data = json!({ "reason": e.reason, "detail": e.detail });
        if e.at.is_none() {
            data["clock_unset"] = json!(true);
        }
        // Kept for `restore`, which takes the newest from the stored events.
        if at > ts {
            data["ap_time"] = json!(at);
        }
        events.push(Event::device(at.min(ts), EventKind::ApInformFailed, a.mac, data));
        newest = newest.max(Some(at));
    }
    newest
}

/// The AP's live view after an inform at `ts`, and the snapshot it replaces
/// (if whole), for the caller to drop once the lock is released.
fn device_view(ts: Ts, snap: Snapshot, prev: Option<DeviceView>) -> (DeviceView, Option<Snapshot>) {
    match prev {
        Some(mut p) => {
            // Without a VAP table the inform says nothing of radios, VAPs or clients: keep the last full picture.
            let old = if snap.has_vap_table {
                p.last_full_inform = ts;
                Some(std::mem::replace(&mut p.snapshot, snap))
            } else {
                p.snapshot.uplink = snap.uplink.or(p.snapshot.uplink.take());
                let before = std::mem::replace(&mut p.snapshot.ap, snap.ap);
                p.snapshot.ap.keep_missing(before);
                None
            };
            (DeviceView { online: true, last_seen: ts, ..p }, old)
        }
        None => {
            let view = DeviceView {
                last_full_inform: if snap.has_vap_table { ts } else { 0 },
                snapshot: snap,
                online: true,
                last_seen: ts,
                interval: DEFAULT_INTERVAL,
                last_config_push: None,
            };
            (view, None)
        }
    }
}

/// How far apart two APs' times for the start of a client's association may be
/// and still be taken for one start: each is the time an inform was received
/// less the client's uptime in it, and an AP's uptimes go by its own clock and
/// may be read a little before it sends them.
const ASSOC_SLACK: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether `c`, listed by another AP than the one of the live view's `v` as associated
/// since `listed`, leaves the view where it is (both starts on the clock that counts a
/// suspend: `ClientView::assoc_start`). A client is associated with one AP at a time, so an AP
/// that still lists it after it went to another (until it times the client out) lists
/// the older association:
/// - one that started over [`ASSOC_SLACK`] before the view's is left out. A disconnected
///   view is compared too: the older listing of an AP that has not let go of the client
///   does not bring it back after its newer AP stopped listing it; a new association does;
/// - one within the slack of the view's cannot be told from it (a client that left and
///   came back within seconds): it is left out while the view's AP still lists the
///   client, so the view does not flip between the two, and taken as a roam once that
///   AP's latest full inform no longer listed it, or the AP is offline. So a real roam
///   within the slack of the view's start is taken at the old AP's next full inform that
///   no longer lists the client, up to one inform interval late (the live view, the
///   client's page and the speed limit stay on the old AP until then): two starts that
///   close cannot be told apart, and taking either would flip the view at every listing;
/// - one that started over the slack after the view's is a roam.
///
/// Without both uptimes (as a view restored from the database), nothing is left out.
fn left_out(v: &ClientView, c: &ClientSample, listed: Option<crate::clock::Boot>, devices: &BTreeMap<Mac, DeviceView>) -> bool {
    let (Some(live), Some(listed)) = (v.assoc_start, listed) else { return false };
    let still_listed = || v.connected && devices.get(&v.sample.ap_mac).is_some_and(|d| d.online && d.last_full_inform <= v.last_seen);
    v.sample.ap_mac != c.ap_mac && (listed + ASSOC_SLACK < live || (listed <= live + ASSOC_SLACK && still_listed()))
}

/// The TX retry rate of a client over the step from the live view `v`'s listing to `now`, one
/// of an association that began at `start` (`ClientView::assoc_start`), by the rule of every
/// retry rate (`insights::Retries`), as a percentage to a tenth, as the official controller
/// gives a client's: none from a view that was let go (disconnected), across a move to another
/// AP or to another BSSID of one (when both listings name one), or a new association (a start
/// over [`ASSOC_SLACK`] from the view's; without both starts,
/// an uptime that went down; or a counter that went down), nor without attempt counters; without
/// a drop counter on either side, the step's drops count none. A step that sent nothing is 0 %, as
/// the official controller gives it (its rate of nothing is 0). A listing received at `ts` in the
/// second of the view's or before it keeps the view's rate: the official sets the rate only over a
/// step whose time, between the times it received the two listings in whole seconds, is above 0
/// (the AP sends no time of a client's counters).
fn retry_pct(v: &ClientView, now: &ClientSample, ts: Ts, start: Option<crate::clock::Boot>) -> Option<f64> {
    let prev = &v.sample;
    let anew = match (v.assoc_start, start) {
        (Some(a), Some(b)) => b + ASSOC_SLACK < a || a + ASSOC_SLACK < b,
        _ => prev.uptime.zip(now.uptime).is_some_and(|(p, n)| n < p),
    };
    let moved = prev.ap_mac != now.ap_mac || (!prev.bssid.is_empty() && !now.bssid.is_empty() && prev.bssid != now.bssid);
    if !v.connected || moved || anew {
        return None;
    }
    if ts <= v.last_seen {
        return v.tx_retry_pct;
    }
    let step = |p: Option<i64>, n: Option<i64>| p.zip(n).filter(|(p, n)| n >= p).map(|(p, n)| (n - p) as f64);
    let r = crate::insights::Retries {
        retries: step(prev.tx_retries, now.tx_retries)?,
        attempts: step(prev.wifi_tx_attempts, now.wifi_tx_attempts)?,
        // Drops counted on one side only count none, as `insights::Retries::of`; one that went down is a new association.
        dropped: if prev.wifi_tx_dropped.is_some() && now.wifi_tx_dropped.is_some() { step(prev.wifi_tx_dropped, now.wifi_tx_dropped)? } else { 0.0 },
    };
    Some((r.pct() * 10.0).round() / 10.0)
}

/// When a listed client's association began on the wall clock: the listing's time less its
/// uptime; none without one. The connection views read a roam the listings show only from an
/// event with this time, and pair it with the attempt the APs reported for it by it
/// (`connections::listed_roams`): without uptimes, two APs listing one client (one still
/// listing it after it left) cannot be told apart, and the live view takes turns between them.
fn joined(ts: Ts, c: &ClientSample) -> Option<Ts> {
    c.uptime.filter(|u| *u >= 0).map(|u| ts - u.min(ts))
}

/// `new`: never seen before (not even in an earlier run).
fn connected_event(ts: Ts, c: &ClientSample, new: bool) -> Event {
    let data = json!({ "essid": c.essid, "radio": c.radio, "channel": c.channel, "signal": c.signal, "new": new, "joined": joined(ts, c) });
    Event::client_on(ts, EventKind::ClientConnected, c.ap_mac, c.mac, data)
}

/// Marks a client disconnected, in the live view and the database, and
/// returns the event that says so, for the caller to emit. Its `joined` is when the
/// association began, as a roam's `from.joined`: none for a view restored at a start,
/// whose last listing was of an earlier run (`connections::listed_roams` reads a roam's
/// old end only from a disconnect with it).
fn disconnect(writer: &Writer, ts: Ts, mac: Mac, c: &mut ClientView, reason: &str) -> Event {
    c.connected = false;
    // The rate is of the association let go: none is shown for a client gone.
    c.tx_retry_pct = None;
    // The row's last_seen is only written once a minute while connected.
    writer.exec(
        Db::Config,
        "UPDATE clients SET connected = 0, last_seen = MAX(COALESCE(last_seen, ?2), ?2) WHERE mac = ?1",
        vec![Sql::Text(mac.to_string()), Sql::Integer(c.last_seen)],
    );
    let data = json!({
        "reason": reason, "connected_for": c.sample.uptime, "last_signal": c.sample.signal, "last_seen": c.last_seen, "essid": c.sample.essid, "radio": c.sample.radio,
        "joined": c.assoc_start.and(joined(c.last_seen, &c.sample)),
    });
    Event::client_on(ts, EventKind::ClientDisconnected, c.sample.ap_mac, mac, data)
}

/// A process-restart notification's `exit_status` as a number: the AP may send
/// the code as text (read as [`apcfg::as_int`] reads it). One that is no
/// number is left out, as one not sent.
pub(crate) fn numeric_exit_status(n: &mut Value) {
    match apcfg::as_int(&n["exit_status"]) {
        Some(c) => n["exit_status"] = json!(c),
        None => {
            if let Some(o) = n.as_object_mut() {
                o.remove("exit_status");
            }
        }
    }
}

/// A failed upgrade's text, from the AP's `reason` and the codes it sends with
/// it (as numbers or text): those it leaves out are left out here too.
fn upgrade_error_detail(reason: &str, n: &Value) -> String {
    let code = |k: &str| match &n[k] {
        Value::Number(c) => Some(c.to_string()),
        Value::String(c) if !c.trim().is_empty() => Some(c.trim().to_string()),
        _ => None,
    };
    let with = |what: &str, codes: &[(&str, &str)]| {
        let codes: Vec<String> = codes.iter().filter_map(|(label, k)| Some(format!("{label}{}", code(k)?))).collect();
        if codes.is_empty() { what.to_string() } else { format!("{what} (error: {})", codes.join(", ")) }
    };
    match reason {
        "FirmwareDownloadFailed" => with("download failed", &[("curl:", "curl_rc"), ("http:", "http_rc")]),
        "FirmwareCheckFailed" => with("firmware check failed", &[("", "rc")]),
        "FWWriteFailed" => "writing the firmware failed".into(),
        "" => "failed".into(),
        r => format!("failed ({r})"),
    }
}

/// Whether each AP the engine knows the state of is available: online or not
/// for one heard from in this run, unavailable for one stored as offline. One
/// last stored online that has not informed in this run yet is left out (its
/// state is not known yet).
fn presence(live: &Live) -> HashMap<Mac, bool> {
    let stored_offline = live.known_devices.iter().filter(|(_, k)| k.offline).map(|(m, _)| (*m, false));
    live.devices.iter().map(|(m, d)| (*m, d.online)).chain(stored_offline).collect()
}

/// The AP and its new `fixed_ap_available`, when this device record is an AP
/// (it has radios) in `aps` whose stored value (read as the render reads it: none
/// is available) differs.
fn availability_change(doc: &Value, aps: &HashMap<Mac, bool>) -> Option<(Mac, bool)> {
    let mac = crate::settings::doc_mac(&doc["mac"])?;
    let available = *aps.get(&mac)?;
    let has_radios = doc["radio_table"].as_array().is_some_and(|r| !r.is_empty());
    (has_radios && apcfg::flag(doc, "fixed_ap_available", true) != available).then_some((mac, available))
}

/// Writes `fixed_ap_available` into the records of the APs in `aps` whose value
/// differs (see `availability_change`), and returns those APs.
fn mark_available(state: &mut Value, aps: &HashMap<Mac, bool>) -> Vec<Mac> {
    let mut changed = Vec::new();
    for doc in state["devices"].as_array_mut().into_iter().flatten() {
        if let Some((mac, available)) = availability_change(doc, aps) {
            doc["fixed_ap_available"] = json!(available);
            changed.push(mac);
        }
    }
    changed
}

/// The longest alias a client is given, in characters once trimmed.
pub const MAX_ALIAS: usize = 64;
/// The longest note a client is given, in characters once trimmed.
pub const MAX_NOTE: usize = 500;

/// Why an alias edit would not be stored as given: an alias or a note longer
/// than its limit once trimmed (as `set_aliases` would cut it).
pub fn alias_error(alias: Option<&str>, note: Option<&str>) -> Option<String> {
    let over = |v: Option<&str>, max: usize| v.is_some_and(|v| v.trim().chars().count() > max);
    if over(alias, MAX_ALIAS) {
        Some(format!("alias longer than {MAX_ALIAS} characters"))
    } else if over(note, MAX_NOTE) {
        Some(format!("note longer than {MAX_NOTE} characters"))
    } else {
        None
    }
}

/// `s` cut to its first `max` characters, without what that leaves trailing.
fn cut(s: &str, max: usize) -> &str {
    s.char_indices().nth(max).map_or(s, |(i, _)| s[..i].trim_end())
}

/// The names (and notes) the managed site's clients were given in the other
/// controller, as alias edits: each client with a MAC and a name.
fn imported_names(state: &Value) -> Vec<AliasEdit> {
    let text = |v: &Value| v.as_str().map(str::to_string);
    let clients = crate::settings::docs(state, "clients");
    clients.filter_map(|c| Some(AliasEdit { mac: crate::settings::doc_mac(&c["mac"])?, alias: Some(text(&c["name"])?), note: text(&c["note"]) })).collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn event_kinds_keep_their_names() {
        // Stored with every event and read by the UI: never renamed.
        let names: Vec<&str> = EventKind::ALL.iter().map(|k| k.as_str()).collect();
        let known = "ap_seen ap_online ap_offline ap_restarted ap_firmware_changed ap_isolated ap_crash ap_process_restarted ap_scan_done ap_event \
                     dfs_radar rogue_ap network_threat radio_changed config_pushed config_applied dryrun_compared ap_upgrade_sent ap_upgrade_started \
                     ap_upgrade_progress ap_upgrade_failed ap_upgraded ap_inform_failed ap_pending ap_adopting ap_adopted ap_forgotten ap_host_key_mismatch \
                     ap_restart_requested ap_provision_requested ap_terminal_opened client_connected client_disconnected client_connect_failed client_roamed \
                     client_renamed client_kicked client_steered client_wrong_password client_experience client_reconnect_requested client_blocked \
                     client_unblocked client_refused settings_imported settings_changed channel_plan ap_full_scan_requested ap_full_scan_done ap_full_scan_stuck \
                     ap_full_scan_failed ap_capture_requested ap_capture_done ap_capture_failed";
        assert_eq!(names, known.split_whitespace().collect::<Vec<_>>());
        for k in EventKind::ALL {
            assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
        }
    }

    #[test]
    fn config_sections_get_names() {
        let cfg = "radio.1.phyname=wifi0\nradio.2.phyname=wifi1\naaa.1.devname=wifi0ap0\naaa.1.ssid=Home IoT\nwireless.1.devname=wifi0ap0\n\
                   wireless.1.ssid=Home IoT\nwireless.1.parent=wifi0\naaa.2.devname=wifi1ap1\naaa.2.ssid=Home\nwireless.2.devname=wifi1ap1\n\
                   wireless.2.ssid=Home\nwireless.2.parent=wifi1\n";
        let radio = |name: &str, band: &str| crate::model::RadioSample { radio: band.into(), name: Some(name.into()), ..Default::default() };
        let l = section_labels(cfg, &[radio("wifi0", "ng"), radio("wifi1", "na")]);
        assert_eq!(l["aaa.1"], "Home IoT (2.4 GHz)");
        assert_eq!(l["wireless.2"], "Home (5 GHz)");
        assert_eq!(l["radio.2"], "5 GHz radio");
    }

    use super::*;
    use crate::model::tests::{TestDir, flushed};

    fn inform(ap: &str, uptime: i64, clients: &[(&str, &str)]) -> Value {
        // clients: (mac, bssid)
        let mut vaps: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
        for (mac, bssid) in clients {
            vaps.entry(bssid).or_default().push(json!({ "mac": mac, "signal": -60 }));
        }
        let vap_table: Vec<Value> = if clients.is_empty() {
            vec![json!({ "bssid": format!("{ap}-b"), "radio": "na", "channel": 36, "usage": "user", "sta_table": [] })]
        } else {
            vaps.into_iter().map(|(b, s)| json!({ "bssid": b, "radio": "na", "channel": 36, "usage": "user", "sta_table": s })).collect()
        };
        json!({ "mac": ap, "uptime": uptime, "vap_table": vap_table })
    }

    struct Harness {
        engine: Engine,
        live: SharedLive,
        rx: broadcast::Receiver<LiveMsg>,
        store: Arc<store::Store>,
        writer: Writer,
        _dir: TestDir,
    }

    fn harness() -> Harness {
        harness_with(KeyStore::default())
    }

    /// An engine that knows these syslog keys.
    fn harness_with(keys: KeyStore) -> Harness {
        Harness::open(TestDir::new("engine"), keys)
    }

    impl Harness {
        /// An engine on the store in `dir`, new or left by an engine before.
        fn open(dir: TestDir, keys: KeyStore) -> Harness {
            let (store, writer) = store::Store::open(&dir).unwrap();
            let live: SharedLive = Default::default();
            let (tx, rx) = broadcast::channel(1024);
            Harness { engine: Engine::new(writer.clone(), Arc::new(keys), live.clone(), tx), live, rx, store, writer, _dir: dir }
        }

        /// The engine after apctl restarted: what this one wrote is stored, and a
        /// new engine on the same store restores what it remembers from it.
        fn restarted(self) -> Harness {
            let Harness { engine, live, rx, store, writer, _dir: dir } = self;
            flushed(&writer);
            drop((engine, live, rx, store, writer));
            let mut h = Harness::open(dir, KeyStore::default());
            h.engine.restore(&h.store).unwrap();
            h.live.read().unwrap().assert_connected();
            h
        }
    }

    /// The clocks the engine reads (see `Engine::read_clock`), as the test sets them.
    #[derive(Clone)]
    struct Clocks(Arc<std::sync::Mutex<Set>>);

    #[derive(Clone, Copy)]
    struct Set {
        wall: Ts,
        /// The monotonic clock's seconds since the clocks were put in.
        mono: u64,
        /// Whether a capture is replayed: the engine has no time. Else the engine's time is
        /// the capture's, if set, or the wall clock's.
        replay: bool,
        /// The seconds the host has been suspended since: the clock that counts a suspend is
        /// that far ahead of the monotonic one.
        slept: u64,
        capture: Option<Ts>,
    }

    impl Clocks {
        /// The engine reads these clocks, the wall clock at `wall`.
        fn on(engine: &mut Engine, wall: Ts) -> Clocks {
            let clocks = Clocks(Arc::new(std::sync::Mutex::new(Set { wall, mono: 0, replay: false, slept: 0, capture: None })));
            let (base, read) = (crate::clock::Reading::now(), clocks.0.clone());
            engine.clock = Box::new(move || {
                let Set { wall, mono, replay, slept, capture } = *read.lock().unwrap();
                let (at, boot) = (base.at + std::time::Duration::from_secs(mono), base.boot + std::time::Duration::from_secs(mono + slept));
                (crate::clock::Reading { wall, at, boot }, (!replay).then_some(capture.unwrap_or(wall)))
            });
            clocks
        }

        /// The host has been suspended for `secs` more (set the wall clock with `set`).
        fn sleep(&self, secs: u64) {
            self.0.lock().unwrap().slept += secs;
        }

        fn set(&self, wall: Ts, mono: u64) {
            let c = &mut *self.0.lock().unwrap();
            (c.wall, c.mono) = (wall, mono);
        }

        fn replay(&self, on: bool) {
            self.0.lock().unwrap().replay = on;
        }

        /// In shadow mode, the capture's time as of its latest inform: the engine's.
        fn capture(&self, ts: Ts) {
            self.0.lock().unwrap().capture = Some(ts);
        }
    }

    /// The data of the stored events of one kind, oldest first (the live
    /// messages only say that an event was stored).
    fn stored(h: &Harness, kind: EventKind) -> Vec<Value> {
        flushed(&h.writer);
        h.store
            .read(Db::Config, |c| {
                let mut stmt = c.prepare("SELECT data FROM events WHERE kind = ?1 ORDER BY id")?;
                let rows = stmt.query_map([kind.as_str()], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows.iter().map(|d| serde_json::from_str(d).unwrap()).collect())
            })
            .unwrap()
    }

    /// The events sent since the last call. Every scenario reads them, so the
    /// connected set is checked against the clients here too.
    fn events(h: &mut Harness) -> Vec<(&'static str, Option<String>)> {
        h.live.read().unwrap().assert_connected();
        let mut out = Vec::new();
        while let Ok(m) = h.rx.try_recv() {
            if let LiveMsg::Event(e) = m {
                out.push((e.kind.as_str(), e.client_mac.map(|m| m.to_string())));
            }
        }
        out
    }

    const AP1: &str = "02:00:00:00:00:01";
    const AP2: &str = "02:00:00:00:00:02";
    const C1: &str = "02:00:00:00:01:01";

    #[test]
    fn client_connect_roam_and_disconnect() {
        let mut h = harness();
        let feed = |h: &mut Harness, ts, ap: &str, clients: &[(&str, &str)]| {
            h.engine.handle(Input::Inform { ts, payload: inform(ap, 1000 + ts, clients) });
        };
        feed(&mut h, 0, AP1, &[(C1, "b1")]);
        feed(&mut h, 1, AP2, &[]);
        assert_eq!(events(&mut h), vec![("ap_seen", None), ("client_connected", Some(C1.into())), ("ap_seen", None)]);

        // Roams to AP2; AP1 no longer lists it.
        feed(&mut h, 10, AP2, &[(C1, "b2")]);
        feed(&mut h, 12, AP1, &[]);
        assert_eq!(events(&mut h), vec![("client_roamed", Some(C1.into()))]);
        // Each end is the AP, band and signal (what the event's text shows).
        let roam = &stored(&h, EventKind::ClientRoamed)[0];
        assert_eq!(roam["to"], json!({ "ap": AP2, "radio": "na", "signal": -60, "essid": null, "channel": 36 }));
        assert_eq!(roam["from"]["ap"], AP1);

        // Leaves entirely: disconnect only after the grace period and a full list from its AP.
        feed(&mut h, 20, AP2, &[]);
        feed(&mut h, 20, AP1, &[]);
        // Last seen at t=10, so the grace period runs until t=10+GRACE.
        h.engine.handle(Input::Tick(10 + CLIENT_GRACE_SECS - 5));
        let early = events(&mut h);
        assert!(early.is_empty(), "still within grace: {early:?}");
        feed(&mut h, 20 + CLIENT_GRACE_SECS, AP2, &[]);
        feed(&mut h, 20 + CLIENT_GRACE_SECS, AP1, &[]);
        h.engine.handle(Input::Tick(20 + CLIENT_GRACE_SECS + 1));
        assert_eq!(events(&mut h), vec![("client_disconnected", Some(C1.into()))]);
        assert!(!h.live.read().unwrap().clients[&C1.parse().unwrap()].connected);
    }

    #[test]
    fn a_clients_retry_rate_is_of_the_step_between_two_listings_of_one_association() {
        let secs = std::time::Duration::from_secs;
        let t0 = crate::clock::Boot::now() + secs(1000);
        // A listing `after` s after the view's (at `t0`), and the start of its association.
        let at = |ap: &str, after: u64, uptime: u64, [retries, attempts, dropped]: [Option<i64>; 3]| {
            let s = ClientSample {
                ap_mac: ap.parse().unwrap(), uptime: Some(uptime as i64), tx_retries: retries, wifi_tx_attempts: attempts, wifi_tx_dropped: dropped, ..Default::default()
            };
            (s, after as Ts, Some(t0 + secs(after) - secs(uptime)))
        };
        // The live view of a listing on AP1 at `t0`, uptime 100, its rate `last`.
        let view = |[retries, attempts, dropped]: [Option<i64>; 3], last: Option<f64>| ClientView {
            sample: Arc::new(ClientSample {
                ap_mac: AP1.parse().unwrap(), bssid: "b1".into(), uptime: Some(100), tx_retries: retries, wifi_tx_attempts: attempts, wifi_tx_dropped: dropped, ..Default::default()
            }),
            connected: true, first_seen: 0, last_seen: 0, assoc_start: Some(t0 - secs(100)), tx_retry_pct: last,
        };
        let rate = |v: &ClientView, (now, ts, start): (ClientSample, Ts, Option<crate::clock::Boot>)| retry_pct(v, &now, ts, start);
        let (prev, sent) = ([Some(1000), Some(9000), Some(10)], [Some(1050), Some(9440), Some(20)]);
        // 50 retries of 50 + 440 + 10 transmissions; as the AP's rate, to a tenth.
        assert_eq!(rate(&view(prev, Some(4.0)), at(AP1, 10, 110, sent)), Some(10.0));
        assert_eq!(rate(&view(prev, None), at(AP1, 10, 110, [Some(1001), Some(9002), Some(10)])), Some(33.3));
        // No drops counted, on both sides or on either: none sent; the retries and attempts still give the rate.
        assert_eq!(rate(&view([Some(0), Some(0), None], None), at(AP1, 10, 110, [Some(1), Some(3), None])), Some(25.0));
        assert_eq!(rate(&view([Some(0), Some(0), None], None), at(AP1, 10, 110, [Some(1), Some(3), Some(20)])), Some(25.0));
        assert_eq!(rate(&view([Some(0), Some(0), Some(20)], None), at(AP1, 10, 110, [Some(1), Some(3), None])), Some(25.0));
        // Within the slack of the view's start (an AP's uptimes may be read a little early): the same association.
        assert_eq!(rate(&view(prev, Some(4.0)), at(AP1, 10, 118, sent)), Some(10.0));
        // A listing on a BSSID of AP1 within the slack of the view's start (the view's is b1): the same one, or one not named, gives the rate.
        let on = |bssid: &str| {
            let (s, ts, start) = at(AP1, 10, 110, sent);
            (ClientSample { bssid: bssid.into(), ..s }, ts, start)
        };
        assert_eq!((rate(&view(prev, None), on("b1")), rate(&view(prev, None), on(""))), (Some(10.0), Some(10.0)));
        // On another AP or another BSSID of AP1, a new association (one that began an hour after the view's, though its uptime is higher; one
        // that began before it; an uptime that went down, without the start), a counter that started again, or no
        // attempts: none, whatever the rate was.
        let mut down = at(AP1, 10, 5, sent);
        down.2 = None;
        for now in [
            at(AP2, 10, 110, sent), at(AP1, 3600, 200, sent), at(AP1, 10, 140, sent), at(AP1, 10, 5, sent), down, at(AP1, 10, 110, [Some(3), Some(9440), Some(20)]),
            at(AP1, 10, 110, [Some(1050), None, Some(20)]), on("b2"),
        ] {
            assert_eq!(rate(&view(prev, Some(4.0)), now.clone()), None, "{now:?}");
        }
        // Nothing sent: 0, as the official gives it, whatever the rate was; none from a view that was let go.
        assert_eq!(rate(&view(prev, Some(4.0)), at(AP1, 10, 110, prev)), Some(0.0));
        assert_eq!(rate(&view(prev, None), at(AP1, 10, 110, prev)), Some(0.0));
        let gone = ClientView { connected: false, ..view(prev, Some(4.0)) };
        assert_eq!((rate(&gone, at(AP1, 10, 110, prev)), rate(&gone, at(AP1, 10, 110, sent))), (None, None));
        // A listing in the view's second, or before it, keeps its rate, as the official sets none over a step without a whole
        // second: whatever it counts, but not across a move.
        for now in [at(AP1, 0, 100, prev), at(AP1, 0, 100, sent)] {
            assert_eq!((rate(&view(prev, Some(4.0)), now.clone()), rate(&view(prev, None), now.clone())), (Some(4.0), None), "{now:?}");
        }
        let (early, _, start) = at(AP1, 0, 100, sent);
        assert_eq!(rate(&view(prev, Some(4.0)), (early, -1, start)), Some(4.0));
        assert_eq!(rate(&view(prev, Some(4.0)), at(AP2, 0, 100, sent)), None);
        // The live view keeps the rate of its last two listings: 0 for a step in which the client sent nothing, as over four
        // seconds whose retry counters the AP sent again unchanged (its counters of a client are refreshed less often than it
        // lists it), but the last rate for a listing in the same second as the one before.
        let mut h = harness();
        let steps = [(0, 50, 100, 1000, None), (10, 60, 130, 1270, Some(10.0)), (10, 60, 130, 1270, Some(10.0)), (14, 64, 130, 1270, Some(0.0)), (30, 5, 0, 10, None)];
        for (ts, uptime, retries, attempts, rate) in steps {
            let sta = json!({ "mac": C1, "signal": -60, "uptime": uptime, "tx_retries": retries, "wifi_tx_attempts": attempts, "wifi_tx_dropped": 0 });
            let vap = json!({ "bssid": "b1", "radio": "na", "channel": 36, "usage": "user", "sta_table": [sta] });
            h.engine.handle(Input::Inform { ts, payload: json!({ "mac": AP1, "uptime": 1000 + ts, "vap_table": [vap] }) });
            assert_eq!(h.live.read().unwrap().clients[&C1.parse().unwrap()].tx_retry_pct, rate, "at {ts}");
        }
        // Short sessions, each back on AP1 in a new association with a higher uptime than the old one's last: C1 let go and
        // back an hour later having sent nothing since, C2 likewise having sent some, and C3 (still in the view) in one that
        // began 15 s after the one listed: no rate carried over or made up from the old association, until its second listing.
        const C2: &str = "02:00:00:00:01:02";
        const C3: &str = "02:00:00:00:01:03";
        let mut h = harness();
        let listing = |h: &mut Harness, ts: Ts, stas: &[(&str, i64, i64, i64)]| {
            let stas: Vec<Value> = stas.iter().map(|(mac, uptime, retries, attempts)| json!({ "mac": mac, "signal": -60, "uptime": uptime, "tx_retries": retries, "wifi_tx_attempts": attempts, "wifi_tx_dropped": 0 })).collect();
            let vap = json!({ "bssid": "b1", "radio": "na", "channel": 36, "usage": "user", "sta_table": stas });
            h.engine.handle(Input::Inform { ts, payload: json!({ "mac": AP1, "uptime": 1000 + ts, "vap_table": [vap] }) });
        };
        let rates = |h: &Harness| [C1, C2, C3].map(|c| h.live.read().unwrap().clients.get(&c.parse().unwrap()).and_then(|v| v.tx_retry_pct));
        listing(&mut h, 0, &[(C1, 50, 100, 1000), (C2, 50, 100, 1000)]);
        listing(&mut h, 10, &[(C1, 60, 130, 1270), (C2, 60, 130, 1270)]);
        assert_eq!(rates(&h), [Some(10.0), Some(10.0), None]);
        listing(&mut h, 75, &[]);
        h.engine.handle(Input::Tick(76));
        assert!([C1, C2].iter().all(|c| !h.live.read().unwrap().clients[&c.parse().unwrap()].connected));
        // Let go, a client has no rate in the API.
        assert_eq!(rates(&h), [None, None, None]);
        listing(&mut h, 3600, &[(C1, 200, 130, 1270), (C2, 200, 160, 1540), (C3, 5, 100, 1000)]);
        assert_eq!(rates(&h), [None, None, None]);
        listing(&mut h, 3630, &[(C1, 230, 160, 1540), (C2, 230, 170, 1630), (C3, 20, 130, 1270)]);
        assert_eq!(rates(&h), [Some(10.0), Some(10.0), None]);
        listing(&mut h, 3640, &[(C1, 240, 190, 1810), (C2, 240, 170, 1630), (C3, 30, 140, 1360)]);
        assert_eq!(rates(&h), [Some(10.0), Some(0.0), Some(10.0)], "C2 sent nothing since");
    }

    #[test]
    fn a_client_taking_turns_on_two_aps_roams_each_time_its_old_ap_listed_it_lately() {
        let mut h = harness();
        // Both APs report every 10 s; the client is listed by the one `on` says, if any, in an
        // association that began then. It moves between them while listed, then is off for
        // 200 s and back on the other AP, then off for 450 s and back on the first.
        let on = |t: Ts| match t {
            0..100 => Some((AP1, 0)),
            100..400 => Some((AP2, 100)),
            400..460 => Some((AP1, 400)),
            650..660 => Some((AP2, 650)),
            1100.. => Some((AP1, 1100)),
            _ => None,
        };
        for t in (0..1200).step_by(10) {
            for ap in [AP1, AP2] {
                let sta: Vec<Value> = on(t).filter(|(a, _)| *a == ap).map(|(_, since)| json!({ "mac": C1, "signal": -60, "uptime": t - since })).into_iter().collect();
                let vap = json!({ "bssid": if ap == AP1 { "b1" } else { "b2" }, "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
                h.engine.handle(Input::Inform { ts: t, payload: json!({ "mac": ap, "uptime": 1000 + t, "vap_table": [vap] }) });
            }
            h.engine.handle(Input::Tick(t + 5));
        }
        let kinds: Vec<_> = events(&mut h).into_iter().filter(|(_, c)| c.is_some()).map(|(k, _)| k).collect();
        assert_eq!(kinds, ["client_connected", "client_roamed", "client_roamed", "client_disconnected", "client_connected", "client_disconnected", "client_connected"]);
        // Each client event says when the association began (the listing's time less the
        // client's uptime), and a disconnect when the client was last listed.
        assert_eq!(stored(&h, EventKind::ClientConnected).iter().map(|d| d["joined"].clone()).collect::<Vec<_>>(), [json!(0), json!(650), json!(1100)]);
        assert_eq!(stored(&h, EventKind::ClientDisconnected).iter().map(|d| d["last_seen"].clone()).collect::<Vec<_>>(), [json!(450), json!(650)]);
        // The roams: both moves while listed, and the return 200 s after it was last listed
        // on AP1; not the one 450 s after its last listing on AP2.
        let roams = h.store.read(Db::Config, |c| Ok(crate::connections::listed_roams(c, crate::connections::Window::ended(0, 1200), Some(C1))?)).unwrap();
        let seen: Vec<_> = roams.iter().map(|r| (r.ts, r.join_ts, r.from.ap.as_str(), r.to.ap.as_str(), r.success)).collect();
        assert_eq!(seen, [(100, 100, AP1, AP2, true), (400, 400, AP2, AP1, true), (650, 650, AP1, AP2, true)]);
        assert_eq!(h.store.read(Db::Config, |c| Ok(crate::connections::listed_roams(c, crate::connections::Window::ended(0, 1200), None)?)).unwrap().len(), 3, "of every client");
    }

    #[test]
    fn two_aps_listing_a_client_without_its_uptime_make_no_roams() {
        let mut h = harness();
        // For five minutes both APs list the client, without an uptime: the live view takes turns
        // between them, and no event says when an association began.
        for t in (0..300).step_by(10) {
            h.engine.handle(Input::Inform { ts: t, payload: inform(AP1, 1000 + t, &[(C1, "b1")]) });
            h.engine.handle(Input::Inform { ts: t + 5, payload: inform(AP2, 1000 + t, &[(C1, "b2")]) });
            h.engine.handle(Input::Tick(t + 6));
        }
        let roamed = stored(&h, EventKind::ClientRoamed);
        assert!(roamed.len() > 50 && roamed.iter().all(|d| d["joined"].is_null()), "{roamed:?}");
        assert!(stored(&h, EventKind::ClientConnected).iter().all(|d| d["joined"].is_null()));
        assert_eq!(h.store.read(Db::Config, |c| Ok(crate::connections::listed_roams(c, crate::connections::Window::ended(0, 300), None)?)).unwrap().len(), 0);
    }

    #[test]
    fn after_a_restart_two_aps_listing_a_client_make_no_roam_until_it_moves() {
        // `ap`'s inform at `ts`, listing the client in an association that began at `joined`.
        let listing = |ap: &str, bssid: &str, ts: Ts, joined: Ts| {
            let vap = json!({ "bssid": bssid, "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": [{ "mac": C1, "signal": -60, "uptime": ts - joined }] });
            Input::Inform { ts, payload: json!({ "mac": ap, "uptime": 1000 + ts, "vap_table": [vap] }) }
        };
        // On AP1 (associated at -2800) when apctl stopped; it went to AP2 at 400, while apctl was
        // stopped, and AP1 still lists the old association. Either AP may report first after the start.
        for ap2_first in [true, false] {
            let mut h = harness();
            h.engine.handle(Input::Tick(0));
            h.engine.handle(listing(AP1, "b1", 0, -2800));
            let mut h = h.restarted();
            for t in (1000..1300).step_by(10) {
                h.engine.handle(Input::Tick(t));
                let (a1, a2) = (Ts::from(ap2_first), Ts::from(!ap2_first));
                let (a1, a2) = (listing(AP1, "b1", t + a1, -2800), listing(AP2, "b2", t + a2, 400));
                for i in if ap2_first { [a2, a1] } else { [a1, a2] } {
                    h.engine.handle(i);
                }
            }
            // One roam event: AP2's listing moves the view restored on AP1 (AP2 first), or AP1's of this run.
            let roamed = stored(&h, EventKind::ClientRoamed);
            assert_eq!(roamed.len(), 1, "{roamed:?}");
            // Back on AP1 at 1300, in a new association, while AP2 lists the old one on: a roam.
            for t in (1300..1400).step_by(10) {
                h.engine.handle(Input::Tick(t));
                h.engine.handle(listing(AP1, "b1", t, 1300));
                h.engine.handle(listing(AP2, "b2", t + 1, 400));
            }
            flushed(&h.writer);
            let roams = h.store.read(Db::Config, |c| Ok(crate::connections::listed_roams(c, crate::connections::Window::ended(0, 1400), None)?)).unwrap();
            let seen: Vec<_> = roams.iter().map(|r| (r.ts, r.join_ts, r.from.ap.as_str(), r.to.ap.as_str())).collect();
            assert_eq!(seen, [(1300, 1300, AP2, AP1)], "AP2 first: {ap2_first}");
        }
    }

    #[test]
    fn a_view_restored_at_a_start_and_let_go_is_no_roams_old_end() {
        let listing = |ap: &str, bssid: &str, ts: Ts, joined: Option<Ts>| {
            let stas: Vec<Value> = joined.iter().map(|j| json!({ "mac": C1, "signal": -60, "uptime": ts - j })).collect();
            let vap = json!({ "bssid": bssid, "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": stas });
            Input::Inform { ts, payload: json!({ "mac": ap, "uptime": 1000 + ts, "vap_table": [vap] }) }
        };
        // On AP1 at 1000; AP1 lists it no more, and it is let go (not seen); AP2 lists it from 1091, in an association that
        // began at 1080, within 300 s of its last listing on AP1. A roam if that listing was of this run; not when apctl
        // started again after it (the view restored).
        for restart in [false, true] {
            let mut h = harness();
            h.engine.handle(Input::Tick(1000));
            h.engine.handle(listing(AP1, "b1", 1000, Some(900)));
            if restart {
                h = h.restarted();
            }
            for t in (1030..1100).step_by(10) {
                h.engine.handle(Input::Tick(t));
                h.engine.handle(listing(AP1, "b1", t, None));
                h.engine.handle(listing(AP2, "b2", t + 1, (t >= 1090).then_some(1080)));
            }
            flushed(&h.writer);
            let gone = stored(&h, EventKind::ClientDisconnected);
            assert_eq!((gone.len(), &gone[0]["reason"], &gone[0]["joined"]), (1, &json!("not_seen"), &if restart { Value::Null } else { json!(900) }), "{gone:?}");
            let roams = h.store.read(Db::Config, |c| Ok(crate::connections::listed_roams(c, crate::connections::Window::ended(0, 1200), None)?)).unwrap();
            let seen: Vec<_> = roams.iter().map(|r| (r.ts, r.join_ts, r.from.ap.as_str(), r.to.ap.as_str())).collect();
            assert_eq!(seen, if restart { vec![] } else { vec![(1080, 1080, AP1, AP2)] }, "restarted: {restart}");
        }
    }

    #[test]
    fn of_two_aps_listing_a_client_the_one_with_the_newer_association_has_it() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        // The client as an AP lists it: associated `uptime` seconds before `ts`; none listed when None.
        let feed = |h: &mut Harness, ts: Ts, ap: &str, uptime: Option<Ts>| {
            let sta: Vec<Value> = uptime.into_iter().map(|u| json!({ "mac": C1, "signal": -60, "uptime": u })).collect();
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
            h.engine.handle(Input::Inform { ts, payload: json!({ "mac": ap, "uptime": 1000 + ts, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        let on = |h: &Harness| h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string();
        let row = |h: &Harness| -> (String, i64) {
            flushed(&h.writer);
            h.store.read(Db::Config, |c| Ok(c.query_row("SELECT ap_mac, connected FROM clients WHERE mac = ?1", [C1], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap()
        };
        // AP1 has kept listing the client since it went to AP2 at 2: AP2 has it from its first listing on.
        feed(&mut h, 0, AP1, Some(500));
        feed(&mut h, 5, AP2, Some(3));
        let mut sent = rate_updates(&h);
        for ts in (10..100).step_by(10) {
            feed(&mut h, ts, AP1, Some(500 + ts));
            sent.extend(rate_updates(&h));
            feed(&mut h, ts + 5, AP2, Some(ts + 3));
            sent.extend(rate_updates(&h));
        }
        assert_eq!(events(&mut h), [("ap_seen", None), ("client_connected", Some(C1.into())), ("ap_seen", None), ("client_roamed", Some(C1.into()))]);
        assert_eq!((on(&h), row(&h), sent), (AP2.to_string(), (AP2.to_string(), 1), vec![AP2.parse().unwrap()]));
        // AP1's listings are still stored with its metrics.
        let stats: i64 = h.store.read(Db::Metrics, |c| Ok(c.query_row("SELECT COUNT(*) FROM client_stats WHERE mac = ?1 AND ap_mac = ?2", [C1, AP1], |r| r.get(0))?)).unwrap();
        assert_eq!(stats, 10);
        // A new association on AP1 is a roam back, however long AP2 still lists the old one.
        feed(&mut h, 100, AP1, Some(2));
        sent = rate_updates(&h);
        for ts in (105..150).step_by(10) {
            feed(&mut h, ts, AP2, Some(ts - 2));
            sent.extend(rate_updates(&h));
            feed(&mut h, ts + 5, AP1, Some(ts + 3 - 98));
            sent.extend(rate_updates(&h));
        }
        assert_eq!(events(&mut h), [("client_roamed", Some(C1.into()))]);
        assert_eq!((on(&h), row(&h), sent), (AP1.to_string(), (AP1.to_string(), 1), vec![AP1.parse().unwrap()]));
        // AP1 no longer lists it: gone after the grace, though AP2 still lists the old association, which brings it back no more.
        for ts in (155..155 + CLIENT_GRACE_SECS + 20).step_by(10) {
            feed(&mut h, ts, AP2, Some(ts - 2));
            feed(&mut h, ts + 5, AP1, None);
            h.engine.handle(Input::Tick(ts + 6));
        }
        assert_eq!(events(&mut h), [("client_disconnected", Some(C1.into()))]);
        assert_eq!(row(&h), (AP1.to_string(), 0));
        // A new association on AP2 brings it back there.
        feed(&mut h, 300, AP2, Some(1));
        assert_eq!(events(&mut h), [("client_connected", Some(C1.into()))]);
        assert_eq!(on(&h), AP2);
    }

    #[test]
    fn a_listing_older_than_the_live_views_is_still_older_after_the_clock_steps_ahead() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        let clocks = Clocks::on(&mut h.engine, 0);
        // The client as an AP lists it at `real` seconds into the run, the wall clock `step` ahead of that.
        let feed = |h: &mut Harness, real: Ts, step: Ts, ap: &str, uptime: Ts| {
            clocks.set(real + step, real as u64);
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": [{ "mac": C1, "signal": -60, "uptime": uptime }] });
            h.engine.handle(Input::Inform { ts: real + step, payload: json!({ "mac": ap, "uptime": 1000 + real, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        // AP1 has kept listing the client since it went to AP2 at 2.
        for real in (0..100).step_by(10) {
            feed(&mut h, real, 0, AP1, 500 + real);
            feed(&mut h, real + 5, 0, AP2, real + 3);
        }
        assert_eq!(rate_updates(&h), [AP2.parse::<Mac>().unwrap()]);
        assert_eq!(events(&mut h).last(), Some(&("client_roamed", Some(C1.into()))));
        // The clock steps an hour ahead: AP1's listings are still of the older association.
        let mut sent = Vec::new();
        for real in (100..200).step_by(10) {
            feed(&mut h, real, 3600, AP1, 500 + real);
            sent.extend(rate_updates(&h));
            feed(&mut h, real + 5, 3600, AP2, real + 3);
            sent.extend(rate_updates(&h));
        }
        assert_eq!(events(&mut h), []);
        assert_eq!((h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string(), sent), (AP2.to_string(), vec![]));
    }

    #[test]
    fn two_listings_within_the_slack_leave_the_client_where_it_is_while_its_ap_lists_it() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        let clocks = Clocks::on(&mut h.engine, 10_000);
        // The client as an AP lists it at `mono` seconds into the run, associated since `start`; not listed when None.
        let feed = |h: &mut Harness, mono: Ts, ap: &str, start: Option<Ts>| {
            clocks.set(10_000 + mono, mono as u64);
            let sta: Vec<Value> = start.into_iter().map(|s| json!({ "mac": C1, "signal": -60, "uptime": mono - s })).collect();
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
            h.engine.handle(Input::Inform { ts: 10_000 + mono, payload: json!({ "mac": ap, "uptime": 1000 + mono, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        let on = |h: &Harness| h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string();
        // On AP1 from 0, on AP2 from 5, back on AP1 from 8: AP2 lists its association of 5 for five minutes.
        feed(&mut h, 0, AP1, Some(0));
        let mut sent = rate_updates(&h);
        feed(&mut h, 6, AP2, Some(5));
        sent.extend(rate_updates(&h));
        for mono in (10..=300).step_by(10) {
            feed(&mut h, mono, AP1, Some(8));
            sent.extend(rate_updates(&h));
            feed(&mut h, mono + 6, AP2, Some(5));
            sent.extend(rate_updates(&h));
        }
        assert_eq!(events(&mut h), [("ap_seen", None), ("client_connected", Some(C1.into())), ("ap_seen", None)]);
        assert_eq!((on(&h), sent), (AP1.to_string(), vec![AP1.parse().unwrap()]));
        // AP1's full inform no longer lists it: AP2's listing is a roam.
        feed(&mut h, 310, AP1, None);
        feed(&mut h, 316, AP2, Some(5));
        assert_eq!((events(&mut h), on(&h), rate_updates(&h)), (vec![("client_roamed", Some(C1.into()))], AP2.to_string(), vec![AP2.parse().unwrap()]));
        for mono in (320..360).step_by(10) {
            feed(&mut h, mono, AP1, None);
            feed(&mut h, mono + 6, AP2, Some(5));
        }
        assert_eq!((events(&mut h), on(&h), rate_updates(&h)), (vec![], AP2.to_string(), vec![]));
    }

    #[test]
    fn an_inform_sets_its_aps_last_full_inform_and_its_clients_last_seen_from_one_time() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        // (AP1's last full inform, the client's last seen, whether `left_out` takes AP1 to list it still)
        let times = |h: &Harness| {
            let live = h.live.read().unwrap();
            let (d, v) = (&live.devices[&AP1.parse().unwrap()], &live.clients[&C1.parse().unwrap()]);
            (d.last_full_inform, v.last_seen, d.last_full_inform <= v.last_seen)
        };
        let feed = |h: &mut Harness, wall: Ts, mono: u64, payload: Value| {
            clocks.set(wall, mono);
            h.engine.handle(Input::Inform { ts: wall, payload });
        };
        // A full inform listing the client: both at its time.
        feed(&mut h, 10_000, 0, inform(AP1, 1000, &[(C1, "b1")]));
        assert_eq!(times(&h), (10_000, 10_000, true));
        // Received a moment later and handled after a later one was read: still its own time, for both.
        clocks.set(10_032, 32);
        h.engine.handle(Input::Inform { ts: 10_030, payload: inform(AP1, 1030, &[(C1, "b1")]) });
        assert_eq!(times(&h), (10_030, 10_030, true));
        // An inform without a VAP table moves neither.
        feed(&mut h, 10_040, 40, json!({ "mac": AP1, "uptime": 1040 }));
        assert_eq!(times(&h), (10_030, 10_030, true));
        // A step back of the clock, found at a tick, moves both alike.
        clocks.set(10_050 - 3600, 50);
        h.engine.handle(Input::Tick(10_050 - 3600));
        let (moved, ..) = times(&h);
        assert!(moved < 10_030 - 3000, "{moved}");
        assert_eq!(times(&h), (moved, moved, true));
        // A full inform that no longer lists the client: AP1 does not list it still.
        feed(&mut h, 10_060 - 3600, 60, inform(AP1, 1060, &[]));
        assert_eq!(times(&h), (10_060 - 3600, moved, false));
    }

    #[test]
    fn a_client_that_joins_another_ap_after_the_clock_steps_back_is_on_it_at_once() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        const C2: &str = "02:00:00:00:01:02";
        let clocks = Clocks::on(&mut h.engine, 10_000);
        let wall = |mono: Ts, step: Ts| 10_000 + mono + step;
        // The clients as an AP lists them at `mono` seconds into the run, the wall clock `step` off that: (mac, uptime).
        let feed = |h: &mut Harness, mono: Ts, step: Ts, ap: &str, sta: &[(&str, Ts)]| {
            clocks.set(wall(mono, step), mono as u64);
            let sta: Vec<Value> = sta.iter().map(|(mac, uptime)| json!({ "mac": mac, "signal": -60, "uptime": uptime })).collect();
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
            h.engine.handle(Input::Inform { ts: wall(mono, step), payload: json!({ "mac": ap, "uptime": 1000 + mono, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        let view = |h: &Harness, c: &str| {
            let v = h.live.read().unwrap().clients[&c.parse().unwrap()].clone();
            (v.sample.ap_mac.to_string(), v.connected)
        };
        // Both clients on AP1; C2 leaves it at once and is gone after the grace.
        feed(&mut h, 0, 0, AP1, &[(C1, 500), (C2, 100)]);
        feed(&mut h, 5, 0, AP2, &[]);
        for mono in (10..80).step_by(10) {
            feed(&mut h, mono, 0, AP1, &[(C1, 500 + mono)]);
            feed(&mut h, mono + 5, 0, AP2, &[]);
        }
        clocks.set(wall(78, 0), 78);
        h.engine.handle(Input::Tick(wall(78, 0)));
        assert_eq!(rate_updates(&h), [AP1.parse::<Mac>().unwrap()]);
        let connected = [("ap_seen", None), ("client_connected", Some(C1.into())), ("client_connected", Some(C2.into())), ("ap_seen", None)];
        assert_eq!(events(&mut h), [&connected[..], &[("client_disconnected", Some(C2.into()))]].concat());
        // The clock steps an hour back; C1 goes to AP2, and C2 comes back on it.
        feed(&mut h, 80, -3600, AP2, &[(C1, 2), (C2, 1)]);
        assert_eq!(events(&mut h), [("client_roamed", Some(C1.into())), ("client_connected", Some(C2.into()))]);
        assert_eq!((view(&h, C1), view(&h, C2)), ((AP2.to_string(), true), (AP2.to_string(), true)));
        assert_eq!(rate_updates(&h), [AP2.parse::<Mac>().unwrap()]);
        // AP1, which has not let go of C1 yet, lists the older association: it stays on AP2.
        let mut sent = Vec::new();
        for mono in (85..145).step_by(10) {
            feed(&mut h, mono, -3600, AP1, &[(C1, 500 + mono)]);
            sent.extend(rate_updates(&h));
            feed(&mut h, mono + 5, -3600, AP2, &[(C1, mono - 75), (C2, mono - 76)]);
            sent.extend(rate_updates(&h));
        }
        assert_eq!((events(&mut h), view(&h, C1), sent), (vec![], (AP2.to_string(), true), vec![]));
    }

    #[test]
    fn a_client_that_roams_while_the_host_is_suspended_is_on_its_new_ap_after_the_resume() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        let clocks = Clocks::on(&mut h.engine, 10_000);
        // The client as an AP lists it (its uptime, by the APs' clocks; not listed when None) in an inform read
        // `real` seconds into the run and handled at `handled`, the host suspended for `slept` seconds of them.
        let feed = |h: &mut Harness, (real, handled): (Ts, Ts), slept: Ts, ap: &str, uptime: Option<Ts>| {
            clocks.set(10_000 + handled, (handled - slept) as u64);
            let sta: Vec<Value> = uptime.into_iter().map(|u| json!({ "mac": C1, "signal": -60, "uptime": u })).collect();
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
            h.engine.handle(Input::Inform { ts: 10_000 + real, payload: json!({ "mac": ap, "uptime": 1000 + real, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        let on = |h: &Harness| h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string();
        // On AP1 since 500 s before the run.
        for real in (0..80).step_by(10) {
            feed(&mut h, (real, real), 0, AP1, Some(500 + real));
            feed(&mut h, (real + 5, real + 5), 0, AP2, None);
        }
        assert_eq!(events(&mut h), [("ap_seen", None), ("client_connected", Some(C1.into())), ("ap_seen", None)]);
        assert_eq!(rate_updates(&h), [AP1.parse::<Mac>().unwrap()]);
        // The host is suspended for an hour at 80; the client goes to AP2 at 1880. AP2's listing after the resume
        // is a roam at once, though AP1 has not let go of it yet and lists the older association.
        clocks.sleep(3600);
        feed(&mut h, (3685, 3685), 3600, AP2, Some(3685 - 1880));
        assert_eq!((events(&mut h), on(&h), rate_updates(&h)), (vec![("client_roamed", Some(C1.into()))], AP2.to_string(), vec![AP2.parse().unwrap()]));
        let mut sent = Vec::new();
        for real in (3690..3750).step_by(10) {
            feed(&mut h, (real, real), 3600, AP1, Some(500 + real));
            sent.extend(rate_updates(&h));
            feed(&mut h, (real + 5, real + 5), 3600, AP2, Some(real + 5 - 1880));
            sent.extend(rate_updates(&h));
        }
        assert_eq!((events(&mut h), on(&h), sent), (vec![], AP2.to_string(), vec![]));
        // AP1's inform read at 3755 waits in the queue across another hour's suspend: still the older association.
        clocks.sleep(3600);
        feed(&mut h, (3755, 7356), 7200, AP1, Some(500 + 3755));
        sent = rate_updates(&h);
        feed(&mut h, (7360, 7360), 7200, AP2, Some(7360 - 1880));
        sent.extend(rate_updates(&h));
        assert_eq!((events(&mut h), on(&h), sent), (vec![], AP2.to_string(), vec![]));
    }

    #[test]
    fn in_shadow_mode_a_step_of_the_hosts_clock_that_a_capture_on_another_does_not_show_moves_no_association_start() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        let clocks = Clocks::on(&mut h.engine, 10_000);
        // The client as an AP lists it (not listed when None) in an inform of the capture's time `real` seconds into the
        // run, received as it was made; the capture is on another host's clock, the host's own `step` ahead of it.
        let feed = |h: &mut Harness, real: Ts, step: Ts, ap: &str, uptime: Option<Ts>| {
            clocks.set(10_000 + real + step, real as u64);
            clocks.capture(10_000 + real);
            let sta: Vec<Value> = uptime.into_iter().map(|u| json!({ "mac": C1, "signal": -60, "uptime": u })).collect();
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
            h.engine.handle(Input::Inform { ts: 10_000 + real, payload: json!({ "mac": ap, "uptime": 1000 + real, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        let on = |h: &Harness| h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string();
        // On AP1 since 500 s before the run.
        for real in (0..100).step_by(10) {
            feed(&mut h, real, 0, AP1, Some(500 + real));
            feed(&mut h, real + 5, 0, AP2, None);
        }
        assert_eq!(events(&mut h), [("ap_seen", None), ("client_connected", Some(C1.into())), ("ap_seen", None)]);
        assert_eq!(rate_updates(&h), [AP1.parse::<Mac>().unwrap()]);
        // The host's clock steps an hour ahead at 100, the capture's does not; the client goes to AP2 at 102. AP2's
        // listing is a roam at once, though AP1 has not let go of it yet and lists the older association.
        feed(&mut h, 105, 3600, AP2, Some(3));
        assert_eq!((events(&mut h), on(&h), rate_updates(&h)), (vec![("client_roamed", Some(C1.into()))], AP2.to_string(), vec![AP2.parse().unwrap()]));
        let mut sent = Vec::new();
        for real in (110..200).step_by(10) {
            feed(&mut h, real, 3600, AP1, Some(500 + real));
            sent.extend(rate_updates(&h));
            feed(&mut h, real + 5, 3600, AP2, Some(real + 5 - 102));
            sent.extend(rate_updates(&h));
        }
        assert_eq!((events(&mut h), on(&h), sent), (vec![], AP2.to_string(), vec![]));
        // It steps an hour back at 200: AP1's listings of the older association still do not take the client back.
        sent = Vec::new();
        for real in (200..300).step_by(10) {
            feed(&mut h, real, 0, AP1, Some(500 + real));
            sent.extend(rate_updates(&h));
            feed(&mut h, real + 5, 0, AP2, Some(real + 5 - 102));
            sent.extend(rate_updates(&h));
        }
        assert_eq!((events(&mut h), on(&h), sent), (vec![], AP2.to_string(), vec![]));
    }

    #[test]
    fn a_replayed_capture_keeps_the_spacing_of_its_association_starts_and_meets_the_live_feed() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 100_000);
        // The client as an AP lists it at `ts`, associated since `start` (by the capture's clock).
        let feed = |h: &mut Harness, ts: Ts, ap: &str, start: Ts| {
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": [{ "mac": C1, "signal": -60, "uptime": ts - start }] });
            h.engine.handle(Input::Inform { ts, payload: json!({ "mac": ap, "uptime": ts, "vap_table": [vap] }) });
        };
        let on = |h: &Harness| h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string();
        // A capture of a day ago, replayed within a second: AP1 kept listing the client after it went to AP2 at 1002.
        clocks.replay(true);
        for ts in (1000..2000).step_by(10) {
            clocks.set(100_000, u64::from(ts >= 1500));
            feed(&mut h, ts, AP1, 500);
            feed(&mut h, ts + 5, AP2, 1002);
        }
        assert_eq!(events(&mut h), [("ap_seen", None), ("client_connected", Some(C1.into())), ("ap_seen", None), ("client_roamed", Some(C1.into()))]);
        assert_eq!(on(&h), AP2);
        // Live again: AP2 still lists that association, and AP1 lists the one the client began on it at 50000, while the capture had ended.
        clocks.replay(false);
        for k in (10..100).step_by(10) {
            clocks.set(100_000 + k, 1 + k as u64);
            feed(&mut h, 100_000 + k, AP1, 50_000);
            feed(&mut h, 100_000 + k + 5, AP2, 1002);
        }
        assert_eq!((events(&mut h), on(&h)), (vec![("client_roamed", Some(C1.into()))], AP1.to_string()));
    }

    #[test]
    fn a_capture_on_another_clock_replayed_then_live_keeps_its_association_starts_comparable_with_the_live_feeds() {
        let mut h = harness();
        h.live.write().unwrap().state = Some(Arc::new(json!({
            "usergroup": [{ "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 }],
            "wlanconf": [{ "name": "Home" }],
            "clients": [{ "mac": C1, "usergroup_id": "slow" }],
        })));
        let clocks = Clocks::on(&mut h.engine, 100_000);
        // The client as an AP lists it at the capture's time `ts`, associated since `start` by the capture's clock (not listed when None).
        let feed = |h: &mut Harness, ts: Ts, ap: &str, start: Option<Ts>| {
            let sta: Vec<Value> = start.into_iter().map(|s| json!({ "mac": C1, "signal": -60, "uptime": ts - s })).collect();
            let vap = json!({ "bssid": format!("{ap}-b"), "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": sta });
            h.engine.handle(Input::Inform { ts, payload: json!({ "mac": ap, "uptime": ts, "vap_table": [vap] }) });
        };
        let mut limits = crate::ratelimit::Limits::default();
        let mut rate_updates = |h: &Harness| -> Vec<Mac> { crate::ratelimit::due(&h.live.read().unwrap(), &mut limits).into_iter().map(|(ap, _)| ap).collect() };
        let on = |h: &Harness| h.live.read().unwrap().clients[&C1.parse().unwrap()].sample.ap_mac.to_string();
        // The capture is on another host's clock, 20 min behind this one's, and its last 800 s are replayed within a
        // second: the client joined AP2 at 98100 and went to AP1 at 98402; AP2 kept listing the older association.
        clocks.replay(true);
        for ts in (98_000..98_800).step_by(10) {
            feed(&mut h, ts, AP2, (ts >= 98_100).then_some(98_100));
            feed(&mut h, ts + 5, AP1, (ts + 5 >= 98_402).then_some(98_402));
        }
        assert_eq!(events(&mut h), [("ap_seen", None), ("ap_seen", None), ("client_connected", Some(C1.into())), ("client_roamed", Some(C1.into()))]);
        assert_eq!((on(&h), rate_updates(&h)), (AP1.to_string(), vec![AP1.parse::<Mac>().unwrap()]));
        // Live, the capture still 1200 s behind: AP2, heard first, lists the older association, AP1 the one the client is in.
        clocks.replay(false);
        let live = |h: &mut Harness, ts: Ts, ap: &str, start: Ts| {
            clocks.set(ts + 1200, (ts - 98_799) as u64);
            clocks.capture(ts);
            feed(h, ts, ap, Some(start));
        };
        let mut sent = Vec::new();
        for ts in (98_800..99_000).step_by(10) {
            live(&mut h, ts, AP2, 98_100);
            sent.extend(rate_updates(&h));
            live(&mut h, ts + 5, AP1, 98_402);
            sent.extend(rate_updates(&h));
        }
        assert_eq!((events(&mut h), on(&h), sent), (vec![], AP1.to_string(), vec![]));
        // Its last seconds are replayed again (AP1 not among them), then it is live: the client goes to AP2 at 99003, a
        // roam at AP2's first listing, and AP1's listings of the older association that follow change nothing.
        clocks.replay(true);
        clocks.set(100_200, 201);
        feed(&mut h, 98_997, AP2, Some(98_100));
        clocks.replay(false);
        live(&mut h, 99_005, AP2, 99_003);
        assert_eq!((events(&mut h), on(&h), rate_updates(&h)), (vec![("client_roamed", Some(C1.into()))], AP2.to_string(), vec![AP2.parse().unwrap()]));
        sent = Vec::new();
        for ts in (99_010..99_100).step_by(10) {
            live(&mut h, ts, AP1, 98_402);
            sent.extend(rate_updates(&h));
            live(&mut h, ts + 5, AP2, 99_003);
            sent.extend(rate_updates(&h));
        }
        assert_eq!((events(&mut h), on(&h), sent), (vec![], AP2.to_string(), vec![]));
    }

    #[test]
    fn a_device_view_is_sent_without_the_engines_own_fields() {
        let mut h = harness();
        let mut p = inform(AP1, 1000, &[(C1, "b1")]);
        p["radio_table"] = json!([{ "radio": "na", "name": "wifi1", "athstats": { "n_tx_pkts": 5 } }]);
        p["if_table"] = json!([{ "name": "eth0", "up": true, "rx_errors": 1 }]);
        h.engine.handle(Input::Inform { ts: 0, payload: p });
        let d = h.live.read().unwrap().devices[&AP1.parse().unwrap()].clone();
        let v = serde_json::to_value(&d).unwrap();
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>().join(" ");
        assert_eq!(keys(&v), "interval last_seen online snapshot");
        // Of the snapshot, what the AP's page reads: no clients (they come beside it), nothing only apctl reads.
        let s = &v["snapshot"];
        assert_eq!(keys(s), "ap radios uplink vaps");
        assert_eq!(keys(&s["ap"]), "cpu flash_wear gateway hostname inform_errors ip load1 load15 load5 mem mem_total mem_used model model_display satisfaction uptime version");
        assert_eq!(keys(&s["uplink"]), "full_duplex ifname neighbor rx_bytes rx_packets speed tx_bytes tx_packets up");
        assert_eq!(keys(&s["radios"][0]), "antenna_gain bw channel cs_timeouts cu_interf cu_self_rx cu_self_tx cu_total max_txpower min_txpower noise_floor radio resets scan_failed tx_power tx_timeouts");
        assert_eq!(
            keys(&s["vaps"][0]),
            "avg_client_signal bssid channel essid num_sta radio rx_bcast rx_bytes rx_mcast rx_packets satisfaction tx_bcast tx_bytes tx_dropped \
             tx_mcast tx_packets tx_retries wifi_tx_attempts wifi_tx_dropped"
        );
    }

    #[test]
    fn informs_without_a_client_list_do_not_disconnect_clients() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        events(&mut h);
        // Two minutes of informs that carry no client list (notifications, or any
        // short inform): nothing proves the client left.
        for ts in (5..120).step_by(5) {
            let d = if ts % 10 == 0 { notif(AP1, "event", json!({})) } else { json!({ "mac": AP1, "uptime": 1000 + ts }) };
            h.engine.handle(Input::Inform { ts, payload: d });
            h.engine.handle(Input::Tick(ts));
        }
        let evs = events(&mut h);
        assert!(evs.is_empty(), "{evs:?}");
        assert!(h.live.read().unwrap().clients[&C1.parse().unwrap()].connected);
    }

    #[test]
    fn a_short_inform_keeps_the_ap_figures_it_does_not_carry() {
        let mut h = harness();
        let mut full = inform(AP1, 1000, &[]);
        let gateway = |state: &str| json!({ "targets": [{ "family": "ipv4", "type": "gateway", "state": state, "latency_us_ema": 500, "jitter_us_ema": 60, "loss_pcm_ema": 30 }] });
        let figures = json!({ "system-stats": { "cpu": "12.5", "mem": "40" }, "sys_stats": { "loadavg_1": "0.5" }, "satisfaction": 98, "emmc_wear_level": 2, "version": "8.8.11", "pathmon": gateway("reachable") });
        full.as_object_mut().unwrap().extend(figures.as_object().unwrap().clone());
        h.engine.handle(Input::Inform { ts: 0, payload: full });
        assert!(h.live.read().unwrap().devices[&AP1.parse().unwrap()].snapshot.ap.gateway.is_some());
        // One without a VAP table (as a notification is): its own uptime, version and
        // gateway (not measured yet, after the AP's gateway changed) are taken.
        h.engine.handle(Input::Inform { ts: 5, payload: json!({ "mac": AP1, "uptime": 1005, "version": "8.8.12", "pathmon": gateway("pending") }) });
        let live = h.live.read().unwrap();
        let ap = &live.devices[&AP1.parse().unwrap()].snapshot.ap;
        assert_eq!((ap.cpu, ap.mem, ap.load1, ap.satisfaction, ap.flash_wear), (Some(12.5), Some(40.0), Some(0.5), Some(98), Some(2)), "kept from the full inform");
        assert_eq!((ap.uptime, ap.version.as_deref(), &ap.gateway), (Some(1005), Some("8.8.12"), &None), "the short inform's own");
    }

    #[test]
    fn an_ap_with_every_network_off_has_no_clients() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        events(&mut h);
        // Every SSID off (e.g. by a schedule): the AP still informs, with an empty VAP table.
        let ts = CLIENT_GRACE_SECS + 5;
        h.engine.handle(Input::Inform { ts, payload: json!({ "mac": AP1, "uptime": 1000 + ts, "vap_table": [] }) });
        h.engine.handle(Input::Tick(ts + 1));
        assert_eq!(events(&mut h), vec![("client_disconnected", Some(C1.into()))]);
        let live = h.live.read().unwrap();
        let d = &live.devices[&AP1.parse().unwrap()];
        assert!(d.snapshot.vaps.is_empty() && d.snapshot.clients.is_empty());
        assert_eq!(d.last_full_inform, ts);
    }

    #[test]
    fn the_ap_s_failures_to_reach_its_controller_are_events_once() {
        // The AP keeps UTC: 2026-10-12T18:44:26 is 1_791_830_666.
        const NOW: Ts = 1_791_830_666;
        let failure = |code: i64, at: &str| json!({ "error_reason": code, "last_error_str": format!("Timeout ({at})"), "timestamp": at });
        let feed = |h: &mut Harness, ts: Ts, uptime: i64, failures: &[Value]| {
            let mut p = inform(AP1, uptime, &[]);
            let local = format!("2026-10-12T{:02}:{:02}:{:02}", (ts - NOW + 18 * 3600 + 44 * 60 + 26) / 3600, (ts - NOW + 44 * 60 + 26) / 60 % 60, (ts - NOW + 26) % 60);
            p["time"] = json!(ts);
            p["timestamp"] = json!(local);
            p["last_error_conns"] = json!(failures);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let failed = |h: &mut Harness| -> Vec<(Ts, Value)> {
            let new = events(h).iter().filter(|(k, _)| *k == "ap_inform_failed").count();
            flushed(&h.writer);
            let all: Vec<(Ts, Value)> = h
                .store
                .read(Db::Config, |c| {
                    let mut stmt = c.prepare("SELECT ts, data FROM events WHERE kind = 'ap_inform_failed' ORDER BY id")?;
                    let rows = stmt.query_map([], |r| Ok((r.get::<_, Ts>(0)?, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(rows.into_iter().map(|(ts, d)| (ts, serde_json::from_str(&d).unwrap())).collect())
                })
                .unwrap();
            all[all.len() - new..].to_vec()
        };
        // One before its clock was set (at its start, 3000 s ago), two since, and one newer
        // than the inform that reports it (the AP's clock a little ahead).
        let before = vec![failure(4, "1970-01-01T00:00:12"), failure(4, "2026-10-12T18:00:00"), failure(3, "2026-10-12T18:10:00")];
        let mut h = harness();
        feed(&mut h, NOW, 3000, &before);
        let got = failed(&mut h);
        let at: Vec<Ts> = got.iter().map(|(ts, _)| *ts).collect();
        assert_eq!(at, [NOW - 3000, NOW - 2666, NOW - 2066]);
        assert_eq!(got[0].1, json!({ "reason": "timeout", "detail": "Timeout (1970-01-01T00:00:12)", "clock_unset": true }));
        assert_eq!(got[2].1, json!({ "reason": "unreachable", "detail": "Timeout (2026-10-12T18:10:00)" }));
        // Listed again (its start a second off): none new.
        feed(&mut h, NOW + 11, 3010, &before);
        assert_eq!(failed(&mut h), []);
        // A new one, a few seconds ahead of the inform: at the inform.
        let mut more = before.clone();
        more.push(failure(4, "2026-10-12T18:45:00"));
        feed(&mut h, NOW + 30, 3030, &more);
        let got = failed(&mut h);
        assert_eq!((got.len(), got[0].0, &got[0].1["ap_time"]), (1, NOW + 30, &json!(NOW + 34)));
        feed(&mut h, NOW + 40, 3040, &more);
        assert_eq!(failed(&mut h), []);
        // Nor after apctl restarts (which takes the AP's time for the last).
        let mut h = h.restarted();
        feed(&mut h, NOW + 60, 3060, &more);
        assert_eq!(failed(&mut h), []);
        // The AP restarts and fails before its clock is set: a new one, at its new start.
        feed(&mut h, NOW + 3600, 100, &[failure(1, "1970-01-01T00:00:05")]);
        assert_eq!(failed(&mut h).iter().map(|(ts, _)| *ts).collect::<Vec<_>>(), [NOW + 3500]);
        feed(&mut h, NOW + 3611, 110, &[failure(1, "1970-01-01T00:00:05")]);
        assert_eq!(failed(&mut h), []);
    }

    #[test]
    fn restart_of_the_controller_does_not_reconnect_everyone() {
        let feed = |e: &mut Engine, ts| e.handle(Input::Inform { ts, payload: inform(AP1, 1000 + ts, &[(C1, "b1")]) });
        let mut h = harness();
        feed(&mut h.engine, 0);
        let mut h = h.restarted();
        h.engine.handle(Input::Tick(25)); // a tick before the first inform must not disconnect anyone
        feed(&mut h.engine, 30);
        assert_eq!(events(&mut h), []);
    }

    #[test]
    fn an_ap_away_is_marked_unavailable_to_the_clients_locked_to_it() {
        let mut h = harness();
        h.engine.set_state(0, json!({
            "devices": [{ "mac": AP1, "radio_table": [{ "radio": "na" }] }, { "mac": AP2 }],
            "clients": [{ "mac": C1, "fixed_ap_enabled": true, "fixed_ap_mac": AP1 }],
        }));
        let feed = |h: &mut Harness, ap: &str, ts: Ts| h.engine.handle(Input::Inform { ts, payload: inform(ap, 1000 + ts, &[]) });
        let available = |h: &Harness, i: usize| h.live.read().unwrap().state.as_ref().unwrap()["devices"][i].get("fixed_ap_available").cloned();
        feed(&mut h, AP1, 0);
        feed(&mut h, AP2, 0);
        assert_eq!(available(&h, 0), None, "online, as without the field: nothing written");
        h.engine.handle(Input::Tick(100));
        // Only a device with radios is marked; the settings are stored, but not as a change of the user's.
        assert_eq!((available(&h, 0), available(&h, 1)), (Some(json!(false)), None));
        flushed(&h.writer);
        let stored_state: String = h.store.read(Db::Config, |c| Ok(c.query_row("SELECT json FROM controller_state", [], |r| r.get(0))?)).unwrap();
        assert!(stored_state.contains("\"fixed_ap_available\":false"), "{stored_state}");
        feed(&mut h, AP1, 200);
        assert_eq!(available(&h, 0), Some(json!(true)));
        assert!(stored(&h, EventKind::SettingsChanged).is_empty());
    }

    #[test]
    fn imported_and_restored_settings_get_the_engines_view_of_the_aps() {
        let mut h = harness();
        let feed = |h: &mut Harness, ap: &str, ts: Ts| h.engine.handle(Input::Inform { ts, payload: inform(ap, 1000 + ts, &[]) });
        let available = |h: &Harness, i: usize| h.live.read().unwrap().state.as_ref().unwrap()["devices"][i].get("fixed_ap_available").cloned();
        let radios = json!([{ "radio": "na" }]);
        feed(&mut h, AP1, 0);
        feed(&mut h, AP2, 0);
        h.engine.handle(Input::Tick(30));
        // AP1 informs to apctl, so the other controller's `false` (as a string,
        // which the render reads as false too) is replaced; AP3 is not heard of,
        // so its value is kept as imported.
        let ap3 = "02:00:00:00:00:03";
        h.engine.set_state(40, json!({ "devices": [
            { "mac": AP1, "radio_table": radios, "fixed_ap_available": "false" },
            { "mac": AP2, "radio_table": radios },
            { "mac": ap3, "radio_table": radios, "fixed_ap_available": false },
        ] }));
        assert_eq!((available(&h, 0), available(&h, 1), available(&h, 2)), (Some(json!(true)), None, Some(json!(false))));
        // AP2 goes away, then the settings are imported again saying it is there.
        feed(&mut h, AP1, 100);
        h.engine.handle(Input::Tick(120));
        assert_eq!(available(&h, 1), Some(json!(false)));
        h.engine.set_state(130, json!({ "devices": [{ "mac": AP1, "radio_table": radios }, { "mac": AP2, "radio_table": radios, "fixed_ap_available": true }] }));
        assert_eq!((available(&h, 0), available(&h, 1)), (None, Some(json!(false))));
        // Settings saved while it was there, with AP2 stored offline: a restart marks it.
        h.engine.set_fixed_ap_available(HashMap::from([(AP2.parse().unwrap(), true)]));
        assert_eq!(available(&h, 1), Some(json!(true)));
        let h = h.restarted();
        assert_eq!((available(&h, 0), available(&h, 1)), (None, Some(json!(false))), "AP1 is not known yet; AP2 is stored offline");
    }

    #[test]
    fn stored_settings_that_do_not_parse_are_left_out_and_said_to_be() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[]) });
        // Cut short, as by a hand edit.
        h.writer.exec(Db::Config, "INSERT INTO controller_state (id, json, imported_at) VALUES (1, '{\"devices\": [', 5)", vec![]);
        flushed(&h.writer);
        let mut again = Harness::open(TestDir::new("engine-unreadable"), KeyStore::default());
        let e = again.engine.restore(&h.store).unwrap().expect("the settings are unreadable");
        assert!(format!("{e:#}").starts_with("the stored controller settings are unreadable: EOF"), "{e:#}");
        let live = again.live.read().unwrap();
        assert!(live.state.is_none() && live.settings_unreadable && live.known_devices.contains_key(&AP1.parse().unwrap()), "the rest is restored");
    }

    #[test]
    fn a_stored_ip_two_aps_had_is_the_one_seen_there_last_after_a_restart() {
        let feed = |h: &mut Harness, ap: &str, ts: Ts| {
            let mut p = inform(ap, 1000 + ts, &[]);
            p["ip"] = json!("192.0.2.9");
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        // AP1 is stored first, then AP2 has its address for a while, then AP1 again.
        let mut h = harness();
        feed(&mut h, AP1, 0);
        feed(&mut h, AP2, 10);
        feed(&mut h, AP1, 100);
        let h = h.restarted();
        assert_eq!(h.live.read().unwrap().by_ip.get("192.0.2.9"), Some(&AP1.parse().unwrap()));
    }

    #[test]
    fn going_offline_and_coming_back_are_paired_across_a_restart() {
        let feed = |h: &mut Harness, ts: Ts| h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + ts, &[]) });
        // Reported offline, then apctl restarts: its return is reported after it.
        let mut h = harness();
        feed(&mut h, 0);
        h.engine.handle(Input::Tick(100));
        assert_eq!(events(&mut h), [("ap_seen", None), ("ap_offline", None)]);
        let mut h = h.restarted();
        feed(&mut h, 500);
        assert_eq!(events(&mut h), [("ap_online", None)]);
        assert_eq!(stored(&h, EventKind::ApOnline)[0]["offline_for"], 500);
        // Back online, as the next restart knows: nothing more to report.
        let mut h = h.restarted();
        feed(&mut h, 510);
        assert_eq!(events(&mut h), []);
        // Gone while apctl was away: reported offline once this run has given it time to inform.
        let mut h = h.restarted();
        h.engine.handle(Input::Tick(1000));
        let limit = crate::active::MAX_INFORM_INTERVAL * OFFLINE_INTERVALS;
        h.engine.handle(Input::Tick(1000 + limit));
        assert_eq!(events(&mut h), []);
        h.engine.handle(Input::Tick(1001 + limit));
        h.engine.handle(Input::Tick(1100 + limit));
        assert_eq!(events(&mut h), [("ap_offline", None)]);
        assert_eq!(stored(&h, EventKind::ApOffline)[1]["last_seen"], 510);
        let mut h = h.restarted();
        feed(&mut h, 2000);
        assert_eq!(events(&mut h), [("ap_online", None)]);
    }

    #[test]
    fn an_ap_that_restarted_while_the_host_was_suspended_is_reported_and_a_step_of_the_clock_is_no_restart() {
        const DAY: Ts = 86_400;
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        h.engine.handle(Input::Inform { ts: 10_000, payload: inform(AP1, 100, &[]) });
        h.engine.handle(Input::Inform { ts: 10_000, payload: inform(AP2, 5000, &[]) });
        events(&mut h);
        // The host is suspended for three days at 10 s. AP1 restarted on the first day and has been up two days
        // at the resume; AP2 ran throughout.
        clocks.sleep(3 * DAY as u64);
        clocks.set(10_010 + 3 * DAY, 10);
        h.engine.handle(Input::Inform { ts: 10_010 + 3 * DAY, payload: inform(AP1, 2 * DAY, &[]) });
        h.engine.handle(Input::Inform { ts: 10_011 + 3 * DAY, payload: inform(AP2, 5011 + 3 * DAY, &[]) });
        assert_eq!(events(&mut h), [("ap_restarted", None)]);
        assert_eq!(stored(&h, EventKind::ApRestarted)[0]["uptime"], 2 * DAY);
        // So for an AP known from the database, the host suspended before its first inform of the run.
        let mut h = h.restarted();
        let clocks = Clocks::on(&mut h.engine, 10_020 + 3 * DAY);
        h.engine.handle(Input::Tick(10_020 + 3 * DAY));
        clocks.sleep(3 * DAY as u64);
        clocks.set(10_030 + 6 * DAY, 10);
        h.engine.handle(Input::Inform { ts: 10_030 + 6 * DAY, payload: inform(AP1, DAY, &[]) });
        h.engine.handle(Input::Inform { ts: 10_030 + 6 * DAY, payload: inform(AP2, 5030 + 6 * DAY, &[]) });
        assert_eq!(events(&mut h), [("ap_restarted", None)]);
        // The clock set an hour ahead, the APs up throughout: no restart, and one that does restart after it is found.
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        h.engine.handle(Input::Inform { ts: 10_000, payload: inform(AP1, 1000, &[]) });
        events(&mut h);
        clocks.set(10_010 + 3600, 10);
        h.engine.handle(Input::Inform { ts: 10_010 + 3600, payload: inform(AP1, 1010, &[]) });
        assert_eq!(events(&mut h), []);
        clocks.set(10_100 + 3600, 100);
        h.engine.handle(Input::Inform { ts: 10_100 + 3600, payload: inform(AP1, 20, &[]) });
        assert_eq!(events(&mut h), [("ap_restarted", None)]);
    }

    #[test]
    fn a_clock_that_jumped_ahead_counts_as_a_start_not_as_everything_going_silent() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 0);
        let (ap1, ap2): (Mac, Mac) = (AP1.parse().unwrap(), AP2.parse().unwrap());
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        h.engine.handle(Input::Inform { ts: 2, payload: inform(AP2, 2000, &[]) });
        h.engine.handle(Input::Tick(5));
        events(&mut h);
        // An upgrade under way, with some five minutes left.
        h.live.write().unwrap().firmware.current = Some(crate::firmware::Job {
            mac: ap1, name: None, from: None, target: "6.8.2".into(), url: String::new(), md5: None, sha256: None,
            state: crate::firmware::JobState::Sent, sent_at: Some(1), expires: Some(300),
        });
        // Ten minutes on in ten seconds, found at the next input (here a tick): the host was suspended, or its clock set.
        let jumped = 10 + 600;
        clocks.set(jumped, 10);
        h.engine.handle(Input::Tick(jumped));
        assert_eq!(events(&mut h), [], "no AP offline, no client disconnected, no upgrade timed out");
        {
            let live = h.live.read().unwrap();
            assert!(live.devices[&ap1].online && live.devices[&ap2].online && live.clients[&C1.parse().unwrap()].connected);
            assert_eq!(live.firmware.current.as_ref().and_then(|j| j.expires), Some(900), "the upgrade has its time back");
        }
        // The clock was set: the AP's uptime did not move with it. That is no restart.
        h.engine.handle(Input::Inform { ts: jumped + 3, payload: inform(AP1, 1013, &[(C1, "b1")]) });
        assert_eq!(events(&mut h), []);
        // Silence is counted from the jump: AP2, not heard since, has the time any AP has.
        let limit = (DEFAULT_INTERVAL * OFFLINE_INTERVALS).max(MIN_OFFLINE_SECS);
        h.engine.handle(Input::Inform { ts: jumped + limit - 5, payload: inform(AP1, 1000 + limit, &[(C1, "b1")]) });
        h.engine.handle(Input::Tick(jumped + limit));
        assert_eq!(events(&mut h), []);
        h.engine.handle(Input::Tick(jumped + limit + 1));
        assert_eq!(events(&mut h), [("ap_offline", None)]);
        // One that did restart is still found out, over the time since the jump.
        h.engine.handle(Input::Inform { ts: jumped + 200, payload: inform(AP2, 30, &[]) });
        assert_eq!(events(&mut h), [("ap_online", None), ("ap_restarted", None)]);

        // After a restart of apctl, what it knows from before is given its time from the jump too.
        h.engine.handle(Input::Inform { ts: jumped + 210, payload: inform(AP1, 1210, &[(C1, "b1")]) });
        let mut h = h.restarted();
        let start = jumped + 300;
        let clocks = Clocks::on(&mut h.engine, start);
        h.engine.handle(Input::Tick(start));
        let jumped = start + 5 + 7200;
        clocks.set(jumped, 5);
        let limit = crate::active::MAX_INFORM_INTERVAL * OFFLINE_INTERVALS;
        h.engine.handle(Input::Tick(jumped + limit));
        assert_eq!(events(&mut h), [], "neither the APs known from the database nor their clients");
        h.engine.handle(Input::Tick(jumped + limit + 1));
        assert_eq!(events(&mut h), [("ap_offline", None), ("ap_offline", None), ("client_disconnected", Some(C1.into()))]);
        // A client whose AP is not known at all (forgotten): an hour from the jump.
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        let mut h = h.restarted();
        h.engine.live.write().unwrap().known_devices.clear();
        let clocks = Clocks::on(&mut h.engine, 100);
        h.engine.handle(Input::Tick(100));
        clocks.set(9000, 5);
        h.engine.handle(Input::Tick(9000 + 3600));
        assert_eq!(events(&mut h), []);
        h.engine.handle(Input::Tick(9000 + 3601));
        assert_eq!(events(&mut h), [("client_disconnected", Some(C1.into()))]);
    }

    #[test]
    fn a_clock_jump_during_a_forget_gives_it_the_time_back_and_leaves_an_adoption_its_own() {
        use crate::adopt::{ADOPT_TIMEOUT, Adopting, FORGET_TIMEOUT, overdue};
        use crate::clock::Reading;
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 0);
        let (ap1, ap2): (Mac, Mac) = (AP1.parse().unwrap(), AP2.parse().unwrap());
        h.engine.handle(Input::Tick(5));
        {
            let mut live = h.live.write().unwrap();
            live.adoption.forgetting.insert(ap1, 5);
            live.adoption.adopting.insert(ap2, Adopting { since: 5, ..Adopting::new(false) });
        }
        // Ten minutes on in five seconds, found at the next tick.
        let jumped = 10 + 600;
        clocks.set(jumped, 10);
        h.engine.handle(Input::Tick(jumped));
        let mut live = h.live.write().unwrap();
        assert_eq!(live.adoption.forgetting[&ap1], 605);
        let (started, mono) = (live.adoption.adopting[&ap2].started, std::time::Instant::now());
        assert_eq!(live.adoption.adopting[&ap2].since, 5, "shown as it started");
        // Not finished without the reset, nor the adoption timed out, for the time the clock skipped.
        let at = |wall: Ts, after: std::time::Duration| Reading { wall, at: mono, boot: started + after };
        assert!(overdue(&mut live, at(jumped, std::time::Duration::from_secs(5))).is_empty());
        assert!(live.adoption.adopting.contains_key(&ap2));
        assert_eq!(overdue(&mut live, at(605 + FORGET_TIMEOUT, std::time::Duration::from_secs(5))), [ap1], "once its own time is up");
        assert!(live.adoption.adopting.contains_key(&ap2), "the adoption's is the boot clock's, which the step left alone");
        overdue(&mut live, at(jumped, ADOPT_TIMEOUT));
        assert!(live.adoption.adopting.is_empty());
    }

    #[test]
    fn a_clock_jump_leaves_the_pending_aps_listed() {
        use crate::adopt::{note_pending, overdue};
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 0);
        h.engine.handle(Input::Tick(5));
        let (aps, source) = (["02:00:00:00:00:07", "02:00:00:00:00:08", "02:00:00:00:00:09"], "192.0.2.1".parse().unwrap());
        for ap in aps {
            assert!(note_pending(&mut h.live.write().unwrap(), json!({ "mac": ap, "model": "U6M" }), false, 5, crate::clock::Boot::now(), source));
        }
        // Fifteen minutes on in five seconds, found at the next tick.
        let jumped = 10 + 900;
        clocks.set(jumped, 10);
        h.engine.handle(Input::Tick(jumped));
        let mut live = h.live.write().unwrap();
        // The forget loop's next round drops none of them, and their next informs are no new ones (no ap_pending).
        assert!(overdue(&mut live, crate::clock::Reading::awake(jumped + 10, std::time::Instant::now())).is_empty());
        assert_eq!(live.adoption.pending.len(), 3);
        for ap in aps {
            assert!(!note_pending(&mut live, json!({ "mac": ap, "model": "U6M" }), false, jumped + 20, crate::clock::Boot::now(), source), "{ap}");
        }
    }

    #[test]
    fn what_is_set_after_a_jump_before_the_engine_finds_it_keeps_its_time() {
        use crate::adopt::{FORGET_TIMEOUT, overdue};
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 0);
        let (ap1, ap2): (Mac, Mac) = (AP1.parse().unwrap(), AP2.parse().unwrap());
        h.engine.handle(Input::Tick(5));
        h.live.write().unwrap().adoption.forgetting.insert(ap1, 5);
        // Ten minutes on in ten seconds; before the engine's next input a forget is pressed
        // and an upgrade is sent, both at times after the jump.
        let jumped = 10 + 600;
        clocks.set(jumped, 10);
        {
            let mut live = h.live.write().unwrap();
            live.adoption.forgetting.insert(ap2, jumped - 2);
            live.firmware.current = Some(crate::firmware::Job {
                mac: ap2, name: None, from: None, target: "6.8.2".into(), url: String::new(), md5: None, sha256: None,
                state: crate::firmware::JobState::Sent, sent_at: Some(jumped - 1), expires: Some(jumped - 1 + 450),
            });
        }
        h.engine.handle(Input::Tick(jumped));
        let mut live = h.live.write().unwrap();
        assert_eq!((live.adoption.forgetting[&ap1], live.adoption.forgetting[&ap2]), (605, jumped - 2), "only the forget pressed before it has the time back");
        assert_eq!(live.firmware.current.as_ref().and_then(|j| j.expires), Some(jumped - 1 + 450), "the upgrade sent after it keeps its deadline");
        let at = |wall: Ts| crate::clock::Reading::awake(wall, std::time::Instant::now());
        assert_eq!(overdue(&mut live, at(605 + FORGET_TIMEOUT)), [ap1]);
        assert_eq!(overdue(&mut live, at(jumped - 2 + FORGET_TIMEOUT)), [ap2], "the one pressed after it times out after FORGET_TIMEOUT");
    }

    #[test]
    fn after_a_step_back_of_the_clock_a_client_is_first_seen_no_later_than_last_seen() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        // A client first heard at 10_000 and last at 10_050, then the clock is set two hours back.
        for mono in [0, 50] {
            clocks.set(10_000 + mono, mono as u64);
            h.engine.handle(Input::Inform { ts: 10_000 + mono, payload: inform(AP1, 1000 + mono, &[(C1, "b1")]) });
        }
        let back = 10_060 - 7200;
        clocks.set(back, 60);
        h.engine.handle(Input::Tick(back));
        let seen = |h: &Harness| {
            let c = &h.live.read().unwrap().clients[&C1.parse().unwrap()];
            (c.first_seen, c.last_seen)
        };
        assert_eq!(seen(&h), (10_000 - 7200, 10_050 - 7200), "both moved back with the clock");
        // Its next inform moves only its last contact on.
        clocks.set(back + 10, 70);
        h.engine.handle(Input::Inform { ts: back + 10, payload: inform(AP1, 1070, &[(C1, "b1")]) });
        assert_eq!(seen(&h), (10_000 - 7200, back + 10));
    }

    #[test]
    fn an_ap_that_restarts_around_a_step_back_of_the_clock_is_reported_restarted() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        h.engine.handle(Input::Inform { ts: 10_000, payload: inform(AP1, 1000, &[]) });
        h.engine.handle(Input::Inform { ts: 10_000, payload: inform(AP2, 2000, &[]) });
        events(&mut h);
        // The clock is set two hours back at 10 s, found at a tick. AP1 restarts; AP2 runs on.
        clocks.set(10_010 - 7200, 10);
        h.engine.handle(Input::Tick(10_010 - 7200));
        clocks.set(10_040 - 7200, 40);
        h.engine.handle(Input::Inform { ts: 10_040 - 7200, payload: inform(AP1, 5, &[]) });
        h.engine.handle(Input::Inform { ts: 10_040 - 7200, payload: inform(AP2, 2040, &[]) });
        assert_eq!(events(&mut h), [("ap_restarted", None)]);
        assert_eq!(stored(&h, EventKind::ApRestarted)[0]["uptime"], 5);
    }

    #[test]
    fn after_a_step_back_of_the_clock_silences_and_timeouts_are_counted_on_time() {
        use crate::adopt::{FORGET_TIMEOUT, overdue};
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        const BACK: Ts = -7200;
        // The wall clock at `mono` seconds into the run, `step` off it, set for the engine to read.
        let at = |mono: Ts, step: Ts| {
            clocks.set(10_000 + mono + step, mono as u64);
            10_000 + mono + step
        };
        let mac = |m: &str| m.parse::<Mac>().unwrap();
        let (before, after) = (mac("02:00:00:00:00:03"), mac("02:00:00:00:00:04"));
        // AP1 and AP2 inform every 10 s, AP2 with the client; a forget and an upgrade at 50.
        for mono in (0..100).step_by(10) {
            let ts = at(mono, 0);
            h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + mono, &[]) });
            h.engine.handle(Input::Inform { ts, payload: inform(AP2, 1000 + mono, &[(C1, "b2")]) });
            if mono == 50 {
                let mut live = h.live.write().unwrap();
                live.adoption.forgetting.insert(before, ts);
                live.firmware.current = Some(crate::firmware::Job {
                    mac: mac(AP2), name: None, from: None, target: "6.8.2".into(), url: String::new(), md5: None, sha256: None,
                    state: crate::firmware::JobState::Sent, sent_at: Some(ts), expires: Some(ts + 450),
                });
            }
        }
        events(&mut h);
        // The clock is set two hours back; before the engine's next input another forget is pressed.
        let back = at(105, BACK);
        h.live.write().unwrap().adoption.forgetting.insert(after, back);
        h.engine.handle(Input::Tick(back));
        {
            let mut live = h.live.write().unwrap();
            let moved = 10_050 + BACK;
            assert_eq!((live.adoption.forgetting[&before], live.adoption.forgetting[&after]), (moved, back), "only the forget pressed before it is moved");
            assert_eq!(live.firmware.current.as_ref().and_then(|j| j.expires), Some(moved + 450));
            let read = |wall: Ts| crate::clock::Reading::awake(wall, std::time::Instant::now());
            assert_eq!(overdue(&mut live, read(moved + FORGET_TIMEOUT - 1)), [], "nothing early");
            assert_eq!(overdue(&mut live, read(moved + FORGET_TIMEOUT)), [before], "the forget pressed before the step times out on time");
            assert_eq!(overdue(&mut live, read(back + FORGET_TIMEOUT)), [after]);
        }
        // AP1 goes silent at 90, and AP2 no longer lists the client from 110: both are gone 60 s on, as without the step.
        let mut gone = Vec::new();
        for mono in (110..=200).step_by(5) {
            let ts = at(mono, BACK);
            if mono % 10 == 0 {
                h.engine.handle(Input::Inform { ts, payload: inform(AP2, 1000 + mono, &[]) });
            }
            h.engine.handle(Input::Tick(ts));
            gone.extend(events(&mut h).into_iter().map(|(kind, c)| (mono, kind, c)));
        }
        assert_eq!(gone, [(155, "ap_offline", None), (155, "client_disconnected", Some(C1.into()))]);
    }

    #[test]
    fn a_tick_and_an_inform_queued_across_a_jump_either_way_are_handled_on_the_new_clock() {
        for by in [-7200, 3600] {
            let mut h = harness();
            let clocks = Clocks::on(&mut h.engine, 10_000);
            let (ap1, c1) = (AP1.parse::<Mac>().unwrap(), C1.parse::<Mac>().unwrap());
            // The wall clock at `mono` seconds into the run, `step` off it, set for the engine to read.
            let at = |mono: Ts, step: Ts| {
                clocks.set(10_000 + mono + step, mono as u64);
                10_000 + mono + step
            };
            // AP1 informs every 10 s with the client, ticked every 5 s.
            let run = |h: &mut Harness, monos: std::ops::RangeInclusive<Ts>, step: Ts| {
                let mut seen = Vec::new();
                for mono in monos.step_by(5) {
                    let ts = at(mono, step);
                    if mono % 10 == 0 {
                        h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + mono, &[(C1, "b1")]) });
                    }
                    h.engine.handle(Input::Tick(ts));
                    seen.extend(events(h));
                }
                seen
            };
            run(&mut h, 0..=95, 0);
            events(&mut h);
            // A tick and an inform read at 100, both still queued when the clock jumps; the engine finds it at the tick.
            let queued = 10_100;
            at(101, by);
            h.engine.handle(Input::Tick(queued));
            at(102, by);
            h.engine.handle(Input::Inform { ts: queued, payload: inform(AP1, 1100, &[(C1, "b1")]) });
            {
                let live = h.live.read().unwrap();
                let (d, c) = (&live.devices[&ap1], &live.clients[&c1]);
                assert_eq!((d.online, d.last_seen, c.connected, c.last_seen), (true, queued + by, true, queued + by), "by {by}: on the new clock");
            }
            assert_eq!(events(&mut h), [], "by {by}: nothing went silent");
            assert_eq!(run(&mut h, 110..=300, by), [], "by {by}: nor later");
            assert_eq!(h.live.read().unwrap().devices[&ap1].last_seen, 10_300 + by);
        }
    }

    #[test]
    fn in_shadow_mode_a_step_of_the_hosts_clock_counts_once_the_capture_shows_it_and_never_if_it_does_not() {
        const BACK: Ts = -600;
        let (ap1, ap2, c1) = (AP1.parse::<Mac>().unwrap(), AP2.parse::<Mac>().unwrap(), C1.parse::<Mac>().unwrap());
        // `same`: the capture is on the host's clock (a sidecar); else on another's (`ssh router tcpdump ...`).
        for same in [false, true] {
            let mut h = harness();
            let clocks = Clocks::on(&mut h.engine, 10_000);
            // At `mono` seconds into the run the wall clock is `step` off, and the capture 2 s behind, on its own clock.
            let at = |mono: Ts, step: Ts| {
                clocks.set(10_000 + mono + step, mono as u64);
                let ts = 9_998 + mono + if same { step } else { 0 };
                clocks.capture(ts);
                ts
            };
            // AP1 informs every 10 s with the client, AP2 until `quiet`, ticked every 5 s, all in the capture's time.
            let run = |h: &mut Harness, monos: std::ops::RangeInclusive<Ts>, step: Ts, quiet: Ts| {
                let mut seen = Vec::new();
                for mono in monos.step_by(5) {
                    let ts = at(mono, step);
                    if mono % 10 == 0 {
                        h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + mono, &[(C1, "b1")]) });
                        if mono < quiet {
                            h.engine.handle(Input::Inform { ts, payload: inform(AP2, 2000 + mono, &[]) });
                        }
                    }
                    h.engine.handle(Input::Tick(ts));
                    seen.extend(events(h).into_iter().map(|(kind, _)| (mono, kind)));
                }
                seen
            };
            run(&mut h, 0..=95, 0, 95);
            events(&mut h);
            // AP1's inform read at 100 is still queued when the host's clock is set ten minutes back. The engine's
            // next input is a tick in the capture's time, which shows nothing yet; then the capture's next inform,
            // AP1's at 102, shows the step if the capture is on the host's clock.
            let queued = at(100, 0);
            clocks.set(10_000 + 101 + BACK, 101);
            h.engine.handle(Input::Tick(9_998 + 101));
            let shown = at(102, BACK);
            h.engine.handle(Input::Inform { ts: queued, payload: inform(AP1, 1100, &[(C1, "b1")]) });
            let moved = if same { BACK } else { 0 };
            assert_eq!(h.live.read().unwrap().devices[&ap1].last_seen, queued + moved, "same {same}: the queued inform is on the capture's clock");
            h.engine.handle(Input::Inform { ts: shown, payload: inform(AP1, 1102, &[(C1, "b1")]) });
            {
                let live = h.live.read().unwrap();
                assert_eq!((live.devices[&ap1].last_seen, live.devices[&ap2].last_seen, live.clients[&c1].last_seen), (shown, 10_088 + moved, shown), "same {same}");
                assert_eq!(h.engine.first_tick, Some(9_998 + moved), "same {same}");
            }
            // AP2, silent since 90, is offline 60 s on by the capture's time, and nothing restarted, well past the
            // time a jump waits for the capture (FOLLOW) and the inputs queued across one are moved (QUEUED_SECS).
            assert_eq!(events(&mut h), [], "same {same}");
            assert_eq!(run(&mut h, 105..=500, BACK, 0), [(155, "ap_offline")], "same {same}");
            assert_eq!(h.live.read().unwrap().devices[&ap1].last_seen, 9_998 + 500 + moved, "same {same}");
        }
    }

    #[test]
    fn in_shadow_mode_a_step_ahead_of_the_hosts_clock_that_a_capture_on_it_shows_is_handled_once_and_no_replay() {
        use crate::clock::Reading;
        use std::time::Duration;
        const AHEAD: Ts = 600;
        const C2: &str = "02:00:00:00:01:02";
        let (ap1, ap2) = (AP1.parse::<Mac>().unwrap(), AP2.parse::<Mac>().unwrap());
        // The shadow clock, fed as the capture reader feeds it, on a sidecar's capture: on the host's clock, 2 s
        // behind it. The engine reads the wall clock as the test sets it and the monotonic one `mono` seconds into
        // the run, both an hour ahead of the real ones, so the shadow clock does not run on: its time is the latest
        // inform's.
        let (clock, mut feed) = (Arc::new(crate::shadow::Clock::default()), crate::shadow::Feed::default());
        let mut h = harness();
        let (start, base) = (crate::clock::now_ts(), std::time::Instant::now() + Duration::from_secs(3600));
        let reading = move |wall: Ts, mono: u64| Reading::awake(wall, base + Duration::from_secs(mono));
        let read = Arc::new(std::sync::Mutex::new(reading(start, 0)));
        {
            let (read, clock) = (read.clone(), clock.clone());
            h.engine.clock = Box::new(move || (*read.lock().unwrap(), clock.now()));
        }
        // The host's clock is set ten minutes ahead at 101. AP1 informs at every 10 s with C1, AP2 5 s after it with
        // C2, a replay's ticks following an inform; the wall clock's ticks come at 3 past every 5 s, at the shadow
        // clock's time, as the ticks in main do (none while a replay ticks in its own).
        let mut seen = Vec::new();
        for mono in 0..=400u64 {
            let wall = start + mono as Ts + if mono > 100 { AHEAD } else { 0 };
            *read.lock().unwrap() = reading(wall, mono);
            if mono % 5 == 0 {
                let ts = wall - 2;
                let (ap, c, b) = if mono % 10 == 0 { (AP1, C1, "b1") } else { (AP2, C2, "b2") };
                let tick = feed.inform(&clock, ts, reading(wall, mono).boot);
                h.engine.handle(Input::Inform { ts, payload: inform(ap, 1000 + mono as i64, &[(c, b)]) });
                if let Some(now) = tick {
                    h.engine.handle(Input::Tick(now));
                }
            } else if mono % 5 == 3
                && let Some(now) = clock.now()
            {
                h.engine.handle(Input::Tick(now));
            }
            if mono == 105 {
                // AP2's inform, the capture's first after the step, shows it: handled at once, the APs' last reported
                // uptimes moved with it.
                assert_eq!(h.engine.resumed, start + 105 + AHEAD - 2);
                assert_eq!(h.engine.uptimes[&ap1], (1100, start + 98 + AHEAD));
            }
            seen.extend(events(&mut h).into_iter().map(|(kind, _)| (mono, kind)));
        }
        // Nothing went offline, restarted or was written off, and the capture was never taken for a replay.
        assert_eq!(seen, [(0, "ap_seen"), (0, "client_connected"), (5, "ap_seen"), (5, "client_connected")]);
        assert_eq!(h.live.read().unwrap().adoption.jumps_handled.count, 1);
        assert_eq!(clock.since_replay(), None);
        let live = h.live.read().unwrap();
        assert!(live.devices[&ap1].online && live.devices[&ap2].online && live.connected.len() == 2);
    }

    #[test]
    fn in_shadow_mode_a_live_capture_on_another_clock_that_is_restarted_keeps_the_engines_time() {
        use std::time::Duration;
        // The shadow clock as the capture reader keeps it, on a capture taken on another host, five minutes behind the
        // wall clock when it ends (the test's time runs by aging the clock); the engine ticked every 5 s at its time,
        // as the ticks in main are.
        let clock = Arc::new(crate::shadow::Clock::default());
        let mut h = harness();
        h.engine.set_clock(clock.clone());
        let start = crate::clock::now_ts() - 300 - 105;
        let tick = |h: &mut Harness, after: u64| {
            clock.age(Duration::from_secs(after));
            h.engine.handle(Input::Tick(clock.now().unwrap()));
        };
        let mut seen = Vec::new();
        // AP1 informs every 10 s with its client. The capture ends 5 s after the inform at 100 and is restarted a
        // second later; the restarted one's first inform is the AP's next.
        for k in 0..=30 {
            let ts = start + 10 * k;
            clock.observe(ts, crate::clock::Boot::now(), crate::shadow::Paced::Live);
            h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + 10 * k, &[(C1, "b1")]) });
            tick(&mut h, 5);
            if k == 10 {
                clock.reset();
                tick(&mut h, 1);
                tick(&mut h, 4);
            } else {
                tick(&mut h, 5);
            }
            seen.extend(events(&mut h).into_iter().map(|(kind, _)| (k, kind)));
        }
        assert_eq!(seen, [(0, "ap_seen"), (0, "client_connected")], "no tick found the AP or its client silent");
        assert!(h.live.read().unwrap().devices[&AP1.parse::<Mac>().unwrap()].online);
    }

    #[test]
    fn in_shadow_mode_after_a_step_back_only_the_inputs_on_the_captures_clock_queued_across_it_are_moved() {
        const BACK: Ts = -3600;
        const C2: &str = "02:00:00:00:01:02";
        let (ap1, ap2) = (AP1.parse::<Mac>().unwrap(), AP2.parse::<Mac>().unwrap());
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        // At `mono` seconds into the run the wall clock reads this, set an hour back from 101 on, and the capture
        // (a sidecar, on the host's clock) is 3 s behind it.
        let wall = |mono: Ts| {
            let wall = 10_000 + mono + if mono > 100 { BACK } else { 0 };
            clocks.set(wall, mono as u64);
            clocks.capture(wall - 3);
            wall
        };
        for mono in (0..=90).step_by(10) {
            let ts = wall(mono) - 3;
            h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + mono, &[(C1, "b1")]) });
            h.engine.handle(Input::Inform { ts, payload: inform(AP2, 2000 + mono, &[(C2, "b2")]) });
            h.engine.handle(Input::Tick(ts));
        }
        events(&mut h);
        // AP1's inform read at 100 is still queued when the clock is set back; the capture shows the step at once.
        let queued = wall(100) - 3;
        wall(101);
        h.engine.handle(Input::Inform { ts: queued, payload: inform(AP1, 1100, &[(C1, "b1")]) });
        assert_eq!(h.live.read().unwrap().devices[&ap1].last_seen, queued + BACK, "read before the step, on the capture's clock: moved");
        // Within QUEUED_SECS of the step, what the listener, the API and the threat checks hand the engine is
        // stamped by the wall clock as it now reads, and so is kept; a datagram from the capture, 3 s behind, too.
        let kick = |c: u8| format!("<14>stamgr: kick-sta-on 6c:ac:c2:00:00:0{c} wifi1ap1 (reason:Low RSSI rssi:19)").into_bytes();
        let heard = wall(150);
        h.engine.handle(Input::Datagram { ts: heard, src_ip: "192.0.2.7".into(), payload: kick(1), captured: false });
        let forgot = wall(160);
        h.engine.handle(Input::Forget { ts: forgot, mac: ap2 });
        let (found, bssid) = (wall(170), "02:00:00:00:99:01");
        h.engine.handle(Input::ThreatFound { ts: found, kind: crate::threats::Kind::NewNearby, bssid: bssid.into(), device_mac: None, data: json!({}), notify: true });
        let noted = wall(180);
        h.engine.handle(Input::Note(Event::device(noted, EventKind::ApForgotten, ap2, json!({ "reset": false }))));
        let captured = wall(190) - 3;
        h.engine.handle(Input::Datagram { ts: captured, src_ip: "192.0.2.7".into(), payload: kick(2), captured: true });
        flushed(&h.writer);
        let rows = |db: Db, sql: &str| -> Vec<(String, Ts)> {
            h.store.read(db, |c| Ok(c.prepare(sql)?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?)).unwrap()
        };
        let row = |name: &str, ts: Ts| (name.to_string(), ts);
        assert_eq!(
            rows(Db::Config, "SELECT kind, ts FROM events WHERE ts < 9000 ORDER BY id"),
            [row("client_kicked", heard), row("client_disconnected", forgot), row("network_threat", found), row("ap_forgotten", noted), row("client_kicked", captured)]
        );
        assert_eq!(rows(Db::Logs, "SELECT program, ts FROM logs ORDER BY id"), [row("stamgr", heard), row("stamgr", captured)]);
        assert_eq!(rows(Db::Config, "SELECT bssid, first_reported FROM network_threats"), [row(bssid, found)]);
    }

    #[test]
    fn the_forget_loop_judges_nothing_after_a_jump_until_the_engine_has_handled_it() {
        use crate::adopt::{FORGET_TIMEOUT, Rounds, note_pending, overdue};
        use crate::clock::Reading;
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 5);
        let ap1: Mac = AP1.parse().unwrap();
        // The loop's own clocks: the wall clock as the engine's, the monotonic one from its start.
        let base = std::time::Instant::now();
        h.engine.handle(Input::Tick(5));
        {
            let mut live = h.live.write().unwrap();
            live.adoption.forgetting.insert(ap1, 5);
            note_pending(&mut live, json!({ "mac": "02:00:00:00:00:07", "model": "U6M" }), false, 5, Reading::awake(5, base).boot, "192.0.2.1".parse().unwrap());
        }
        let at = |wall: Ts, mono: u64| Reading::awake(wall, base + std::time::Duration::from_secs(mono));
        let mut rounds = Rounds::new(at(5, 0));
        let round = |h: &Harness, rounds: &mut Rounds, read: Reading| {
            let mut live = h.live.write().unwrap();
            let handled = live.adoption.jumps_handled.wall();
            rounds.judge(read, handled).then(|| overdue(&mut live, read))
        };
        assert_eq!(round(&h, &mut rounds, at(15, 10)), Some(vec![]));
        // Fifteen minutes skipped 12 s in; the engine is busy for 30 s after it.
        for mono in [20, 30, 40] {
            assert_eq!(round(&h, &mut rounds, at(mono as Ts + 905, mono)), None, "at {mono}: nothing judged");
        }
        {
            let live = h.live.read().unwrap();
            assert_eq!((live.adoption.forgetting.len(), live.adoption.pending.len()), (1, 1), "no forget finished without the reset, no pending AP dropped");
        }
        clocks.set(947, 42);
        h.engine.handle(Input::Tick(947));
        assert_eq!(h.live.read().unwrap().adoption.forgetting[&ap1], 905);
        assert_eq!(round(&h, &mut rounds, at(955, 50)), Some(vec![]), "judged again, on the times given back");
        assert_eq!(h.live.read().unwrap().adoption.pending.len(), 1);
        // Expiry as usual from there.
        assert_eq!(round(&h, &mut rounds, at(905 + FORGET_TIMEOUT, (FORGET_TIMEOUT + 5) as u64)), Some(vec![ap1]));
        round(&h, &mut rounds, at(905 + 600, 605));
        assert!(h.live.read().unwrap().adoption.pending.is_empty(), "the pending AP goes quiet 600 s after its last inform");
    }

    #[test]
    fn a_client_its_ap_stopped_listing_before_a_jump_has_the_grace_period_from_it() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 0);
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        h.engine.handle(Input::Inform { ts: 2, payload: inform(AP2, 2000, &[]) });
        // AP1 no longer lists it (it may be moving to AP2), then the clock jumps.
        h.engine.handle(Input::Inform { ts: 10, payload: inform(AP1, 1010, &[]) });
        h.engine.handle(Input::Tick(12));
        events(&mut h);
        clocks.set(617, 17);
        let at = |h: &mut Harness, ts: Ts| {
            for (ap, uptime) in [(AP1, 1000), (AP2, 2000)] {
                h.engine.handle(Input::Inform { ts, payload: inform(ap, uptime + ts, &[]) });
            }
            h.engine.handle(Input::Tick(ts));
            events(h)
        };
        assert_eq!(at(&mut h, 617), [], "not gone on the strength of the time the clock skipped");
        assert_eq!(at(&mut h, 617 + CLIENT_GRACE_SECS), []);
        assert_eq!(at(&mut h, 618 + CLIENT_GRACE_SECS), [("client_disconnected", Some(C1.into()))]);
    }

    #[test]
    fn the_engine_tells_a_jump_at_the_input_after_it_and_a_stall_is_none() {
        let resumed = |h: &Harness| h.engine.resumed;
        // The wall clock stepped ten minutes in a second: the inform that finds it is not measured across the step.
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 0);
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[]) });
        events(&mut h);
        clocks.set(601, 1);
        h.engine.handle(Input::Inform { ts: 601, payload: inform(AP1, 1001, &[]) });
        assert_eq!(events(&mut h), [], "no AP restarted");
        assert_eq!(resumed(&h), 601);
        // A queue stalled for 45 s, with as much wall time: no jump, and a restart is still found.
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 1000);
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[]) });
        events(&mut h);
        clocks.set(1045, 45);
        h.engine.handle(Input::Inform { ts: 45, payload: inform(AP1, 1045, &[]) });
        assert_eq!(resumed(&h), Ts::MIN);
        h.engine.handle(Input::Inform { ts: 50, payload: inform(AP1, 5, &[]) });
        assert_eq!(events(&mut h), [("ap_restarted", None)]);
        // A step back is no jump ahead, nor is the time after it.
        clocks.set(445, 46);
        h.engine.handle(Input::Tick(55));
        clocks.set(455, 56);
        h.engine.handle(Input::Tick(65));
        assert_eq!(resumed(&h), Ts::MIN);
        // A capture's time far from the wall clock's, or moving faster (a replay), is none.
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 5000);
        for ts in [1000, 1005, 100_000] {
            h.engine.handle(Input::Inform { ts, payload: inform(AP1, ts, &[]) });
            h.engine.handle(Input::Tick(ts));
        }
        assert_eq!(resumed(&h), Ts::MIN);
        // While a replay ticks in its own time, a jump is not acted on, nor later.
        clocks.replay(true);
        clocks.set(5600, 1);
        h.engine.handle(Input::Tick(100_005));
        clocks.replay(false);
        h.engine.handle(Input::Tick(5600));
        assert_eq!(resumed(&h), Ts::MIN);
    }

    #[test]
    fn a_long_outage_gives_the_aps_time_to_inform() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        // Back after two hours: the first tick comes before the AP's first inform.
        let mut h = h.restarted();
        let limit = crate::active::MAX_INFORM_INTERVAL * OFFLINE_INTERVALS;
        h.engine.handle(Input::Tick(7200));
        h.engine.handle(Input::Tick(7200 + limit));
        assert_eq!(events(&mut h), [], "the AP and its client are left alone while the AP has time to inform");
        // An AP that never informs again goes offline, and its clients with it.
        h.engine.handle(Input::Tick(7201 + limit));
        assert_eq!(events(&mut h), [("ap_offline", None), ("client_disconnected", Some(C1.into()))]);
        let gone = stored(&h, EventKind::ClientDisconnected).remove(0);
        assert_eq!((&gone["reason"], gone.as_object().map(|d| d.len())), (&json!("ap_offline"), Some(7)), "reason, connected_for, last_signal, last_seen, essid, radio and joined only: {gone}");
        assert_eq!(gone["joined"], Value::Null, "a view restored at the start: its association is not known");
        // A client of an AP that is not known at all (e.g. forgotten): it goes an hour into the run.
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        let mut h = h.restarted();
        h.engine.live.write().unwrap().known_devices.clear();
        h.engine.handle(Input::Tick(7200));
        h.engine.handle(Input::Tick(7200 + 3600));
        assert_eq!(events(&mut h), []);
        h.engine.handle(Input::Tick(7200 + 3601));
        assert_eq!(events(&mut h), [("client_disconnected", Some(C1.into()))]);
        assert_eq!(stored(&h, EventKind::ClientDisconnected)[0]["reason"], "stale");
    }

    #[test]
    fn unchanged_rows_are_written_once_a_minute() {
        let mut h = harness();
        let feed = |e: &mut Engine, ts: Ts, name: &str| {
            let mut p = inform(AP1, 1000 + ts, &[(C1, "b1")]);
            p["hostname"] = json!(name);
            p["vap_table"][0]["sta_table"][0]["hostname"] = json!(name);
            e.handle(Input::Inform { ts, payload: p });
        };
        let stored = |sql: &'static str| -> (i64, String) {
            flushed(&h.writer);
            h.store.read(Db::Config, |c| Ok(c.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap()
        };
        let (device, client) = ("SELECT last_seen, hostname FROM devices", "SELECT last_seen, hostname FROM clients");
        feed(&mut h.engine, 0, "a");
        feed(&mut h.engine, 15, "a");
        assert_eq!((stored(device), stored(client)), ((0, "a".into()), (0, "a".into())), "unchanged: not written again yet");
        feed(&mut h.engine, 30, "b");
        assert_eq!((stored(device), stored(client)), ((30, "b".into()), (30, "b".into())), "a change is written at once");
        feed(&mut h.engine, 45, "b");
        assert_eq!(stored(device).0, 30);
        feed(&mut h.engine, 90, "b");
        assert_eq!((stored(device).0, stored(client).0), (90, 90), "last_seen moves on once a minute");
        // Gone: the row says when it was last seen, which a restart restores.
        feed(&mut h.engine, 105, "b");
        assert_eq!(stored(client).0, 90);
        h.engine.handle(Input::Tick(400));
        assert_eq!(stored(client).0, 105);
        assert!(h.engine.written.clients.is_empty(), "nothing kept of a client gone");
    }

    #[test]
    fn a_scan_row_is_dated_by_the_scan_and_written_again_only_for_another() {
        let mut h = harness();
        // At inform time `ts`, a scan `age` seconds old that found the channel `util`% busy.
        let feed = |h: &mut Harness, ts: Ts, age: i64, util: i64| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table_time": age, "spectrum_table": [{ "channel": 36, "width": 80, "utilization": util, "interference": -90, "total_samples": 0 }] }]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let row = |h: &Harness| -> (i64, i64) {
            flushed(&h.writer);
            h.store.read(Db::Config, |c| Ok(c.query_row("SELECT ts, utilization FROM spectrum", [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap()
        };
        feed(&mut h, 10_000, 600, 5);
        assert_eq!(row(&h), (9_400, 5), "when it ran");
        // The same scan 15 minutes on (its age a second off): not written again.
        feed(&mut h, 10_900, 1_501, 5);
        assert_eq!(row(&h), (9_400, 5));
        // Another scan within the hour with the same figures, and one with others.
        feed(&mut h, 11_000, 60, 5);
        assert_eq!(row(&h), (10_940, 5));
        feed(&mut h, 11_500, 30, 9);
        assert_eq!(row(&h), (11_470, 9));
        // A row lost (a batch that failed) comes back within the hour, dated by its scan still.
        h.writer.exec(Db::Config, "DELETE FROM spectrum", vec![]);
        feed(&mut h, 11_600, 130, 9);
        flushed(&h.writer);
        let n: i64 = h.store.read(Db::Config, |c| Ok(c.query_row("SELECT COUNT(*) FROM spectrum", [], |r| r.get(0))?)).unwrap();
        assert_eq!(n, 0, "the same scan: not written again yet");
        feed(&mut h, 15_100, 3_630, 9);
        assert_eq!(row(&h), (11_470, 9));
        // Without its age (counted samples alone), dated by the inform that first reported it,
        // and written again hourly with that date, so an old scan ages; new figures, a new date.
        let undated = |h: &mut Harness, ts: Ts, util: i64| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table": [{ "channel": 36, "width": 80, "utilization": util, "interference": -90, "total_samples": 120 }] }]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        undated(&mut h, 12_000, 7);
        assert_eq!(row(&h), (12_000, 7));
        undated(&mut h, 12_100, 7);
        h.writer.exec(Db::Config, "DELETE FROM spectrum", vec![]);
        undated(&mut h, 15_500, 7);
        flushed(&h.writer);
        let n: i64 = h.store.read(Db::Config, |c| Ok(c.query_row("SELECT COUNT(*) FROM spectrum", [], |r| r.get(0))?)).unwrap();
        assert_eq!(n, 0, "not every inform");
        undated(&mut h, 15_600, 7);
        assert_eq!(row(&h), (12_000, 7), "the hour's write keeps its date");
        undated(&mut h, 15_700, 8);
        assert_eq!(row(&h), (15_700, 8));
        // After a restart (nothing kept in memory), the table's date for the same figures stands.
        h.engine.written.spectrum.clear();
        undated(&mut h, 16_000, 8);
        assert_eq!(row(&h), (15_700, 8), "a restart does not make it new");
        h.engine.written.spectrum.clear();
        undated(&mut h, 16_100, 9);
        assert_eq!(row(&h), (16_100, 9));
        // A scan is one: a channel whose figures did not change is new with the rest of it.
        let undated2 = |h: &mut Harness, ts: Ts, util36: i64, util52: i64| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            let ch = |ch: i64, util: i64| json!({ "channel": ch, "width": 80, "utilization": util, "interference": -90, "total_samples": 120 });
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table": [ch(36, util36), ch(52, util52)] }]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let dates = |h: &Harness| -> Vec<(i64, i64)> {
            flushed(&h.writer);
            h.store.read(Db::Config, |c| Ok(c.prepare("SELECT channel, ts FROM spectrum ORDER BY channel")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)).unwrap()
        };
        undated2(&mut h, 17_000, 9, 2);
        assert_eq!(dates(&h), [(36, 17_000), (52, 17_000)]);
        undated2(&mut h, 18_000, 9, 2);
        assert_eq!(dates(&h), [(36, 17_000), (52, 17_000)], "the same scan");
        undated2(&mut h, 19_000, 10, 2);
        assert_eq!(dates(&h), [(36, 19_000), (52, 19_000)], "52 read the same in the next scan");
        // So too after a restart, the table telling what is new.
        h.engine.written.spectrum.clear();
        undated2(&mut h, 20_000, 11, 2);
        assert_eq!(dates(&h), [(36, 20_000), (52, 20_000)], "52 is of the new scan too");
        h.engine.written.spectrum.clear();
        undated2(&mut h, 21_000, 11, 2);
        assert_eq!(dates(&h), [(36, 20_000), (52, 20_000)], "the same scan keeps its date");
    }

    #[test]
    fn a_width_a_scan_did_not_measure_keeps_its_own_date() {
        let mut h = harness();
        // At inform time `ts`, a 5 GHz scan `age` seconds old: (channel, width, utilisation).
        let feed = |h: &mut Harness, ts: Ts, age: i64, cells: &[(i64, i64, i64)]| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            let table: Vec<Value> = cells.iter().map(|(ch, w, u)| json!({ "channel": ch, "width": w, "utilization": u, "interference": -90 })).collect();
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table_time": age, "spectrum_table": table }]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let rows = |h: &Harness| -> Vec<(i64, i64, i64)> {
            flushed(&h.writer);
            h.store
                .read(Db::Config, |c| Ok(c.prepare("SELECT channel, width, ts FROM spectrum ORDER BY width, channel")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?))
                .unwrap()
        };
        let eighty = [(36, 80, 5), (52, 80, 3)];
        feed(&mut h, 10_000, 60, &eighty);
        assert_eq!(rows(&h), [(36, 80, 9_940), (52, 80, 9_940)]);
        // A quick scan at 20 MHz: the AP lists the 80 MHz rows still, under the new scan's age.
        let mut both = eighty.to_vec();
        both.extend([(36, 20, 7), (40, 20, 2)]);
        feed(&mut h, 20_000, 60, &both);
        assert_eq!(rows(&h), [(36, 20, 19_940), (40, 20, 19_940), (36, 80, 9_940), (52, 80, 9_940)], "80 MHz not measured again");
        // The same scan reported again, and its hourly rewrite: every date kept.
        feed(&mut h, 20_015, 75, &both);
        feed(&mut h, 23_700, 3_760, &both);
        assert_eq!(rows(&h), [(36, 20, 19_940), (40, 20, 19_940), (36, 80, 9_940), (52, 80, 9_940)]);
        // A new scan with nothing changed: Channel AI's width (80 MHz on 5 GHz) was measured.
        feed(&mut h, 30_000, 60, &both);
        assert_eq!(rows(&h), [(36, 20, 19_940), (40, 20, 19_940), (36, 80, 29_940), (52, 80, 29_940)]);
        // A full scan measures every width, changed or not.
        h.live.write().unwrap().full_scans.insert(
            AP1.parse().unwrap(),
            crate::fullscan::FullScan { sent: Some(39_900), asked: Some(39_900), started: Some(39_910), results: None, ended: None, state: crate::fullscan::State::Scanning },
        );
        feed(&mut h, 40_000, 60, &both);
        assert_eq!(rows(&h), [(36, 20, 39_940), (40, 20, 39_940), (36, 80, 39_940), (52, 80, 39_940)]);
        // After a restart nothing is kept of the radio: a channel with the table's figures keeps its date.
        let mut h = h.restarted();
        let mut changed = both.clone();
        changed[2].2 = 9;
        feed(&mut h, 50_000, 60, &changed);
        assert_eq!(rows(&h), [(36, 20, 49_940), (40, 20, 39_940), (36, 80, 39_940), (52, 80, 39_940)]);
    }

    #[test]
    fn a_quick_scan_ends_with_one_event_a_radio() {
        let mut h = harness();
        let feed = |h: &mut Harness, ts: Ts, ages: &[(&str, i64)]| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            let radios: Vec<Value> = ages
                .iter()
                .map(|(radio, age)| json!({ "radio": radio, "spectrum_table_time": age, "spectrum_table": [{ "channel": 36, "width": 20, "utilization": 1 }] }))
                .collect();
            p["radio_table"] = json!(radios);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let scans = |h: &mut Harness| events(h).into_iter().filter(|(k, _)| *k == "ap_scan_done").count();
        feed(&mut h, 10_000, &[("ng", 500), ("na", 500)]);
        events(&mut h);
        feed(&mut h, 10_010, &[("ng", 511), ("na", 510)]);
        assert_eq!(scans(&mut h), 0, "the same results (their age a second off)");
        feed(&mut h, 10_020, &[("ng", 521), ("na", 5)]);
        assert_eq!(scans(&mut h), 1, "5 GHz scanned");
        // A radio listed twice, its first entry the older: one event, by its newest results.
        let mut p = inform(AP1, 1000 + 10_022, &[]);
        p["radio_table"] = json!([
            { "radio": "na", "spectrum_table_time": 600, "spectrum_table": [{ "channel": 36, "width": 20, "utilization": 1 }] },
            { "radio": "na", "spectrum_table_time": 7, "spectrum_table": [{ "channel": 36, "width": 20, "utilization": 1 }] },
            { "radio": "ng", "spectrum_table_time": 523, "spectrum_table": [{ "channel": 1, "width": 20, "utilization": 1 }] },
        ]);
        h.engine.handle(Input::Inform { ts: 10_022, payload: p });
        assert_eq!(scans(&mut h), 0, "the same 5 GHz results as before (newest), listed twice");
        let mut p = inform(AP1, 1000 + 10_023, &[]);
        p["radio_table"] = json!([
            { "radio": "na", "spectrum_table_time": 600, "spectrum_table": [{ "channel": 36, "width": 20, "utilization": 1 }] },
            { "radio": "na", "spectrum_table_time": 1, "spectrum_table": [{ "channel": 36, "width": 20, "utilization": 1 }] },
            { "radio": "ng", "spectrum_table_time": 524, "spectrum_table": [{ "channel": 1, "width": 20, "utilization": 1 }] },
        ]);
        h.engine.handle(Input::Inform { ts: 10_023, payload: p });
        assert_eq!(scans(&mut h), 0, "made 10_022, within the slack of 10_015");
        // The AP's per-channel notices are not events.
        let n = json!({ "mac": AP1, "notif_reason": "event", "notif_payload": { "event_string": "EVT_AP_QuickScanEvent" } });
        h.engine.handle(Input::Inform { ts: 10_025, payload: n });
        assert_eq!(scans(&mut h), 0);
        // A full scan's results have their own event.
        h.live.write().unwrap().full_scans.insert(
            AP1.parse().unwrap(),
            crate::fullscan::FullScan { sent: Some(10_025), asked: Some(10_025), started: Some(10_030), results: None, ended: None, state: crate::fullscan::State::Scanning },
        );
        feed(&mut h, 10_060, &[("ng", 10), ("na", 5)]);
        assert_eq!(scans(&mut h), 0);
    }

    #[test]
    fn a_full_scan_as_a_u6_mesh_runs_it_ends_with_one_event() {
        // Prod, 2026-12-19 (U6-Mesh 8.8.16): the command goes with the reply to the inform at
        // 10_000; the AP sends none while it scans; the first after, 44 s on, dates every
        // radio's results the second the command went out.
        let mut h = harness();
        let ap: Mac = AP1.parse().unwrap();
        let feed = |h: &mut Harness, ts: Ts, age: i64| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            p["spectrum_scanning"] = json!(false);
            p["radio_table"] = json!([
                { "radio": "ng", "spectrum_table_time": age, "spectrum_table": [{ "channel": 1, "width": 20, "utilization": 1 }] },
                { "radio": "na", "spectrum_table_time": age, "spectrum_table": [{ "channel": 36, "width": 80, "utilization": 1 }] },
            ]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        feed(&mut h, 9_990, 5_000);
        let f = crate::fullscan::FullScan { asked: Some(9_995), sent: Some(10_000), started: None, results: None, ended: None, state: crate::fullscan::State::Asked };
        h.live.write().unwrap().full_scans.insert(ap, f);
        feed(&mut h, 10_000, 5_010);
        events(&mut h);
        feed(&mut h, 10_044, 44);
        assert_eq!(events(&mut h), [("ap_full_scan_done", None)], "one event: no per-radio scan done");
        assert_eq!(h.live.read().unwrap().full_scans[&ap].state, crate::fullscan::State::Done);
    }

    #[test]
    fn a_full_scan_runs_on_across_a_suspend_and_a_clock_set_ahead_moves_it() {
        let mut h = harness();
        let clocks = Clocks::on(&mut h.engine, 10_000);
        let ap: Mac = AP1.parse().unwrap();
        // At `wall` (`mono` seconds of the monotonic clock), an inform: running or not, results `age` seconds old.
        let feed = |h: &mut Harness, wall: Ts, mono: u64, running: bool, age: i64| {
            clocks.set(wall, mono);
            let mut p = inform(AP1, wall - 9_000, &[]);
            p["spectrum_scanning"] = json!(running);
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table_time": age, "spectrum_table": [{ "channel": 36, "width": 80, "utilization": 1 }] }]);
            h.engine.handle(Input::Inform { ts: wall, payload: p });
        };
        feed(&mut h, 10_000, 0, false, 5_000);
        let f = crate::fullscan::FullScan { asked: Some(10_000), sent: Some(10_005), started: None, results: None, ended: None, state: crate::fullscan::State::Asked };
        h.live.write().unwrap().full_scans.insert(ap, f.clone());
        // The host sleeps ten minutes; the AP scanned at 10_060, in real time.
        clocks.sleep(600);
        feed(&mut h, 10_610, 10, false, 550);
        let live = h.live.read().unwrap();
        assert_eq!((live.full_scans[&ap].state, live.full_scans[&ap].sent), (crate::fullscan::State::Done, Some(10_005)), "its results are its: not moved");
        drop(live);
        // The clock set an hour ahead (no suspend) while one runs: moved with it, not stuck.
        let f = crate::fullscan::FullScan { asked: Some(10_620), sent: Some(10_620), started: Some(10_625), ..f };
        h.live.write().unwrap().full_scans.insert(ap, crate::fullscan::FullScan { state: crate::fullscan::State::Scanning, ..f });
        feed(&mut h, 10_630, 20, true, 570);
        feed(&mut h, 14_235, 25, true, 575);
        let live = h.live.read().unwrap();
        assert_eq!((live.full_scans[&ap].state, live.full_scans[&ap].started), (crate::fullscan::State::Scanning, Some(14_225)));
    }

    #[test]
    fn a_full_scans_command_waits_its_turn_and_is_taken_back_if_one_runs_meanwhile() {
        let mut h = harness();
        let ap: Mac = AP1.parse().unwrap();
        h.engine.handle(Input::Inform { ts: 10_000, payload: inform(AP1, 11_000, &[]) });
        {
            let mut live = h.live.write().unwrap();
            crate::actions::queue(&mut live, ap, json!({ "_type": "cmd", "cmd": "kick-sta", "mac": C1 }));
            crate::actions::queue(&mut live, ap, json!({ "_type": "cmd", "cmd": "spectrum-scan", "spectrum-cfg": "" }));
            let f = crate::fullscan::FullScan { sent: None, asked: Some(10_000), started: None, results: None, ended: None, state: crate::fullscan::State::Asked };
            live.full_scans.insert(ap, f);
        }
        // Still behind the others long after the request: not given up, nothing taken back.
        h.engine.handle(Input::Inform { ts: 10_000 + 2 * crate::fullscan::NOT_STARTED_AFTER, payload: inform(AP1, 11_240, &[]) });
        let live = h.live.read().unwrap();
        assert_eq!(live.full_scans[&ap].state, crate::fullscan::State::Asked);
        let left: Vec<&str> = live.commands[&ap].iter().filter_map(|c| c["cmd"].as_str()).collect();
        assert_eq!(left, ["kick-sta", "spectrum-scan"]);
        drop(live);
        // The AP shows a full scan running before the command goes out: taken as it.
        let mut p = inform(AP1, 11_250, &[]);
        p["spectrum_scanning"] = json!(true);
        h.engine.handle(Input::Inform { ts: 10_250, payload: p });
        let live = h.live.read().unwrap();
        assert_eq!(live.full_scans[&ap].state, crate::fullscan::State::Scanning);
        let left: Vec<&str> = live.commands[&ap].iter().filter_map(|c| c["cmd"].as_str()).collect();
        assert_eq!(left, ["kick-sta"], "its command taken back: it would start a second scan");
    }

    #[test]
    fn a_quick_scan_is_cleared_by_the_inform_that_ends_it() {
        let mut h = harness();
        let feed = |h: &mut Harness, ts: Ts, age: i64| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table_time": age, "spectrum_table": [{ "channel": 36, "width": 80, "utilization": 1 }] }]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        feed(&mut h, 10_000, 500);
        let ap: Mac = AP1.parse().unwrap();
        h.live.write().unwrap().scans.insert(ap, crate::channelai::Scan { band: "na", started: 10_005, seen_scanning: false });
        feed(&mut h, 10_010, 510);
        assert!(h.live.read().unwrap().scans.contains_key(&ap), "the old table: still scanning");
        feed(&mut h, 10_040, 20);
        assert!(h.live.read().unwrap().scans.is_empty(), "a table from after the request: done, with no status read");
    }

    #[test]
    fn a_new_scan_replaces_the_one_before_whole() {
        let mut h = harness();
        // At inform time `ts`, a 5 GHz scan `age` seconds old of these channels and widths.
        let feed = |h: &mut Harness, ts: Ts, age: i64, channels: &[(i64, i64)]| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            let table: Vec<Value> = channels.iter().map(|(ch, w)| json!({ "channel": ch, "width": w, "utilization": 5, "interference": -90, "total_samples": 0 })).collect();
            p["radio_table"] = json!([{ "radio": "na", "spectrum_table_time": age, "spectrum_table": table }]);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let rows = |h: &Harness| -> Vec<(i64, i64, i64)> {
            flushed(&h.writer);
            h.store
                .read(Db::Config, |c| Ok(c.prepare("SELECT channel, width, ts FROM spectrum ORDER BY channel, width")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?))
                .unwrap()
        };
        // An 80 MHz scan of 36 and 52, then a 20 MHz one of 36-48: the 80 MHz one's 52 goes.
        feed(&mut h, 10_000, 60, &[(36, 80), (52, 80)]);
        assert_eq!(rows(&h), [(36, 80, 9_940), (52, 80, 9_940)]);
        feed(&mut h, 20_000, 60, &[(36, 20), (40, 20), (44, 20), (48, 20)]);
        assert_eq!(rows(&h), [(36, 20, 19_940), (40, 20, 19_940), (44, 20, 19_940), (48, 20, 19_940)]);
        // The same scan reported again, and its hourly rewrite, keep it whole.
        feed(&mut h, 20_015, 76, &[(36, 20), (40, 20), (44, 20), (48, 20)]);
        feed(&mut h, 23_700, 3_760, &[(36, 20), (40, 20), (44, 20), (48, 20)]);
        assert_eq!(rows(&h).len(), 4);
        // A row an older apctl dated by the inform, after the next scan ran: it goes too.
        h.writer.exec(Db::Config, "INSERT INTO spectrum (ap_mac, radio, channel, width, ts) VALUES (?1, 'na', 100, 80, 30000)", vec![Sql::Text(AP1.into())]);
        feed(&mut h, 40_000, 15_000, &[(36, 20)]);
        assert_eq!(rows(&h), [(36, 20, 25_000)]);
        // The same scan listed again without a channel (nothing else changed): that one goes at once.
        feed(&mut h, 40_015, 15_015, &[(36, 20), (40, 20)]);
        feed(&mut h, 40_030, 15_030, &[(36, 20)]);
        assert_eq!(rows(&h), [(36, 20, 25_000)]);
        // An AP listing the radio twice, each with a scan of its own: neither takes the other's rows.
        let mut p = inform(AP1, 1000 + 50_000, &[]);
        let table = |channels: &[i64]| -> Vec<Value> { channels.iter().map(|ch| json!({ "channel": ch, "width": 20, "utilization": 5, "interference": -90 })).collect() };
        p["radio_table"] = json!([
            { "radio": "na", "spectrum_table_time": 60, "spectrum_table": table(&[36, 40]) },
            { "radio": "na", "spectrum_table_time": 3_000, "spectrum_table": table(&[100, 104]) },
        ]);
        h.engine.handle(Input::Inform { ts: 50_000, payload: p });
        assert_eq!(rows(&h).iter().map(|r| r.0).collect::<Vec<_>>(), [36, 40, 100, 104]);
        // A scan measuring a channel at two widths keeps both; the next, at one of them, only that.
        feed(&mut h, 90_000, 60, &[(36, 80), (36, 160), (100, 160)]);
        assert_eq!(rows(&h), [(36, 80, 89_940), (36, 160, 89_940), (100, 160, 89_940)]);
        feed(&mut h, 95_000, 60, &[(36, 80)]);
        assert_eq!(rows(&h), [(36, 80, 94_940)]);
    }

    #[test]
    fn unchanged_neighbours_are_written_once_a_minute_and_forgotten_when_gone() {
        let mut h = harness();
        let feed = |h: &mut Harness, ts: Ts, signal: Option<i64>| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            if let Some(signal) = signal {
                p["radio_table"] = json!([{ "radio": "na", "scan_table": [{ "bssid": "02:cd:00:00:00:01", "signal": signal }] }]);
            }
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        let row = |h: &Harness| -> (i64, i64, i64) {
            flushed(&h.writer);
            h.store.read(Db::Config, |c| Ok(c.query_row("SELECT last_seen, signal, best_signal FROM neighbors", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?)).unwrap()
        };
        let last_seen = |h: &Harness| row(h).0;
        feed(&mut h, 0, Some(-70));
        feed(&mut h, 15, Some(-70));
        assert_eq!(last_seen(&h), 0, "unchanged: not written again yet");
        feed(&mut h, 30, Some(-60));
        assert_eq!(last_seen(&h), 30, "a stronger signal is written at once");
        feed(&mut h, 40, Some(-64));
        assert_eq!(row(&h), (30, -60, -60), "a weaker one alone waits for the row's next write");
        feed(&mut h, 45, None);
        assert!(h.engine.written.neighbors[&AP1.parse().unwrap()].is_empty(), "no longer reported: forgotten");
        feed(&mut h, 50, Some(-60));
        assert_eq!(last_seen(&h), 50, "reported again: written as new");
        // The signal that waited goes with the minute's write; what it is compared with is the one written.
        feed(&mut h, 60, Some(-66));
        feed(&mut h, 75, Some(-61));
        assert_eq!(row(&h), (50, -60, -60));
        feed(&mut h, 110, Some(-63));
        assert_eq!(row(&h), (110, -63, -60));
        feed(&mut h, 120, Some(-62));
        assert_eq!(row(&h), (120, -62, -60), "stronger than the one written, though not the strongest");
        // Its noise alone is no change either; anything else of it is.
        let heard = |signal: i64, noise: i64, channel: i64| crate::model::NeighborSample {
            radio: None, bssid: "b".into(), essid: None, channel: Some(channel), bw: None, center_freq: None, security: None, signal: Some(signal), noise: Some(noise),
            is_unifi: false, is_isolated: false, ap_name: None, model: None, serial: None, age: None,
        };
        let written = heard(-60, -95, 36);
        assert!(same_neighbor(&written, &heard(-60, -90, 36)) && same_neighbor(&written, &heard(-61, -95, 36)));
        assert!(!same_neighbor(&written, &heard(-59, -95, 36)) && !same_neighbor(&written, &heard(-60, -95, 40)));
        assert!(!same_neighbor(&crate::model::NeighborSample { signal: None, ..written.clone() }, &written), "a first signal is stronger than none");
        // An entry from an earlier scan was last seen when that scan heard it.
        let mut p = inform(AP1, 1000 + 70, &[]);
        p["radio_table"] = json!([{ "radio": "na", "scan_table": [{ "bssid": "02:cd:00:00:00:01", "signal": -50, "age": 1200 }] }]);
        h.engine.handle(Input::Inform { ts: 2000, payload: p.clone() });
        assert_eq!(last_seen(&h), 800);
        // Its age growing is no change, and as it was heard no later, it is not written again,
        // nor for the AP's rounding putting it a second earlier.
        let written = |h: &Harness| h.engine.written.neighbors[&AP1.parse().unwrap()]["02:cd:00:00:00:01"].written;
        for (ts, age) in [(2015, 1215), (2100, 1300), (2200, 1401)] {
            p["radio_table"][0]["scan_table"][0]["age"] = json!(age);
            h.engine.handle(Input::Inform { ts, payload: p.clone() });
            assert_eq!(written(&h), 800);
        }
        // Heard again by a new scan: written.
        p["radio_table"][0]["scan_table"][0]["age"] = json!(0);
        h.engine.handle(Input::Inform { ts: 2210, payload: p });
        assert_eq!(last_seen(&h), 2210);
    }

    #[test]
    fn aliases_are_set_cleared_and_imported_without_overwriting() {
        let mut h = harness();
        let mac: Mac = C1.parse().unwrap();
        let set = |h: &mut Harness, alias: Option<&str>, only_if_unset: bool| {
            h.engine.set_aliases(1, vec![AliasEdit { mac, alias: alias.map(str::to_string), note: None }], only_if_unset);
        };
        set(&mut h, Some("  Kitchen speaker "), false);
        assert_eq!(h.live.read().unwrap().aliases[&mac].alias.as_deref(), Some("Kitchen speaker"));
        set(&mut h, Some("Imported name"), true); // bulk import must not overwrite
        assert_eq!(h.live.read().unwrap().aliases[&mac].alias.as_deref(), Some("Kitchen speaker"));
        set(&mut h, Some(""), false); // empty clears
        assert!(!h.live.read().unwrap().aliases.contains_key(&mac));
        let renames = stored(&h, EventKind::ClientRenamed);
        assert_eq!(renames.len(), 2, "{renames:?}");
        assert_eq!(renames[1]["from"], "Kitchen speaker");
    }

    #[test]
    fn alias_limits_count_trimmed_characters() {
        let alias = |n: usize| format!(" {} ", "é".repeat(n));
        assert_eq!(alias_error(Some(&alias(MAX_ALIAS)), Some(&"n".repeat(MAX_NOTE))), None, "padding is not counted");
        assert_eq!(alias_error(Some(&alias(MAX_ALIAS + 1)), None).as_deref(), Some("alias longer than 64 characters"));
        assert_eq!(alias_error(None, Some(&"n".repeat(MAX_NOTE + 1))).as_deref(), Some("note longer than 500 characters"));
        assert_eq!(cut("ab cd", 3), "ab", "nothing trailing is left after a cut");
    }

    #[test]
    fn syslog_keys_are_tried_once_per_unknown_sender() {
        let mut keys = KeyStore::default();
        keys.insert_syslog(AP1, &hex::encode([7u8; 32])).unwrap();
        let mut h = harness_with(keys);
        let live = h.live.clone();
        let send = |h: &mut Harness, ts: Ts, hash_id: u8, key: u8| {
            let payload = crate::syslog::tests::seal([hash_id; 8], [key; 32], "<14>hostapd: hello");
            h.engine.handle(Input::Datagram { ts, src_ip: "192.0.2.1".into(), payload, captured: false });
        };
        let logs = || live.read().unwrap().counters.logs.load(Ordering::Relaxed);
        // An AP whose key apctl lacks: remembered, not tried again for a while.
        send(&mut h, 0, 1, 9);
        assert_eq!(h.engine.syslog_unknown.get(&u64::from_be_bytes([1; 8])), Some(&0));
        send(&mut h, 10, 1, 9);
        assert_eq!(h.engine.syslog_unknown.get(&u64::from_be_bytes([1; 8])), Some(&0), "not retried within the window");
        h.engine.handle(Input::Tick(SYSLOG_RETRY_SECS));
        assert!(h.engine.syslog_unknown.is_empty(), "expired");
        // A known key under a hash_id not seen yet: found by trial and remembered.
        send(&mut h, 20, 2, 7);
        assert_eq!(logs(), 1);
        assert_eq!(live.read().unwrap().by_hash_id.get(&u64::from_be_bytes([2; 8])), Some(&AP1.parse().unwrap()));
        // A hash_id the AP has since (e.g. after a reset) replaces the one before.
        send(&mut h, 21, 6, 7);
        let by_hash_id = live.read().unwrap().by_hash_id.clone();
        assert_eq!(by_hash_id.into_iter().collect::<Vec<_>>(), vec![(u64::from_be_bytes([6; 8]), AP1.parse().unwrap())]);
        // An AP apctl adopted: its key is in the settings only.
        send(&mut h, 30, 3, 5);
        assert_eq!(logs(), 2);
        let ap2 = "02:00:00:00:00:02";
        h.engine.set_state(31, json!({ "devices": [{ "mac": ap2, "syslog_key": hex::encode([5u8; 32]) }] }));
        assert!(h.engine.syslog_unknown.is_empty(), "new settings, new keys: tried again");
        send(&mut h, 32, 3, 5);
        assert_eq!(logs(), 3);
        assert_eq!(live.read().unwrap().by_hash_id.get(&u64::from_be_bytes([3; 8])), Some(&ap2.parse().unwrap()));
        // So many unknown hash_ids at once: a new one is not tried with every key.
        for i in 0..SYSLOG_UNKNOWN_MAX {
            h.engine.syslog_unknown.insert(i as u64, 40);
        }
        send(&mut h, 41, 4, 7);
        assert_eq!((logs(), h.engine.syslog_unknown.len()), (3, SYSLOG_UNKNOWN_MAX));
        assert!(!live.read().unwrap().by_hash_id.contains_key(&u64::from_be_bytes([4; 8])));
    }

    #[test]
    fn a_datagram_no_key_opens_does_not_hold_up_the_syslog_of_an_ap_its_informs_name() {
        let mut keys = KeyStore::default();
        keys.insert_syslog(AP1, &hex::encode([7u8; 32])).unwrap();
        let mut h = harness_with(keys);
        let mut p = inform(AP1, 1000, &[]);
        p["hash_id"] = json!(hex::encode([1u8; 8]));
        h.engine.handle(Input::Inform { ts: 0, payload: p });
        let send = |h: &mut Harness, ts: Ts, key: u8| {
            let payload = crate::syslog::tests::seal([1; 8], [key; 32], "<14>hostapd: hello");
            h.engine.handle(Input::Datagram { ts, src_ip: "192.0.2.1".into(), payload, captured: false });
        };
        // Under the AP's hash_id, sealed with a key that isn't its own (made up).
        send(&mut h, 1, 9);
        assert_eq!(h.engine.syslog_unknown.get(&u64::from_be_bytes([1; 8])), Some(&1));
        // The AP's own is read with its key at once, not left for the retry window.
        send(&mut h, 2, 7);
        assert_eq!(h.live.read().unwrap().counters.logs.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn plain_syslog_names_an_ap_by_its_address_only_without_a_key() {
        let mut keys = KeyStore::default();
        keys.insert_syslog(AP1, &hex::encode([7u8; 32])).unwrap();
        let mut h = harness_with(keys);
        let ap2: Mac = "02:00:00:00:00:02".parse().unwrap();
        h.live.write().unwrap().by_ip.insert("192.0.2.1".into(), AP1.parse().unwrap());
        h.live.write().unwrap().by_ip.insert("192.0.2.2".into(), ap2);
        let events = |h: &mut Harness, ts: Ts, src: &str, text: &str| {
            h.engine.handle(Input::Datagram { ts, src_ip: src.into(), payload: text.as_bytes().to_vec(), captured: false });
            std::iter::from_fn(|| h.rx.try_recv().ok()).filter_map(|m| match m { LiveMsg::Event(e) => Some((e.kind, e.device_mac)), _ => None }).collect::<Vec<_>>()
        };
        let kick = "<14>stamgr: kick-sta-on 6c:ac:c2:00:00:01 wifi1ap1 (reason:Low RSSI rssi:19)";
        // From the address of an AP that encrypts its syslog: not taken for the AP's.
        assert_eq!(events(&mut h, 1, "192.0.2.1", kick), [(EventKind::ClientKicked, None)]);
        // Its netconsole's crash is, as the official controller takes it.
        assert_eq!(events(&mut h, 2, "192.0.2.1", "[ 12.3] Kernel panic - not syncing: Fatal exception"), [(EventKind::ApCrash, AP1.parse().ok())]);
        // An AP without a key logs in plain text: its address names it.
        assert_eq!(events(&mut h, 3, "192.0.2.2", "<14>stamgr: kick-sta-on 6c:ac:c2:00:00:02 wifi1ap1 (reason:Low RSSI rssi:19)"), [(EventKind::ClientKicked, Some(ap2))]);
    }

    #[test]
    fn a_datagram_gives_no_more_lines_than_a_real_one_carries() {
        let mut h = harness();
        let count = |h: &Harness, c: fn(&Counters) -> &AtomicU64| c(&h.live.read().unwrap().counters).load(Ordering::Relaxed);
        let send = |h: &mut Harness, ts: Ts, lines: usize| {
            // Blank lines are not lines.
            let text: String = (0..lines).map(|i| format!("<14>hostapd: line {i}\n\n")).collect();
            h.engine.handle(Input::Datagram { ts, src_ip: "192.0.2.7".into(), payload: text.into_bytes(), captured: false });
        };
        send(&mut h, 1, SYSLOG_LINES_MAX);
        assert_eq!((count(&h, |c| &c.logs), count(&h, |c| &c.syslog_dropped)), (SYSLOG_LINES_MAX as u64, 0));
        send(&mut h, 2, SYSLOG_LINES_MAX + 36);
        assert_eq!((count(&h, |c| &c.logs), count(&h, |c| &c.syslog_dropped)), (2 * SYSLOG_LINES_MAX as u64, 36), "the first lines are taken, the rest counted");
        flushed(&h.writer);
        let stored: (i64, String) = h.store.read(Db::Logs, |c| Ok(c.query_row("SELECT COUNT(*), MAX(msg) FROM logs WHERE ts = 2", [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
        assert_eq!(stored, (SYSLOG_LINES_MAX as i64, "line 9".into()));
    }

    #[test]
    fn the_dropped_lines_are_logged_at_most_once_a_minute_of_the_monotonic_clock_however_fast_the_ticks_time_runs() {
        let mut h = harness();
        let lines = (0..SYSLOG_LINES_MAX + 1).map(|i| format!("<14>hostapd: line {i}\n")).collect::<String>().into_bytes();
        let send = |h: &mut Harness, ts: Ts| h.engine.handle(Input::Datagram { ts, src_ip: "192.0.2.7".into(), payload: lines.clone(), captured: true });
        send(&mut h, 1);
        h.engine.handle(Input::Tick(5));
        assert_eq!(h.engine.lines_dropped.0, 0, "said at the first tick");
        // A replay ticks every 5 s of its time, here an hour apart: not said again within the minute.
        for ts in [3600, 7200, 10_800] {
            send(&mut h, ts);
            h.engine.handle(Input::Tick(ts + 5));
        }
        assert_eq!(h.engine.lines_dropped.0, 3);
        // A minute on: said.
        h.engine.lines_dropped.1 = Some(std::time::Instant::now() - std::time::Duration::from_secs(61));
        h.engine.handle(Input::Tick(10_810));
        assert_eq!(h.engine.lines_dropped.0, 0);
    }

    #[test]
    fn plain_log_lines_but_a_captured_one_from_an_ap_are_dropped_once_the_writer_has_stayed_far_behind_and_nothing_else_is() {
        let mut keys = KeyStore::default();
        keys.insert_syslog(AP1, &hex::encode([7u8; 32])).unwrap();
        let mut h = harness_with(keys);
        // A writer that takes nothing off its queue (a volume that hangs).
        let (writer, _kept) = store::capture();
        h.engine.writer = writer.clone();
        let count = |h: &Harness, c: fn(&Counters) -> &AtomicU64| c(&h.live.read().unwrap().counters).load(Ordering::Relaxed);
        // A line that makes an event, of a client of its own each time.
        let text = |ts: Ts| format!("<14>stamgr: kick-sta-on 6c:ac:c2:00:00:{ts:02} wifi1ap1 (reason:Low RSSI rssi:19)");
        // In plain text, received by the listener or from the capture, from `src_ip`.
        let datagram = |h: &mut Harness, ts: Ts, src_ip: &str, captured: bool| {
            h.engine.handle(Input::Datagram { ts, src_ip: src_ip.into(), payload: text(ts).into_bytes(), captured });
        };
        let kick = |h: &mut Harness, ts: Ts| datagram(h, ts, "192.0.2.7", false);
        h.live.write().unwrap().by_ip.insert("192.0.2.2".into(), AP2.parse().unwrap());
        for _ in 0..store::BACKLOG_LIMIT - 2 {
            writer.exec(Db::Logs, "SELECT 1", vec![]);
        }
        // The line and its event: at the limit, not over it.
        kick(&mut h, 1);
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT, 1, 1, 0));
        kick(&mut h, 2);
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 2, 2, 2, 0));
        // Over it for 5 s (a writer busy for a moment): the line is kept.
        writer.age_backlog(std::time::Duration::from_secs(5));
        kick(&mut h, 3);
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 4, 3, 3, 0));
        // Over it for 11 s: the line is dropped unread, so no event is made of it either.
        writer.age_backlog(std::time::Duration::from_secs(6));
        kick(&mut h, 4);
        kick(&mut h, 5);
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 4, 3, 3, 2));
        // A datagram of several lines is dropped whole, each line counted.
        let lines = "<14>stamgr: one\n\n<14>stamgr: two\n<14>stamgr: three";
        h.engine.handle(Input::Datagram { ts: 6, src_ip: "192.0.2.7".into(), payload: lines.into(), captured: false });
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 4, 3, 3, 5));
        // A datagram an AP's key opens (no host without the key can send one) is kept, and its event made.
        let payload = crate::syslog::tests::seal([1; 8], [7; 32], &text(7));
        h.engine.handle(Input::Datagram { ts: 7, src_ip: "192.0.2.7".into(), payload, captured: false });
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 6, 4, 4, 5));
        // So is a plain line from the capture from a known AP's address; one from any other address (the capture takes
        // every host's datagrams to the other controller) is dropped as the listener's.
        datagram(&mut h, 8, "192.0.2.2", true);
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 8, 5, 5, 5));
        datagram(&mut h, 9, "192.0.2.7", true);
        assert_eq!((writer.backlog(), count(&h, |c| &c.logs), count(&h, |c| &c.events), count(&h, |c| &c.syslog_dropped)), (store::BACKLOG_LIMIT + 8, 5, 5, 6));
        // Everything else is still queued: an inform's rows and events.
        h.engine.handle(Input::Inform { ts: 10, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        assert!(writer.backlog() > store::BACKLOG_LIMIT + 12, "{}", writer.backlog());
        assert_eq!(count(&h, |c| &c.events), 7, "ap_seen and client_connected");
        // The writer catches up: plain lines are stored again, the capture's from any address too.
        writer.taken(writer.backlog() - store::BACKLOG_LIMIT);
        kick(&mut h, 11);
        datagram(&mut h, 12, "192.0.2.7", true);
        assert_eq!((count(&h, |c| &c.logs), count(&h, |c| &c.syslog_dropped)), (7, 6));
    }

    #[test]
    fn a_bulk_import_announces_the_renames_and_the_client_list_once() {
        let mut h = harness();
        let edit = |mac: &str, alias: &str| AliasEdit { mac: mac.parse().unwrap(), alias: Some(alias.into()), note: None };
        let entries = vec![edit(C1, "Speaker"), edit("02:00:00:00:01:02", "Printer"), edit("02:00:00:00:01:03", "")];
        h.engine.set_aliases(1, entries, true);
        let msgs: Vec<LiveMsg> = std::iter::from_fn(|| h.rx.try_recv().ok()).collect();
        let renames: Vec<_> = msgs.iter().filter_map(|m| match m { LiveMsg::Event(e) if e.kind == EventKind::ClientRenamed => Some(e.client_mac), _ => None }).collect();
        let lists = msgs.iter().filter(|m| matches!(m, LiveMsg::Clients)).count();
        assert_eq!((renames, lists), (vec![None], 1), "{msgs:?}");
        assert_eq!(h.live.read().unwrap().aliases.len(), 2);
        assert_eq!(stored(&h, EventKind::ClientRenamed).len(), 2, "each rename is still its own event");
        // A single rename names its client.
        h.engine.handle(Input::SetAliases { ts: 2, entries: vec![edit(C1, "Kitchen speaker")] });
        let renames: Vec<_> = std::iter::from_fn(|| h.rx.try_recv().ok()).filter_map(|m| match m { LiveMsg::Event(e) => Some(e.client_mac), _ => None }).collect();
        assert_eq!(renames, [C1.parse().ok()]);
    }

    #[test]
    fn an_import_keeps_notes_of_clients_without_a_name() {
        let mut h = harness();
        let (c2, c3): (Mac, Mac) = ("02:00:00:00:01:02".parse().unwrap(), "02:00:00:00:01:03".parse().unwrap());
        let edit = |mac: Mac, alias: Option<&str>, note: Option<&str>| AliasEdit { mac, alias: alias.map(str::to_string), note: note.map(str::to_string) };
        let entries = vec![edit(c2, None, Some("behind the TV")), edit(c3, None, Some("guest laptop"))];
        h.engine.handle(Input::SetAliases { ts: 1, entries });
        // One import entry names a client that only has a note; another has no name at all.
        let entries = vec![edit(c2, Some("TV"), None), edit(c3, Some(""), None)];
        h.engine.set_aliases(2, entries, true);
        let live = h.live.read().unwrap();
        assert_eq!((live.aliases[&c2].alias.as_deref(), live.aliases[&c2].note.as_deref()), (Some("TV"), Some("behind the TV")));
        assert_eq!((live.aliases[&c3].alias.as_deref(), live.aliases[&c3].note.as_deref()), (None, Some("guest laptop")));
    }

    #[test]
    fn an_import_names_the_clients_not_named_in_apctl() {
        let mut h = harness();
        let [c1, c2, c3, c4, c5, c6, c7]: [Mac; 7] =
            [C1, "02:00:00:00:01:02", "02:00:00:00:01:03", "02:00:00:00:01:04", "02:00:00:00:01:05", "02:00:00:00:01:06", "02:00:00:00:01:07"].map(|m| m.parse().unwrap());
        let edit = |mac: Mac, alias: Option<&str>, note: Option<&str>| AliasEdit { mac, alias: alias.map(str::to_string), note: note.map(str::to_string) };
        let entries = vec![edit(c1, Some("Kitchen speaker"), None), edit(c2, None, Some("behind the TV")), edit(c5, None, Some("on the shelf"))];
        h.engine.handle(Input::SetAliases { ts: 1, entries });
        let import = |h: &mut Harness, ts: Ts, laptop: &str| {
            let clients = json!([
                { "mac": C1, "name": "Speaker", "note": "imported" },
                { "mac": "02:00:00:00:01:02", "name": " TV " },
                { "mac": "02:00:00:00:01:03", "name": laptop, "note": "guest" },
                { "mac": "02:00:00:00:01:04", "name": "  " },
                { "mac": "02:00:00:00:01:05", "name": "Radio", "note": "imported" },
                { "mac": "02:00:00:00:01:06", "name": format!("  {}  ", "é".repeat(70)), "note": "n".repeat(600) },
                { "mac": "02:00:00:00:01:07", "name": "Elsewhere", "site_id": "other" },
                { "mac": "nope", "name": "Nobody" },
            ]);
            let devices = json!([{ "mac": AP1, "site_id": "home" }]);
            h.engine.handle(Input::SetState { ts, state: json!({ "clients": clients, "devices": devices }) });
        };
        import(&mut h, 2, "Laptop");
        let names = |h: &Harness| {
            let live = h.live.read().unwrap();
            [c1, c2, c3, c4, c5, c6, c7].map(|m| live.aliases.get(&m).map(|a| (a.alias.clone().unwrap_or_default(), a.note.clone().unwrap_or_default())))
        };
        let named = |a: &str, n: &str| Some((a.to_string(), n.to_string()));
        // Named in apctl: kept, note and all. Only a note: named, apctl's note kept over the import's.
        // No name: left out. Too long: cut to the limits. Another site's: left out.
        let expected = [
            named("Kitchen speaker", ""), named("TV", "behind the TV"), named("Laptop", "guest"), None, named("Radio", "on the shelf"),
            named(&"é".repeat(MAX_ALIAS), &"n".repeat(MAX_NOTE)), None,
        ];
        assert_eq!(names(&h), expected);
        assert_eq!(h.live.read().unwrap().aliases.len(), 5);
        // A later import names no one anew: each name it has is one apctl now has too.
        import(&mut h, 3, "Work laptop");
        assert_eq!(names(&h), expected);
        assert_eq!(stored(&h, EventKind::ClientRenamed).len(), 5, "one rename in apctl, four by the first import");
    }

    #[test]
    fn a_new_site_is_stored_only_while_there_are_no_settings() {
        let start_as = |h: &mut Harness, name: &str, start_over: bool| {
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            h.engine.handle(Input::StartSite { ts: 5, state: json!({ "sites": [{ "name": name }], "clients": [] }), start_over, done: tx });
            rx.try_recv().unwrap().is_ok()
        };
        let start = |h: &mut Harness, name: &str| start_as(h, name, false);
        let site = |h: &Harness| h.live.read().unwrap().state.as_ref().unwrap()["sites"][0]["name"].clone();
        let mut h = harness();
        assert!(start(&mut h, "new"));
        assert_eq!(site(&h), "new");
        assert!(!start(&mut h, "second"), "a second new site does not replace the first");
        // An import that got in first is kept.
        let mut h = harness();
        h.engine.handle(Input::SetState { ts: 1, state: json!({ "sites": [{ "name": "imported" }], "clients": [] }) });
        assert!(!start(&mut h, "new"));
        assert_eq!(site(&h), "imported");
        // Stored settings that do not read: a new site replaces them only when told to start over.
        let mut h = harness();
        h.live.write().unwrap().settings_unreadable = true;
        assert!(!start(&mut h, "new"), "not by the usual new site");
        assert!(start_as(&mut h, "fresh", true));
        assert_eq!(site(&h), "fresh");
        assert!(!h.live.read().unwrap().without_settings());
        assert!(!start_as(&mut h, "again", true), "starting over is only from unreadable settings");
        let mut h = harness();
        assert!(!start_as(&mut h, "fresh", true), "nor from none at all");
    }

    #[test]
    fn settings_edits_are_applied_recorded_or_refused() {
        let mut h = harness();
        let edit = |h: &mut Harness, f: StateEdit| {
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            h.engine.handle(Input::EditState { ts: 5, edit: f, done: tx });
            rx.try_recv().unwrap()
        };
        assert!(edit(&mut h, Box::new(|_| Ok("nothing".into()))).is_err(), "nothing to edit before an import");
        h.engine.handle(Input::SetState { ts: 1, state: json!({ "clients": [] }) });
        let what = edit(&mut h, Box::new(|s| {
            crate::actions::edit_client(s, C1.parse().unwrap(), &[("blocked", json!(true))]);
            Ok("blocked client".into())
        }));
        assert_eq!(what.as_deref(), Ok("blocked client"), "what the edit itself reports");
        assert_eq!(h.live.read().unwrap().state.as_ref().unwrap()["clients"][0]["blocked"], true);
        assert_eq!(h.live.read().unwrap().state_imported_at, Some(1), "an edit is not an import");
        assert_eq!(edit(&mut h, Box::new(|_| Err("no".into()))), Err("no".into()));
        // An edit that leaves the settings as they were still reports what it did, but is not recorded.
        assert_eq!(edit(&mut h, Box::new(|_| Ok("nothing changed".into()))).as_deref(), Ok("nothing changed"));
        let kinds: Vec<_> = events(&mut h).into_iter().map(|e| e.0).collect();
        assert_eq!(kinds, ["settings_imported", "settings_changed"]);
    }

    #[test]
    fn an_aps_client_count_is_unknown_without_a_vap_table_and_zero_with_an_empty_one() {
        let mut h = harness();
        let sta = |mac: &str| json!({ "mac": mac, "signal": -60 });
        for (ts, vaps) in [
            (0, None),
            (10, Some(json!([]))),
            (20, Some(json!([{ "bssid": "b1", "radio": "na", "usage": "user", "sta_table": [sta(C1), sta("02:00:00:00:01:02")] }]))),
        ] {
            let mut p = json!({ "mac": AP1, "uptime": 1000 + ts });
            if let Some(v) = vaps {
                p["vap_table"] = v;
            }
            h.engine.handle(Input::Inform { ts, payload: p });
        }
        flushed(&h.writer);
        let rows: Vec<(Ts, Option<f64>)> = h
            .store
            .read(Db::Metrics, |c| Ok(c.prepare("SELECT ts, num_sta FROM ap_stats ORDER BY ts")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?))
            .unwrap();
        assert_eq!(rows, [(0, None), (10, Some(0.0)), (20, Some(2.0))], "a gap in the chart, not a drop to zero");
    }

    #[test]
    fn multicast_rates_count_networks_once_and_clients_each() {
        let mut h = harness();
        // Per-network "to clients" counters repeat in every client's block.
        let sta = |mac: &str, to: i64, from: i64| json!({ "mac": mac, "multicast": { "types": { "mdns": { "tx_pkts": to, "rx_pkts": from } } } });
        let feed = |e: &mut Engine, ts: Ts, to: i64, from: i64| {
            let p = json!({ "mac": AP1, "uptime": 1000 + ts, "vap_table": [{ "bssid": "b1", "radio": "na", "usage": "user", "sta_table": [sta(C1, to, from), sta("02:00:00:00:01:02", to, 0)] }] });
            e.handle(Input::Inform { ts, payload: p });
        };
        feed(&mut h.engine, 0, 100, 0);
        feed(&mut h.engine, 10, 200, 50);
        flushed(&h.writer);
        let row: (f64, f64) =
            h.store.read(Db::Metrics, |c| Ok(c.query_row("SELECT tx_pps, rx_pps FROM mcast_stats WHERE ts = 10 AND type = 'mdns'", [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
        assert_eq!(row, (10.0, 5.0));
        // The previous samples are kept only as long as they can give a rate.
        h.engine.handle(Input::Tick(10 + MCAST_GAP));
        assert_eq!((h.engine.mcast_prev.len(), h.engine.bss_prev.len()), (2, 1));
        h.engine.handle(Input::Tick(10 + 2 * MCAST_GAP));
        assert!(h.engine.mcast_prev.is_empty() && h.engine.bss_prev.is_empty());
    }

    #[test]
    fn an_isolated_beacon_is_blamed_on_the_ap_it_derives_from() {
        // Which AP each beacon (BSSID, serial number) is blamed on, with our APs at `aps`.
        let blamed = |aps: [&str; 2], scan: Vec<(&str, Option<&str>)>| {
            let mut h = harness();
            for (i, ap) in aps.iter().enumerate() {
                h.engine.handle(Input::Inform { ts: i as Ts, payload: inform(ap, 1000, &[]) });
            }
            let mut p = inform(aps[0], 1002, &[]);
            let scan: Vec<Value> = scan.iter().map(|(bssid, serial)| json!({ "bssid": bssid, "serialno": serial, "is_isolated": true, "signal": -70 })).collect();
            p["radio_table"] = json!([{ "radio": "na", "scan_table": scan }]);
            h.engine.handle(Input::Inform { ts: 2, payload: p });
            std::iter::from_fn(|| h.rx.try_recv().ok())
                .filter_map(|m| match m { LiveMsg::Event(e) if e.kind == EventKind::ApIsolated => e.device_mac.map(|m| m.to_string()), _ => None })
                .collect::<Vec<_>>()
        };
        // Both MACs are within 16 of the BSSID: the one at or below it, even when the other is nearer.
        assert_eq!(blamed(["02:00:00:00:00:10", "02:00:00:00:00:18"], vec![("02:00:00:00:00:1a", None)]), ["02:00:00:00:00:18"]);
        assert_eq!(blamed(["02:00:00:00:00:10", "02:00:00:00:00:20"], vec![("02:00:00:00:00:1c", None)]), ["02:00:00:00:00:10"]);
        // None at or below it: the nearest above.
        assert_eq!(blamed(["02:00:00:00:00:10", "02:00:00:00:00:30"], vec![("02:00:00:00:00:0c", None)]), ["02:00:00:00:00:10"]);
        // A beacon naming its AP: that one, wherever its BSSID is, and none when it is not ours.
        assert_eq!(blamed(["02:00:00:00:00:10", "02:00:00:00:00:20"], vec![("02:00:00:00:00:1c", Some("020000000020"))]), ["02:00:00:00:00:20"]);
        assert!(blamed(["02:00:00:00:00:10", "02:00:00:00:00:20"], vec![("02:00:00:00:00:1c", Some("020000000099"))]).is_empty());
        // Zeros name no AP.
        assert_eq!(blamed(["02:00:00:00:00:10", "02:00:00:00:00:20"], vec![("02:00:00:00:00:1c", Some("00:00:00:00:00:00"))]), ["02:00:00:00:00:10"]);
    }

    #[test]
    fn an_isolated_beacon_kept_from_an_earlier_scan_is_no_news() {
        let mut h = harness();
        let (a, b) = ("02:00:00:00:00:10", "02:00:00:00:00:18");
        h.engine.handle(Input::Tick(100));
        h.engine.handle(Input::Inform { ts: 100, payload: inform(b, 1000, &[]) });
        let isolated = |h: &mut Harness, ts: Ts, age: Ts| {
            let mut p = inform(a, 1000 + ts, &[]);
            p["radio_table"] = json!([{ "radio": "na", "scan_table": [{ "bssid": "02:00:00:00:00:1a", "is_isolated": true, "signal": -70, "age": age }] }]);
            h.engine.handle(Input::Inform { ts, payload: p });
            std::iter::from_fn(|| h.rx.try_recv().ok()).filter(|m| matches!(m, LiveMsg::Event(e) if e.kind == EventKind::ApIsolated)).count()
        };
        assert_eq!(isolated(&mut h, 120, 50), 0, "heard before this run");
        assert_eq!(isolated(&mut h, 130, 0), 1);
        assert_eq!(isolated(&mut h, 4000, 3870), 0, "the same sighting, an hour on");
        assert_eq!(isolated(&mut h, 4010, 270), 1, "heard again an hour after");
    }

    #[test]
    fn an_isolated_beacon_is_blamed_on_an_ap_known_from_an_earlier_run() {
        let mut h = harness();
        let (a, b) = ("02:00:00:00:00:10", "02:00:00:00:00:18");
        // B is only in the database: it lost its uplink before apctl restarted.
        h.engine.live.write().unwrap().known_devices.insert(b.parse().unwrap(), KnownDevice::default());
        let mut p = inform(a, 1000, &[]);
        p["radio_table"] = json!([{ "radio": "na", "scan_table": [{ "bssid": "02:00:00:00:00:1a", "is_isolated": true, "signal": -70 }] }]);
        h.engine.handle(Input::Inform { ts: 2, payload: p });
        let blamed: Vec<_> = std::iter::from_fn(|| h.rx.try_recv().ok())
            .filter_map(|m| match m { LiveMsg::Event(e) if e.kind == EventKind::ApIsolated => Some(e.device_mac), _ => None })
            .collect();
        assert_eq!(blamed, [b.parse().ok()]);
    }

    #[test]
    fn captured_informs_are_stored_without_a_failing_write() {
        use crate::model::tests::{fixture, fixtures};
        let Some(_) = fixtures() else { return };
        let (writer, store) = store::capture();
        let (tx, _rx) = broadcast::channel(1024);
        let mut e = Engine::new(writer, Default::default(), Default::default(), tx);
        // Twice each, so the second inform's rows are compared with the first's.
        for (ts, name) in [(0, "000001_020000000001_inform"), (1, "000003_020000000002_inform"), (100, "000001_020000000001_inform"), (101, "000003_020000000002_inform")] {
            e.handle(Input::Inform { ts, payload: fixture(name) });
        }
        let dir = TestDir::new("fixture-writes");
        assert_eq!(store(&dir).unwrap(), 0);
    }

    #[test]
    fn live_messages_are_short() {
        let mut h = harness();
        let line = |ts| LogLine { ts, device_mac: AP1.parse().ok(), src_ip: "x".into(), facility: None, severity: None, program: None, msg: "m".into() };
        // A burst in one second is announced once, and what came after at the next tick.
        for ts in [10, 10, 10, 11] {
            h.engine.log(line(ts));
        }
        h.engine.handle(Input::Tick(12));
        let logs = std::iter::from_fn(|| h.rx.try_recv().ok()).filter(|m| matches!(m, LiveMsg::Log { .. })).count();
        assert_eq!(logs, 2);
        h.engine.log(line(12));
        h.engine.handle(Input::Tick(13));
        let logs = std::iter::from_fn(|| h.rx.try_recv().ok()).filter(|m| matches!(m, LiveMsg::Log { .. })).count();
        assert_eq!(logs, 1, "nothing more to announce");
        // An event's data is not sent to the browsers.
        h.engine.emit(Event::device(1, EventKind::ApCrash, AP1.parse().unwrap(), json!({ "lines": ["a long crash dump"] })));
        let text = std::iter::from_fn(|| h.rx.try_recv().ok()).find(|m| matches!(m, LiveMsg::Event(_))).map(|m| serde_json::to_string(&m).unwrap());
        assert_eq!(text.as_deref(), Some(r#"{"type":"event","kind":"ap_crash","device_mac":"02:00:00:00:00:01","client_mac":null}"#));
    }

    #[test]
    fn an_ap_going_offline_drops_the_commands_that_need_it_online() {
        let mut h = harness();
        let mac: Mac = AP1.parse().unwrap();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[]) });
        let block = json!({ "_type": "cmd", "cmd": "block-sta", "mac": C1 });
        {
            let mut live = h.live.write().unwrap();
            crate::actions::queue(&mut live, mac, json!({ "_type": "reboot", "reboot_type": "soft" }));
            crate::actions::queue(&mut live, mac, json!({ "_type": "cmd", "cmd": "set-locate" }));
            crate::actions::queue(&mut live, mac, json!({ "_type": "cmd", "cmd": "kick-sta", "mac": C1 }));
            crate::actions::queue(&mut live, mac, block.clone());
        }
        h.engine.handle(Input::Tick(100));
        // Blocking is carried by its config anyway: kept, as it does no harm.
        let live = h.live.read().unwrap();
        assert_eq!(live.commands[&mac], [block]);
        assert!(!crate::actions::locating(&live, &mac));
    }

    #[test]
    fn a_forgotten_ap_leaves_nothing_behind() {
        let mut h = harness();
        let mac: Mac = AP1.parse().unwrap();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        {
            let mut live = h.live.write().unwrap();
            live.commands.entry(mac).or_default().push_back(json!({ "cmd": "restart" }));
            live.reprovision.insert(mac);
            live.last_config.insert(mac, Default::default());
            live.adoption.forgetting.insert(mac, 1);
        }
        // What active mode keeps of it goes too.
        let managed = Arc::new(std::sync::Mutex::new(vec![mac]));
        let m = managed.clone();
        h.live.write().unwrap().forget_managed = Some(Arc::new(move |gone: &Mac| m.lock().unwrap().retain(|x| x != gone)));
        events(&mut h);
        h.engine.handle(Input::Forget { ts: 5, mac });
        assert_eq!(events(&mut h), vec![("client_disconnected", Some(C1.into()))]);
        let live = h.live.read().unwrap();
        assert!(!live.clients[&C1.parse().unwrap()].connected);
        assert!(live.commands.is_empty() && live.reprovision.is_empty() && live.devices.is_empty());
        assert!(live.raw_informs.is_empty() && live.last_config.is_empty() && live.adoption.forgetting.is_empty() && live.by_ip.is_empty());
        assert!(managed.lock().unwrap().is_empty());
    }

    #[test]
    fn only_a_report_with_clients_announces_the_client_list() {
        let mut h = harness();
        let lists = |h: &mut Harness| std::iter::from_fn(|| h.rx.try_recv().ok()).filter(|m| matches!(m, LiveMsg::Clients)).count();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[]) });
        assert_eq!(lists(&mut h), 0, "no clients: nothing for the client lists");
        h.engine.handle(Input::Inform { ts: 10, payload: inform(AP1, 1010, &[(C1, "b1")]) });
        assert_eq!(lists(&mut h), 1);
    }

    #[test]
    fn an_upgrade_apctl_sent_is_one_event() {
        let mut h = harness();
        let mac: Mac = AP1.parse().unwrap();
        let feed = |h: &mut Harness, ts: Ts, version: &str| {
            let mut p = inform(AP1, 1000 + ts, &[]);
            p["version"] = json!(version);
            h.engine.handle(Input::Inform { ts, payload: p });
        };
        feed(&mut h, 0, "6.7.0");
        let job = crate::firmware::Job {
            mac, name: None, from: Some("6.7.0".into()), target: "6.8.2".into(), url: String::new(), md5: None, sha256: None,
            state: crate::firmware::JobState::Sent, sent_at: Some(5), expires: None,
        };
        h.live.write().unwrap().firmware.current = Some(job);
        feed(&mut h, 10, "6.8.2");
        // A change apctl did not send is still reported as such.
        feed(&mut h, 20, "6.8.3");
        let kinds: Vec<_> = events(&mut h).into_iter().map(|e| e.0).collect();
        assert_eq!(kinds, ["ap_seen", "ap_upgraded", "ap_firmware_changed"]);
        assert_eq!(stored(&h, EventKind::ApUpgraded)[0]["from"], "6.7.0");
    }

    fn notif(ap: &str, reason: &str, payload: Value) -> Value {
        json!({ "mac": ap, "inform_as_notif": true, "notif_reason": reason, "notif_payload": payload, "cfgversion": "abc" })
    }

    #[test]
    fn a_packet_capture_moves_on_with_the_aps_alerts_and_is_given_up_without_its_file() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[]) });
        events(&mut h);
        let ap: Mac = AP1.parse().unwrap();
        {
            let mut live = h.live.write().unwrap();
            Arc::make_mut(live.raw_informs.get_mut(&ap).unwrap())["fw2_caps"] = json!(0x40_0000);
            let req = crate::packetcap::Request { target: crate::packetcap::Target::Uplink, duration: 60, max_kb: 2048 };
            crate::packetcap::start(&mut live, ap, 1, &req, "https://unifi:8080", "pin").unwrap();
            let cmd = crate::actions::next(&mut live, &ap).unwrap();
            crate::packetcap::sent(&mut live, &cmd, 2);
        }
        let alert = |kind: &str, rc: &str, reason: &str| notif(AP1, "event", json!({ "event_string": kind, "rc": rc, "reason": format!("{kind}: {reason}") }));
        h.engine.handle(Input::Inform { ts: 3, payload: alert("pcap-start", "0", "Capture started") });
        h.engine.handle(Input::Inform { ts: 63, payload: alert("pcap-done", "0", "Capture finished") });
        assert_eq!(events(&mut h), vec![], "no event until it ends, and not as AP events");
        assert_eq!(h.live.read().unwrap().captures.list[0].state, crate::packetcap::State::Uploading);
        for ts in (30..=180).step_by(30) {
            h.engine.handle(Input::Inform { ts, payload: inform(AP1, 1000 + ts, &[]) });
        }
        h.engine.handle(Input::Tick(2 + 60 + 120));
        assert_eq!(events(&mut h), vec![("ap_capture_failed", None)]);
        assert_eq!(h.live.read().unwrap().captures.list[0].reason.as_deref(), Some("no file came"));
    }

    #[test]
    fn notifications_are_events_not_status() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 1000, &[(C1, "b1")]) });
        events(&mut h);
        // Config acknowledgement and a connection-tracker success: no client changes.
        h.engine.handle(Input::Inform { ts: 5, payload: notif(AP1, "setparam", Value::Null) });
        let success = json!({ "message_type": "STA_ASSOC_TRACKER", "event_type": "success", "mac": C1, "vap": "wifi1ap0",
            "assoc_delta": "40000", "wpa_auth_delta": "80000", "ip_delta": "100000", "dns_responses": "1", "dns_timeouts": "0", "avg_rssi": "-61" });
        h.engine.handle(Input::Inform { ts: 6, payload: notif(AP1, "event", success) });
        // Failures as the connection views count them: not one at a weak signal,
        // nor a soft failure that got traffic and DNS answers.
        let tracker = |fields: Value| {
            let mut n = json!({ "message_type": "STA_ASSOC_TRACKER", "mac": C1, "vap": "wifi1ap0" });
            n.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
            notif(AP1, "event", n)
        };
        h.engine.handle(Input::Inform { ts: 7, payload: tracker(json!({ "event_type": "failure", "wpa_auth_failures": "1", "auth_rssi": "-81" })) });
        let fine = json!({ "event_type": "soft failure", "dns_timeouts": "1", "traffic_delta": "300000", "dns_responses": "2", "auth_rssi": "-60" });
        h.engine.handle(Input::Inform { ts: 7, payload: tracker(fine) });
        h.engine.handle(Input::Inform { ts: 7, payload: tracker(json!({ "event_type": "failure", "wpa_auth_failures": "1", "auth_rssi": "-60" })) });
        // A success report showing a failure is one too (older firmware: no traffic counter).
        h.engine.handle(Input::Inform { ts: 7, payload: tracker(json!({ "event_type": "success", "dns_resp_seen": "no", "auth_rssi": "-60" })) });
        h.engine.handle(Input::Inform { ts: 8, payload: notif(AP1, "event", json!({ "event_string": "EVT_AP_RadarDetected", "channel": 52 })) });
        assert_eq!(
            events(&mut h),
            vec![("config_applied", None), ("client_connect_failed", Some(C1.into())), ("client_connect_failed", Some(C1.into())), ("dfs_radar", None)]
        );
        let failed = stored(&h, EventKind::ClientConnectFailed);
        assert_eq!((&failed[0]["reason"], &failed[0]["rssi"]), (&json!("WPA authentication"), &json!(-60.0)));
        assert_eq!(failed[0].as_object().map(|d| d.len()), Some(3), "essid, reason and rssi only: {}", failed[0]);
        assert_eq!(failed[1]["reason"], "DNS response not seen");
        // One whose mac is not one is counted as undecodable.
        let mut bad = notif(AP1, "setparam", Value::Null);
        bad["mac"] = json!("nope");
        h.engine.handle(Input::Inform { ts: 9, payload: bad });
        assert_eq!(events(&mut h), vec![]);
        let live = h.live.read().unwrap();
        assert_eq!(live.counters.decode_errors.load(Ordering::Relaxed), 1);
        assert!(live.clients[&C1.parse().unwrap()].connected);
        assert_eq!(live.counters.notifications.load(Ordering::Relaxed), 7);
        assert_eq!(live.devices[&AP1.parse().unwrap()].last_full_inform, 0, "notifications are not client lists");
    }

    #[test]
    fn a_join_refused_by_the_mac_filter_is_an_event_with_its_reason() {
        let mut h = harness();
        let mut p = inform(AP1, 1000, &[]);
        p["vap_table"] = json!([{ "bssid": "b1", "name": "wifi0ap0", "essid": "IoT", "radio": "ng", "usage": "user", "mac_filter_rejections": 7 }]);
        h.engine.handle(Input::Inform { ts: 0, payload: p });
        h.live.write().unwrap().state = Some(Arc::new(json!({ "wlanconf": [{ "name": "IoT", "mac_filter_enabled": true, "mac_filter_policy": "allow", "mac_filter_list": [] }] })));
        events(&mut h);
        // As a U6-Mesh (8.9.6) reports it. One whose signal was too weak (4) is none.
        let deny = |status: &str| {
            let n = json!({
                "message_type": "STA_ASSOC_TRACKER", "event_type": "deny", "mac": C1, "vap": "wifi0ap0", "assoc_status": status, "auth_failures": "1", "event_id": "1",
                "auth_rssi": "-61", "auth_algo": "sae", "sta_dc_reason": "sta left",
            });
            notif(AP1, "event", n)
        };
        h.engine.handle(Input::Inform { ts: 10, payload: deny("4") });
        h.engine.handle(Input::Inform { ts: 20, payload: deny("1") });
        h.engine.handle(Input::Inform { ts: 40, payload: deny("5") });
        assert_eq!(events(&mut h), vec![("client_refused", Some(C1.into()))], "the second one within the hour is held back");
        assert_eq!(stored(&h, EventKind::ClientRefused), [json!({ "essid": "IoT", "reason": "not_listed", "attempts": 1, "rssi": -61.0 })]);
    }

    #[test]
    fn crash_reports_and_restarts_are_summed_up_when_stored() {
        use base64::Engine as _;
        let mut h = harness();
        let crash = |h: &mut Harness, ts: Ts, text: &str| {
            let payload = json!(base64::engine::general_purpose::STANDARD.encode(text));
            h.engine.handle(Input::Inform { ts, payload: notif(AP1, "crashlog", payload) });
        };
        // The fault line, not the first of the lines kept.
        crash(&mut h, 1, "boot line\n[ 12.3] Kernel panic - not syncing: Fatal exception\nreboot");
        crash(&mut h, 2, "no fault here\nnor here");
        crash(&mut h, 3, "\n");
        let summaries: Vec<Value> = stored(&h, EventKind::ApCrash).into_iter().map(|d| d.get("summary").cloned().unwrap_or(Value::Null)).collect();
        assert_eq!(summaries, [json!("[ 12.3] Kernel panic - not syncing: Fatal exception"), json!("no fault here"), Value::Null]);
        let keys: Vec<String> = stored(&h, EventKind::ApCrash)[0].as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["kind", "lines", "summary"]);
        // A code sent as text, or as 139.0, is stored as a number; one that is no number is left out.
        for (ts, code) in [(4, json!("139")), (5, json!(1)), (6, json!("n/a")), (7, json!(139.0))] {
            let n = json!({ "event_string": "EVT_AP_RestartProc", "proc": "mcad", "exit_status": code, "caller": "init" });
            h.engine.handle(Input::Inform { ts, payload: notif(AP1, "event", n) });
        }
        let codes: Vec<Option<Value>> = stored(&h, EventKind::ApProcessRestarted).into_iter().map(|d| d.get("exit_status").cloned()).collect();
        assert_eq!(codes, [Some(json!(139)), Some(json!(1)), None, Some(json!(139))]);
    }

    #[test]
    fn upgrade_errors_read_their_codes_as_sent() {
        let detail = |reason, n: Value| upgrade_error_detail(reason, &n);
        assert_eq!(detail("FirmwareDownloadFailed", json!({ "curl_rc": "6", "http_rc": 404 })), "download failed (error: curl:6, http:404)");
        assert_eq!(detail("FirmwareDownloadFailed", json!({ "http_rc": "404" })), "download failed (error: http:404)");
        assert_eq!(detail("FirmwareDownloadFailed", json!({ "curl_rc": null })), "download failed");
        assert_eq!((detail("FirmwareCheckFailed", json!({ "rc": 3 })), detail("FirmwareCheckFailed", json!({}))), ("firmware check failed (error: 3)".into(), "firmware check failed".into()));
        assert_eq!((detail("Other", json!({})), detail("", json!({}))), ("failed (Other)".into(), "failed".into()));
    }

    #[test]
    fn radio_changes_are_debounced() {
        let mut h = harness();
        let with = |channel: i64, power: i64| {
            json!({ "mac": AP1, "uptime": 5000, "radio_table": [{ "radio": "na" }],
                    "vap_table": [{ "bssid": "b1", "radio": "na", "channel": channel, "bw": 80, "tx_power": power, "usage": "user", "sta_table": [] }] })
        };
        let mut t = 0;
        let mut feed = |h: &mut Harness, v: Value| {
            t += 10;
            h.engine.handle(Input::Inform { ts: t, payload: v });
        };
        feed(&mut h, with(44, 9));
        feed(&mut h, with(44, 23)); // transient after a restart
        feed(&mut h, with(44, 9));
        feed(&mut h, with(36, 9)); // real change...
        feed(&mut h, with(36, 9)); // ...confirmed
        feed(&mut h, with(36, 9));
        let changes = stored(&h, EventKind::RadioChanged);
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0]["from"]["channel"], 44);
        assert_eq!(changes[0]["to"]["channel"], 36);
    }

    #[test]
    fn ap_offline_restart_and_config_push() {
        let mut h = harness();
        h.engine.handle(Input::Inform { ts: 0, payload: inform(AP1, 5000, &[(C1, "b1")]) });
        h.engine.handle(Input::Tick(30));
        events(&mut h);
        h.engine.handle(Input::Tick(100));
        assert_eq!(events(&mut h), vec![("ap_offline", None), ("client_disconnected", Some(C1.into()))]);
        // A notification while offline does not shorten the time reported offline.
        h.engine.handle(Input::Inform { ts: 150, payload: notif(AP1, "event", json!({})) });
        // Back with a low uptime: online again and restarted.
        h.engine.handle(Input::Inform { ts: 200, payload: inform(AP1, 50, &[]) });
        assert_eq!(events(&mut h), vec![("ap_online", None), ("ap_restarted", None)]);
        assert_eq!(stored(&h, EventKind::ApOnline)[0]["offline_for"], 200);

        let mac: Mac = AP1.parse().unwrap();
        let push = |cfg: &str| json!({ "_type": "setparam", "cfgversion": "x", "system_cfg": cfg, "mgmt_cfg": "a=1" });
        h.engine.handle(Input::Reply { ts: 210, mac, payload: push("aaa.1.hide_ssid=false\naaa.1.wpa.psk=old") });
        h.engine.handle(Input::Reply { ts: 220, mac, payload: push("aaa.1.hide_ssid=true\naaa.1.wpa.psk=new") });
        let pushes = stored(&h, EventKind::ConfigPushed);
        assert_eq!(pushes[0]["system_cfg"]["baseline"], true);
        assert_eq!(
            pushes[1]["system_cfg"]["changes"],
            json!([
                { "op": "~", "key": "aaa.1.hide_ssid", "old": "false", "new": "true" },
                { "op": "~", "key": "aaa.1.wpa.psk", "old": "<redacted>", "new": "<redacted>" },
            ])
        );

        // A push without a cfgversion keeps the last one, in memory as in the database.
        let push = json!({ "_type": "setparam", "mgmt_cfg": "cfgversion=v1\na=1", "system_cfg": "x=1" });
        h.engine.handle(Input::Reply { ts: 230, mac, payload: push });
        h.engine.handle(Input::Reply { ts: 240, mac, payload: json!({ "_type": "setparam", "system_cfg": "x=2" }) });
        assert_eq!(h.live.read().unwrap().last_config[&mac].cfgversion.as_deref(), Some("v1"));
        flushed(&h.writer);
        let cfgversion: String = h.store.read(Db::Config, |c| Ok(c.query_row("SELECT cfgversion FROM device_config", [], |r| r.get(0))?)).unwrap();
        assert_eq!(cfgversion, "v1");

        // A management-only push keeps the last system_cfg.
        h.engine.handle(Input::Reply { ts: 250, mac, payload: json!({ "_type": "setparam", "mgmt_cfg": "cfgversion=v2\na=2" }) });
        let last = h.live.read().unwrap().last_config[&mac].clone();
        assert_eq!((last.mgmt_cfg.as_str(), last.system_cfg.as_str(), last.cfgversion.as_deref()), ("cfgversion=v2\na=2", "x=2", Some("v2")));
        // With settings and a renderer, a push is compared with what apctl would push.
        h.engine.set_state(260, json!({}));
        h.engine.set_renderer(Arc::new(|_: &crate::dryrun::RenderRequest| -> anyhow::Result<crate::dryrun::Rendered> { anyhow::bail!("no template") }));
        h.engine.handle(Input::Reply { ts: 270, mac, payload: json!({ "_type": "setparam", "system_cfg": "x=3" }) });
        assert_eq!(stored(&h, EventKind::DryrunCompared)[0]["error"], "no template");
        flushed(&h.writer);
        let row: (String, i64) = h.store.read(Db::Config, |c| Ok(c.query_row("SELECT mac, matches FROM dryrun_results", [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
        assert_eq!(row, (AP1.to_string(), 0));
        // The event counts each field's differing lines (none in either: only the order differs);
        // the stored comparison has the counts without the diffs' text.
        h.engine.set_renderer(Arc::new(|_: &crate::dryrun::RenderRequest| -> anyhow::Result<crate::dryrun::Rendered> { Ok(("cfgversion=v2\na=9".into(), "y=1\nx=4".into())) }));
        h.engine.handle(Input::Reply { ts: 280, mac, payload: json!({ "_type": "setparam", "system_cfg": "x=4\ny=1" }) });
        let counts = |added, removed, changed| json!({ "added": added, "removed": removed, "changed": changed });
        let compared = stored(&h, EventKind::DryrunCompared);
        assert_eq!(compared[1], json!({ "matches": false, "mgmt_cfg": counts(0, 0, 1), "system_cfg": counts(0, 0, 0) }));
        let comparison: Value =
            serde_json::from_str(&h.store.read(Db::Config, |c| Ok(c.query_row("SELECT comparison FROM dryrun_results ORDER BY ts DESC", [], |r| r.get::<_, String>(0))?)).unwrap()).unwrap();
        assert_eq!((comparison["mgmt_cfg"]["changed"].as_i64(), comparison["mgmt_cfg"].get("diff"), comparison["system_cfg"].get("diff")), (Some(1), None, None));
    }

    #[test]
    fn the_first_push_after_a_restart_is_compared_with_the_stored_one() {
        let mut h = harness();
        let mac: Mac = AP1.parse().unwrap();
        let push = |h: &mut Harness, ts: Ts, v: Value| h.engine.handle(Input::Reply { ts, mac, payload: v });
        push(&mut h, 10, json!({ "_type": "setparam", "mgmt_cfg": "cfgversion=v1\na=1", "system_cfg": "aaa.1.hide_ssid=false\naaa.1.wpa.psk=old" }));
        let mut h = h.restarted();
        // What it changed, not a baseline; the secret, masked in the stored copy, is not compared.
        push(&mut h, 20, json!({ "_type": "setparam", "mgmt_cfg": "cfgversion=v2\na=1", "system_cfg": "aaa.1.hide_ssid=true\naaa.1.wpa.psk=old" }));
        let pushed = stored(&h, EventKind::ConfigPushed).pop().unwrap();
        let changes = |p: &Value| (p["system_cfg"]["changes"].clone(), p["mgmt_cfg"]["changes"].clone());
        assert_eq!(
            changes(&pushed),
            (json!([{ "op": "~", "key": "aaa.1.hide_ssid", "old": "false", "new": "true" }]), json!([{ "op": "~", "key": "cfgversion", "old": "v1", "new": "v2" }]))
        );
        // A management-only push without a cfgversion, after another restart: the
        // stored version; the system_cfg is the stored one, not known in full.
        let mut h = h.restarted();
        push(&mut h, 30, json!({ "_type": "setparam", "mgmt_cfg": "a=2" }));
        let last = h.live.read().unwrap().last_config[&mac].clone();
        assert_eq!((last.mgmt_cfg.as_str(), last.system_cfg.as_str(), last.cfgversion.as_deref()), ("a=2", "", Some("v2")));
        flushed(&h.writer);
        let row: (String, String) = h.store.read(Db::Config, |c| Ok(c.query_row("SELECT cfgversion, system_cfg FROM device_config", [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
        assert_eq!(row, ("v2".into(), "aaa.1.hide_ssid=true\naaa.1.wpa.psk=<redacted>".into()));
        // The stored system_cfg stays what the next pushes are compared with: a
        // second management-only push (which names no sections) leaves it, and
        // the next full push gets a diff, not a baseline.
        push(&mut h, 35, json!({ "_type": "setparam", "mgmt_cfg": "a=3" }));
        assert_eq!(stored(&h, EventKind::ConfigPushed).pop().unwrap().get("labels"), None);
        push(&mut h, 40, json!({ "_type": "setparam", "mgmt_cfg": "a=4", "system_cfg": "aaa.1.hide_ssid=false\naaa.1.wpa.psk=old" }));
        let pushed = stored(&h, EventKind::ConfigPushed).pop().unwrap();
        assert_eq!(changes(&pushed), (json!([{ "op": "~", "key": "aaa.1.hide_ssid", "old": "true", "new": "false" }]), json!([{ "op": "~", "key": "a", "old": "3", "new": "4" }])));
        // From then on, the push seen in this run.
        push(&mut h, 50, json!({ "_type": "setparam", "system_cfg": "aaa.1.hide_ssid=false\naaa.1.wpa.psk=new" }));
        let pushed = stored(&h, EventKind::ConfigPushed).pop().unwrap();
        assert_eq!(pushed["system_cfg"]["changes"], json!([{ "op": "~", "key": "aaa.1.wpa.psk", "old": "<redacted>", "new": "<redacted>" }]));
    }

    #[test]
    fn a_restart_counts_the_time_since_the_last_uptime() {
        let mut h = harness();
        let at = |h: &mut Harness, ts: Ts, uptime: i64, version: Option<&str>| {
            let mut v = inform(AP1, uptime, &[]);
            if let Some(version) = version {
                v["version"] = json!(version);
            }
            h.engine.handle(Input::Inform { ts, payload: v });
        };
        at(&mut h, 0, 50, None);
        // The first version it reports is no change of firmware.
        at(&mut h, 10, 60, Some("6.7.0.1"));
        h.engine.handle(Input::Tick(200));
        assert_eq!(events(&mut h), vec![("ap_seen", None), ("ap_offline", None)]);
        // Away for an hour and back with more uptime than it had, though less
        // than it would have had: it restarted meanwhile.
        at(&mut h, 3800, 1000, Some("6.7.0.1"));
        assert_eq!(events(&mut h), vec![("ap_online", None), ("ap_restarted", None)]);
        // Informs a little early or late are no restart.
        at(&mut h, 3815, 1000, Some("6.7.0.1"));
        at(&mut h, 3820, 1060, Some("6.7.0.1"));
        assert_eq!(events(&mut h), vec![]);
    }
}
