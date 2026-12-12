//! Alerts: the few things worth interrupting someone for, shown in the UI and
//! as browser notifications while apctl is open.
//!
//! AP status follows the official controller: an AP is reported offline only
//! after 4 minutes without contact, at most twice a day per AP (after that,
//! one "keeps dropping off" alert a day), and its return is reported with how
//! long it was gone. A drop past that limit that lasts an hour is reported as
//! offline after all (apctl's own: what the official does then is not known);
//! a restart during the drop counts the hour from the restart.
//! Suspicious networks, AP restarts, firmware changes,
//! radar and applied configs come from events as they happen. Wi-Fi health
//! thresholds are apctl's own (the official controller has none): sustained
//! TX retries, channel use, interference and clients failing to connect,
//! each raised once and resolved when back to normal.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::State;
use inform::Mac;
use rusqlite::types::Value as Sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc};

use crate::adopt::JumpsHandled;
use crate::api::{ApiError, AppState, Json, Query};
use crate::clock;
use crate::engine::{Event, EventKind, LiveMsg, SharedLive};
use crate::insights::{AP_BAND, Retries, retry_totals};
use crate::series::Spec;
use crate::model::{Ts, named_enum};
use crate::settings::band_name;
use crate::store::{Db, Store, Writer};

/// An AP is offline after this long without contact.
const OFFLINE_AFTER: Ts = 240;
/// An AP not heard from since the watcher started is offline this long after
/// the start: as long as the engine gives it before it lists the AP offline
/// (its interval is not known yet, so the longest active mode asks for).
const UNHEARD_AFTER: Ts = crate::active::MAX_INFORM_INTERVAL * crate::engine::OFFLINE_INTERVALS;
/// A drop not reported as offline (the day's two were used up) is reported once
/// it has lasted this long, counted from the watcher's start or a jump of the
/// wall clock if later (as the silence of an AP not heard from since is).
const LASTING: Ts = 3600;
/// The AP status is checked this often (seconds).
const STATUS_EVERY: Ts = 30;
/// The first status check comes this long after the start, giving APs a chance to report after a restart.
const FIRST_CHECK: Ts = 90;
/// How long the status checks wait, after a jump of the wall clock, for the engine to
/// handle it before they judge the APs by their last contact as it is.
const JUMP_WAIT: Duration = Duration::from_secs(120);
/// How long a Wi-Fi health condition must hold.
const HEALTH_WINDOW: Ts = 900;
/// The same health alert is not raised again sooner than this after it cleared.
const HEALTH_COOLDOWN: Ts = 6 * 3600;
/// A radio health alert is closed when the radio has not been judged for this
/// many checks in a row (a minute apart): it stopped reporting, or its AP went.
const HEALTH_STALE_CHECKS: u32 = 15;

named_enum! {
    /// What an alert is about.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Category { ApStatus = "ap_status", Security = "security", Health = "health", Changes = "changes" }
}

named_enum! {
    /// How urgent an alert is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Severity { High = "high", Medium = "medium", Low = "low", Info = "info" }
}

impl From<crate::threats::Severity> for Severity {
    fn from(s: crate::threats::Severity) -> Severity {
        use crate::threats::Severity as Threat;
        match s {
            Threat::High => Severity::High,
            Threat::Medium => Severity::Medium,
            Threat::Low => Severity::Low,
        }
    }
}

named_enum! {
    /// What an alert says.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Key {
        ApOffline = "ap_offline", ApOnline = "ap_online", SuspiciousNetwork = "suspicious_network", ApRestarted = "ap_restarted",
        ApFirmwareChanged = "ap_firmware_changed", DfsRadar = "dfs_radar", ApIsolated = "ap_isolated", ApCrash = "ap_crash",
        ApProcessRestarted = "ap_process_restarted", ApUpgradeFailed = "ap_upgrade_failed", ApUpgraded = "ap_upgraded", ConfigApplied = "config_applied",
        HighRetries = "high_retries", BusyChannel = "busy_channel", Interference = "interference", ConnectFailures = "connect_failures",
        RadioTimeouts = "radio_timeouts",
    }
}

/// What an alert is about, stored as text (and part of its tag): `site`, an
/// AP's MAC, `<MAC>/<radio>`, or a suspicious network's `<kind>/<BSSID>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Entity {
    Site,
    Ap(Mac),
    Radio(Mac, String),
    /// As text: only ever raised already resolved, so never looked up.
    Network(String),
}

impl Entity {
    /// As stored for an alert with this key.
    fn parse(key: Key, s: &str) -> Option<Entity> {
        match key {
            Key::ConnectFailures => (s == "site").then_some(Entity::Site),
            Key::HighRetries | Key::BusyChannel | Key::Interference | Key::RadioTimeouts => s.split_once('/').and_then(|(m, r)| Some(Entity::Radio(m.parse().ok()?, r.to_string()))),
            Key::SuspiciousNetwork => Some(Entity::Network(s.to_string())),
            _ => s.parse().ok().map(Entity::Ap),
        }
    }
}

impl std::fmt::Display for Entity {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Entity::Site => f.write_str("site"),
            Entity::Ap(m) => write!(f, "{m}"),
            Entity::Radio(m, r) => write!(f, "{m}/{r}"),
            Entity::Network(n) => f.write_str(n),
        }
    }
}

/// An open alert's place in [`Alerts::open`].
type OpenKey = (Key, Entity);

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Alert {
    pub id: String,
    pub ts: Ts,
    /// With `entity`, what the alert is about: its place among the open ones and
    /// its stored row; no page reads them.
    #[serde(skip)]
    pub key: Key,
    pub category: Category,
    pub severity: Severity,
    #[serde(skip)]
    pub entity: Entity,
    pub title: String,
    pub message: String,
    /// Where to look in the UI.
    pub link: Option<String>,
    /// Notifications with the same tag replace each other (offline -> back online).
    pub tag: String,
    pub resolved_ts: Option<Ts>,
}

impl Alert {
    /// A new alert, linked nowhere, tagged with its key and entity.
    fn new(key: Key, category: Category, severity: Severity, entity: Entity, title: String, message: String) -> Alert {
        let tag = format!("{}:{entity}", key.as_str());
        Alert { id: String::new(), ts: 0, key, category, severity, entity, title, message, link: None, tag, resolved_ts: None }
    }

    /// An alert about an AP (`mac`), linked to its page.
    fn for_device(key: Key, category: Category, severity: Severity, mac: Mac, title: String, message: String) -> Alert {
        Alert { link: Some(format!("/devices/{mac}")), ..Alert::new(key, category, severity, Entity::Ap(mac), title, message) }
    }

    fn link(self, link: impl Into<String>) -> Alert {
        Alert { link: Some(link.into()), ..self }
    }

    fn tagged(self, tag: impl Into<String>) -> Alert {
        Alert { tag: tag.into(), ..self }
    }

    /// Raised already resolved: a one-off notice.
    fn resolved(self, now: Ts) -> Alert {
        Alert { resolved_ts: Some(now), ..self }
    }
}

/// What a live subscriber is told.
#[derive(Debug, Clone, Serialize)]
pub struct AlertMsg {
    /// `raised` or `resolved`.
    pub action: &'static str,
    #[serde(flatten)]
    pub alert: Alert,
}

pub struct Alerts {
    writer: Writer,
    tx: broadcast::Sender<LiveMsg>,
    /// The last alert's number, which ids carry: it continues from the stored
    /// alerts' (see [`load_open`]), so an id is never used twice, even when
    /// apctl restarts within a second or the clock steps back.
    seq: u64,
    /// Open alerts by (key, entity).
    open: HashMap<OpenKey, Alert>,
}

impl Alerts {
    fn raise(&mut self, now: Ts, mut a: Alert) -> Alert {
        self.seq += 1;
        a.id = format!("{now}-{}", self.seq);
        a.ts = now;
        // An id is never used twice (see `seq`): were it, the writer logs the
        // failed insert and the alert stored first stays.
        self.writer.exec(
            Db::Config,
            "INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, link, tag, resolved_ts, read) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0)",
            vec![
                Sql::Text(a.id.clone()),
                Sql::Integer(now),
                Sql::Text(a.key.as_str().into()),
                Sql::Text(a.category.as_str().into()),
                Sql::Text(a.severity.as_str().into()),
                Sql::Text(a.entity.to_string()),
                Sql::Text(a.title.clone()),
                Sql::Text(a.message.clone()),
                a.link.clone().map_or(Sql::Null, Sql::Text),
                Sql::Text(a.tag.clone()),
                a.resolved_ts.map_or(Sql::Null, Sql::Integer),
            ],
        );
        let _ = self.tx.send(LiveMsg::Alert(Box::new(AlertMsg { action: "raised", alert: a.clone() })));
        a
    }

    /// Raises an alert that stays open until resolved; nothing if already open.
    fn open(&mut self, now: Ts, a: Alert) {
        let k = (a.key, a.entity.clone());
        if self.open.contains_key(&k) {
            return;
        }
        let a = self.raise(now, a);
        self.open.insert(k, a);
    }

    /// Closes an open alert, its message replaced by `note` (made only then).
    fn resolve(&mut self, now: Ts, k: &OpenKey, note: impl FnOnce() -> String) -> Option<Alert> {
        let mut a = self.open.remove(k)?;
        a.resolved_ts = Some(now);
        a.message = note();
        // The message too: after a reload the alert reads as the live view said ("Back after 12 min").
        self.writer.exec(Db::Config, "UPDATE alerts SET resolved_ts = ?2, message = ?3 WHERE id = ?1", vec![Sql::Text(a.id.clone()), Sql::Integer(now), Sql::Text(a.message.clone())]);
        let _ = self.tx.send(LiveMsg::Alert(Box::new(AlertMsg { action: "resolved", alert: a.clone() })));
        Some(a)
    }
}

fn human(secs: Ts) -> String {
    match secs {
        s if s < 90 => format!("{s} s"),
        s if s < 5400 => format!("{} min", (s + 30) / 60),
        s if s < 2 * 86400 => format!("{:.1} h", s as f64 / 3600.0),
        s => format!("{} days", s / 86400),
    }
}

/// AP offline/online decisions, kept apart from I/O for testing.
#[derive(Default)]
struct ApWatch {
    /// Offline alerts sent per AP: times, for the two-a-day limit.
    sent: HashMap<Mac, Vec<Ts>>,
    /// Every drop per AP in the last day, alerted or not: the count a "keeps
    /// dropping off" alert gives (after a restart, those alerted only, once each).
    drops: HashMap<Mac, Vec<Ts>>,
    /// APs currently considered offline, with the last contact time.
    down: HashMap<Mac, Ts>,
    /// When a "keeps dropping off" alert was last sent per AP: the site's day it falls on
    /// has had its one.
    flapping_at: HashMap<Mac, Ts>,
    /// The site's time zone (UTC without one): its days, and the times of day alerts name.
    tz: Option<String>,
    /// When the watcher started, or the wall clock last jumped ahead, moved back with a
    /// step back (see [`ApWatch::checked`]): an AP not heard from since (and not down
    /// already) is given [`UNHEARD_AFTER`] from then.
    started: Ts,
    /// The clocks as the status checks read them, or `spawn` after the start (none while the
    /// engine has no time: see [`Watcher::status`]), each with the engine's time then and the
    /// count of the jumps it had handled (`Adoption::jumps_handled`) as read just before.
    jumps: clock::Jumps<u64>,
    /// A jump the engine has not handled yet (see [`ApWatch::judges`]): the engine's count as
    /// read before the last reading before the jump, and the reading that found it.
    waiting: Option<(u64, clock::Reading)>,
}

#[derive(Debug, PartialEq)]
enum ApChange {
    Offline { last_seen: Ts },
    /// Too many offline alerts today: this one is summarised instead.
    Flapping { times: usize },
    /// Back; `alerted` says whether an offline alert had been sent.
    Online { down_for: Ts, alerted: bool },
}

impl ApWatch {
    /// The site's day `ts` falls on.
    fn day(&self, ts: Ts) -> Ts {
        clock::local(self.tz.as_deref(), ts).0
    }

    fn check(&mut self, now: Ts, mac: Mac, last_seen: Ts) -> Option<ApChange> {
        let today = self.day(now);
        let gone = if self.down.contains_key(&mac) {
            // Down (as a restart restores it too): back only once heard again.
            now - last_seen >= OFFLINE_AFTER
        } else if last_seen < self.started {
            now - self.started >= UNHEARD_AFTER
        } else {
            now - last_seen >= OFFLINE_AFTER
        };
        match (gone, self.down.get(&mac).copied()) {
            (true, None) => {
                self.down.insert(mac, last_seen);
                let drops = self.drops.entry(mac).or_default();
                drops.retain(|t| *t > now - 86400);
                drops.push(now);
                let times = drops.len();
                let sent = self.sent.entry(mac).or_default();
                sent.retain(|t| *t > now - 86400);
                if sent.len() < 2 {
                    sent.push(now);
                    Some(ApChange::Offline { last_seen })
                } else if self.flapping_at.get(&mac).is_none_or(|t| self.day(*t) != today) {
                    self.flapping_at.insert(mac, now);
                    Some(ApChange::Flapping { times })
                } else {
                    None
                }
            }
            // A drop past the day's limit that lasts (a cable or PoE giving out after a
            // few drops): reported as offline once, after `LASTING` (counted from the
            // watcher's start or a jump at the latest, as for an AP not heard from since).
            (true, Some(since)) if !self.alerted(mac, since) && now - since.max(self.started) >= LASTING => {
                self.sent.entry(mac).or_default().push(now);
                Some(ApChange::Offline { last_seen: since })
            }
            (false, Some(since)) => {
                self.down.remove(&mac);
                Some(ApChange::Online { down_for: now - since, alerted: self.alerted(mac, since) })
            }
            _ => None,
        }
    }

    /// Whether the drop that began at `since` was reported as offline.
    fn alerted(&self, mac: Mac, since: Ts) -> bool {
        self.sent.get(&mac).and_then(|s| s.last()).is_some_and(|t| *t >= since)
    }

    /// Notes a status check at `now` (the engine's time), with the clocks read then
    /// (`read`). A jump ahead of the wall clock since the last reading (see
    /// [`clock::jump`]: the host suspended and resumed, a step of its clock) that the
    /// engine's time made too ([`clock::Jumps::read`]: in shadow mode, a capture on the
    /// host's clock) counts as a restart: an AP not heard from since is given its time
    /// from now, as after the start. A step back moves the watcher's own times from before it
    /// (by the engine's clock, [`clock::Jump::on_engine`]: in shadow mode also those set while
    /// the capture had not shown the step yet) back with it (the start, the drops and the alerts sent, "keeps dropping off" included, so its
    /// day is the moved time's, the APs' last contact while down, the health alerts'
    /// cooldowns), as the engine does the APs' last contact, so no offline alert, limit or
    /// cooldown is put off by it. A late check, a change of
    /// the engine's time against the wall clock (a capture's lag), or a step of the host's
    /// clock that a capture on another's does not show, is none. The jump, if there was one.
    ///
    /// `handled` is the engine's count of the jumps it handled (`Adoption::jumps_handled`), read before `read`.
    /// The engine moves the APs' last contact with a jump at its next input
    /// (`Engine::clock_jumped`), within a tick or as long as it is busy: until it has, an AP
    /// is not judged (see [`ApWatch::judges`]): after a step back its last contact would be
    /// ahead of the moved times, and a down AP would look back.
    fn checked(&mut self, now: Ts, read: clock::Reading, handled: u64, cleared: &mut HashMap<OpenKey, Ts>) -> Option<clock::Jump> {
        let jump = match self.jumps.read(read, Some(now), handled) {
            clock::Found::Jump(j, count) => {
                // A newer jump while one is waited for restarts the wait.
                self.waiting = Some((count, read));
                Some(j)
            }
            _ => None,
        };
        match jump {
            Some(j) if j.by > 0 => self.started = now,
            Some(j) => {
                // The watcher's times are the engine's: on the wall clock less the capture's lag now.
                let (lag, j) = (read.wall - now, j.on_engine());
                let mv = |t: &mut Ts| {
                    if j.before(*t + lag) {
                        *t += j.by;
                    }
                };
                mv(&mut self.started);
                self.sent.values_mut().chain(self.drops.values_mut()).flatten().for_each(mv);
                self.down.values_mut().chain(self.flapping_at.values_mut()).chain(cleared.values_mut()).for_each(mv);
            }
            None => {}
        }
        jump
    }

    /// Whether the check at `read` judges the APs: not after a jump until the engine has
    /// handled one since the count noted before it, at a reading on the clock as the reading
    /// that found the jump read it ([`JumpsHandled::since`]): this jump, as the engine finds
    /// each at its first input after it, or one spanning it. A jump before it that the engine
    /// handled late (while busy) is not taken for it. After [`JUMP_WAIT`] the APs are judged
    /// anyway, and that is logged.
    fn judges(&mut self, read: clock::Reading, handled: JumpsHandled) -> bool {
        let Some((count, found)) = self.waiting else { return true };
        if handled.since(count, found) {
            self.waiting = None;
        } else if read.at.saturating_duration_since(found.at) >= JUMP_WAIT {
            tracing::warn!("the engine has not handled the clock's jump in {} s: the APs are judged by their last contact as it is", JUMP_WAIT.as_secs());
            self.waiting = None;
        }
        self.waiting.is_none()
    }

    /// Forgets what no longer counts: drops and offline alerts over a day old
    /// (but not an offline AP's alerts, which tell whether its return is
    /// reported), and "keeps dropping off" days before today.
    fn prune(&mut self, now: Ts) {
        let down = &self.down;
        self.sent.retain(|mac, sent| {
            if !down.contains_key(mac) {
                sent.retain(|t| *t > now - 86400);
            }
            !sent.is_empty()
        });
        self.drops.retain(|_, drops| {
            drops.retain(|t| *t > now - 86400);
            !drops.is_empty()
        });
        let (today, tz) = (self.day(now), self.tz.as_deref());
        self.flapping_at.retain(|_, t| clock::local(tz, *t).0 == today);
    }
}

/// Whether [`from_event`] may turn an event of this kind into an alert: the
/// engine sends the watcher only these.
pub fn alertable(kind: EventKind) -> bool {
    use EventKind::*;
    matches!(kind, NetworkThreat | ApRestarted | ApFirmwareChanged | DfsRadar | ApIsolated | ApCrash | ApProcessRestarted | ApUpgradeFailed | ApUpgraded | ConfigApplied)
}

/// An alert for an event, if the event deserves one.
fn from_event(kind: EventKind, device: Option<Mac>, data: &Value, ap_name: &dyn Fn(Mac) -> String) -> Option<Alert> {
    use Category::{ApStatus, Changes};
    if !alertable(kind) {
        return None;
    }
    let s = |k: &str| data[k].as_str().unwrap_or_default().to_string();
    if kind == EventKind::NetworkThreat {
        // A low one (a strong new neighbour) is only listed.
        let sev = data["severity"].as_str().and_then(crate::threats::Severity::parse).filter(|s| *s != crate::threats::Severity::Low)?;
        let essid = data["essid"].as_str().map_or("A hidden network".to_string(), |e| format!("\"{e}\""));
        let (kind, bssid) = (s("kind"), s("bssid"));
        let a = Alert::new(Key::SuspiciousNetwork, Category::Security, sev.into(), Entity::Network(format!("{kind}/{bssid}")), format!("Suspicious network: {essid}"), s("detail"));
        return Some(a.link("/radios?tab=rogue").tagged(format!("threat:{kind}:{bssid}")));
    }
    // Every other alert is about an AP: without one (a crash line from a
    // sender apctl can't name) it makes none.
    let dev = device?;
    let name = ap_name(dev);
    let on = |key: Key, category: Category, severity: Severity, title: String, message: String| Alert::for_device(key, category, severity, dev, title, message);
    Some(match kind {
        EventKind::ApRestarted => on(Key::ApRestarted, Changes, Severity::Low, format!("{name} restarted"), format!("It had been up for {}.", human(data["uptime"].as_i64().unwrap_or(0))))
            .tagged(format!("restart:{dev}")),
        EventKind::ApFirmwareChanged => on(Key::ApFirmwareChanged, Changes, Severity::Info, format!("{name} firmware changed"), format!("{} → {}", s("from"), s("to"))).tagged(format!("firmware:{dev}")),
        EventKind::DfsRadar => {
            let message = match data["channel"].as_i64() {
                Some(c) => format!("Channel {c} had to be vacated (DFS); the AP moved to another channel."),
                None => "A DFS channel had to be vacated; the AP moved to another channel.".into(),
            };
            on(Key::DfsRadar, Changes, Severity::Low, format!("Radar detected by {name}"), message).tagged(format!("radar:{dev}"))
        }
        EventKind::ApIsolated => {
            let message = "Its beacon says it has lost its uplink; clients on it may have no network.".into();
            on(Key::ApIsolated, ApStatus, Severity::High, format!("{name} is isolated"), message).tagged(format!("ap-status:{dev}"))
        }
        EventKind::ApCrash => {
            let title = match data["process"].as_str() {
                Some(p) => format!("{p} crashed on {name}"),
                None => format!("{name}: {}", data["kind"].as_str().unwrap_or("crash")),
            };
            // The event's summary line (the fault, as the event shows it).
            let summary = data["summary"].as_str().unwrap_or("See the event for details.");
            on(Key::ApCrash, Changes, Severity::Medium, title, summary.to_string()).tagged(format!("crash:{dev}"))
        }
        EventKind::ApProcessRestarted => {
            let title = format!("{} restarted on {name}", data["proc"].as_str().unwrap_or("A process"));
            // Stored as a number (none when the AP sent none).
            let exited = data["exit_status"].as_i64().map_or_else(|| "It exited".to_string(), |c| format!("It exited with code {c}"));
            let message = format!("{exited} and was restarted by {}.", data["caller"].as_str().unwrap_or("the system"));
            on(Key::ApProcessRestarted, Changes, Severity::Low, title, message).tagged(format!("proc:{dev}"))
        }
        EventKind::ApUpgradeFailed => {
            let message = data["detail"].as_str().unwrap_or("The update did not complete.").to_string();
            on(Key::ApUpgradeFailed, Changes, Severity::Medium, format!("{name} firmware update failed"), message).link("/config?tab=firmware").tagged(format!("upgrade:{dev}"))
        }
        EventKind::ApUpgraded => {
            let title = format!("{name} updated to {}", data["to"].as_str().unwrap_or("new firmware"));
            let message = format!("From {}.", data["from"].as_str().unwrap_or("the previous version"));
            on(Key::ApUpgraded, Changes, Severity::Info, title, message).link("/config?tab=firmware").tagged(format!("upgrade:{dev}"))
        }
        EventKind::ConfigApplied => {
            let message = "The AP applied a configuration change.".into();
            on(Key::ConfigApplied, Changes, Severity::Info, format!("New settings applied on {name}"), message).link("/config").tagged(format!("config:{dev}"))
        }
        _ => return None,
    })
}

/// Health figures for one AP radio over the last window.
#[derive(Debug, Default, Clone, PartialEq)]
struct RadioHealth {
    /// Whether the radio's networks reported TX counters in the window.
    pub retries_reported: bool,
    /// `None`: not judged, as for the radio's channel use (it did not report through most of the window).
    pub retry_pct: Option<f64>,
    pub attempts: f64,
    pub utilisation: Option<f64>,
    pub interference: Option<f64>,
    /// Whether the radio reported its timeout counters in the window.
    pub timeouts_reported: bool,
    /// The higher of the driver's transmit and carrier-sense timeouts per second;
    /// `None` without them (older apctl data, a counter that only started again) or
    /// for a radio not judged.
    pub timeouts: Option<f64>,
}

/// One radio threshold, as judged for one radio.
struct Check {
    key: Key,
    /// The radio's figure (%); `None`: not judged this time.
    value: Option<f64>,
    /// Raised at or above this.
    raise_at: f64,
    /// Cleared below this.
    clear_at: f64,
    /// What is measured, as the alert names it.
    what: &'static str,
    /// The figure's unit, after the number.
    unit: &'static str,
}

/// Each radio threshold, with this radio's figure.
fn radio_checks(h: &RadioHealth) -> [Check; 4] {
    let check = |key, value, raise_at, clear_at, what, unit| Check { key, value, raise_at, clear_at, what, unit };
    [
        check(Key::HighRetries, h.retry_pct.filter(|_| h.attempts >= 500.0), 25.0, 20.0, "TX retries", "%"),
        check(Key::BusyChannel, h.utilisation, 80.0, 70.0, "channel utilisation", "%"),
        check(Key::Interference, h.interference, 50.0, 40.0, "interference", "%"),
        // A radio that keeps waiting for the air to clear, or gives up sending: the
        // official controller warns of possible interference above 10 a second, of
        // either kind, from one report to the next; here over the window.
        check(Key::RadioTimeouts, h.timeouts, 10.0, 5.0, "radio timeouts", "/s"),
    ]
}

/// The driver's timeout counters, for [`radio_health`].
const TIMEOUTS: [&str; 2] = ["tx_timeouts", "cs_timeouts"];

/// Whether a radio reported its timeout counters over the intervals that end in the
/// window, and the higher of its two rates: each counter's over the intervals it has,
/// leaving out those where it started again (the AP restarted), so that a radio that
/// reports only one is judged by that one. `None` without any such interval.
fn timeout_rate(samples: &crate::series::Samples, from: Ts) -> (bool, Option<f64>) {
    let (mut reported, mut counts, mut secs) = (false, [0.0; 2], [0.0; 2]);
    for d in crate::series::deltas(samples, from) {
        for i in 0..TIMEOUTS.len() {
            let Some(n) = d.inc(i) else { continue };
            reported = true;
            if !d.fell(i) {
                counts[i] += n;
                secs[i] += d.dt;
            }
        }
    }
    (reported, (0..TIMEOUTS.len()).filter(|&i| secs[i] > 0.0).map(|i| counts[i] / secs[i]).reduce(f64::max))
}

/// Each radio's channel use since `?1`, for [`radio_health`]. The upper bound
/// (`?2`, no limit) keeps SQLite on the `ts` index: with a lower bound alone it
/// reads every raw row kept, in radio order, to group them.
const RADIO_USE: &str = "SELECT mac, radio, AVG(cu_total), AVG(cu_interf), COUNT(*), MIN(ts), MAX(ts) FROM radio_stats WHERE ts >= ?1 AND ts <= ?2 GROUP BY mac, radio";

async fn radio_health(store: &Arc<Store>, now: Ts) -> anyhow::Result<HashMap<(Mac, String), RadioHealth>> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        store.read(Db::Metrics, |c| {
            let from = now - HEALTH_WINDOW;
            let mut out: HashMap<(Mac, String), RadioHealth> = HashMap::new();
            let mut stmt = c.prepare_cached(RADIO_USE)?;
            let rows = stmt.query_map([from, Ts::MAX], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<f64>>(2)?, r.get::<_, Option<f64>>(3)?, r.get::<_, i64>(4)?, r.get::<_, Ts>(5)?, r.get::<_, Ts>(6)?))
            })?;
            for row in rows {
                let (mac, radio, cu, interf, n, first, last) = row?;
                // Only judge a radio that reported through most of the window.
                // By time, not by count: an AP informs every 5 s per AP on the
                // site, so with many APs a window holds only a dozen reports.
                if n >= 3
                    && last - first >= HEALTH_WINDOW * 2 / 3
                    && let Ok(mac) = mac.parse()
                {
                    let h = out.entry((mac, radio)).or_default();
                    h.utilisation = cu;
                    h.interference = interf;
                }
            }
            // Timeouts, for the radios judged above.
            let spec = Spec { table: "radio_stats", key: "mac || ' ' || radio", extra: &["mac", "radio"], cols: &TIMEOUTS, only: None };
            for (ex, samples) in crate::series::load(c, spec, 0, from, now)?.values() {
                let Ok(mac) = ex[0].parse() else { continue };
                if let Some(h) = out.get_mut(&(mac, ex[1].clone())) {
                    (h.timeouts_reported, h.timeouts) = timeout_rate(samples, from);
                }
            }
            // Retries from the SSIDs' counters, counted as the other views count them,
            // judged only for a radio judged above: one back for a minute or two
            // (rebooted, or back from an outage) has not had them for the window.
            let spec = Spec { table: "vap_stats", key: "bssid", extra: &AP_BAND, cols: &Retries::COLS, only: None };
            let vaps = crate::series::load(c, spec, 0, from, now)?;
            for ((ap, band), t) in retry_totals(&vaps, crate::series::cols_at(&Retries::COLS, Retries::COLS), from) {
                let Ok(ap) = ap.parse() else { continue };
                let key = (ap, band.to_string());
                let covered = out.contains_key(&key);
                let h = out.entry(key).or_default();
                h.retries_reported = true;
                if covered {
                    h.attempts = t.attempts;
                    h.retry_pct = Some(t.pct());
                }
            }
            Ok(out)
        })
    })
    .await?
}

/// How many clients failed every connection attempt in the window.
async fn failing_clients(store: &Arc<Store>, now: Ts) -> anyhow::Result<usize> {
    let store = store.clone();
    // Parsing the reports and pairing fixups is CPU work: off the async workers too.
    tokio::task::spawn_blocking(move || {
        let events = store.read(Db::Config, |c| Ok(crate::connections::load_rows(c, now - HEALTH_WINDOW, Ts::MAX)?))?;
        Ok(crate::connections::failed_clients(&crate::connections::attempts(events)))
    })
    .await?
}

/// A stored alert, from a row selected as `id, ts, key, category, severity,
/// entity, title, message, link, tag, resolved_ts`; `None` for an alert of a
/// kind apctl no longer raises.
fn stored(r: &rusqlite::Row) -> rusqlite::Result<Option<Alert>> {
    let (key, cat, sev, entity): (String, String, String, String) = (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
    let Some((key, entity)) = Key::parse(&key).and_then(|k| Some((k, Entity::parse(k, &entity)?))) else { return Ok(None) };
    Ok(Some(Alert {
        id: r.get(0)?,
        ts: r.get(1)?,
        key,
        category: Category::parse(&cat).unwrap_or(Category::Changes),
        severity: Severity::parse(&sev).unwrap_or(Severity::Info),
        entity,
        title: r.get(6)?,
        message: r.get(7)?,
        link: r.get(8)?,
        tag: r.get(9)?,
        resolved_ts: r.get(10)?,
    }))
}

/// The severity of the "keeps dropping off" summary, the only `ap_offline`
/// alert raised with it: [`load_open`] tells the two kinds apart by it.
const FLAPPING: Severity = Severity::Medium;

/// What a previous run left (see [`load_open`]).
struct Left {
    /// The alerts still open.
    open: Vec<Alert>,
    /// The highest number a stored alert's id carries (`{ts}-{number}`).
    seq: u64,
    /// The AP offline alerts of the day before now, and the "keeps dropping off"
    /// ones from before it still open or resolved within it, oldest first: (AP,
    /// when, whether it was a "keeps dropping off" one, when it was resolved).
    offline: Vec<(Mac, Ts, bool, Option<Ts>)>,
    /// When each health alert closed within the cooldown before now last closed.
    cleared: Vec<(OpenKey, Ts)>,
}

/// What a previous run left, for [`Watcher::start`].
async fn load_open(store: &Arc<Store>, now: Ts) -> anyhow::Result<Left> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        store.read(Db::Config, |c| {
            // A "keeps dropping off" from before the day still tells which "is offline" of the day took its place (a full scan, once).
            let sql = "SELECT entity, ts, severity = ?2, resolved_ts FROM alerts WHERE key = 'ap_offline' AND (ts > ?1 OR (severity = ?2 AND (resolved_ts IS NULL OR resolved_ts > ?1))) ORDER BY ts";
            let mut stmt = c.prepare(sql)?;
            let offline = stmt
                .query_map(rusqlite::params![now - 86400, FLAPPING.as_str()], |r| Ok((r.get::<_, String>(0)?.parse().ok(), r.get(1)?, r.get(2)?, r.get(3)?)))?
                .filter_map(|r| r.map(|(mac, ts, flapping, resolved)| Some((mac?, ts, flapping, resolved))).transpose())
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let sql = "SELECT COALESCE(MAX(CAST(substr(id, instr(id, '-') + 1) AS INTEGER)), 0) FROM alerts";
            let seq = c.query_row(sql, [], |r| r.get::<_, i64>(0))?;
            // An alert of a kind apctl no longer raises can't be resolved: it is left as stored.
            let open = open_alerts(c)?;
            // Closed by its threshold or as no longer reported, as a run counts them (a full scan, once).
            let sql = "SELECT key, entity, MAX(resolved_ts) FROM alerts WHERE category = ?1 AND resolved_ts > ?2 GROUP BY key, entity";
            let mut stmt = c.prepare(sql)?;
            let cleared = stmt
                .query_map(rusqlite::params![Category::Health.as_str(), now - HEALTH_COOLDOWN], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Ts>(2)?)))?
                .filter_map(|r| r.map(|(k, e, ts)| Key::parse(&k).and_then(|k| Some(((k, Entity::parse(k, &e)?), ts)))).transpose())
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Left { open, seq: u64::try_from(seq).unwrap_or(0), offline, cleared })
        })
    })
    .await?
}

/// The open alerts' rows, through the partial index `alerts_open`.
const OPEN: &str = "FROM alerts WHERE resolved_ts IS NULL";

/// The alerts still open, but those of a kind apctl no longer raises, which can't
/// be resolved: they are left as stored (see [`stored`]).
fn open_alerts(c: &rusqlite::Connection) -> rusqlite::Result<Vec<Alert>> {
    let mut stmt = c.prepare_cached(&format!("SELECT id, ts, key, category, severity, entity, title, message, link, tag, resolved_ts {OPEN}"))?;
    stmt.query_map([], stored)?.filter_map(Result::transpose).collect()
}

/// Open health alerts to close: of radios not judged for [`HEALTH_STALE_CHECKS`]
/// checks in a row (`unjudged` counts them), or of APs no longer known.
fn stale_health(open: &HashMap<OpenKey, Alert>, judged: &HashSet<OpenKey>, unjudged: &mut HashMap<OpenKey, u32>, known: &HashSet<Mac>) -> Vec<OpenKey> {
    // A count is of checks in a row while open: an alert judged now, or closed
    // since (by its threshold too), starts from nothing if it opens again.
    unjudged.retain(|k, _| open.contains_key(k) && !judged.contains(k));
    let mut out = Vec::new();
    for k in open.keys() {
        // A radio's only: the site-wide one is judged every time.
        let Entity::Radio(mac, _) = &k.1 else { continue };
        if judged.contains(k) {
            continue;
        }
        let n = unjudged.entry(k.clone()).or_default();
        *n += 1;
        if *n >= HEALTH_STALE_CHECKS || !known.contains(mac) {
            out.push(k.clone());
        }
    }
    for k in &out {
        unjudged.remove(k);
    }
    out
}

/// The engine's side of the watcher's own event channel: alert-worthy events
/// only, so they are not lost among the log lines on the live broadcast. When
/// the watcher falls that far behind, events are dropped and counted.
#[derive(Clone)]
pub struct Sink {
    tx: mpsc::Sender<Event>,
    dropped: Arc<AtomicU64>,
}

impl Sink {
    /// Passes an event on if it may make an alert.
    pub fn offer(&self, ev: Event) {
        if !alertable(ev.kind) {
            return;
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.tx.try_send(ev) {
            let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            // The first drop, then every time the count doubles.
            if n.is_power_of_two() {
                tracing::warn!("the alert watcher is behind: {n} events dropped so far");
            }
        }
    }
}

/// How many alert-worthy events may wait for the watcher.
const QUEUE: usize = 1024;

/// The engine's sender and the watcher's receiver (see [`spawn`]).
pub fn channel() -> (Sink, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel(QUEUE);
    (Sink { tx, dropped: Default::default() }, rx)
}

/// The alert watcher: open alerts and what the checks remember between runs.
struct Watcher {
    book: Alerts,
    store: Arc<Store>,
    live: SharedLive,
    aps: ApWatch,
    /// When each health alert last cleared, for the cooldown.
    cleared: HashMap<OpenKey, Ts>,
    /// Checks in a row each open radio health alert was not judged in.
    unjudged: HashMap<OpenKey, u32>,
}

impl Watcher {
    /// A watcher with no alert open yet.
    fn new(store: Arc<Store>, writer: Writer, live: SharedLive, tx: broadcast::Sender<LiveMsg>) -> Watcher {
        Watcher { book: Alerts { writer, tx, seq: 0, open: HashMap::new() }, store, live, aps: ApWatch::default(), cleared: HashMap::new(), unjudged: HashMap::new() }
    }

    /// Starts with the alerts a previous run left open, the offline alerts it
    /// sent in the last day, which count towards today's limit, and the health
    /// alerts it closed within the cooldown, which are not raised again before it ends.
    /// `restored`: each AP's last contact as the engine restored it, taken before
    /// the engine ran (an AP that has informed since is no longer among the known ones).
    async fn start(store: Arc<Store>, writer: Writer, live: SharedLive, tx: broadcast::Sender<LiveMsg>, now: Ts, restored: &HashMap<Mac, Ts>) -> Watcher {
        let mut w = Watcher::new(store, writer, live, tx);
        w.aps.tz = w.site_tz();
        w.aps.started = now;
        match load_open(&w.store, now).await {
            Ok(Left { open, seq, offline, cleared }) => {
                w.book.seq = seq;
                w.cleared.extend(cleared);
                for a in open {
                    w.book.open.insert((a.key, a.entity.clone()), a);
                }
                // Each AP's last "keeps dropping off": when it was resolved, if it was.
                // Only those of the day count as drops; every "is offline" read is of the day.
                let mut flapping_until: HashMap<Mac, Option<Ts>> = HashMap::new();
                for (mac, ts, flapping, resolved) in offline {
                    if flapping {
                        if ts > now - 86400 {
                            w.aps.drops.entry(mac).or_default().push(ts);
                            w.aps.flapping_at.insert(mac, ts);
                        }
                        flapping_until.insert(mac, resolved);
                    } else {
                        // One raised as its "keeps dropping off" was resolved (a drop that lasted: both at one moment) is the same drop.
                        if flapping_until.remove(&mac) != Some(Some(ts)) {
                            w.aps.drops.entry(mac).or_default().push(ts);
                        }
                        w.aps.sent.entry(mac).or_default().push(ts);
                    }
                }
            }
            Err(e) => tracing::warn!("could not load the open alerts: {e:#}"),
        }
        // An AP already reported offline before a restart stays so, down since
        // its last contact the engine restored (the alert may have been raised
        // well after it, e.g. on the first check after a long stop). An "is offline"
        // still open reported that drop, however long ago: it is among those sent,
        // as a run keeps a down AP's (see `ApWatch::prune`), so the drop is not
        // reported again an hour on (`LASTING`).
        for (k, a) in &w.book.open {
            if let (Key::ApOffline, Entity::Ap(mac)) = k {
                let last_seen = restored.get(mac).copied().unwrap_or(i64::MAX);
                w.aps.down.insert(*mac, last_seen.min(a.ts - OFFLINE_AFTER));
                if a.severity != FLAPPING {
                    let sent = w.aps.sent.entry(*mac).or_default();
                    if !sent.contains(&a.ts) {
                        sent.insert(sent.partition_point(|t| *t < a.ts), a.ts);
                    }
                }
            }
        }
        w
    }

    /// An event as it happens: a one-off alert, if it deserves one.
    fn event(&mut self, now: Ts, e: &Event) {
        // Only events that may make an alert get here (see `alertable`).
        let name = |m: Mac| crate::series::ap_name_of(&self.live.read().unwrap(), &m).unwrap_or_else(|| m.to_string());
        if let Some(a) = from_event(e.kind, e.device_mac, &e.data, &name) {
            self.book.raise(now, a.resolved(now));
        }
    }

    /// The site's time zone, from the settings.
    fn site_tz(&self) -> Option<String> {
        self.live.read().unwrap().state.as_deref().and_then(crate::settings::timezone).map(str::to_string)
    }

    /// The jumps of the clock the engine has handled (`Adoption::jumps_handled`), which a status check is given.
    fn jump_mark(&self) -> JumpsHandled {
        self.live.read().unwrap().adoption.jumps_handled
    }

    /// A status check at the engine's time, if it has one, with the clocks read then
    /// (`read`) and the jumps the engine had handled read before them (`handled`). While it has
    /// none (a capture replayed) no check runs, and the first after it notes the clocks
    /// without judging a jump (see [`ApWatch::checked`]). After a jump the APs are judged
    /// again once the engine has handled it (see [`ApWatch::judges`]).
    fn status(&mut self, now: Option<Ts>, handled: JumpsHandled, read: clock::Reading) {
        let Some(now) = now else {
            self.aps.jumps.read(read, None, handled.count);
            self.aps.waiting = None;
            return;
        };
        match self.aps.checked(now, read, handled.count, &mut self.cleared).map(|j| j.by) {
            Some(by) if by > 0 => tracing::info!("the wall clock jumped ahead by about {by} s: APs not heard from since are given their time from now"),
            Some(by) => tracing::info!("the wall clock was set back by about {} s: the APs' silence and the alerts' limits are counted back with it", -by),
            None => {}
        }
        if self.aps.judges(read, handled) {
            self.status_tick(now);
        }
    }

    /// AP status: offline after a while without contact, back online.
    fn status_tick(&mut self, now: Ts) {
        self.aps.tz = self.site_tz();
        self.aps.prune(now);
        // `forgetting`: APs whose forget waits for their next inform (see `adopt::FORGET_TIMEOUT`),
        // which a silent one is not given: neither offline nor back while it lasts.
        let (seen, forgetting) = {
            let l = self.live.read().unwrap();
            let mut v: Vec<(Mac, Option<String>, Ts)> = l.devices.iter().map(|(m, d)| (*m, d.snapshot.ap.hostname.clone(), d.last_seen)).collect();
            for (m, k) in &l.known_devices {
                if !l.devices.contains_key(m) {
                    v.push((*m, k.hostname.clone(), k.last_seen));
                }
            }
            (v, l.adoption.forgetting.keys().copied().collect::<HashSet<Mac>>())
        };
        // APs neither reporting nor remembered (forgotten, replaced): their offline alert closes.
        let known: HashSet<Mac> = seen.iter().map(|(m, _, _)| *m).collect();
        let gone: Vec<Mac> = self
            .book
            .open
            .keys()
            .filter_map(|k| match k {
                (Key::ApOffline, Entity::Ap(m)) if !known.contains(m) => Some(*m),
                _ => None,
            })
            .collect();
        for mac in gone {
            self.book.resolve(now, &(Key::ApOffline, Entity::Ap(mac)), || "The AP is no longer managed.".into());
        }
        // Those without an open alert too (one past the day's limit): it would never come back to clear them.
        self.aps.down.retain(|m, _| known.contains(m));
        for (mac, name, last_seen) in seen.into_iter().filter(|(m, _, _)| !forgetting.contains(m)) {
            let name = name.unwrap_or_else(|| mac.to_string());
            let status = |key: Key, severity: Severity, title: String, message: String| Alert::for_device(key, Category::ApStatus, severity, mac, title, message).tagged(format!("ap-status:{mac}"));
            match self.aps.check(now, mac, last_seen) {
                Some(ApChange::Offline { last_seen }) => {
                    // A drop that lasted past the day's limit: its "keeps dropping off" gives way.
                    let k = (Key::ApOffline, Entity::Ap(mac));
                    if self.book.open.get(&k).is_some_and(|a| a.severity == FLAPPING) {
                        self.book.resolve(now, &k, || format!("Still offline after {}: reported on its own.", human(now - last_seen)));
                    }
                    let message = format!("No contact for {} (last seen {}).", human(now - last_seen), time_of_day(self.aps.tz.as_deref(), last_seen));
                    self.book.open(now, status(Key::ApOffline, Severity::High, format!("{name} is offline"), message));
                }
                Some(ApChange::Flapping { times }) => {
                    let message = format!("Offline {times} times in the last day; further drops today are not reported separately.");
                    self.book.open(now, status(Key::ApOffline, FLAPPING, format!("{name} keeps dropping off"), message));
                }
                Some(ApChange::Online { down_for, alerted }) => {
                    let note = format!("Back after {}.", human(down_for));
                    if self.book.resolve(now, &(Key::ApOffline, Entity::Ap(mac)), || note.clone()).is_some() || alerted {
                        self.book.raise(now, status(Key::ApOnline, Severity::Low, format!("{name} is back online"), note).resolved(now));
                    }
                }
                None => {}
            }
        }
    }

    /// Wi-Fi health over the last window: each radio, and clients failing to connect.
    async fn health_tick(&mut self, now: Ts) {
        // Clears past the cooldown no longer hold anything back (see `may_raise`).
        self.cleared.retain(|_, t| (0..HEALTH_COOLDOWN).contains(&(now - *t)));
        // Known: reporting, or remembered as status_tick counts them (an AP not heard
        // from yet after a restart keeps its alerts for the unjudged checks).
        let (online, known): (HashSet<Mac>, HashSet<Mac>) = {
            let l = self.live.read().unwrap();
            (l.devices.iter().filter(|(_, d)| d.online).map(|(m, _)| *m).collect(), l.devices.keys().chain(l.known_devices.keys()).copied().collect())
        };
        // Two databases, each read on a blocking thread of its own: side by side.
        let (radios, failing) = tokio::join!(radio_health(&self.store, now), failing_clients(&self.store, now));
        match radios {
            Ok(radios) => self.judge_radios(now, radios, &online, &known),
            Err(e) => tracing::warn!("radio health check failed: {e:#}"),
        }
        match failing {
            Ok(failing) => self.judge_connections(now, failing),
            Err(e) => tracing::warn!("connection health check failed: {e:#}"),
        }
    }

    /// Whether a health alert may be raised: not open, nor cleared within the
    /// cooldown (a clear "in the future", after the clock stepped back, is not).
    fn may_raise(&self, k: &OpenKey, now: Ts) -> bool {
        !self.book.open.contains_key(k) && self.cleared.get(k).is_none_or(|t| !(0..HEALTH_COOLDOWN).contains(&(now - t)))
    }

    /// Raises or clears each threshold of each online AP's radios, and closes
    /// the alerts of radios no longer judged.
    fn judge_radios(&mut self, now: Ts, radios: HashMap<(Mac, String), RadioHealth>, online: &HashSet<Mac>, known: &HashSet<Mac>) {
        let mut judged: HashSet<OpenKey> = HashSet::new();
        for ((mac, radio), h) in radios {
            if !online.contains(&mac) {
                continue;
            }
            for Check { key, value, raise_at, clear_at, what, unit } in radio_checks(&h) {
                let k = (key, Entity::Radio(mac, radio.clone()));
                let Some(v) = value else {
                    // Retries reported but not judged, for too little traffic or for not
                    // having reported through the window (just back), or timeouts reported
                    // but not judged (their counters only started again): an alert open
                    // for the radio stays as it is.
                    if (key == Key::HighRetries && h.retries_reported) || (key == Key::RadioTimeouts && h.timeouts_reported) {
                        judged.insert(k);
                    }
                    continue;
                };
                if v >= raise_at && self.may_raise(&k, now) {
                    let name = crate::series::ap_name_of(&self.live.read().unwrap(), &mac).unwrap_or_else(|| mac.to_string());
                    let title = format!("High {what} on {name} {}", band_name(&radio));
                    let message = format!("{what} has averaged {v:.0}{unit} over the last 15 minutes (alert at {raise_at:.0}{unit}).");
                    let tag = format!("health:{}:{}", key.as_str(), k.1);
                    self.book.open(now, Alert::new(key, Category::Health, Severity::Medium, k.1.clone(), title, message).link(format!("/devices/{mac}")).tagged(tag));
                } else if v < clear_at && self.book.resolve(now, &k, || format!("Back to normal: {what} {v:.0}{unit}.")).is_some() {
                    self.cleared.insert(k.clone(), now);
                }
                judged.insert(k);
            }
        }
        for k in stale_health(&self.book.open, &judged, &mut self.unjudged, known) {
            if self.book.resolve(now, &k, || "No longer reported: the radio or its AP stopped reporting.".into()).is_some() {
                self.cleared.insert(k, now);
            }
        }
    }

    /// Raises an alert when at least three clients failed every connection
    /// attempt in the window; clears it when none did.
    fn judge_connections(&mut self, now: Ts, failing: usize) {
        let k = (Key::ConnectFailures, Entity::Site);
        if failing >= 3 && self.may_raise(&k, now) {
            let message = "Every connection attempt these clients made in the last 15 minutes failed.".into();
            let a = Alert::new(Key::ConnectFailures, Category::Health, Severity::Medium, Entity::Site, format!("{failing} clients can't connect"), message);
            self.book.open(now, a.link("/clients?tab=attempts").tagged("health:connect_failures"));
        } else if failing == 0 && self.book.resolve(now, &k, || "Clients are connecting again.".into()).is_some() {
            self.cleared.insert(k, now);
        }
    }
}

/// Each known AP's last contact, as [`spawn`] takes it: read after the engine
/// restored them and before it runs.
pub fn last_contacts(live: &crate::engine::Live) -> HashMap<Mac, Ts> {
    live.known_devices.iter().map(|(m, k)| (*m, k.last_seen)).collect()
}

/// Starts the alert watcher, fed by the engine through `events` (see [`channel`]).
/// `restored` is [`last_contacts`].
/// It keeps the engine's time (see [`crate::shadow::Clock`]): in shadow mode a
/// lagging capture's, and while a capture is replayed it checks no AP's status
/// or health, whose stored figures are then of the capture's time (nor takes
/// the first status check after it for a jump of the clock); it makes
/// no alert of an event that is history, not news (`Clock::is_news`, by the
/// event's own time). An event's alert carries the event's own time. A jump
/// is told by the wall clock against the monotonic one (see [`ApWatch::checked`]).
pub fn spawn(store: Arc<Store>, writer: Writer, live: SharedLive, tx: broadcast::Sender<LiveMsg>, mut events: mpsc::Receiver<Event>, engine_clock: Arc<crate::shadow::Clock>, restored: HashMap<Mac, Ts>) {
    tokio::spawn(async move {
        let mut w = Watcher::start(store, writer, live, tx, engine_clock.now().unwrap_or_else(clock::now_ts), &restored).await;
        // Read after the start's reads, so that a jump before the first check is seen too.
        let mark = w.jump_mark();
        w.aps.jumps.read(clock::Reading::now(), engine_clock.now(), mark.count);
        let mut status = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(FIRST_CHECK as u64), Duration::from_secs(STATUS_EVERY as u64));
        let mut health = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(120), Duration::from_secs(60));
        loop {
            // Events wait in the channel while a check runs.
            tokio::select! {
                e = events.recv() => match e {
                    Some(e) => if engine_clock.is_news(e.ts) { w.event(e.ts, &e) },
                    None => return,
                },
                // The mark before the clocks: one the engine left for a jump after this reading is then never taken for one before it.
                _ = status.tick() => { let handled = w.jump_mark(); w.status(engine_clock.now(), handled, clock::Reading::now()) }
                _ = health.tick() => if let Some(now) = engine_clock.now() { w.health_tick(now).await },
            }
        }
    });
}

/// The time of day of `ts` in the site's time zone (UTC without one), as an
/// alert's message names it: the message is stored, so the UI cannot show it
/// in another zone.
fn time_of_day(tz: Option<&str>, ts: Ts) -> String {
    let zone = tz.filter(|z| apcfg::tz::posix(z).is_some()).unwrap_or("UTC");
    let (_, minute) = clock::local(Some(zone), ts);
    format!("{:02}:{:02} {zone}", minute / 60, minute % 60)
}

#[derive(Deserialize)]
pub struct ListQuery {
    limit: Option<usize>,
}

/// Recent alerts, newest first: by time, then as stored.
const LIST: &str = "SELECT id, ts, key, category, severity, entity, title, message, link, tag, resolved_ts, read FROM alerts ORDER BY ts DESC, rowid DESC LIMIT ?1";

/// An alert as listed: whether it was read too.
#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    alert: Alert,
    read: bool,
}

/// Whether a stored alert is of a kind apctl still raises, as [`stored`] reads it.
fn known(key: &str, entity: &str) -> bool {
    Key::parse(key).is_some_and(|k| Entity::parse(k, entity).is_some())
}

/// The `limit` most recent alerts, newest first, with the unread count and the
/// counts of all open alerts (`open`) and of the high ones among them (`open_high`,
/// which turn the bell red). One of a kind apctl no longer raises is left out of
/// the list and of all three counts (see [`stored`]).
fn recent(c: &rusqlite::Connection, limit: i64) -> anyhow::Result<Value> {
    let mut stmt = c.prepare_cached(LIST)?;
    let rows = stmt
        .query_map([limit], |r| Ok(match stored(r)? {
            Some(alert) => Some(Listed { alert, read: r.get::<_, i64>(11)? != 0 }),
            None => None,
        }))?
        .filter_map(Result::transpose)
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // Counted, not built: of a kind apctl still raises, as `stored` reads them. Unread
    // ones pile up until the bell is opened, so each kind and entity is read once.
    let mut unread = 0;
    let mut stmt = c.prepare_cached("SELECT key, entity, COUNT(*) FROM alerts WHERE read = 0 GROUP BY key, entity")?;
    let mut q = stmt.query([])?;
    while let Some(r) = q.next()? {
        if known(r.get_ref(0)?.as_str()?, r.get_ref(1)?.as_str()?) {
            unread += r.get::<_, i64>(2)?;
        }
    }
    let (mut open, mut open_high) = (0, 0);
    let mut stmt = c.prepare_cached(&format!("SELECT key, entity, severity {OPEN}"))?;
    let mut q = stmt.query([])?;
    while let Some(r) = q.next()? {
        if known(r.get_ref(0)?.as_str()?, r.get_ref(1)?.as_str()?) {
            open += 1;
            open_high += usize::from(Severity::parse(r.get_ref(2)?.as_str()?) == Some(Severity::High));
        }
    }
    Ok(json!({ "alerts": rows, "unread": unread, "open": open, "open_high": open_high }))
}

/// GET /api/alerts: recent alerts, newest first, with the unread and open counts ([`recent`]).
pub async fn list(State(s): State<AppState>, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500) as i64;
    Ok(Json(crate::api::read(&s.store, Db::Config, move |c| recent(c, limit)).await?))
}

/// POST /api/alerts/read: marks every alert read.
pub async fn mark_read(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    // Straight to the database: the engine's queue is for what changes its state.
    s.writer.exec(Db::Config, "UPDATE alerts SET read = 1 WHERE read = 0", vec![]);
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::{TestDir, TestStore, flushed};

    #[test]
    fn offline_after_four_minutes_and_at_most_twice_a_day() {
        let mut w = ApWatch::default();
        let ap: Mac = "02:00:00:3c:52:bc".parse().unwrap();
        // Missing for 3 minutes: nothing.
        assert_eq!(w.check(1000, ap, 1000 - 180), None);
        // 4 minutes: offline.
        assert_eq!(w.check(1000, ap, 1000 - 240), Some(ApChange::Offline { last_seen: 760 }));
        assert_eq!(w.check(1030, ap, 760), None, "reported once");
        // Back after 5 minutes.
        assert_eq!(w.check(1060, ap, 1059), Some(ApChange::Online { down_for: 1060 - 760, alerted: true }));
        // Second drop the same day: reported.
        assert!(matches!(w.check(2000, ap, 1700), Some(ApChange::Offline { .. })));
        w.check(2100, ap, 2099);
        // Third: summarised once as flapping, fourth: silent.
        assert_eq!(w.check(3000, ap, 2700), Some(ApChange::Flapping { times: 3 }));
        w.check(3100, ap, 3099);
        assert_eq!(w.check(4000, ap, 3700), None);
        // The next day it is reported again.
        w.check(4100, ap, 4099);
        assert!(matches!(w.check(1000 + 90_000, ap, 1000 + 90_000 - 300), Some(ApChange::Offline { .. })));
    }

    #[test]
    fn a_drop_past_the_days_limit_is_reported_once_it_lasts_an_hour() {
        let mut w = ApWatch::default();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        for t in [1000, 2000] {
            w.check(t, ap, t - 300);
            w.check(t + 100, ap, t + 99);
        }
        // A short third drop: summarised, never reported on its own.
        assert_eq!(w.check(3000, ap, 2700), Some(ApChange::Flapping { times: 3 }));
        assert_eq!(w.check(3600, ap, 2700), None);
        assert_eq!(w.check(3700, ap, 3699), Some(ApChange::Online { down_for: 1000, alerted: false }));
        // A fourth that lasts: silent at first, offline an hour after its last contact, once.
        assert_eq!(w.check(4100, ap, 3800), None);
        assert_eq!(w.check(3800 + LASTING - 30, ap, 3800), None);
        assert_eq!(w.check(3800 + LASTING, ap, 3800), Some(ApChange::Offline { last_seen: 3800 }));
        assert_eq!(w.check(3800 + LASTING + 30, ap, 3800), None);
        assert_eq!(w.check(9000, ap, 8999), Some(ApChange::Online { down_for: 9000 - 3800, alerted: true }));
    }

    #[test]
    fn keeps_dropping_off_counts_every_drop_of_the_last_day() {
        let mut w = ApWatch::default();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let hour = 3600;
        // Drops every hour from 10:00 to 20:00: two alerted, one summarised, eight silent.
        for h in 10..=20 {
            w.check(h * hour, ap, h * hour - 300);
            w.check(h * hour + 100, ap, h * hour + 99);
        }
        // 09:00 the next day: the alerted drops are still within the day, so it is summarised, with all twelve.
        let next = 86400 + 9 * hour;
        w.prune(next);
        assert_eq!(w.check(next, ap, next - 300), Some(ApChange::Flapping { times: 12 }));
    }

    #[test]
    fn days_and_times_of_day_are_the_sites() {
        // 2026-01-15 22:30 UTC is 23:30 in Berlin; 23:30 UTC is the next day there.
        let (t, ap): (Ts, Mac) = (1_768_516_200, "02:00:00:00:00:01".parse().unwrap());
        assert_eq!((time_of_day(None, t), time_of_day(Some("Europe/Berlin"), t)), ("22:30 UTC".to_string(), "23:30 Europe/Berlin".to_string()));
        assert_eq!(time_of_day(Some("Mars/Olympus"), t), "22:30 UTC", "a zone apctl does not know");
        let mut w = ApWatch { tz: Some("Europe/Berlin".into()), ..Default::default() };
        for at in [t - 3000, t - 2000] {
            w.check(at, ap, at - 300);
            w.check(at + 100, ap, at + 99);
        }
        assert_eq!(w.check(t, ap, t - 300), Some(ApChange::Flapping { times: 3 }));
        w.check(t + 100, ap, t + 99);
        // An hour on, midnight has passed in Berlin (not in UTC): "keeps dropping off" may be sent again.
        w.prune(t + 3600);
        assert!(w.flapping_at.is_empty());
        assert_eq!(w.check(t + 3600, ap, t + 3300), Some(ApChange::Flapping { times: 4 }), "four drops within the last day");
    }

    #[test]
    fn a_step_back_across_midnight_keeps_the_days_keeps_dropping_off() {
        // Summarised at 00:10, then the clock is set 30 minutes back, to 23:40 the day before: the summary is that day's.
        let (midnight, ap): (Ts, Mac) = (20 * 86400, "02:00:00:00:00:01".parse().unwrap());
        let mut w = ApWatch::default();
        for at in [midnight - 3000, midnight - 2000] {
            w.check(at, ap, at - 300);
            w.check(at + 100, ap, at + 99);
        }
        assert_eq!(w.check(midnight + 600, ap, midnight + 300), Some(ApChange::Flapping { times: 3 }));
        w.check(midnight + 700, ap, midnight + 699);
        let (base, mut cleared) = (std::time::Instant::now(), HashMap::new());
        w.checked(midnight + 710, clock::Reading::awake(midnight + 710, base), 0, &mut cleared);
        const BACK: Ts = -1800;
        let jump = w.checked(midnight + 740 + BACK, clock::Reading::awake(midnight + 740 + BACK, base + Duration::from_secs(30)), 0, &mut cleared);
        assert_eq!(jump.map(|j| j.by), Some(BACK));
        assert_eq!(w.flapping_at[&ap], midnight + 600 + BACK);
        // A fourth drop before midnight: the day has had its "keeps dropping off".
        let now = midnight - 600;
        w.prune(now);
        assert_eq!(w.check(now, ap, now - 300), None);
    }

    #[test]
    fn what_an_ap_watch_remembers_lasts_a_day() {
        let mut w = ApWatch::default();
        let (a, b): (Mac, Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        for t in [1000, 2000, 3000] {
            w.check(t, a, t - 300);
            w.check(t + 100, a, t + 99);
        }
        assert_eq!(w.check(5000, b, 4700), Some(ApChange::Offline { last_seen: 4700 }));
        // Within the day the limit holds, pruned or not.
        w.prune(4000);
        assert_eq!(w.check(4000, a, 3700), None, "reported twice and summarised once today");
        w.check(4100, a, 4099);
        // A day on, only the AP still offline is remembered: its return is reported as alerted.
        w.prune(5000 + 86400);
        assert!(w.sent.keys().eq([&b]) && w.flapping_at.is_empty());
        assert_eq!(w.check(5000 + 86400, b, 5000 + 86400), Some(ApChange::Online { down_for: 86400 + 300, alerted: true }));
    }

    #[test]
    fn events_that_deserve_an_alert() {
        let aa: Mac = "02:00:00:00:00:aa".parse().unwrap();
        let name = |m: Mac| if m == aa { "Garage".to_string() } else { m.to_string() };
        let t = from_event(EventKind::NetworkThreat, Some(aa), &json!({ "kind": "impersonation", "severity": "high", "bssid": "02:00:00:00:00:01", "essid": "Home", "detail": "x" }), &name).unwrap();
        assert_eq!((t.category, t.severity, t.title.as_str()), (Category::Security, Severity::High, "Suspicious network: \"Home\""));
        assert_eq!((t.entity.to_string().as_str(), t.tag.as_str(), t.link.as_deref()), ("impersonation/02:00:00:00:00:01", "threat:impersonation:02:00:00:00:00:01", Some("/radios?tab=rogue")));
        let j = json!(t);
        assert_eq!((j["category"].as_str(), j["severity"].as_str()), (Some("security"), Some("high")), "named as before");
        assert!(from_event(EventKind::NetworkThreat, Some(aa), &json!({ "severity": "low" }), &name).is_none(), "low findings only show in the list");
        let r = from_event(EventKind::ApRestarted, Some(aa), &json!({ "uptime": 7200 }), &name).unwrap();
        assert_eq!((r.title.as_str(), r.message.as_str()), ("Garage restarted", "It had been up for 2.0 h."));
        assert_eq!((r.link.as_deref(), r.tag.as_str()), (Some("/devices/02:00:00:00:00:aa"), "restart:02:00:00:00:00:aa"));
        let u = from_event(EventKind::ApUpgraded, Some(aa), &json!({ "to": "8.8.12" }), &name).unwrap();
        assert_eq!((u.link.as_deref(), u.tag.as_str(), u.severity), (Some("/config?tab=firmware"), "upgrade:02:00:00:00:00:aa", Severity::Info));
        assert!(from_event(EventKind::ClientConnected, Some(aa), &json!({}), &name).is_none());
        // A process restart's exit code, stored as a number.
        for (status, want) in [(json!(1), "It exited with code 1 and was restarted by procd."), (json!(null), "It exited and was restarted by procd.")] {
            let p = from_event(EventKind::ApProcessRestarted, Some(aa), &json!({ "proc": "hostapd", "exit_status": status, "caller": "procd" }), &name).unwrap();
            assert_eq!((p.title.as_str(), p.message.as_str()), ("hostapd restarted on Garage", want));
        }
        let p = from_event(EventKind::ApProcessRestarted, Some(aa), &json!({}), &name).unwrap();
        assert_eq!((p.title.as_str(), p.message.as_str()), ("A process restarted on Garage", "It exited and was restarted by the system."));
        // Exactly the kinds the engine passes on can make an alert.
        for &kind in EventKind::ALL {
            assert_eq!(from_event(kind, Some(aa), &json!({ "severity": "high" }), &name).is_some(), alertable(kind), "{kind}");
        }
        // An AP's alert needs the AP: a crash line from anyone else makes none.
        let panic = json!({ "kind": "kernel panic", "lines": ["Kernel panic"] });
        assert!(from_event(EventKind::ApCrash, None, &panic, &name).is_none());
        assert_eq!(from_event(EventKind::ApCrash, Some(aa), &panic, &name).unwrap().title, "Garage: kernel panic");
        // A crash quotes its summary line.
        let crash = |data: Value| from_event(EventKind::ApCrash, Some(aa), &data, &name).unwrap().message;
        let lines = json!(["[  1.0] booting", "[  9.2] Internal error: Oops: 17 [#1]", "[  9.3] PC is at x"]);
        assert_eq!(crash(json!({ "kind": "oops", "lines": lines, "summary": "[  9.2] Internal error: Oops: 17 [#1]" })), "[  9.2] Internal error: Oops: 17 [#1]");
        assert_eq!(crash(json!({ "kind": "oops" })), "See the event for details.");
        assert!(from_event(EventKind::NetworkThreat, None, &json!({ "severity": "high" }), &name).is_some());
    }

    #[test]
    fn a_threat_alert_is_as_urgent_as_its_finding() {
        use crate::threats::Severity as Threat;
        let name = |m: Mac| m.to_string();
        // As the threat watcher writes the event: the finding's severity by name.
        let event = |s: Threat| from_event(EventKind::NetworkThreat, None, &json!({ "severity": s, "kind": "lookalike", "bssid": "02:00:00:00:00:01" }), &name);
        assert_eq!(event(Threat::High).unwrap().severity, Severity::High);
        assert_eq!(event(Threat::Medium).unwrap().severity, Severity::Medium);
        assert!(event(Threat::Low).is_none(), "a low finding is only listed");
        assert_eq!(Threat::ALL.iter().map(|&s| Severity::from(s).as_str()).collect::<Vec<_>>(), ["high", "medium", "low"]);
        // Both are written by name, as before.
        assert_eq!((json!(Threat::ALL), json!(Severity::Info)), (json!(["high", "medium", "low"]), json!("info")));
        assert!(Threat::High < Threat::Medium && Threat::Medium < Threat::Low, "sorts most serious first");
        assert_eq!((json!(EventKind::NetworkThreat), EventKind::NetworkThreat.to_string()), (json!("network_threat"), "network_threat".to_string()));
    }

    /// A watcher on a store of its own, its live messages, and the store's directory.
    fn watcher() -> (Watcher, broadcast::Receiver<LiveMsg>, TestDir) {
        let t = TestStore::new("alerts");
        let (tx, rx) = broadcast::channel(64);
        (Watcher::new(t.store, t.writer, Default::default(), tx), rx, t.dir)
    }

    /// Checks the AP status every [`STATUS_EVERY`] from `from` to `to`, as the watcher does.
    fn checks(w: &mut Watcher, from: Ts, to: Ts) {
        for now in (from..=to).step_by(STATUS_EVERY as usize) {
            w.status_tick(now);
        }
    }

    /// A status check at the engine's time `now`, with the wall clock at `wall` and the
    /// monotonic clock `mono` seconds after `base`.
    fn check_at(w: &mut Watcher, base: std::time::Instant, now: Ts, wall: Ts, mono: Ts) {
        let handled = w.jump_mark();
        w.status(Some(now), handled, clock::Reading::awake(wall, base + Duration::from_secs(mono as u64)));
    }

    /// The engine handles a jump of the clock at the wall clock `wall`, the monotonic clock `mono` seconds after `base`.
    fn handled(w: &Watcher, base: std::time::Instant, wall: Ts, mono: Ts) {
        w.live.write().unwrap().adoption.jumps_handled.note(Some(clock::Reading::awake(wall, base + Duration::from_secs(mono as u64))));
    }

    /// What live subscribers were told: (action, alert key).
    fn told(rx: &mut broadcast::Receiver<LiveMsg>) -> Vec<(&'static str, &'static str)> {
        let mut out = Vec::new();
        while let Ok(LiveMsg::Alert(m)) = rx.try_recv() {
            out.push((m.action, m.alert.key.as_str()));
        }
        out
    }

    #[tokio::test]
    async fn events_reach_the_watcher_on_their_own_channel() {
        let (sink, mut events) = channel();
        let ev = |kind| Event { ts: 0, kind, device_mac: "02:00:00:00:00:01".parse().ok(), client_mac: None, data: json!({ "uptime": 60 }) };
        // Only what may make an alert is passed on.
        sink.offer(ev(EventKind::ClientConnected));
        sink.offer(ev(EventKind::ApRestarted));
        let e = events.recv().await.unwrap();
        assert_eq!(e.kind, EventKind::ApRestarted);
        assert!(events.try_recv().is_err());
        // A full queue drops and counts.
        for _ in 0..QUEUE + 3 {
            sink.offer(ev(EventKind::ApRestarted));
        }
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 3);
        let (mut w, mut rx, _dir) = watcher();
        w.event(100, &e);
        assert_eq!(told(&mut rx), [("raised", "ap_restarted")]);
        assert!(w.book.open.is_empty(), "a one-off notice, raised resolved");
    }

    #[tokio::test]
    async fn alert_ids_are_never_reused_and_list_newest_first() {
        let (mut w, _rx, _dir) = watcher();
        let notice = || Alert::new(Key::ApRestarted, Category::Changes, Severity::Low, Entity::Ap("02:00:00:00:00:aa".parse().unwrap()), "t".into(), "m".into());
        for _ in 0..11 {
            w.book.raise(1000, notice());
        }
        flushed(&w.book.writer);
        // A restart within the same second carries on from the stored ids.
        let mut again = Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, 2000, &HashMap::new()).await;
        let last = again.book.raise(1000, notice());
        assert_eq!(last.id, "1000-12");
        flushed(&w.book.writer);
        let ids: Vec<String> = w.store.read(Db::Config, |c| Ok(c.prepare(LIST)?.query_map([100], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)).unwrap();
        assert_eq!(ids.len(), 12, "none overwritten");
        assert_eq!((ids[0].as_str(), ids[1].as_str(), ids[2].as_str()), ("1000-12", "1000-11", "1000-10"));
        // Were an id used again, the alert stored under it would stay.
        again.book.seq = 0;
        again.book.raise(1000, Alert { title: "other".into(), ..notice() });
        flushed(&w.book.writer);
        let titles: Vec<String> = w.store.read(Db::Config, |c| Ok(c.prepare("SELECT title FROM alerts")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)).unwrap();
        assert!(titles.len() == 12 && titles.iter().all(|t| t == "t"), "{titles:?}");
    }

    #[tokio::test]
    async fn a_restart_keeps_the_offline_alerts_of_the_day() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let offline = |severity| Alert::for_device(Key::ApOffline, Category::ApStatus, severity, ap, "t".into(), "m".into());
        // Two drops reported, the AP back after each.
        w.book.raise(1000, offline(Severity::High).resolved(1060));
        w.book.raise(2000, offline(Severity::High).resolved(2100));
        flushed(&w.book.writer);
        let none = HashMap::new();
        let restart = |now| Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, now, &none);
        // The third drop is summarised, as without the restart.
        let mut again = restart(2700).await;
        assert_eq!(again.aps.check(3000, ap, 2700), Some(ApChange::Flapping { times: 3 }));
        // Had it lasted, it would have been reported an hour after the restart (here also its last contact).
        let mut lasting = restart(2700).await;
        lasting.aps.check(3000, ap, 2700);
        assert_eq!(lasting.aps.check(2700 + LASTING, ap, 2700), Some(ApChange::Offline { last_seen: 2700 }));
        again.book.raise(3000, offline(FLAPPING).resolved(3100));
        flushed(&w.book.writer);
        // The fourth is not reported, even after another restart.
        assert_eq!(restart(3700).await.aps.check(4000, ap, 3700), None);
        // A day after the first two, a drop is reported again.
        assert!(matches!(restart(90_700).await.aps.check(91_000, ap, 90_700), Some(ApChange::Offline { .. })));
    }

    #[tokio::test]
    async fn after_a_restart_a_lasting_drop_counts_once() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let offline = |severity| Alert::for_device(Key::ApOffline, Category::ApStatus, severity, ap, "t".into(), "m".into());
        // Two drops reported; the third summarised, and reported an hour on in its place; the AP back at 7000.
        w.book.raise(1000, offline(Severity::High).resolved(1060));
        w.book.raise(2000, offline(Severity::High).resolved(2100));
        w.book.raise(3000, offline(FLAPPING).resolved(6600));
        w.book.raise(6600, offline(Severity::High).resolved(7000));
        flushed(&w.book.writer);
        let live: SharedLive = Default::default();
        live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 86_450, ..Default::default() });
        let mut again = Watcher::start(w.store.clone(), w.book.writer.clone(), live, broadcast::channel(4).0, 86_400, &HashMap::new()).await;
        assert_eq!(again.aps.drops[&ap], [1000, 2000, 3000]);
        // The next day, within a day of the first: summarised with the three drops and this one.
        checks(&mut again, 86_400 + FIRST_CHECK, 86_700);
        let a = &again.book.open[&(Key::ApOffline, Entity::Ap(ap))];
        assert_eq!((a.severity, a.message.as_str()), (FLAPPING, "Offline 4 times in the last day; further drops today are not reported separately."));
    }

    #[tokio::test]
    async fn after_a_restart_a_drop_after_a_summarised_one_counts_on_its_own() {
        let (mut w, _rx, _dir) = watcher();
        let (a, b): (Mac, Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        let offline = |ap, severity| Alert::for_device(Key::ApOffline, Category::ApStatus, severity, ap, "t".into(), "m".into());
        for ap in [a, b] {
            w.book.raise(1000, offline(ap, Severity::High).resolved(1060));
            w.book.raise(2000, offline(ap, Severity::High).resolved(2100));
        }
        // The third drop summarised, the AP back at 3500; a fourth that lasted, reported at 8000.
        w.book.raise(3000, offline(a, FLAPPING).resolved(3500));
        w.book.raise(8000, offline(a, Severity::High));
        // The same, but the clock stepped back between the two: the summary resolved after the fourth was reported.
        w.book.raise(3000, offline(b, FLAPPING).resolved(9000));
        w.book.raise(8000, offline(b, Severity::High).resolved(9500));
        flushed(&w.book.writer);
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, 10_000, &HashMap::new()).await;
        for ap in [a, b] {
            assert_eq!(again.aps.drops[&ap], [1000, 2000, 3000, 8000], "{ap}");
            assert_eq!(again.aps.sent[&ap], [1000, 2000, 8000], "{ap}");
        }
    }

    #[tokio::test]
    async fn after_a_restart_a_day_old_summary_still_takes_its_lasting_drop() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let offline = |severity| Alert::for_device(Key::ApOffline, Category::ApStatus, severity, ap, "t".into(), "m".into());
        // The third drop summarised at 3000 and reported an hour on in its place.
        w.book.raise(1000, offline(Severity::High).resolved(1060));
        w.book.raise(2000, offline(Severity::High).resolved(2100));
        w.book.raise(3000, offline(FLAPPING).resolved(6600));
        w.book.raise(6600, offline(Severity::High).resolved(7000));
        flushed(&w.book.writer);
        // A day after the summary, but not yet after its report: the drop is over a day old, and no other drop is counted.
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, 3000 + 86_400 + 600, &HashMap::new()).await;
        assert_eq!(again.aps.drops.get(&ap), None);
        assert_eq!(again.aps.sent[&ap], [6600]);
        assert_eq!(again.aps.flapping_at.get(&ap), None);
    }

    #[tokio::test]
    async fn a_restart_keeps_the_health_cooldown() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let busy = (Key::BusyChannel, Entity::Radio(ap, "na".into()));
        let site = (Key::ConnectFailures, Entity::Site);
        // A busy channel raised and cleared twice, the last time at 20 000; clients failing, cleared long before.
        for (at, k) in [(1000, &site), (10_000, &busy), (20_000, &busy)] {
            w.book.open(at, Alert::new(k.0, Category::Health, Severity::Medium, k.1.clone(), "t".into(), "m".into()));
            w.book.resolve(at + 60, k, || "Back to normal.".into());
        }
        flushed(&w.book.writer);
        let now = 1060 + HEALTH_COOLDOWN + 100;
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, now, &HashMap::new()).await;
        assert_eq!(again.cleared.iter().collect::<Vec<_>>(), [(&busy, &20_060)], "the last clear, within the cooldown");
        assert!(!again.may_raise(&busy, now) && again.may_raise(&busy, 20_060 + HEALTH_COOLDOWN) && again.may_raise(&site, now));
    }

    #[tokio::test]
    async fn an_ap_not_heard_from_since_a_restart_is_given_its_time_from_then() {
        let (w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let live: SharedLive = Default::default();
        let known = crate::engine::KnownDevice { last_seen: 1000, ..Default::default() };
        live.write().unwrap().known_devices.insert(ap, known);
        // apctl was away for an hour: the checks from 90 s in do not call it offline yet,
        // nor 4 minutes in, while the engine still lists it as online.
        let restored = last_contacts(&live.read().unwrap());
        let mut again = Watcher::start(w.store.clone(), w.book.writer.clone(), live, w.book.tx.clone(), 4600, &restored).await;
        checks(&mut again, 4690, 4600 + UNHEARD_AFTER - STATUS_EVERY);
        assert!(told(&mut rx).is_empty());
        // Still silent when the engine lists it offline: offline, since its real last contact.
        again.status_tick(4600 + UNHEARD_AFTER);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        assert!(again.book.open[&(Key::ApOffline, Entity::Ap(ap))].message.starts_with("No contact for 66 min"), "{}", again.book.open[&(Key::ApOffline, Entity::Ap(ap))].message);
        assert_eq!(again.aps.down.get(&ap), Some(&1000));
    }

    #[tokio::test]
    async fn an_ap_down_over_a_restart_is_back_after_its_whole_absence() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        // Last heard at 1000; apctl was stopped, and the first check after it came back raised the alert.
        w.book.open(90_000, Alert::for_device(Key::ApOffline, Category::ApStatus, Severity::High, ap, "t".into(), "m".into()));
        flushed(&w.book.writer);
        let live: SharedLive = Default::default();
        let known = crate::engine::KnownDevice { last_seen: 1000, offline: true, ..Default::default() };
        live.write().unwrap().known_devices.insert(ap, known);
        let restored = last_contacts(&live.read().unwrap());
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), live.clone(), broadcast::channel(4).0, 91_000, &restored).await;
        assert_eq!(again.aps.down.get(&ap), Some(&1000));
        // Also when the AP has informed (and so left the known ones) before the watcher started:
        // its last contact is the one restored before the engine ran.
        live.write().unwrap().known_devices.clear();
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), live, broadcast::channel(4).0, 91_000, &restored).await;
        assert_eq!(again.aps.down.get(&ap), Some(&1000));
        // Nothing restored of it: the alert's time stands for the last contact.
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, 91_000, &HashMap::new()).await;
        assert_eq!(again.aps.down.get(&ap), Some(&(90_000 - OFFLINE_AFTER)));
    }

    #[tokio::test]
    async fn an_ap_still_down_after_a_restart_stays_alerted() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        w.book.open(1240, Alert::for_device(Key::ApOffline, Category::ApStatus, Severity::High, ap, "t".into(), "m".into()));
        flushed(&w.book.writer);
        let live: SharedLive = Default::default();
        live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 1000, offline: true, ..Default::default() });
        let restored = last_contacts(&live.read().unwrap());
        let mut again = Watcher::start(w.store.clone(), w.book.writer.clone(), live.clone(), w.book.tx.clone(), 5000, &restored).await;
        told(&mut rx);
        // Not heard from through the start's grace and past it: no "back online", no second offline alert.
        for now in [5090, 5300, 5400, 6000] {
            again.status_tick(now);
        }
        assert!(told(&mut rx).is_empty());
        assert!(again.book.open.contains_key(&(Key::ApOffline, Entity::Ap(ap))));
        // Heard again: back, after its whole absence.
        live.write().unwrap().known_devices.get_mut(&ap).unwrap().last_seen = 6020;
        again.status_tick(6030);
        assert_eq!(told(&mut rx), [("resolved", "ap_offline"), ("raised", "ap_online")]);
    }

    #[tokio::test]
    async fn an_ap_down_for_days_with_its_alert_open_is_not_reported_again_after_a_restart() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        w.book.open(1240, Alert::for_device(Key::ApOffline, Category::ApStatus, Severity::High, ap, "t".into(), "m".into()));
        flushed(&w.book.writer);
        let live: SharedLive = Default::default();
        live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 1000, offline: true, ..Default::default() });
        let restored = last_contacts(&live.read().unwrap());
        // Two days on, apctl restarts; the AP is still silent an hour after that and more.
        let start = 1240 + 2 * 86_400;
        let mut again = Watcher::start(w.store.clone(), w.book.writer.clone(), live, w.book.tx.clone(), start, &restored).await;
        told(&mut rx);
        let sent = again.aps.sent.clone();
        checks(&mut again, start + FIRST_CHECK, start + LASTING + 2 * STATUS_EVERY);
        assert!(told(&mut rx).is_empty());
        assert_eq!(again.aps.sent, sent);
        assert_eq!(again.aps.sent[&ap], [1240]);
    }

    #[tokio::test]
    async fn an_ap_not_heard_from_since_startup_is_named_by_its_stored_hostname() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let known = crate::engine::KnownDevice { last_seen: 1000, hostname: Some("Garage".into()), ..Default::default() };
        w.live.write().unwrap().known_devices.insert(ap, known);
        w.status_tick(1000 + OFFLINE_AFTER);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        assert_eq!(w.book.open[&(Key::ApOffline, Entity::Ap(ap))].title, "Garage is offline");
    }

    #[tokio::test]
    async fn a_forgotten_ap_is_forgotten_even_when_its_drop_was_not_reported() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let known = crate::engine::KnownDevice { last_seen: 1000, ..Default::default() };
        w.live.write().unwrap().known_devices.insert(ap, known);
        // Past the day's limit, and "keeps dropping off" already sent today: no alert, but it counts as down.
        let now = 1000 + OFFLINE_AFTER;
        w.aps.sent.insert(ap, vec![now - 600, now - 300]);
        w.aps.flapping_at.insert(ap, now - 200);
        w.status_tick(now);
        assert!(told(&mut rx).is_empty() && w.aps.down.contains_key(&ap));
        // Forgotten: nothing of it is kept, and a day on not even its alerts' times.
        w.live.write().unwrap().known_devices.clear();
        w.status_tick(now + 30);
        assert!(w.aps.down.is_empty());
        w.status_tick(now + 86400);
        assert!(w.aps.sent.is_empty() && w.aps.flapping_at.is_empty());
    }

    #[tokio::test]
    async fn an_ap_being_forgotten_is_not_reported_offline() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 1000, ..Default::default() });
        // Forget pressed a minute after its last inform; it stays silent until the forget is finished.
        w.live.write().unwrap().adoption.forgetting.insert(ap, 1060);
        checks(&mut w, 1030, 1060 + crate::adopt::FORGET_TIMEOUT);
        assert!(told(&mut rx).is_empty() && w.aps.down.is_empty());
        // Out of the list again: judged as any other AP.
        w.live.write().unwrap().adoption.forgetting.clear();
        w.status_tick(1060 + crate::adopt::FORGET_TIMEOUT + STATUS_EVERY);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
    }

    #[tokio::test]
    async fn a_lasting_drop_past_the_limit_takes_the_place_of_its_keeps_dropping_off() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let k = (Key::ApOffline, Entity::Ap(ap));
        w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 1000, ..Default::default() });
        // Two offline alerts sent today: this drop is summarised.
        let now = 1000 + OFFLINE_AFTER;
        w.aps.sent.insert(ap, vec![now - 600, now - 300]);
        w.status_tick(now);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        assert_eq!(w.book.open[&k].severity, FLAPPING);
        // An hour on: the summary is closed, and the AP is reported offline.
        checks(&mut w, now + STATUS_EVERY, 1000 + LASTING);
        assert_eq!(told(&mut rx), [("resolved", "ap_offline"), ("raised", "ap_offline")]);
        assert_eq!((w.book.open[&k].severity, w.book.open[&k].title.as_str()), (Severity::High, "02:00:00:00:00:01 is offline"));
        w.status_tick(1000 + LASTING + 30);
        assert!(told(&mut rx).is_empty(), "once");
        // A restart remembers that it was reported.
        flushed(&w.book.writer);
        let restored = last_contacts(&w.live.read().unwrap());
        let mut again = Watcher::start(w.store.clone(), w.book.writer.clone(), w.live.clone(), w.book.tx.clone(), 1000 + LASTING + 60, &restored).await;
        for now in [1000 + LASTING + 150, 1000 + 3 * LASTING] {
            again.status_tick(now);
        }
        assert!(told(&mut rx).is_empty());
        assert_eq!(again.book.open[&k].severity, Severity::High);
    }

    #[tokio::test]
    async fn a_jump_of_the_clock_between_checks_counts_as_a_restart() {
        let (mut w, mut rx, _dir) = watcher();
        let (quiet, back): (Mac, Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        for ap in [quiet, back] {
            w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 1000, ..Default::default() });
        }
        let base = std::time::Instant::now();
        for now in (1030..=1150).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now, now, now - 1030);
        }
        // The host slept for ten minutes, which the monotonic clock did not count: neither AP is offline at the first check after it.
        // The engine handled the jump first.
        handled(&w, base, 1745, 145);
        check_at(&mut w, base, 1750, 1750, 150);
        assert!(told(&mut rx).is_empty() && w.aps.down.is_empty());
        assert_eq!(w.aps.started, 1750);
        // One reports again; the other stays silent, and is offline when the engine would list it so.
        for now in (1780..=1750 + UNHEARD_AFTER - STATUS_EVERY).step_by(STATUS_EVERY as usize) {
            w.live.write().unwrap().known_devices.get_mut(&back).unwrap().last_seen = now - 10;
            check_at(&mut w, base, now, now, now - 1600);
        }
        assert!(told(&mut rx).is_empty());
        check_at(&mut w, base, 1750 + UNHEARD_AFTER, 1750 + UNHEARD_AFTER, 150 + UNHEARD_AFTER);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        assert!(w.book.open.contains_key(&(Key::ApOffline, Entity::Ap(quiet))));
    }

    #[tokio::test]
    async fn a_step_back_of_the_clock_puts_off_no_offline_alert_and_keeps_a_cooldown() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let last_seen = |w: &Watcher, t: Ts| w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: t, ..Default::default() });
        w.aps.started = 1000;
        let cooling = (Key::BusyChannel, Entity::Radio(ap, "na".into()));
        w.cleared.insert(cooling.clone(), 1200);
        let base = std::time::Instant::now();
        for now in (1030..=1300).step_by(STATUS_EVERY as usize) {
            last_seen(&w, now);
            check_at(&mut w, base, now, now, now - 1030);
        }
        // The clock is set two hours back, and the engine moves the AP's last contact back with it.
        const BACK: Ts = -7200;
        last_seen(&w, 1300 + BACK);
        handled(&w, base, 1325 + BACK, 295);
        check_at(&mut w, base, 1330 + BACK, 1330 + BACK, 300);
        assert_eq!((w.aps.started, w.cleared[&cooling]), (1000 + BACK, 1200 + BACK), "the start and the cooldown are moved back");
        // The AP stays silent: offline OFFLINE_AFTER after its last contact, as without the step.
        for now in (1360..1300 + OFFLINE_AFTER).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now + BACK, now + BACK, now - 1030);
        }
        assert!(told(&mut rx).is_empty());
        check_at(&mut w, base, 1300 + OFFLINE_AFTER + BACK, 1300 + OFFLINE_AFTER + BACK, 270 + OFFLINE_AFTER);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
    }

    #[tokio::test]
    async fn in_shadow_mode_a_step_of_the_hosts_clock_moves_the_watchers_times_only_once_the_capture_shows_it() {
        const BACK: Ts = -600;
        // `same`: the capture is on the host's clock (a sidecar); else on another's (`ssh router tcpdump ...`).
        for same in [false, true] {
            let (mut w, mut rx, _dir) = watcher();
            let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
            let last_seen = |w: &Watcher, t: Ts| w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: t, ..Default::default() });
            w.aps.started = 1000;
            let cooling = (Key::BusyChannel, Entity::Radio(ap, "na".into()));
            w.cleared.insert(cooling.clone(), 1200);
            let base = std::time::Instant::now();
            // The capture 5 s behind the wall clock; the AP heard from until 1300.
            for now in (1030..=1300).step_by(STATUS_EVERY as usize) {
                last_seen(&w, now);
                check_at(&mut w, base, now, now + 5, now - 1030);
            }
            // The host's clock is set ten minutes back. At the next check the capture has shown nothing yet; by the one
            // after, it shows the step if it is on the host's clock, and the engine has moved the AP's last contact.
            check_at(&mut w, base, 1330, 1335 + BACK, 300);
            assert_eq!((w.aps.started, w.cleared[&cooling], w.aps.waiting.is_none()), (1000, 1200, true), "same {same}: nothing moved yet");
            let moved = if same { BACK } else { 0 };
            if same {
                last_seen(&w, 1300 + BACK);
                handled(&w, base, 1355 + BACK, 320);
            }
            check_at(&mut w, base, 1360 + moved, 1365 + BACK, 330);
            assert_eq!((w.aps.started, w.cleared[&cooling]), (1000 + moved, 1200 + moved), "same {same}");
            // The AP stays silent: offline OFFLINE_AFTER after its last contact by the capture's time, never held up.
            for now in (1390..1300 + OFFLINE_AFTER).step_by(STATUS_EVERY as usize) {
                check_at(&mut w, base, now + moved, now + 5 + BACK, now - 1030);
            }
            assert!(told(&mut rx).is_empty(), "same {same}");
            check_at(&mut w, base, 1300 + OFFLINE_AFTER + moved, 1305 + OFFLINE_AFTER + BACK, 270 + OFFLINE_AFTER);
            assert_eq!(told(&mut rx), [("raised", "ap_offline")], "same {same}");
        }
    }

    #[tokio::test]
    async fn in_shadow_mode_a_step_back_the_capture_shows_late_moves_the_times_set_before_it_with_it() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let radio = |band: &str| (Key::BusyChannel, Entity::Radio(ap, band.into()));
        let base = std::time::Instant::now();
        w.aps.started = 1000;
        // The capture on the host's clock, 5 s behind it, checked every 30 s. An offline alert sent and a health
        // alert cleared 30 s before the host's clock is set a minute back, and another cleared at the last check
        // before it.
        for now in (1030..=1300).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now, now + 5, now - 1030);
        }
        w.aps.sent.insert(ap, vec![1280]);
        w.cleared.insert(radio("na"), 1280);
        w.cleared.insert(radio("ng"), 1300);
        // The step comes 10 s after that check (the wall clock from 1315 to 1255), and the capture shows it 90 s
        // later: until then the engine's time runs on as it was.
        const BACK: Ts = -60;
        for mono in [300, 330, 360] {
            check_at(&mut w, base, 1030 + mono, 1035 + mono + BACK, mono);
        }
        assert_eq!((w.aps.started, w.aps.sent[&ap][0], w.cleared[&radio("na")]), (1000, 1280, 1280), "nothing moved while it is held");
        // A health alert cleared on the capture's new time, then the check that finds the step.
        w.cleared.insert((Key::ConnectFailures, Entity::Site), 1350);
        check_at(&mut w, base, 1360, 1365, 390);
        assert_eq!((w.aps.started, w.aps.sent[&ap][0]), (1000 + BACK, 1280 + BACK), "the start and the offline alert's time");
        assert_eq!((w.cleared[&radio("na")], w.cleared[&radio("ng")]), (1280 + BACK, 1300 + BACK), "the cooldowns from before the step");
        assert_eq!(w.cleared[&(Key::ConnectFailures, Entity::Site)], 1350, "one from after the capture showed it");
    }

    #[tokio::test]
    async fn in_shadow_mode_a_live_capture_on_another_clock_that_is_restarted_raises_no_alert() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        // The shadow clock as the capture reader keeps it, on a capture taken on another host, five minutes behind the
        // wall clock when it ends (the test's time runs by aging the clock); the status checked every 30 s at its
        // time, as `spawn` does.
        let engine_clock = crate::shadow::Clock::default();
        let start = clock::now_ts() - 300 - 305;
        w.aps.started = start;
        let check = |w: &mut Watcher, after: u64| {
            engine_clock.age(Duration::from_secs(after));
            let handled = w.jump_mark();
            w.status(engine_clock.now(), handled, clock::Reading::now());
        };
        // The AP informs every 60 s. The capture ends 5 s after its inform at 300 and is restarted a second later; the
        // restarted one's first inform is the AP's next.
        for k in 0..=10 {
            let ts = start + 60 * k;
            engine_clock.observe(ts, clock::Boot::now(), crate::shadow::Paced::Live);
            w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: ts, ..Default::default() });
            if k == 5 {
                check(&mut w, 5);
                engine_clock.reset();
                check(&mut w, 1);
                check(&mut w, 24);
            } else {
                check(&mut w, 30);
            }
            check(&mut w, 30);
        }
        assert!(told(&mut rx).is_empty() && w.book.open.is_empty() && w.aps.down.is_empty());
    }

    #[tokio::test]
    async fn in_shadow_mode_a_month_old_file_brings_no_ap_down_now_back_online() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        // The AP has been silent for an hour, and is reported offline.
        let now = clock::now_ts();
        w.aps.started = now - 7200;
        w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: now - 3600, ..Default::default() });
        checks(&mut w, now - 3300, now);
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        // A file of a month ago is read into the engine: its first informs, before its pace is measured, as the capture
        // reader notes them, with the status checked at the engine's time between them, as `spawn` does.
        let engine_clock = crate::shadow::Clock::default();
        for i in 0..11 {
            engine_clock.observe(now - 30 * 86_400 + 2 * i, clock::Boot::now(), crate::shadow::Paced::Unmeasured);
            let handled = w.jump_mark();
            w.status(engine_clock.now(), handled, clock::Reading::now());
        }
        assert!(told(&mut rx).is_empty(), "no back online on a time a month ago");
        assert!(w.book.open.contains_key(&(Key::ApOffline, Entity::Ap(ap))) && w.aps.down.contains_key(&ap));
    }

    #[tokio::test]
    async fn after_a_step_back_of_the_clock_no_ap_is_judged_until_the_engine_has_moved_its_last_contact() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let last_seen = |w: &Watcher, t: Ts| w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: t, ..Default::default() });
        let k = (Key::ApOffline, Entity::Ap(ap));
        w.aps.started = 900;
        last_seen(&w, 1000);
        let base = std::time::Instant::now();
        for now in (1030..=1300).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now, now, now - 1030);
        }
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        // Down five minutes, the clock is set ten minutes back: the watcher moves its times at once, the engine
        // the AP's last contact only at its next input, after this check. No AP is judged meanwhile.
        const BACK: Ts = -600;
        check_at(&mut w, base, 1330 + BACK, 1330 + BACK, 300);
        assert_eq!(w.aps.down[&ap], 1000 + BACK);
        check_at(&mut w, base, 1360 + BACK, 1360 + BACK, 330);
        assert!(told(&mut rx).is_empty(), "not back online");
        // The engine handles it: the same drop, its alert still open.
        last_seen(&w, 1000 + BACK);
        handled(&w, base, 1365 + BACK, 335);
        for now in (1390..1390 + LASTING).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now + BACK, now + BACK, now - 1030);
        }
        assert!(told(&mut rx).is_empty());
        assert_eq!((w.aps.drops[&ap].len(), w.aps.sent[&ap].len()), (1, 1));
        assert!(w.book.open.contains_key(&k));
        // An engine that never handles a jump (here ahead, the AP back) holds the checks two minutes at most.
        let now = 1390 + LASTING + 3600;
        last_seen(&w, now);
        check_at(&mut w, base, now, now, LASTING + 360);
        for t in (30..120).step_by(STATUS_EVERY as usize) {
            last_seen(&w, now + t);
            check_at(&mut w, base, now + t, now + t, LASTING + 360 + t);
        }
        assert!(told(&mut rx).is_empty() && w.book.open.contains_key(&k));
        last_seen(&w, now + 120);
        check_at(&mut w, base, now + 120, now + 120, LASTING + 480);
        assert_eq!(told(&mut rx), [("resolved", "ap_offline"), ("raised", "ap_online")]);
    }

    #[tokio::test]
    async fn after_two_steps_back_of_the_clock_close_together_no_ap_is_judged_until_the_engine_has_handled_the_second() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let last_seen = |w: &Watcher, t: Ts| w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: t, ..Default::default() });
        let k = (Key::ApOffline, Entity::Ap(ap));
        w.aps.started = 900;
        last_seen(&w, 1000);
        let base = std::time::Instant::now();
        for now in (1030..=1300).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now, now, now - 1030);
        }
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        // Down five minutes, the clock is set ten minutes back; the engine handles it after the check that finds it,
        // and five seconds later the clock is set ten minutes back again. The next check finds that one while the
        // engine, busy, has not handled it: the engine's mark of the first is not taken for it.
        const BACK: Ts = -600;
        check_at(&mut w, base, 1330 + BACK, 1330 + BACK, 300);
        last_seen(&w, 1000 + BACK);
        handled(&w, base, 1335 + BACK, 305);
        check_at(&mut w, base, 1360 + 2 * BACK, 1360 + 2 * BACK, 330);
        assert_eq!(w.aps.down[&ap], 1000 + 2 * BACK);
        check_at(&mut w, base, 1390 + 2 * BACK, 1390 + 2 * BACK, 360);
        assert!(told(&mut rx).is_empty(), "not back online on its last contact moved by the first step only");
        // The engine handles the second: the same drop, its alert still open.
        last_seen(&w, 1000 + 2 * BACK);
        handled(&w, base, 1395 + 2 * BACK, 365);
        for now in (1420..1420 + LASTING).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now + 2 * BACK, now + 2 * BACK, now - 1030);
        }
        assert!(told(&mut rx).is_empty());
        assert_eq!((w.aps.drops[&ap].len(), w.aps.sent[&ap].len()), (1, 1));
        assert!(w.book.open.contains_key(&k));
    }

    #[tokio::test]
    async fn after_two_jumps_ahead_of_the_clock_close_together_no_ap_is_judged_until_the_engine_has_handled_the_second() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let last_seen = |w: &Watcher, t: Ts| w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: t, ..Default::default() });
        w.aps.started = 900;
        last_seen(&w, 1000);
        let base = std::time::Instant::now();
        for now in (1030..=1300).step_by(STATUS_EVERY as usize) {
            check_at(&mut w, base, now, now, now - 1030);
        }
        assert_eq!(told(&mut rx), [("raised", "ap_offline")]);
        // Ten minutes skipped, handled by the engine after the check that finds it, and five seconds later ten more,
        // which the next check finds while the engine, busy, has not handled it. The AP's last contact is that of
        // an AP back meanwhile: it is not judged until the engine has handled the second.
        const AHEAD: Ts = 600;
        check_at(&mut w, base, 1330 + AHEAD, 1330 + AHEAD, 300);
        handled(&w, base, 1335 + AHEAD, 305);
        last_seen(&w, 1345 + 2 * AHEAD);
        for (now, mono) in [(1360, 330), (1390, 360)] {
            check_at(&mut w, base, now + 2 * AHEAD, now + 2 * AHEAD, mono);
        }
        assert!(told(&mut rx).is_empty(), "the engine's mark of the first is not taken for the second");
        handled(&w, base, 1395 + 2 * AHEAD, 365);
        check_at(&mut w, base, 1420 + 2 * AHEAD, 1420 + 2 * AHEAD, 390);
        assert_eq!(told(&mut rx), [("resolved", "ap_offline"), ("raised", "ap_online")]);
    }

    #[tokio::test]
    async fn a_late_check_or_a_capture_catching_up_is_no_jump() {
        let (mut w, _rx, _dir) = watcher();
        let base = std::time::Instant::now();
        let started = w.aps.started;
        // A capture's lag dropping from 70 s to 0 between two checks: the engine's time moves 100 s in 30.
        check_at(&mut w, base, 930, 1000, 0);
        check_at(&mut w, base, 1030, 1030, 30);
        // A status tick 65 s late (a busy runtime, a slow health check before it), with 65 s of monotonic time.
        check_at(&mut w, base, 1095, 1095, 95);
        assert_eq!(w.aps.started, started);
        // A step of the wall clock by 600 s within 30 s of monotonic time is one.
        check_at(&mut w, base, 1725, 1725, 125);
        assert_eq!(w.aps.started, 1725);
    }

    #[tokio::test]
    async fn a_jump_of_the_clock_before_the_first_check_counts_as_a_restart() {
        let (w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let live: SharedLive = Default::default();
        live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 990, ..Default::default() });
        let none = HashMap::new();
        let base = std::time::Instant::now();
        // As `spawn` starts it, the clocks read after the start.
        let start = async || {
            let mut w = Watcher::start(w.store.clone(), w.book.writer.clone(), live.clone(), w.book.tx.clone(), 1000, &none).await;
            w.aps.jumps.read(clock::Reading::awake(1000, base), Some(1000), 0);
            w
        };
        // The first check on time is no jump.
        let mut on_time = start().await;
        check_at(&mut on_time, base, 1000 + FIRST_CHECK, 1000 + FIRST_CHECK, FIRST_CHECK);
        assert_eq!(on_time.aps.started, 1000);
        // The clock stepped ten minutes ahead before the first check: the AP is given its time from the step.
        let mut stepped = start().await;
        check_at(&mut stepped, base, 1000 + FIRST_CHECK + 600, 1000 + FIRST_CHECK + 600, FIRST_CHECK);
        assert_eq!(stepped.aps.started, 1000 + FIRST_CHECK + 600);
        assert!(told(&mut rx).is_empty() && stepped.aps.down.is_empty());
        // A capture replayed for ten minutes from the start: no check meanwhile, and the first after it notes the
        // clocks without judging a jump, here even one of the wall clock during the replay.
        let mut replayed = start().await;
        for k in 0..20 {
            replayed.status(None, JumpsHandled::default(), clock::Reading::awake(1000 + FIRST_CHECK + 30 * k, base + Duration::from_secs((FIRST_CHECK + 30 * k) as u64)));
        }
        check_at(&mut replayed, base, 1000 + FIRST_CHECK + 1200, 1000 + FIRST_CHECK + 1200, FIRST_CHECK + 600);
        assert_eq!(replayed.aps.started, 1000);
    }

    #[tokio::test]
    async fn connection_failures_open_once_and_clear() {
        let (mut w, mut rx, _dir) = watcher();
        w.judge_connections(1000, 2);
        assert!(told(&mut rx).is_empty(), "two clients are not enough");
        w.judge_connections(1000, 3);
        w.judge_connections(1060, 5);
        assert_eq!(told(&mut rx), [("raised", "connect_failures")]);
        w.judge_connections(1120, 1);
        assert!(told(&mut rx).is_empty(), "cleared only when nobody fails");
        w.judge_connections(1180, 0);
        assert_eq!(told(&mut rx), [("resolved", "connect_failures")]);
        // Stored as the live view showed it.
        flushed(&w.book.writer);
        let stored: String = w.store.read(Db::Config, |c| Ok(c.query_row("SELECT message FROM alerts WHERE resolved_ts = 1180", [], |r| r.get(0))?)).unwrap();
        assert_eq!(stored, "Clients are connecting again.");
        // Not again within the cooldown.
        w.judge_connections(1240, 9);
        assert!(told(&mut rx).is_empty());
        w.judge_connections(1180 + HEALTH_COOLDOWN, 9);
        assert_eq!(told(&mut rx), [("raised", "connect_failures")]);
        // After the clock steps back, the cooldown does not last until it catches up.
        w.judge_connections(30_000, 0);
        w.judge_connections(29_000, 9);
        assert_eq!(told(&mut rx), [("resolved", "connect_failures"), ("raised", "connect_failures")]);
    }

    #[tokio::test]
    async fn clears_past_their_cooldown_are_forgotten() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let now = 100_000;
        w.cleared.insert((Key::BusyChannel, Entity::Radio(ap, "na".into())), now - HEALTH_COOLDOWN);
        w.cleared.insert((Key::ConnectFailures, Entity::Site), now - 60);
        w.health_tick(now).await;
        assert!(w.cleared.keys().eq([&(Key::ConnectFailures, Entity::Site)]));
    }

    #[tokio::test]
    async fn health_alerts_of_an_ap_not_heard_from_yet_after_a_restart_stay_open() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let k = (Key::BusyChannel, Entity::Radio(ap, "na".into()));
        w.book.open(1000, Alert::new(Key::BusyChannel, Category::Health, Severity::Medium, k.1.clone(), "t".into(), "m".into()));
        told(&mut rx);
        w.live.write().unwrap().known_devices.insert(ap, crate::engine::KnownDevice { last_seen: 900, ..Default::default() });
        w.health_tick(2000).await;
        assert!(told(&mut rx).is_empty() && w.book.open.contains_key(&k) && !w.cleared.contains_key(&k));
        // Forgotten: it closes at once.
        w.live.write().unwrap().known_devices.clear();
        w.health_tick(2060).await;
        assert_eq!(told(&mut rx), [("resolved", "busy_channel")]);
    }

    #[tokio::test]
    async fn radio_thresholds_raise_and_clear() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let set: HashSet<Mac> = [ap].into();
        let busy = |cu| HashMap::from([((ap, "na".to_string()), RadioHealth { utilisation: Some(cu), ..Default::default() })]);
        w.judge_radios(1000, busy(85.0), &HashSet::new(), &set);
        assert!(told(&mut rx).is_empty(), "offline APs are not judged");
        w.judge_radios(1000, busy(85.0), &set, &set);
        let a = &w.book.open[&(Key::BusyChannel, Entity::Radio(ap, "na".into()))];
        assert_eq!((a.category, a.tag.as_str(), a.link.as_deref()), (Category::Health, "health:busy_channel:02:00:00:00:00:01/na", Some("/devices/02:00:00:00:00:01")));
        w.judge_radios(1060, busy(75.0), &set, &set);
        assert_eq!(told(&mut rx), [("raised", "busy_channel")], "75% is between the two thresholds");
        w.judge_radios(1120, busy(65.0), &set, &set);
        assert_eq!(told(&mut rx), [("resolved", "busy_channel")]);
    }

    #[tokio::test]
    async fn a_retries_alert_stays_open_while_its_radio_is_quiet() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let set: HashSet<Mac> = [ap].into();
        let radio = |retry_pct, attempts| HashMap::from([((ap, "na".to_string()), RadioHealth { retries_reported: true, retry_pct: Some(retry_pct), attempts, ..Default::default() })]);
        w.judge_radios(1000, radio(40.0, 5000.0), &set, &set);
        assert_eq!(told(&mut rx), [("raised", "high_retries")]);
        // Too little traffic to judge, for longer than a radio that stopped reporting gets.
        for i in 1..=HEALTH_STALE_CHECKS as Ts + 1 {
            w.judge_radios(1000 + 60 * i, radio(40.0, 100.0), &set, &set);
        }
        assert!(told(&mut rx).is_empty(), "the radio still reports");
        assert!(w.book.open.contains_key(&(Key::HighRetries, Entity::Radio(ap, "na".into()))));
        w.judge_radios(2200, radio(5.0, 5000.0), &set, &set);
        assert_eq!(told(&mut rx), [("resolved", "high_retries")]);
    }

    #[test]
    fn health_alerts_close_when_their_radio_stops_reporting() {
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let k = (Key::BusyChannel, Entity::Radio(ap, "na".into()));
        let book: HashMap<OpenKey, Alert> = [
            (k.clone(), Alert::new(Key::BusyChannel, Category::Health, Severity::Medium, k.1.clone(), "t".into(), "m".into())),
            ((Key::ConnectFailures, Entity::Site), Alert::new(Key::ConnectFailures, Category::Health, Severity::Medium, Entity::Site, "t".into(), "m".into())),
        ]
        .into();
        let known: HashSet<Mac> = [ap].into();
        let mut unjudged = HashMap::new();
        let judged: HashSet<OpenKey> = [k.clone()].into();
        assert!(stale_health(&book, &judged, &mut unjudged, &known).is_empty(), "judged this time");
        for _ in 1..HEALTH_STALE_CHECKS {
            assert!(stale_health(&book, &HashSet::new(), &mut unjudged, &known).is_empty());
        }
        assert_eq!(stale_health(&book, &HashSet::new(), &mut unjudged, &known), vec![k.clone()]);
        // Unjudged for a while, then closed by its threshold: the count goes
        // with it, so the alert opened again gets every check.
        for _ in 1..HEALTH_STALE_CHECKS {
            stale_health(&book, &HashSet::new(), &mut unjudged, &known);
        }
        let mut closed = book.clone();
        closed.remove(&k);
        assert!(stale_health(&closed, &judged, &mut unjudged, &known).is_empty() && unjudged.is_empty());
        for _ in 1..HEALTH_STALE_CHECKS {
            assert!(stale_health(&book, &HashSet::new(), &mut unjudged, &known).is_empty());
        }
        // An AP that is gone closes at once; the site-wide alert is never stale.
        assert_eq!(stale_health(&book, &HashSet::new(), &mut HashMap::new(), &HashSet::new()), vec![k]);
    }

    #[tokio::test]
    async fn open_alerts_are_stored_as_text_and_read_back() {
        let (mut w, _rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let set: HashSet<Mac> = [ap].into();
        w.judge_radios(1000, HashMap::from([((ap, "na".to_string()), RadioHealth { utilisation: Some(90.0), ..Default::default() })]), &set, &set);
        w.judge_connections(1000, 5);
        w.book.writer.exec(Db::Config, "INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag) VALUES ('1-99', 1, 'gone', 'health', 'low', 'x', 't', 'm', 'g')", vec![]);
        flushed(&w.book.writer);
        let stored: Vec<(String, String)> = w.store.read(Db::Config, |c| Ok(c.prepare("SELECT key, entity FROM alerts WHERE key != 'gone' ORDER BY key")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?)).unwrap();
        assert_eq!(stored, [("busy_channel".to_string(), "02:00:00:00:00:01/na".to_string()), ("connect_failures".to_string(), "site".to_string())]);
        // After a restart they are open as they were; one apctl doesn't know is left alone.
        let again = Watcher::start(w.store.clone(), w.book.writer.clone(), Default::default(), broadcast::channel(4).0, 2000, &HashMap::new()).await;
        let mut open: Vec<String> = again.book.open.keys().map(|(k, e)| format!("{}:{e}", k.as_str())).collect();
        open.sort();
        assert_eq!(open, ["busy_channel:02:00:00:00:00:01/na", "connect_failures:site"]);
        assert_eq!(again.book.seq, 99);
        // Listed as the UI reads them (web/src/api.ts's AlertItem); one apctl doesn't know is left out.
        let listed = w.store.read(Db::Config, |c| recent(c, 50)).unwrap();
        assert_eq!((listed["alerts"].as_array().map(Vec::len), listed["unread"].as_i64()), (Some(2), Some(2)), "nor counted unread");
        assert_eq!((listed["open"].as_i64(), listed["open_high"].as_i64()), (Some(2), Some(0)));
        // The open counts are of every open alert, not only of those listed; a high one counts apart.
        w.book.open(500, Alert::for_device(Key::ApOffline, Category::ApStatus, Severity::High, ap, "t".into(), "m".into()));
        w.book.raise(600, Alert::new(Key::ApRestarted, Category::Changes, Severity::Low, Entity::Ap(ap), "t".into(), "m".into()).resolved(600));
        flushed(&w.book.writer);
        let one = w.store.read(Db::Config, |c| recent(c, 1)).unwrap();
        assert_eq!((one["alerts"].as_array().map(Vec::len), one["open"].as_i64(), one["open_high"].as_i64()), (Some(1), Some(3), Some(1)));
        // Unread ones of one kind and AP each count, as do two of one unknown kind none.
        w.book.raise(700, Alert::new(Key::ApRestarted, Category::Changes, Severity::Low, Entity::Ap(ap), "t".into(), "m".into()).resolved(700));
        w.book.writer.exec(Db::Config, "INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag) VALUES ('1-100', 1, 'gone', 'health', 'low', 'x', 't', 'm', 'g')", vec![]);
        flushed(&w.book.writer);
        assert_eq!(w.store.read(Db::Config, |c| recent(c, 1)).unwrap()["unread"].as_i64(), Some(5));
        let a = &listed["alerts"][1];
        let mut fields: Vec<&str> = a.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort();
        assert_eq!(fields, ["category", "id", "link", "message", "read", "resolved_ts", "severity", "tag", "title", "ts"]);
        assert_eq!((a["tag"].as_str(), a["category"].as_str(), a["severity"].as_str()), (Some("health:busy_channel:02:00:00:00:00:01/na"), Some("health"), Some("medium")));
        assert_eq!((a["ts"].as_i64(), a["link"].as_str(), &a["resolved_ts"], a["read"].as_bool()), (Some(1000), Some("/devices/02:00:00:00:00:01"), &Value::Null, Some(false)));
    }

    #[tokio::test]
    async fn radios_are_judged_when_they_reported_through_the_window() {
        let (w, _rx, _dir) = watcher();
        let now = 100_000;
        let row = |radio: &str, ts: Ts| {
            let sql = "INSERT INTO radio_stats (mac, radio, ts, cu_total, cu_interf) VALUES ('02:00:00:00:00:01', ?1, ?2, 90, 10)";
            w.book.writer.exec(Db::Metrics, sql, vec![Sql::Text(radio.into()), Sql::Integer(ts)]);
        };
        // One report every 75 s, as from a site of 15 APs: 12 in the window.
        for i in 0..12 {
            row("na", now - 30 - i * 75);
        }
        // Many reports, but only over the last two minutes.
        for i in 0..40 {
            row("ng", now - i * 3);
        }
        // Too few to judge.
        row("6e", now - 800);
        row("6e", now);
        // Each band's SSID sends at 50 % retries for as long as its radio reported.
        let vap = |radio: &str, ts: Ts, n: i64| {
            let sql = "INSERT INTO vap_stats (bssid, ts, ap_mac, radio, tx_retries, wifi_tx_attempts, wifi_tx_dropped) VALUES (?1, ?2, '02:00:00:00:00:01', ?1, ?3, ?3, 0)";
            w.book.writer.exec(Db::Metrics, sql, vec![Sql::Text(radio.into()), Sql::Integer(ts), Sql::Integer(n * 1000)]);
        };
        for i in 0..12 {
            vap("na", now - 30 - i * 75, 12 - i);
        }
        for i in 0..40 {
            vap("ng", now - i * 3, 40 - i);
        }
        flushed(&w.book.writer);
        let h = radio_health(&w.store, now).await.unwrap();
        let of = |radio: &str| h.get(&("02:00:00:00:00:01".parse().unwrap(), radio.to_string())).cloned().unwrap_or_default();
        assert_eq!((of("na").utilisation, of("ng").utilisation, of("6e").utilisation), (Some(90.0), None, None));
        // Retries count only where the radio reported through the window; the other still reports them.
        assert_eq!((of("na").retry_pct, of("na").attempts), (Some(50.0), 11_000.0));
        assert_eq!((of("ng").retries_reported, of("ng").retry_pct, of("ng").attempts), (true, None, 0.0));
    }

    #[tokio::test]
    async fn a_radio_s_timeouts_are_its_higher_rate_without_the_restart() {
        let (w, _rx, _dir) = watcher();
        let now = 100_000;
        // A report a minute: carrier-sense timeouts at 15 a second and transmit
        // timeouts at 1, the AP restarting halfway through (its counters from 0 again).
        let row = |radio: &str, ts: Ts, tx: Option<i64>, cs: Option<i64>| {
            let sql = "INSERT INTO radio_stats (mac, radio, ts, cu_total, cu_interf, tx_timeouts, cs_timeouts) VALUES ('02:00:00:00:00:01', ?1, ?2, 20, 5, ?3, ?4)";
            let n = |v: Option<i64>| v.map_or(Sql::Null, Sql::Integer);
            w.book.writer.exec(Db::Metrics, sql, vec![Sql::Text(radio.into()), Sql::Integer(ts), n(tx), n(cs)]);
        };
        for i in 0..16 {
            let since = if i < 8 { i } else { i - 8 } * 60;
            row("ng", now - 900 + i * 60, Some(5000 + since), Some(90_000 * i64::from(i < 8) + since * 15));
            // Data from before apctl kept them.
            row("na", now - 900 + i * 60, None, None);
            // A driver with only carrier-sense timeouts, 20 a second.
            row("6e", now - 900 + i * 60, None, Some(i * 60 * 20));
        }
        flushed(&w.book.writer);
        let h = radio_health(&w.store, now).await.unwrap();
        let of = |radio: &str| {
            let h = &h[&("02:00:00:00:00:01".parse().unwrap(), radio.to_string())];
            (h.timeouts_reported, h.timeouts)
        };
        assert_eq!((of("ng"), of("na"), of("6e")), ((true, Some(15.0)), (false, None), (true, Some(20.0))));
    }

    #[tokio::test]
    async fn radio_timeouts_raise_and_clear() {
        let (mut w, mut rx, _dir) = watcher();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let set: HashSet<Mac> = [ap].into();
        let radio = |rate| HashMap::from([((ap, "ng".to_string()), RadioHealth { timeouts: Some(rate), ..Default::default() })]);
        w.judge_radios(1000, radio(12.0), &set, &set);
        assert_eq!(told(&mut rx), [("raised", "radio_timeouts")]);
        let a = &w.book.open[&(Key::RadioTimeouts, Entity::Radio(ap, "ng".into()))];
        assert_eq!(a.message, "radio timeouts has averaged 12/s over the last 15 minutes (alert at 10/s).");
        w.judge_radios(1060, radio(7.0), &set, &set);
        assert!(told(&mut rx).is_empty(), "7/s is between the two thresholds");
        w.judge_radios(1120, radio(2.0), &set, &set);
        assert_eq!(told(&mut rx), [("resolved", "radio_timeouts")]);
        // Open, then the counters only start again (the AP restarted): it stays open,
        // until the radio no longer reports them at all.
        let key = (Key::RadioTimeouts, Entity::Radio(ap, "ng".into()));
        w.judge_radios(1200 + HEALTH_COOLDOWN, radio(12.0), &set, &set);
        assert_eq!(told(&mut rx), [("raised", "radio_timeouts")]);
        let unjudged = |reported| HashMap::from([((ap, "ng".to_string()), RadioHealth { timeouts_reported: reported, utilisation: Some(10.0), ..Default::default() })]);
        let mut at = 1200 + HEALTH_COOLDOWN;
        for _ in 0..HEALTH_STALE_CHECKS {
            at += 60;
            w.judge_radios(at, unjudged(true), &set, &set);
        }
        assert!(told(&mut rx).is_empty() && w.book.open.contains_key(&key), "reported, not judged: kept");
        for _ in 0..HEALTH_STALE_CHECKS {
            at += 60;
            w.judge_radios(at, unjudged(false), &set, &set);
        }
        assert_eq!(told(&mut rx), [("resolved", "radio_timeouts")]);
        assert!(!w.book.open.contains_key(&key));
    }

    #[test]
    fn open_alerts_are_read_through_their_partial_index() {
        let t = TestStore::new("alerts-open-plan");
        let plan: String = t.db(Db::Config).query_row(&format!("EXPLAIN QUERY PLAN SELECT key, entity, severity {OPEN}"), [], |r| r.get(3)).unwrap();
        assert_eq!(plan, "SEARCH alerts USING INDEX alerts_open (resolved_ts=?)");
    }

    #[test]
    fn the_radio_use_is_read_through_the_ts_index() {
        let t = TestStore::new("alerts-plan");
        let plan: String = t.db(Db::Metrics).query_row(&format!("EXPLAIN QUERY PLAN {RADIO_USE}"), [0, Ts::MAX], |r| r.get(3)).unwrap();
        assert_eq!(plan, "SEARCH radio_stats USING INDEX radio_stats_ts (ts>? AND ts<?)");
    }

    #[test]
    fn radio_thresholds_need_enough_traffic() {
        let quiet = RadioHealth { retries_reported: true, retry_pct: Some(60.0), attempts: 100.0, utilisation: Some(10.0), interference: None, timeouts_reported: false, timeouts: None };
        let checks = radio_checks(&quiet);
        assert_eq!(checks[0].value, None, "a few retries on an idle radio are not a problem");
        let busy = RadioHealth { retry_pct: Some(30.0), attempts: 5000.0, ..quiet };
        assert_eq!(radio_checks(&busy)[0].value, Some(30.0));
    }
}
