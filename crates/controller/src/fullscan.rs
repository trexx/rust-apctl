//! Full scans: each AP measures every channel of both bands at every width it can
//! (the official controller's "Airtime Scan", its `spectrum-scan` command).
//!
//! Fire and forget: apctl sends the one command and the AP does the rest. The
//! official controller's warning (clients dropped, the AP offline for five minutes
//! and more) is the older firmware's: the command carries a config to run during the
//! scan (one hidden open network per radio) that firmware applied. On a U6-Mesh
//! (8.8.13 and 8.8.16 checked) `mcad` writes that config to /tmp and the scan script
//! deletes it unapplied, then runs `ubntquickscan -a` (all widths) on each radio's
//! own network, as a quick scan does at one width: clients stay connected (a test on
//! one, 2026-12-16: about 35 s on 5 GHz, no loss). apctl sends the AP's own current
//! config there, not the official one: a firmware that does apply it changes nothing.
//! Other models are refused until checked.
//!
//! While the AP marks the scan as running (`spectrum_scanning` in its informs) it
//! applies no config sent to it (`mcad` skips `setparam`; apctl keeps sending, and the
//! AP takes it after). So a scan that never ends is followed: it counts as stuck two
//! minutes after every radio's results came in, or ten minutes after it began, and an
//! event says so (a restart of the AP clears it; apctl does not restart it itself).
//! Channel AI leaves a scanning AP alone.

use std::collections::HashMap;
use std::sync::Arc;

use inform::Mac;
use serde::Serialize;
use serde_json::{Value, json};

use crate::engine::{Event, EventKind, Live};
use crate::model::Ts;
use crate::settings::uplink;

/// `wifi_caps` bit: the AP can run a full scan (as the official controller reads it).
const CAP_FULL_SCAN: u64 = 16;
/// Models whose firmware's full scan was checked to leave the AP's networks up.
const CHECKED_MODELS: &[&str] = &["U6M"];
/// A scan whose every radio has its results, still marked running this long after: stuck.
pub const STUCK_AFTER_RESULTS: Ts = 120;
/// A scan still running this long after it began: stuck (one takes about a minute).
pub const STUCK_AFTER: Ts = 600;
/// A scan asked for and neither seen running nor with results this long after its command
/// went out: it did not start.
pub const NOT_STARTED_AFTER: Ts = 120;
/// A radio's results are dated from the age the AP gives, to the second and a second or
/// two off from one inform to the next, and from the scan's START: a U6-Mesh (8.8.16) sends
/// no inform while its full scan runs (about 45 s), and the first after dates its results
/// the second its command went out. For a scan apctl asked for, results count as its from
/// `ROUNDING` before its command was sent, and only in an inform after the one whose reply
/// carried it (that one shows what the AP had before; a scan of its own started just
/// before cannot be over by then, a scan taking 16 s and more); none while it waits to be
/// sent (a scan the AP runs on its own meanwhile is not this one). For one found running,
/// whose start is not known, from `SLACK` before it was first seen. One asked for that the
/// AP shows running before its command went out (on its own, or another controller's) is
/// taken as it, and its command taken back (see [`unsent_but_running`]): as one found
/// running. Either way until `ROUNDING` after it ended: it ends at the first inform that
/// shows it over (or its AP offline), so no later results are its.
const ROUNDING: Ts = 2;
const SLACK: Ts = 30;

/// Where a full scan of one AP is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Sent (or waiting to be), not seen running yet.
    Asked,
    Scanning,
    /// Still marked running past the limits above.
    Stuck,
    Done,
    /// Neither seen running nor with results in time.
    NotStarted,
    /// Running when its AP went offline: results made until then are its.
    Interrupted,
}

/// A full scan of one AP: the latest, kept after it ends (its times date its results).
#[derive(Clone, Debug, Serialize)]
pub struct FullScan {
    /// When apctl asked for it; none for one found running (asked before a restart of
    /// apctl, or by another controller).
    pub asked: Option<Ts>,
    /// When its command went out, with a reply to the AP (it goes with the AP's next
    /// inform, after any queued before it): its results are made from then on.
    pub sent: Option<Ts>,
    /// The first inform marking it running.
    pub started: Option<Ts>,
    /// The first inform with every radio's results from it.
    pub results: Option<Ts>,
    /// The first inform with it over (or when it was given up as not started, or its AP
    /// went offline). For one stuck, when its results came (or, without them, when it was
    /// found stuck): no later results are its, however long it stays marked running.
    pub ended: Option<Ts>,
    pub state: State,
}

impl FullScan {
    /// Not over: no other scan may start on the AP, and Channel AI leaves it alone.
    pub fn busy(&self) -> bool {
        matches!(self.state, State::Asked | State::Scanning | State::Stuck)
    }

    /// When it began, as far as apctl knows.
    fn from(&self) -> Option<Ts> {
        self.asked.or(self.started)
    }

    /// The earliest a radio's results can be this scan's (see `SLACK`).
    fn earliest(&self) -> Option<Ts> {
        match self.sent {
            Some(s) => Some(s - ROUNDING),
            None => self.started.map(|s| s - SLACK),
        }
    }

    /// Whether a radio's results dated `at` are this scan's: it ran (it was seen running,
    /// or its results came), and `at` falls between its start and its end.
    pub fn covers(&self, at: Ts) -> bool {
        let ran = self.started.is_some() || self.results.is_some();
        ran && self.earliest().is_some_and(|f| at >= f) && self.ended.is_none_or(|e| at <= e + ROUNDING)
    }

    /// Its times moved by `by` (the clock set back), those `moved` says the jump covers.
    pub fn shift(&mut self, by: Ts, moved: impl Fn(Ts) -> bool) {
        for t in [&mut self.asked, &mut self.sent, &mut self.started, &mut self.results, &mut self.ended].into_iter().flatten() {
            if moved(*t) {
                *t += by;
            }
        }
    }
}

/// Whether the AP's full scan is asked for or running, not stuck (about a minute): a
/// Channel AI run and a firmware upgrade wait for it. A stuck one is not waited for: it
/// lasts until the AP restarts, which an upgrade does.
pub fn under_way(live: &Live, mac: &Mac) -> bool {
    live.full_scans.get(mac).is_some_and(|f| matches!(f.state, State::Asked | State::Scanning))
}

/// Whether the AP's full scan is stuck: it applies no config until it restarts, so its
/// upgrade (whose restart ends it) goes out before any config push waiting.
pub fn stuck(live: &Live, mac: &Mac) -> bool {
    live.full_scans.get(mac).is_some_and(|f| f.state == State::Stuck)
}

/// The AP's inform at `ts` shows a full scan running while apctl's command for the one asked
/// for waits (the reply drops it, see `unsent_but_running`): the one running is taken as it,
/// from now, whether or not the engine reads that inform.
pub fn taken_as_running(live: &mut Live, mac: &Mac, ts: Ts) {
    if let Some(f) = live.full_scans.get_mut(mac).filter(|f| f.state == State::Asked && f.sent.is_none()) {
        f.started.get_or_insert(ts);
        f.state = State::Scanning;
    }
}

/// The AP's full scan's command goes out now (`ts`), with a reply to it.
pub fn sent(live: &mut Live, mac: &Mac, cmd: &Value, ts: Ts) {
    if cmd["cmd"] == "spectrum-scan"
        && let Some(f) = live.full_scans.get_mut(mac).filter(|f| f.state == State::Asked)
    {
        f.sent.get_or_insert(ts);
    }
}

/// Whether the AP's full scan runs with apctl's command for it not sent yet: the command,
/// if queued, is taken back (it would start a second scan).
pub fn unsent_but_running(live: &Live, mac: &Mac) -> bool {
    live.full_scans.get(mac).is_some_and(|f| f.asked.is_some() && f.sent.is_none() && f.started.is_some() && f.busy())
}

/// Whether the AP is running a full scan: as apctl follows it, or as its last full inform says.
pub fn scanning(live: &Live, mac: &Mac) -> bool {
    live.full_scans.get(mac).is_some_and(FullScan::busy) || live.raw_informs.get(mac).is_some_and(|p| reports_scanning(p))
}

pub fn reports_scanning(inform: &Value) -> bool {
    inform["spectrum_scanning"].as_bool() == Some(true)
}

/// Why an AP cannot run a full scan now, if it cannot.
pub fn refusal(live: &Live, mac: &Mac) -> Option<&'static str> {
    if !live.devices.get(mac).is_some_and(|d| d.online) {
        return Some("offline");
    }
    let Some(p) = live.raw_informs.get(mac) else { return Some("no report from it yet") };
    if crate::spectral::in_use(live, mac) {
        return Some("the spectrum analyser is open on it");
    }
    // Its radios would leave the channels it captures on.
    if live.captures.capturing(mac) {
        return Some("capturing packets");
    }
    if !CHECKED_MODELS.contains(&p["model"].as_str().unwrap_or("")) {
        return Some("not checked on this model");
    }
    if p["wifi_caps"].as_u64().unwrap_or(0) & CAP_FULL_SCAN == 0 {
        return Some("its firmware cannot run one");
    }
    // As the official controller: the scan would take its uplink's radio off the air.
    if uplink(p).is_wireless() {
        return Some("on a wireless uplink");
    }
    if scanning(live, mac) || live.scans.contains_key(mac) {
        return Some("scanning already");
    }
    // Its upgrade's restart would cut the scan short (Channel AI leaves it alone too).
    if live.firmware.has(mac) {
        return Some("updating firmware");
    }
    None
}

/// APs with why each cannot run a full scan.
pub type Refused = Vec<(Mac, &'static str)>;

/// The APs that can run a full scan now, each with its last full inform (its config is
/// made from it, see [`ask`]); and those that cannot, with why.
pub fn candidates(live: &Live) -> (Vec<(Mac, Arc<Value>)>, Refused) {
    let mut ok = Vec::new();
    let mut refused = Vec::new();
    for mac in live.devices.keys() {
        match (refusal(live, mac), live.raw_informs.get(mac)) {
            (None, Some(p)) => ok.push((*mac, p.clone())),
            (why, _) => refused.push((*mac, why.unwrap_or("no report from it yet"))),
        }
    }
    (ok, refused)
}

/// Asks the AP for a full scan, its own config (`system_cfg`, as apctl renders it now)
/// as the one to run during it (see above); refused, with why, if it can no longer run
/// one (it started another scan meanwhile, say).
pub fn ask(live: &mut Live, mac: Mac, system_cfg: String, now: Ts) -> Result<(), &'static str> {
    if let Some(why) = refusal(live, &mac) {
        return Err(why);
    }
    crate::actions::queue(live, mac, json!({ "_type": "cmd", "cmd": "spectrum-scan", "spectrum-cfg": system_cfg }));
    live.full_scans.insert(mac, FullScan { asked: Some(now), sent: None, started: None, results: None, ended: None, state: State::Asked });
    Ok(())
}

/// Whether the radios the inform lists with results have them from `earliest` on: every
/// one (`all`), or at least one (a radio without any, one switched off say, is never
/// waited for). A radio listed more than once is judged by its newest results.
fn results_since(inform: &Value, ts: Ts, earliest: Ts, all: bool) -> bool {
    let mut newest: HashMap<&str, i64> = HashMap::new();
    for r in inform["radio_table"].as_array().into_iter().flatten() {
        if let Some(age) = r["spectrum_table_time"].as_i64() {
            let e = newest.entry(r["radio"].as_str().unwrap_or("")).or_insert(age);
            *e = (*e).min(age);
        }
    }
    let new = |age: &i64| ts - age >= earliest;
    if all { !newest.is_empty() && newest.values().all(new) } else { newest.values().any(new) }
}

/// Takes back a full scan's command not sent yet: the AP runs one already (see
/// [`unsent_but_running`]), and it would start a second.
pub fn drop_command(live: &mut Live, mac: &Mac) {
    let Some(q) = live.commands.get_mut(mac) else { return };
    q.retain(|c| c["cmd"] != "spectrum-scan");
    if q.is_empty() {
        live.commands.remove(mac);
    }
}

/// The event saying how the AP's full scan ended (or that it is stuck), at `ts`.
fn event(kind: EventKind, mac: Mac, ts: Ts, s: &FullScan) -> Event {
    let mut data = json!({ "asked": s.asked.is_some() });
    if let Some(f) = s.from() {
        data["seconds"] = json!(ts - f);
    }
    Event::device(ts, kind, mac, data)
}

/// The AP went offline (`ts`): its scan, if not over, is no longer followed. One asked for
/// and not seen running did not start (its event). One running was interrupted, ending
/// now (the AP's offline event says why): the results the AP made until then are still
/// its, as it takes a few missed informs, longer than a scan, to count an AP offline. If
/// the AP is back with a scan still running, that one is followed as a new one.
pub fn went_offline(scans: &mut HashMap<Mac, FullScan>, mac: Mac, ts: Ts) -> Option<Event> {
    let s = scans.get_mut(&mac).filter(|s| s.busy())?;
    match s.state {
        State::Asked => {
            s.ended = Some(ts);
            s.state = State::NotStarted;
            Some(event(EventKind::ApFullScanFailed, mac, ts, s))
        }
        // A stuck one stays so, its window as it was: back still marked running, it holds
        // nothing (no upgrade, whose restart is what ends it) and is not found stuck again.
        State::Stuck => None,
        _ => {
            s.ended = Some(ts);
            s.state = State::Interrupted;
            None
        }
    }
}

/// Follows the AP's full scan from one of its full informs (`ts` its time): returns the
/// events of what changed (over, stuck, or not started).
pub fn observe(scans: &mut HashMap<Mac, FullScan>, mac: Mac, ts: Ts, inform: &Value) -> Vec<Event> {
    let running = reports_scanning(inform);
    let event = |kind: EventKind, s: &FullScan| event(kind, mac, ts, s);
    let Some(s) = scans.get_mut(&mac).filter(|s| s.busy()) else {
        // One apctl did not ask for, or asked before it restarted: followed from now.
        if running {
            scans.insert(mac, FullScan { asked: None, sent: None, started: Some(ts), results: None, ended: None, state: State::Scanning });
        }
        return vec![];
    };
    // None are its before its command went out (or it was seen running). Its results are
    // in once every radio has them; once it is over, having been seen running, one radio's
    // will do (another may keep results the scan did not renew). Never seen running, one
    // radio's could be a scan of the AP's own.
    let after_sending = s.sent.is_none_or(|sent| ts > sent);
    let since = |all| after_sending && s.earliest().is_some_and(|e| results_since(inform, ts, e, all));
    let done = since(running || s.started.is_none());
    if running {
        if s.started.is_none() {
            s.started = Some(ts);
            s.state = State::Scanning;
        }
        if s.results.is_none() && done {
            s.results = Some(ts);
        }
        let stuck = s.results.is_some_and(|r| ts - r >= STUCK_AFTER_RESULTS) || s.started.is_some_and(|b| ts - b >= STUCK_AFTER);
        if stuck && s.state != State::Stuck {
            s.state = State::Stuck;
            s.ended = Some(s.results.unwrap_or(ts));
            return vec![event(EventKind::ApFullScanStuck, s)];
        }
        return vec![];
    }
    // Restarted since its command went out (or it was seen running), back before it was
    // found offline: cut short then, nothing the AP made after booting its. One stuck keeps
    // its window, and its restart is what ends it.
    let boot = inform["uptime"].as_i64().map(|u| ts - u);
    if s.state != State::Stuck && boot.zip(s.sent.or(s.started)).is_some_and(|(b, from)| b > from + ROUNDING) {
        s.ended = boot;
        if s.started.is_some() || s.results.is_some() {
            s.state = State::Interrupted;
            return vec![];
        }
        s.state = State::NotStarted;
        return vec![event(EventKind::ApFullScanFailed, s)];
    }
    // Not running: over if it was seen running or its results came (a scan can end
    // between two informs); else, given time, it never started.
    if s.started.is_some() || done {
        if done && s.results.is_none() {
            s.results = Some(ts);
        }
        s.ended.get_or_insert(ts);
        s.state = State::Done;
        return vec![event(EventKind::ApFullScanDone, s)];
    }
    // Counted from when its command went out. Until then it waits: each inform takes one
    // queued command, and an AP gone offline gives it up (`went_offline`).
    if s.sent.is_some_and(|a| ts - a >= NOT_STARTED_AFTER) {
        s.ended = Some(ts);
        s.state = State::NotStarted;
        return vec![event(EventKind::ApFullScanFailed, s)];
    }
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP: &str = "02:00:00:00:00:01";

    fn mac() -> Mac {
        AP.parse().unwrap()
    }

    /// A full inform at `ts`: marked scanning or not, each radio's results `ages` seconds old.
    fn inform(running: bool, ts: Ts, at: &[Ts]) -> Value {
        let radios: Vec<Value> = at.iter().zip(["ng", "na", "6e"]).map(|(a, radio)| json!({ "radio": radio, "spectrum_table_time": ts - a })).collect();
        json!({ "spectrum_scanning": running, "radio_table": radios })
    }

    fn asked(at: Ts) -> HashMap<Mac, FullScan> {
        HashMap::from([(mac(), FullScan { asked: Some(at), sent: Some(at), started: None, results: None, ended: None, state: State::Asked })])
    }

    fn kinds(ev: Vec<Event>) -> Vec<EventKind> {
        ev.into_iter().map(|e| e.kind).collect()
    }

    #[test]
    fn only_a_checked_ap_on_a_wire_and_not_scanning_is_asked() {
        let mut live = Live::default();
        let report = |model: &str, caps: u64, uplink: &str, scanning: bool| {
            Arc::new(json!({ "mac": AP, "model": model, "wifi_caps": caps, "uplink": uplink, "spectrum_scanning": scanning, "vap_table": [], "radio_table": [] }))
        };
        let heard = |live: &mut Live, online: bool, p: Arc<Value>| {
            let snapshot = crate::model::parse(1000, &p).unwrap();
            let d = crate::engine::DeviceView { snapshot, online, last_seen: 1000, interval: 10, last_full_inform: 1000, last_config_push: None };
            live.devices.insert(mac(), d);
            live.raw_informs.insert(mac(), p);
        };
        assert_eq!(refusal(&live, &mac()), Some("offline"));
        heard(&mut live, true, report("U7PG2", 16, "eth0", false));
        assert_eq!(refusal(&live, &mac()), Some("not checked on this model"));
        heard(&mut live, true, report("U6M", 0, "eth0", false));
        assert_eq!(refusal(&live, &mac()), Some("its firmware cannot run one"));
        heard(&mut live, true, report("U6M", 16, "ath2", false));
        assert_eq!(refusal(&live, &mac()), Some("on a wireless uplink"));
        heard(&mut live, true, report("U6M", 16 | 4, "eth0", true));
        assert_eq!(refusal(&live, &mac()), Some("scanning already"), "one it was not asked for");
        heard(&mut live, false, report("U6M", 16, "eth0", false));
        assert_eq!(refusal(&live, &mac()), Some("offline"));
        heard(&mut live, true, report("U6M", 16, "eth0", false));
        // An upgrade under way or waiting: its restart would cut the scan short.
        let job = crate::firmware::Job {
            mac: mac(), name: None, from: None, target: "8.9.5".into(), url: String::new(), md5: None, sha256: None,
            state: crate::firmware::JobState::Queued, sent_at: None, expires: None,
        };
        live.firmware.queue.push_back(job);
        assert_eq!(refusal(&live, &mac()), Some("updating firmware"));
        live.firmware.current = live.firmware.queue.pop_front();
        assert_eq!(refusal(&live, &mac()), Some("updating firmware"));
        live.firmware.current = None;
        // The spectrum analyser read it lately: the two scans would overlap.
        live.spectral.insert(mac(), std::time::Instant::now());
        assert_eq!(refusal(&live, &mac()), Some("the spectrum analyser is open on it"));
        live.spectral.insert(mac(), std::time::Instant::now() - std::time::Duration::from_secs(6));
        assert_eq!(candidates(&live).0.len(), 1);
        assert_eq!(ask(&mut live, mac(), "cfg".into(), 1000), Ok(()));
        let cmd = crate::actions::next(&mut live, &mac()).unwrap();
        assert_eq!((&cmd["cmd"], &cmd["spectrum-cfg"]), (&json!("spectrum-scan"), &json!("cfg")));
        assert!(scanning(&live, &mac()));
        assert_eq!(ask(&mut live, mac(), "cfg".into(), 1001), Err("scanning already"), "once");
        assert_eq!(candidates(&live).1, [(mac(), "scanning already")]);
    }

    #[test]
    fn a_scan_seen_running_ends_with_one_event() {
        let mut s = asked(1000);
        assert!(observe(&mut s, mac(), 1010, &inform(false, 1010, &[500, 500])).is_empty(), "not started yet: waiting");
        assert!(observe(&mut s, mac(), 1020, &inform(true, 1020, &[500, 500])).is_empty());
        assert_eq!(s[&mac()].state, State::Scanning);
        assert!(observe(&mut s, mac(), 1050, &inform(true, 1050, &[1045, 500])).is_empty(), "one radio done");
        assert_eq!(s[&mac()].results, None);
        let ev = observe(&mut s, mac(), 1060, &inform(false, 1060, &[1045, 1055]));
        assert_eq!(ev[0].data["seconds"], 60);
        assert_eq!(kinds(ev), [EventKind::ApFullScanDone]);
        let f = &s[&mac()];
        assert_eq!((f.state, f.results, f.ended), (State::Done, Some(1060), Some(1060)));
        assert!(f.covers(1045) && f.covers(1055) && !f.covers(2000), "its results, not a later scan's");
        assert!(f.covers(1062) && !f.covers(1085), "a quick scan just after it is not its");
        assert!(observe(&mut s, mac(), 1070, &inform(false, 1070, &[1045, 1055])).is_empty(), "over: no more events");
    }

    #[test]
    fn a_scan_over_between_two_informs_is_done_by_its_results() {
        let mut s = asked(1000);
        assert_eq!(kinds(observe(&mut s, mac(), 1080, &inform(false, 1080, &[1040, 1060]))), [EventKind::ApFullScanDone]);
        assert!(s[&mac()].covers(1040));
    }

    #[test]
    fn a_scan_never_seen_nor_with_results_did_not_start() {
        let mut s = asked(1000);
        assert!(observe(&mut s, mac(), 1000 + NOT_STARTED_AFTER - 1, &inform(false, 1119, &[500, 500])).is_empty());
        assert_eq!(kinds(observe(&mut s, mac(), 1000 + NOT_STARTED_AFTER, &inform(false, 1120, &[500, 500]))), [EventKind::ApFullScanFailed]);
        assert_eq!(s[&mac()].state, State::NotStarted);
        assert!(!s[&mac()].covers(1100), "it never ran: no results are its");
    }

    #[test]
    fn a_scan_still_marked_after_its_results_is_stuck_once() {
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &inform(true, 1010, &[500, 500]));
        observe(&mut s, mac(), 1060, &inform(true, 1060, &[1050, 1055]));
        assert_eq!(s[&mac()].results, Some(1060));
        assert!(observe(&mut s, mac(), 1060 + STUCK_AFTER_RESULTS - 1, &inform(true, 1179, &[1050, 1055])).is_empty());
        assert_eq!(kinds(observe(&mut s, mac(), 1060 + STUCK_AFTER_RESULTS, &inform(true, 1180, &[1050, 1055]))), [EventKind::ApFullScanStuck]);
        assert!(observe(&mut s, mac(), 1200, &inform(true, 1200, &[1050, 1055])).is_empty(), "said once");
        assert!(s[&mac()].busy(), "stuck: still kept from other scans");
        // Its results are those that came by then, not a later scan's.
        assert_eq!(s[&mac()].ended, Some(1060));
        assert!(s[&mac()].covers(1055) && !s[&mac()].covers(1150));
        // Cleared (a restart of the AP): over, the time since it began said, its window kept.
        let ev = observe(&mut s, mac(), 1300, &inform(false, 1300, &[1290, 1290]));
        assert_eq!(ev[0].data["seconds"], 300);
        assert_eq!(kinds(ev), [EventKind::ApFullScanDone]);
        assert_eq!(s[&mac()].ended, Some(1060));
        assert!(!s[&mac()].covers(1290), "the scan the AP ran as it came back is not this one");
    }

    #[test]
    fn a_scan_without_all_its_results_is_stuck_at_the_limit() {
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &inform(true, 1010, &[1005, 500]));
        assert!(observe(&mut s, mac(), 1010 + STUCK_AFTER - 1, &inform(true, 1609, &[1005, 500])).is_empty());
        assert_eq!(kinds(observe(&mut s, mac(), 1010 + STUCK_AFTER, &inform(true, 1610, &[1005, 500]))), [EventKind::ApFullScanStuck]);
        assert_eq!(s[&mac()].ended, Some(1610), "without all its results: closed when found stuck");
        // Gone offline then: the window stays as it was.
        went_offline(&mut s, mac(), 2000);
        assert_eq!((s[&mac()].state, s[&mac()].ended), (State::Stuck, Some(1610)), "still stuck");
        // Back still marked running: nothing new, and it holds nothing.
        assert!(observe(&mut s, mac(), 2100, &inform(true, 2100, &[1005, 500])).is_empty());
        let live = Live { full_scans: s, ..Default::default() };
        assert!(!under_way(&live, &mac()));
        // Restarted: over, the window kept.
        let mut s = live.full_scans;
        assert_eq!(kinds(observe(&mut s, mac(), 2200, &inform(false, 2200, &[2190, 2190]))), [EventKind::ApFullScanDone]);
        assert_eq!(s[&mac()].ended, Some(1610));
    }

    #[test]
    fn a_restart_cuts_a_scan_short() {
        let with_uptime = |mut p: Value, up: Ts| {
            p["uptime"] = json!(up);
            p
        };
        // Seen running at 1010; restarted at 1040, back at 1100 with a boot scan's results.
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &with_uptime(inform(true, 1010, &[500, 500]), 5000));
        assert!(observe(&mut s, mac(), 1100, &with_uptime(inform(false, 1100, &[1080, 1080]), 60)).is_empty());
        let f = &s[&mac()];
        assert_eq!((f.state, f.ended), (State::Interrupted, Some(1040)));
        assert!(!f.covers(1080), "the boot scan is not its");
        // Never seen running: not started (its command lost with the restart).
        let mut s = asked(1000);
        assert_eq!(kinds(observe(&mut s, mac(), 1100, &with_uptime(inform(false, 1100, &[1080, 1080]), 60))), [EventKind::ApFullScanFailed]);
        assert_eq!(s[&mac()].state, State::NotStarted);
        // No restart (up since long before): over as usual.
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &with_uptime(inform(true, 1010, &[500, 500]), 5000));
        assert_eq!(kinds(observe(&mut s, mac(), 1100, &with_uptime(inform(false, 1100, &[1080, 1080]), 5090))), [EventKind::ApFullScanDone]);
        // A stuck one ended by its restart: over, its window kept.
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &with_uptime(inform(true, 1010, &[500, 500]), 5000));
        observe(&mut s, mac(), 1010 + STUCK_AFTER, &with_uptime(inform(true, 1610, &[500, 500]), 5600));
        assert_eq!(kinds(observe(&mut s, mac(), 1700, &with_uptime(inform(false, 1700, &[1690, 1690]), 50))), [EventKind::ApFullScanDone]);
        assert_eq!(s[&mac()].ended, Some(1610));
    }

    #[test]
    fn results_made_before_the_command_went_out_are_not_its() {
        // Its command goes out with the reply to the inform at 1000, which shows both radios'
        // results just made: what the AP had before, not this scan's.
        let mut s = asked(1000);
        assert!(observe(&mut s, mac(), 1000, &inform(false, 1000, &[1000, 1000])).is_empty());
        assert_eq!(s[&mac()].state, State::Asked);
        // Older ones in the next inform: not its either.
        assert!(observe(&mut s, mac(), 1012, &inform(false, 1012, &[990, 990])).is_empty());
        assert_eq!(s[&mac()].state, State::Asked);
    }

    #[test]
    fn a_scan_is_dated_at_its_start_and_its_ap_silent_while_it_runs() {
        // As a U6-Mesh on 8.8.16 does: no inform while it scans, and the first after dates
        // the results of every radio the second the command went out (or one off).
        let mut s = asked(1000);
        let ev = observe(&mut s, mac(), 1044, &inform(false, 1044, &[1000, 999]));
        assert_eq!(kinds(ev), [EventKind::ApFullScanDone]);
        let f = &s[&mac()];
        assert_eq!((f.started, f.results, f.ended), (None, Some(1044), Some(1044)));
        assert!(f.covers(1000) && f.covers(999) && !f.covers(990));
    }

    #[test]
    fn nothing_is_its_before_its_command_went_out() {
        let mut s = asked(1000);
        s.get_mut(&mac()).unwrap().sent = None;
        assert!(observe(&mut s, mac(), 1050, &inform(false, 1050, &[1050, 1050])).is_empty(), "results 0 s old");
        assert_eq!(s[&mac()].state, State::Asked);
    }

    #[test]
    fn once_over_one_radios_results_will_do_if_it_was_seen_running() {
        // A radio keeps results the scan did not renew.
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &inform(true, 1010, &[500, 200]));
        assert_eq!(kinds(observe(&mut s, mac(), 1060, &inform(false, 1060, &[1040, 200]))), [EventKind::ApFullScanDone]);
        assert!(s[&mac()].covers(1040));
        // Never seen running: one radio's results may be a scan of the AP's own.
        let mut s = asked(1000);
        assert!(observe(&mut s, mac(), 1060, &inform(false, 1060, &[1040, 200])).is_empty());
        assert_eq!(s[&mac()].state, State::Asked);
        // While it runs, all of them: one radio's results do not start the stuck clock.
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &inform(true, 1010, &[1005, 200]));
        assert_eq!(s[&mac()].results, None);
    }

    #[test]
    fn results_from_before_the_request_are_not_its() {
        // A quick scan's results from 10 s before Full scan was pressed: the AP had no command yet.
        let mut s = asked(1000);
        assert!(observe(&mut s, mac(), 1010, &inform(false, 1010, &[990, 990])).is_empty());
        assert_eq!(s[&mac()].state, State::Asked);
        assert!(!s[&mac()].covers(990));
        // Its own, made after its command went out, are.
        assert_eq!(kinds(observe(&mut s, mac(), 1060, &inform(false, 1060, &[1010, 1050]))), [EventKind::ApFullScanDone]);
    }

    #[test]
    fn a_radio_without_results_is_not_waited_for() {
        let mut s = asked(1000);
        let mut p = inform(false, 1060, &[1050]);
        p["radio_table"].as_array_mut().unwrap().push(json!({ "radio": "ng" }));
        assert_eq!(kinds(observe(&mut s, mac(), 1060, &p)), [EventKind::ApFullScanDone]);
        let none = json!({ "spectrum_scanning": false, "radio_table": [{ "radio": "ng" }] });
        let mut s = asked(1000);
        assert!(observe(&mut s, mac(), 1060, &none).is_empty(), "no results at all: not done");
    }

    #[test]
    fn results_count_only_from_when_the_command_went_out() {
        // Asked at 1000; the AP's next inform, and the command with its reply, at 1080.
        let mut s = asked(1000);
        s.get_mut(&mac()).unwrap().sent = None;
        assert!(observe(&mut s, mac(), 1050, &inform(false, 1050, &[1020, 1020])).is_empty(), "its own scan meanwhile is not this one");
        assert_eq!(s[&mac()].state, State::Asked);
        let mut live = Live { full_scans: s, ..Default::default() };
        sent(&mut live, &mac(), &json!({ "cmd": "kick-sta" }), 1070);
        assert_eq!(live.full_scans[&mac()].sent, None, "another command");
        sent(&mut live, &mac(), &json!({ "cmd": "spectrum-scan" }), 1080);
        sent(&mut live, &mac(), &json!({ "cmd": "spectrum-scan" }), 1090);
        assert_eq!(live.full_scans[&mac()].sent, Some(1080));
        assert!(under_way(&live, &mac()));
        let mut s = live.full_scans;
        assert_eq!(kinds(observe(&mut s, mac(), 1140, &inform(false, 1140, &[1100, 1120]))), [EventKind::ApFullScanDone]);
        let live = Live { full_scans: s, ..Default::default() };
        assert!(!under_way(&live, &mac()));
    }

    #[test]
    fn not_started_is_counted_from_when_the_command_went_out() {
        // Asked at 1000, its command sent at 1110 behind others.
        let mut s = asked(1000);
        s.get_mut(&mac()).unwrap().sent = Some(1110);
        assert!(observe(&mut s, mac(), 1120, &inform(false, 1120, &[500])).is_empty(), "ten seconds since it went out");
        assert!(observe(&mut s, mac(), 1229, &inform(false, 1229, &[500])).is_empty());
        assert_eq!(kinds(observe(&mut s, mac(), 1230, &inform(false, 1230, &[500]))), [EventKind::ApFullScanFailed]);
        // Not sent yet (behind others, or the host slept): it waits.
        let mut s = asked(1000);
        s.get_mut(&mac()).unwrap().sent = None;
        assert!(observe(&mut s, mac(), 1900, &inform(false, 1900, &[500])).is_empty());
        assert_eq!(s[&mac()].state, State::Asked);
    }

    #[test]
    fn one_running_before_its_command_went_out_is_taken_as_it() {
        let mut s = asked(1000);
        s.get_mut(&mac()).unwrap().sent = None;
        // The AP runs a full scan (its own) at 1020; apctl's command still queued.
        assert!(observe(&mut s, mac(), 1030, &inform(true, 1030, &[500])).is_empty());
        let live = Live { full_scans: s, ..Default::default() };
        assert!(unsent_but_running(&live, &mac()));
        let mut s = live.full_scans;
        // Its results, from 30 s before it was seen, are its.
        assert_eq!(kinds(observe(&mut s, mac(), 1090, &inform(false, 1090, &[1010]))), [EventKind::ApFullScanDone]);
        assert!(s[&mac()].covers(1010) && !s[&mac()].covers(990));
        let live = Live { full_scans: s, ..Default::default() };
        assert!(!unsent_but_running(&live, &mac()), "over");
    }

    #[test]
    fn a_radio_listed_twice_is_judged_by_its_newest_results() {
        let mut s = asked(1000);
        let p = json!({ "spectrum_scanning": false, "radio_table": [
            { "radio": "ng", "spectrum_table_time": 10 },
            { "radio": "na", "spectrum_table_time": 15 },
            { "radio": "na", "spectrum_table_time": 3000 },
        ] });
        assert_eq!(kinds(observe(&mut s, mac(), 1060, &p)), [EventKind::ApFullScanDone]);
    }

    #[test]
    fn an_ap_gone_offline_leaves_its_scan() {
        let mut s = asked(1000);
        let ev = went_offline(&mut s, mac(), 1100).unwrap();
        assert_eq!(ev.kind, EventKind::ApFullScanFailed);
        assert_eq!((s[&mac()].state, s[&mac()].ended), (State::NotStarted, Some(1100)));
        assert!(went_offline(&mut s, mac(), 1200).is_none(), "over: nothing more");
        // One running was interrupted: no longer busy, its results until then still its.
        let mut s = asked(1000);
        observe(&mut s, mac(), 1010, &inform(true, 1010, &[500]));
        assert!(went_offline(&mut s, mac(), 1100).is_none());
        let f = &s[&mac()];
        assert_eq!((f.state, f.ended, f.busy()), (State::Interrupted, Some(1100), false));
        assert!(f.covers(1050) && !f.covers(1300));
        // Back with its results, the scan over: nothing more of it.
        assert!(observe(&mut s, mac(), 1300, &inform(false, 1300, &[1050])).is_empty());
        // Back still running one: followed as a new one.
        observe(&mut s, mac(), 1400, &inform(true, 1400, &[1050]));
        assert_eq!((s[&mac()].asked, s[&mac()].state), (None, State::Scanning));
    }

    #[test]
    fn a_clock_set_forward_does_not_make_a_scan_stuck() {
        let mut s = asked(10_000);
        observe(&mut s, mac(), 10_010, &inform(true, 10_010, &[500]));
        s.get_mut(&mac()).unwrap().shift(3600, |t| t >= 10_000);
        assert!(observe(&mut s, mac(), 13_620, &inform(true, 13_620, &[500])).is_empty(), "ten seconds on, not an hour");
        assert_eq!(s[&mac()].state, State::Scanning);
    }

    #[test]
    fn a_clock_set_back_moves_the_scans_times() {
        let mut s = asked(10_000);
        observe(&mut s, mac(), 10_010, &inform(true, 10_010, &[500]));
        let f = s.get_mut(&mac()).unwrap();
        f.shift(-3600, |t| t >= 10_005);
        assert_eq!((f.asked, f.started), (Some(10_000), Some(6_410)), "only the times the jump covers");
        // Counted on the clock set back: stuck ten minutes after it was first seen, not an hour later.
        assert_eq!(kinds(observe(&mut s, mac(), 6_410 + STUCK_AFTER, &inform(true, 7_010, &[500]))), [EventKind::ApFullScanStuck]);
    }

    #[test]
    fn a_scan_apctl_did_not_ask_for_is_followed() {
        let mut s = HashMap::new();
        assert!(observe(&mut s, mac(), 1000, &inform(false, 1000, &[500])).is_empty());
        assert!(s.is_empty(), "nothing running: nothing kept");
        assert!(observe(&mut s, mac(), 1010, &inform(true, 1010, &[500])).is_empty());
        let f = &s[&mac()];
        assert_eq!((f.asked, f.started, f.state), (None, Some(1010), State::Scanning));
        let ev = observe(&mut s, mac(), 1050, &inform(false, 1050, &[1045]));
        assert_eq!(ev[0].data["asked"], false);
        assert_eq!(kinds(ev), [EventKind::ApFullScanDone]);
    }
}
