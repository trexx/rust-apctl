//! Per-client speed limits. A client with a user group of its own, different
//! from its SSID's, is limited by a command to the AP it is on, as the official
//! controller does it:
//! `{"_type":"cmd","cmd":"rate-update","mac","dl_max","dl_min":64,"ul_max","ul_min":64}`
//! (kbps, -1 unlimited). It is sent when the client connects, roams to another
//! AP or associates again (it changed band on the same AP, its uptime went
//! down, its association started over [`START_SLACK`] later than the one
//! last seen, or the AP restarted), and again when its
//! limit or the group changes; when the client's own limit is removed, its
//! SSID's limit is sent instead. SSID-wide limits are in the config (`apcfg`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use inform::Mac;
use serde_json::{Value, json};

use crate::api::AppState;
use crate::engine::Live;
use crate::model::Ts;
use crate::settings::{MadeFrom, doc_mac, docs, id_of};

/// What was last sent for a client.
struct Sent {
    ap: Mac,
    essid: String,
    /// The band it was last seen on (the one it had then, or a later listing's).
    radio: Option<String>,
    /// (down, up) kbps.
    limit: (i64, i64),
    /// Its association as last seen (see [`Assoc::new_since`]).
    seen: Option<Assoc>,
}

/// A client's association as the inform that listed it gives it, on its AP's clock.
/// Not apctl's time of handling that inform less the client's uptime, which a queue
/// before the engine or a jump of apctl's clock would move as a new association does.
#[derive(Debug, Clone, Copy)]
struct Assoc {
    /// The client's uptime.
    uptime: Ts,
    /// The AP's, when the inform gives it (its top-level `uptime`).
    ap_uptime: Option<Ts>,
}

impl Assoc {
    /// None without the client's uptime.
    fn of(c: &crate::model::ClientSample) -> Option<Assoc> {
        Some(Assoc { uptime: c.uptime?, ap_uptime: c.ap_uptime })
    }

    /// Whether `now` is another association than this one, seen before it on the same
    /// AP: the client's uptime went down, or (with the AP's uptime in both) the AP's
    /// went down (it restarted, and forgot its commands) or the association started
    /// (the AP's uptime less the client's) over [`START_SLACK`] later. An earlier start
    /// alone is none.
    fn new_since(self, now: Assoc) -> bool {
        let later = match (self.ap_uptime, now.ap_uptime) {
            (Some(was), Some(ap)) => ap < was || (ap - now.uptime) - (was - self.uptime) > START_SLACK,
            _ => false,
        };
        now.uptime < self.uptime || later
    }
}

/// How much later than the one last seen an association's start must be to be a new
/// association: the AP's uptime and the client's are read apart, so the start moves a
/// little from one inform to the next. A new association on the same band moves it by
/// the length of the one before (and the moment between). One that is seen first at a
/// lower uptime than the last look's is told by that (see [`Assoc::new_since`]); what is
/// missed is one that began less than this after the last look's start and is seen
/// first at an uptime no lower than that look's (an association of a few seconds, then
/// a longer gap to the next inform), which is not sent the limit again.
const START_SLACK: Ts = 10;

/// What the limits depend on in the settings, worked out again only when they
/// change (every change replaces the settings' Arc).
#[derive(Default)]
struct Groups {
    /// The settings these were read from.
    state: MadeFrom,
    /// The clients with a group of their own (their first entry in the site's), and that group.
    own: HashMap<Mac, String>,
    /// Each SSID's group as the config applies it (see `apcfg::ssid_usergroup`), by
    /// name (the first SSID of that name): none when the site has no Default group.
    ssid: HashMap<String, Option<String>>,
    default: Option<String>,
    /// (down, up) kbps per group.
    limits: HashMap<String, (i64, i64)>,
}

impl Groups {
    fn refresh(&mut self, state: &Arc<Value>) {
        if self.state.is(state) {
            return;
        }
        let mut g = Groups { state: MadeFrom::of(state), default: crate::usergroups::default_usergroup(state), ..Default::default() };
        let mut own = HashMap::new();
        for c in docs(state, "clients") {
            if let Some(mac) = doc_mac(&c["mac"]) {
                own.entry(mac).or_insert_with(|| c["usergroup_id"].as_str().filter(|id| !id.is_empty()).map(str::to_string));
            }
        }
        g.own = own.into_iter().filter_map(|(mac, group)| Some((mac, group?))).collect();
        let site = crate::settings::site_id(state).unwrap_or_default();
        for w in docs(state, "wlanconf") {
            if let Some(name) = w["name"].as_str() {
                // No group, an empty id or one naming no group is the Default group, as in the config.
                g.ssid.entry(name.to_string()).or_insert_with(|| apcfg::ssid_usergroup(state, site, w).and_then(id_of));
            }
        }
        for u in docs(state, "usergroup") {
            if let Some(id) = id_of(u) {
                g.limits.entry(id).or_insert(apcfg::usergroup_limits(u));
            }
        }
        *self = g;
    }

    /// The limits a connected client should get by command: its own group's
    /// when that differs from its SSID's, else (if a command was sent
    /// `before`) the SSID's.
    fn wanted(&self, client: &Mac, essid: &str, before: bool) -> Option<(i64, i64)> {
        let own = self.own.get(client).map(String::as_str);
        // Most clients have no group of their own and were never sent one.
        if own.is_none() && !before {
            return None;
        }
        let ssid_group = self.ssid.get(essid).and_then(Option::as_deref).or(self.default.as_deref());
        // A group missing from the settings (as after an import) counts as none.
        match own.filter(|g| Some(*g) != ssid_group).and_then(|g| self.limits.get(g)) {
            Some(limit) => Some(*limit),
            // Back to the SSID's limit, but only to undo an earlier command.
            None if before => Some(ssid_group.and_then(|g| self.limits.get(g).copied()).unwrap_or((-1, -1))),
            None => None,
        }
    }
}

/// What the watcher keeps between ticks.
#[derive(Default)]
pub(crate) struct Limits {
    sent: HashMap<Mac, Sent>,
    groups: Groups,
}

/// The commands due now, as (AP, command); updates what was sent.
pub(crate) fn due(live: &Live, l: &mut Limits) -> Vec<(Mac, Value)> {
    let Some(state) = &live.state else { return Vec::new() };
    l.groups.refresh(state);
    // The usual case: no client has a group of its own, and none was ever limited.
    if l.groups.own.is_empty() && l.sent.is_empty() {
        return Vec::new();
    }
    l.sent.retain(|m, _| live.connected.contains(m));
    // Only a client with a group of its own, or one sent a command before, can need one.
    let own = &l.groups.own;
    let candidates: Vec<Mac> = own.keys().chain(l.sent.keys().filter(|m| !own.contains_key(*m))).copied().collect();
    let mut out = Vec::new();
    for client in &candidates {
        let Some(c) = live.clients.get(client).filter(|c| c.connected) else { continue };
        let (ap, essid, radio, assoc) = (c.sample.ap_mac, c.sample.essid.as_deref().unwrap_or_default(), &c.sample.radio, Assoc::of(&c.sample));
        let before = l.sent.get(client);
        // A roam, a new association on the same AP or an SSID change starts afresh:
        // the AP has forgotten earlier commands. The official controller tells a new
        // association by an uptime shorter than the time since the latest start it
        // kept, which catches one that follows a short association (its uptime need
        // not drop below the one seen before). It times both by its own clock when it
        // handles the inform; apctl takes both from the AP's inform, so an inform
        // handled late is no new association. A change of band is one however soon,
        // and so is an uptime lower than the last look's (on the AP's same clock), and
        // anything after the AP restarted. Without the AP's uptime only the band and the
        // client's uptime tell it.
        let reassociated = |b: &Sent| {
            matches!((&b.radio, radio), (Some(was), Some(now)) if was != now) || matches!((b.seen, assoc), (Some(was), Some(now)) if was.new_since(now))
        };
        let same_place = before.is_some_and(|b| b.ap == ap && b.essid == essid && !reassociated(b));
        let Some(limit) = l.groups.wanted(client, essid, same_place) else {
            l.sent.remove(client);
            continue;
        };
        if same_place && before.is_some_and(|b| b.limit == limit) {
            if let Some(b) = l.sent.get_mut(client) {
                b.seen = assoc.or(b.seen);
                b.radio = radio.clone().or(b.radio.take());
            }
            continue;
        }
        let (down, up) = limit;
        out.push((ap, json!({ "_type": "cmd", "cmd": "rate-update", "mac": client.to_string(), "dl_max": down, "dl_min": 64, "ul_max": up, "ul_min": 64 })));
        tracing::info!("{client}: speed limit down {down} up {up} kbps via {ap}");
        l.sent.insert(*client, Sent { ap, essid: essid.to_string(), radio: radio.clone(), limit, seen: assoc });
    }
    out
}

/// Queues the commands due now and updates what was sent.
#[cfg(test)]
fn tick(live: &mut Live, l: &mut Limits) {
    for (ap, cmd) in due(live, l) {
        crate::actions::queue(live, ap, cmd);
    }
}

/// Keeps per-client limits in force (active mode only).
pub fn spawn(s: AppState) {
    if !s.active {
        return;
    }
    tokio::spawn(async move {
        let mut limits = Limits::default();
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            // Worked out under the read lock; the write lock only to queue.
            let cmds = due(&s.live.read().unwrap(), &mut limits);
            if !cmds.is_empty() {
                let mut live = s.live.write().unwrap();
                for (ap, cmd) in cmds {
                    crate::actions::queue(&mut live, ap, cmd);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ClientView;

    const AP1: &str = "02:00:00:00:00:01";
    const AP2: &str = "02:00:00:00:00:02";
    const C: &str = "aa:bb:cc:00:00:01";

    fn live(client_group: Option<&str>) -> Live {
        let mut live = Live::default();
        let mut clients = vec![];
        if let Some(g) = client_group {
            clients.push(json!({ "mac": C, "usergroup_id": g }));
        }
        live.state = Some(std::sync::Arc::new(json!({
            "usergroup": [
                { "_id": "def", "name": "Default", "attr_hidden_id": "Default", "qos_rate_max_down": -1, "qos_rate_max_up": -1 },
                { "_id": "slow", "name": "Slow", "qos_rate_max_down": 2000, "qos_rate_max_up": 500 },
            ],
            "wlanconf": [{ "name": "Home", "usergroup_id": "def" }],
            "clients": clients,
        })));
        let sample = crate::model::ClientSample { mac: C.parse().unwrap(), ap_mac: AP1.parse().unwrap(), essid: Some("Home".into()), ..Default::default() };
        live.put_client(ClientView { sample: std::sync::Arc::new(sample), connected: true, first_seen: 0, last_seen: 0, assoc_start: None, tx_retry_pct: None });
        live
    }

    fn sent_to(live: &mut Live, ap: &str) -> Vec<Value> {
        let ap: Mac = ap.parse().unwrap();
        std::iter::from_fn(|| crate::actions::next(live, &ap)).collect()
    }

    #[test]
    fn a_clients_own_limit_is_sent_once_then_again_after_a_roam() {
        let mut live = live(Some("slow"));
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        let cmds = sent_to(&mut live, AP1);
        assert_eq!(cmds.len(), 1);
        assert_eq!((cmds[0]["cmd"].as_str(), cmds[0]["dl_max"].as_i64(), cmds[0]["ul_max"].as_i64(), cmds[0]["mac"].as_str()), (Some("rate-update"), Some(2000), Some(500), Some(C)));
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty(), "not repeated");
        assert_eq!(Arc::strong_count(live.state.as_ref().unwrap()), 1, "what was read of the settings does not keep them");
        std::sync::Arc::make_mut(&mut live.clients.get_mut(&C.parse().unwrap()).unwrap().sample).ap_mac = AP2.parse().unwrap();
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP2).len(), 1, "the new AP gets it");
    }

    /// The client as its AP's inform at `ts` reports it (the AP's uptime in step with apctl's clock).
    fn sample(live: &mut Live, ts: Ts, uptime: i64, radio: &str) {
        sample_at(live, ts, ts, uptime, radio);
    }

    /// The client as its AP's inform, taken at the AP's uptime `ap_uptime`, reports it, handled at `ts`.
    fn sample_at(live: &mut Live, ts: Ts, ap_uptime: i64, uptime: i64, radio: &str) {
        let c = live.clients.get_mut(&C.parse().unwrap()).unwrap();
        c.last_seen = ts;
        let s = std::sync::Arc::make_mut(&mut c.sample);
        (s.uptime, s.ap_uptime, s.radio) = (Some(uptime), Some(ap_uptime), Some(radio.into()));
    }

    #[test]
    fn an_inform_handled_late_is_no_new_association() {
        let mut live = live(Some("slow"));
        sample_at(&mut live, 1000, 50_000, 100, "na");
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1);
        // The AP's next inform, five minutes on, handled 14 s late; then one handled after apctl's clock jumped an hour.
        for (ts, ap_uptime, uptime) in [(1314, 50_300, 400), (4900, 50_600, 700)] {
            sample_at(&mut live, ts, ap_uptime, uptime, "na");
            tick(&mut live, &mut sent);
            assert!(sent_to(&mut live, AP1).is_empty(), "at {ts}: still the same association");
        }
        // A new association, on the other band, is sent it again; and so is the next one after the AP started again.
        sample_at(&mut live, 4910, 50_610, 3, "ng");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "a new association");
        sample_at(&mut live, 5200, 90, 40, "ng");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "the AP started again");
        sample_at(&mut live, 5500, 390, 340, "ng");
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
    }

    #[test]
    fn a_new_association_on_the_same_ap_is_sent_the_limit_again() {
        let mut live = live(Some("slow"));
        sample(&mut live, 1000, 100, "na");
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1);
        sample(&mut live, 1300, 400, "na");
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty(), "still the same association");
        sample(&mut live, 1310, 409, "na");
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty(), "a second of rounding is no new association");
        // Off to the other band (or back after a moment away): its uptime starts again.
        sample(&mut live, 1320, 3, "ng");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "the AP is told again");
        sample(&mut live, 1340, 23, "ng");
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
    }

    #[test]
    fn a_new_association_after_a_short_one_is_sent_the_limit_again() {
        let mut live = live(Some("slow"));
        // Sampled 4 s into an association; 2 s later it moves to the other band, and is
        // next sampled 8 s into that one: its uptime is higher than at the last look.
        sample(&mut live, 1000, 4, "ng");
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1);
        sample(&mut live, 1010, 8, "na");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "it started after the one the limit was sent for");
        // On the same band, one started less than START_SLACK after it: its uptime is
        // lower than at the last look, while the AP's is not.
        sample(&mut live, 1013, 2, "na");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "its uptime went down");
        sample(&mut live, 1023, 12, "na");
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty(), "the same association");
    }

    #[test]
    fn without_the_aps_uptime_a_clients_uptime_going_down_is_a_new_association() {
        let mut live = live(Some("slow"));
        let mut sent = Limits::default();
        let mut sample = |live: &mut Live, uptime: i64| {
            let s = std::sync::Arc::make_mut(&mut live.clients.get_mut(&C.parse().unwrap()).unwrap().sample);
            (s.uptime, s.ap_uptime, s.radio) = (Some(uptime), None, Some("na".into()));
            tick(live, &mut sent);
            sent_to(live, AP1).len()
        };
        assert_eq!(sample(&mut live, 600), 1);
        assert_eq!(sample(&mut live, 900), 0, "the same association");
        assert_eq!(sample(&mut live, 5), 1, "a new one on the same band");
        assert_eq!(sample(&mut live, 300), 0);
    }

    #[test]
    fn a_band_first_listed_after_the_limit_was_sent_tells_a_later_change() {
        let mut live = live(Some("slow"));
        let mut sent = Limits::default();
        // Sent from a listing without band or uptime; then listings give the band, still without uptime.
        let mut listed = |live: &mut Live, radio: Option<&str>| {
            let s = std::sync::Arc::make_mut(&mut live.clients.get_mut(&C.parse().unwrap()).unwrap().sample);
            (s.uptime, s.ap_uptime, s.radio) = (None, None, radio.map(Into::into));
            tick(live, &mut sent);
            sent_to(live, AP1).len()
        };
        assert_eq!(listed(&mut live, None), 1);
        assert_eq!(listed(&mut live, Some("na")), 0, "the band is learnt");
        assert_eq!(listed(&mut live, None), 0, "a listing without it keeps the one known");
        assert_eq!(listed(&mut live, Some("ng")), 1, "a change of band");
        assert_eq!(listed(&mut live, Some("ng")), 0);
    }

    #[test]
    fn a_start_read_a_few_seconds_apart_is_no_new_association_and_a_later_one_or_a_restarted_ap_is() {
        let mut live = live(Some("slow"));
        let mut sent = Limits::default();
        // The AP's uptime and the client's read apart: starts of 50000, 50003, 50000 and 49998.
        for (ts, ap_uptime, uptime) in [(1000, 50_010, 10), (1015, 50_025, 22), (1030, 50_040, 40), (1045, 50_055, 57)] {
            sample_at(&mut live, ts, ap_uptime, uptime, "na");
            tick(&mut live, &mut sent);
            assert_eq!(sent_to(&mut live, AP1).len(), usize::from(ts == 1000), "at {ts}");
        }
        // It associates again after 60 s, on the same band.
        sample_at(&mut live, 1060, 50_070, 10, "na");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "a new association");
        sample_at(&mut live, 1075, 50_085, 25, "na");
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
        // The AP restarted: its uptime went down.
        sample_at(&mut live, 1200, 40, 30, "na");
        tick(&mut live, &mut sent);
        assert_eq!(sent_to(&mut live, AP1).len(), 1, "the AP restarted");
    }

    #[test]
    fn removing_the_limit_restores_the_ssids() {
        let mut live = live(Some("slow"));
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        sent_to(&mut live, AP1);
        let mut state = (**live.state.as_ref().unwrap()).clone();
        state["clients"][0]["usergroup_id"] = Value::Null;
        live.state = Some(std::sync::Arc::new(state));
        tick(&mut live, &mut sent);
        let cmds = sent_to(&mut live, AP1);
        assert_eq!((cmds.len(), cmds[0]["dl_max"].as_i64()), (1, Some(-1)));
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
    }

    #[test]
    fn a_client_whose_group_is_gone_gets_the_ssids_limit_back() {
        let mut live = live(Some("slow"));
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        sent_to(&mut live, AP1);
        let mut state = (**live.state.as_ref().unwrap()).clone();
        state["clients"][0]["usergroup_id"] = json!("imported-elsewhere");
        live.state = Some(std::sync::Arc::new(state));
        tick(&mut live, &mut sent);
        let cmds = sent_to(&mut live, AP1);
        assert_eq!((cmds.len(), cmds[0]["dl_max"].as_i64()), (1, Some(-1)));
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
        // Never limited: nothing to undo.
        let mut live = self::live(Some("imported-elsewhere"));
        tick(&mut live, &mut Limits::default());
        assert!(sent_to(&mut live, AP1).is_empty());
    }

    #[test]
    fn an_ssid_with_an_empty_or_unknown_group_has_the_default_groups_limit() {
        // As the config applies it: an empty id or one naming no group is the Default
        // group, and a limit stored as text or as a whole float is still a limit.
        for (ssid_group, limit) in [("", json!(8000)), ("deleted", json!("8000")), ("", json!(8000.0))] {
            let mut live = live(Some("slow"));
            let mut state = (**live.state.as_ref().unwrap()).clone();
            state["usergroup"][0]["qos_rate_max_down"] = limit;
            state["wlanconf"][0]["usergroup_id"] = json!(ssid_group);
            live.state = Some(std::sync::Arc::new(state.clone()));
            let mut sent = Limits::default();
            tick(&mut live, &mut sent);
            sent_to(&mut live, AP1);
            state["clients"][0]["usergroup_id"] = Value::Null;
            live.state = Some(std::sync::Arc::new(state));
            tick(&mut live, &mut sent);
            assert_eq!(sent_to(&mut live, AP1)[0]["dl_max"].as_i64(), Some(8000), "{ssid_group:?}");
        }
    }

    #[test]
    fn only_the_sites_client_entries_count() {
        // Another site's entry for the client (first in the list) gives it no limit here.
        let mut live = live(Some("slow"));
        let mut state = (**live.state.as_ref().unwrap()).clone();
        state["devices"] = json!([{ "mac": AP1, "site_id": "s1" }]);
        state["clients"] = json!([{ "mac": C, "usergroup_id": "slow", "site_id": "s2" }, { "mac": C.to_uppercase(), "site_id": "s1" }]);
        live.state = Some(std::sync::Arc::new(state.clone()));
        tick(&mut live, &mut Limits::default());
        assert!(sent_to(&mut live, AP1).is_empty());
        // The site's own entry does, whichever way it writes the MAC.
        state["clients"][1]["usergroup_id"] = json!("slow");
        live.state = Some(std::sync::Arc::new(state));
        tick(&mut live, &mut Limits::default());
        assert_eq!(sent_to(&mut live, AP1).len(), 1);
    }

    #[test]
    fn clients_without_their_own_limit_get_no_command() {
        let mut live = live(None);
        let mut sent = Limits::default();
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
        // Same group as the SSID: nothing to do either.
        let mut live = self::live(Some("def"));
        tick(&mut live, &mut sent);
        assert!(sent_to(&mut live, AP1).is_empty());
    }
}
