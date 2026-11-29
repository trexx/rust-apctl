//! Rogue and impersonating networks, from the neighbouring networks the APs
//! hear in their background scans.
//!
//! What is flagged, most serious first:
//! - `spoofed_bssid`: one of our own BSSIDs heard on a channel, or with a
//!   network name, that our AP is not using: someone is cloning the AP itself.
//! - `impersonation`: one of our network names broadcast from a BSSID that is
//!   not ours (an "evil twin"), worst when it has weaker or no security.
//! - `lookalike`: a name made to pass for ours ("H0me WiFi",
//!   "Home WiFi_5G").
//! - `bridged`: a network whose BSSID is next to a MAC address one of our Wi-Fi
//!   clients uses: probably a phone hotspot or an extender that client runs.
//! - `new_nearby`: a strong network that appeared in the last day, once we have
//!   watched long enough to know it is new.
//!
//! Findings can be acknowledged ("my neighbour's network"), per kind and BSSID,
//! so a later, different finding for the same BSSID is still reported.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
use rusqlite::types::Value as Sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::api::{ApiError, AppState, Json};
use crate::clock;
use crate::engine::{Input, Live, SharedLive};
use crate::series::client_name;
use crate::model::{Ts, hardware_num, named_enum, same_hardware};
use crate::store::{Db, Store, Writer};
use inform::Mac;

named_enum! {
    /// What a finding is (see above), as stored and as the API and events name it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Kind {
        SpoofedBssid = "spoofed_bssid", Impersonation = "impersonation", Lookalike = "lookalike", Bridged = "bridged", NewNearby = "new_nearby",
    }
}

/// A BSSID one of our APs broadcasts (or did recently).
#[derive(Debug, Clone)]
pub struct OwnBss {
    pub bssid: String,
    pub ap_mac: String,
    pub essid: Option<String>,
    /// Current primary channel, when the AP is reporting.
    pub channel: Option<i64>,
    /// Last time this radio was on another channel, or this BSSID had another
    /// name: scan results older than this may predate the change.
    pub changed_at: Ts,
}

/// One AP's latest sighting of a network.
#[derive(Debug, Clone)]
pub struct Heard {
    pub bssid: String,
    /// The AP that heard it.
    pub ap_mac: String,
    pub radio: Option<String>,
    pub essid: Option<String>,
    pub channel: Option<i64>,
    pub security: Option<String>,
    pub signal: Option<i64>,
    pub best_signal: Option<i64>,
    pub first_seen: Ts,
    pub last_seen: Ts,
}

#[derive(Debug, Default)]
pub struct Assessment {
    pub now: Ts,
    pub own: Vec<OwnBss>,
    /// Our APs: MAC and name.
    pub aps: BTreeMap<String, Option<String>>,
    /// Our network names (from the APs and the imported settings).
    pub ssids: HashSet<String>,
    /// Wi-Fi clients ever seen, as stored (read now and then, see [`gather`]).
    pub clients: Arc<[Client]>,
    /// What the APs report now and the aliases, whose names win over the stored ones.
    pub live_clients: Vec<Client>,
    pub heard: Vec<Heard>,
    /// When the first neighbouring network was recorded.
    pub watching_since: Ts,
    pub acks: Arc<Acks>,
    /// kind -> bssid -> when first reported.
    pub reported: HashMap<Kind, HashMap<String, Ts>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HeardBy {
    pub mac: String,
    pub name: Option<String>,
    pub signal: Option<i64>,
}

named_enum! {
    /// How serious a finding is; sorts most serious first.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Severity { High = "high", Medium = "medium", Low = "low" }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub kind: Kind,
    pub severity: Severity,
    pub bssid: String,
    pub essid: Option<String>,
    pub security: Option<String>,
    pub channel: Option<i64>,
    pub radio: Option<String>,
    /// Strongest signal any of our APs heard it at.
    pub best_signal: Option<i64>,
    pub heard_by: Vec<HeardBy>,
    pub first_seen: Ts,
    pub last_seen: Ts,
    /// What it imitates or relates to: our network name, AP or client.
    pub target: Option<String>,
    pub detail: String,
    /// When it was first reported (its event, raised once while it stands); `None` until then.
    #[serde(skip_serializing)]
    pub first_reported: Option<Ts>,
    /// As it was when the finding was worked out; `list` sends it as it is now.
    #[serde(skip)]
    pub acknowledged: Option<Ack>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Ack {
    pub note: Option<String>,
    pub ts: Ts,
}

/// Acknowledgements by kind, then BSSID (so one is found by `&str`).
pub type Acks = HashMap<Kind, HashMap<String, Ack>>;

/// The acknowledgement of a finding.
fn ack_of<'a>(acks: &'a Acks, kind: Kind, bssid: &str) -> Option<&'a Ack> {
    acks.get(&kind).and_then(|m| m.get(bssid))
}

/// A Wi-Fi client, for finding the hotspots next to its address.
#[derive(Debug, Clone)]
pub struct Client {
    /// See [`hardware_num`].
    num: u64,
    mac: Mac,
    name: Option<String>,
}

/// Clients with their names, with what [`assess`] looks them up by, in address order.
fn sorted_clients(clients: impl IntoIterator<Item = (Mac, Option<String>)>) -> Vec<Client> {
    let mut out: Vec<Client> = clients.into_iter().map(|(mac, name)| Client { num: hardware_num(&mac), mac, name }).collect();
    out.sort_unstable_by_key(|c| (c.num, c.mac));
    out
}

/// Every client stored, with its stored hostname; a MAC that does not parse is no client's.
fn stored_clients(c: &rusqlite::Connection) -> rusqlite::Result<Vec<Client>> {
    let mut stmt = c.prepare_cached("SELECT mac, hostname FROM clients")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (mac, name) = row?;
        if let Ok(mac) = mac.parse() {
            out.push((mac, name));
        }
    }
    Ok(sorted_clients(out))
}

/// The clients of a list in address order whose address is within 8 of `n`.
fn near_in(list: &[Client], n: u64) -> impl Iterator<Item = &Client> {
    let from = list.partition_point(|c| c.num < n.saturating_sub(8));
    list[from..].iter().take_while(move |c| c.num <= n + 8)
}

/// A written MAC as a [`hardware_num`].
fn mac_num(s: &str) -> Option<u64> {
    Some(hardware_num(&s.parse().ok()?))
}

/// Spacing and punctuation a name may differ by and still read the same:
/// separators and invisible characters.
fn is_spacing(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '_' | '.' | '\'' | '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}')
}

/// Folds case, spacing ([`is_spacing`]) and look-alike characters (digits,
/// symbols and Cyrillic letters that pass for Latin ones).
fn fold(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().flat_map(char::to_lowercase).filter(|c| !is_spacing(*c)) {
        let m = match c {
            '0' | 'о' | 'ο' => 'o',
            '1' | 'i' | '!' | '|' | 'і' | 'ӏ' | 'ι' => 'l',
            '3' | 'е' | 'ε' => 'e',
            '4' | '@' | 'а' | 'α' => 'a',
            '5' | '$' | 'ѕ' => 's',
            '7' => 't',
            '8' => 'b',
            'р' | 'ρ' => 'p',
            'с' => 'c',
            'х' | 'χ' => 'x',
            'у' => 'y',
            'ԁ' => 'd',
            'ν' => 'v',
            c => c,
        };
        out.push(m);
    }
    out.replace("rn", "m").replace("vv", "w")
}

/// Whether `a` becomes `b` in at most `max` single-character edits.
fn within_edits(a: &[char], b: &[char], max: usize) -> bool {
    // Each edit changes the length by one at most.
    if a.len().abs_diff(b.len()) > max {
        return false;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()] <= max
}

/// A network name with the forms [`similar`] compares, worked out once.
struct Name<'a> {
    raw: &'a str,
    /// Lower case, without spacing or punctuation ([`is_spacing`]).
    lower: String,
    folded: Vec<char>,
}

impl<'a> Name<'a> {
    fn new(raw: &'a str) -> Name<'a> {
        Name { raw, lower: raw.chars().flat_map(char::to_lowercase).filter(|c| !is_spacing(*c)).collect(), folded: fold(raw).chars().collect() }
    }
}

/// Why `name` might be passed off as `ours`, if it might.
#[cfg(test)]
fn lookalike(name: &str, ours: &str) -> Option<&'static str> {
    similar(&Name::new(name), &Name::new(ours))
}

/// [`lookalike`] on names already folded.
fn similar(name: &Name, ours: &Name) -> Option<&'static str> {
    if name.raw == ours.raw {
        return None;
    }
    if name.lower == ours.lower {
        return Some("the same name with different capitals, spacing or punctuation");
    }
    let (a, b) = (&name.folded, &ours.folded);
    let len = b.len();
    if len < 4 {
        return None;
    }
    if a == b {
        return Some("looks the same, with look-alike characters swapped in (such as 0 for O)");
    }
    if within_edits(a, b, if len >= 8 { 2 } else { 1 }) {
        return Some("differs from your network's name by a character or two");
    }
    if a.starts_with(b) && a.len() - len <= 6 {
        return Some("your network's name with something added");
    }
    None
}

/// What a finding reports about the sightings it rests on.
struct Seen<'a> {
    latest: &'a Heard,
    best: Option<i64>,
    first: Ts,
}

fn seen<'a>(rows: &[&'a Heard]) -> Seen<'a> {
    let latest = *rows.iter().max_by_key(|h| h.last_seen).expect("a BSSID has sightings");
    Seen {
        latest,
        best: rows.iter().filter_map(|h| h.best_signal.or(h.signal)).max(),
        first: rows.iter().map(|h| h.first_seen).min().unwrap_or(latest.first_seen),
    }
}

/// How long before a network was last heard an AP's sighting of it still counts
/// for naming the AP nearest to it: the strongest of those is the neighbour
/// list's nearest AP, and comes first in a finding's `heard_by` (which its
/// event is filed under), so an AP that has gone quiet does not keep naming it.
pub(crate) const NEAREST_WINDOW: Ts = 3600;

/// How near to a network last heard at `latest` an AP is that heard it at
/// `last_seen` with `signal`, as the neighbour list and `heard_by` order them
/// (the greatest is the nearest): within [`NEAREST_WINDOW`] first, then the
/// strongest, then the more recent sighting, then the lower AP MAC.
pub(crate) fn nearness(latest: Ts, last_seen: Ts, signal: Option<i64>, ap_mac: &str) -> (bool, i64, Ts, std::cmp::Reverse<&str>) {
    (last_seen >= latest - NEAREST_WINDOW, signal.unwrap_or(-200), last_seen, std::cmp::Reverse(ap_mac))
}

/// Everything suspicious in what the APs hear.
pub fn assess(a: &Assessment) -> Vec<Finding> {
    let own: HashMap<&str, &OwnBss> = a.own.iter().map(|b| (b.bssid.as_str(), b)).collect();
    // Addresses our APs and their radios use: anything this close is our hardware.
    let mut family: Vec<u64> = a.own.iter().map(|b| b.bssid.as_str()).chain(a.aps.keys().map(String::as_str)).filter_map(mac_num).collect();
    family.sort_unstable();
    let is_family = |n: u64| family.get(family.partition_point(|f| *f < n.saturating_sub(16))).is_some_and(|f| same_hardware(n, *f));
    // The client next to an address: of several, the first by MAC, with its live name first.
    let client_near = |n: u64| {
        let mac = near_in(&a.clients, n).chain(near_in(&a.live_clients, n)).map(|c| c.mac).min()?;
        let name = |list| near_in(list, n).find(|c| c.mac == mac).and_then(|c| c.name.as_ref());
        Some((mac, name(&a.live_clients).or_else(|| name(&a.clients))))
    };
    // Our network names, folded once (in name order, so the same one is named every time).
    let mut ours: Vec<&String> = a.ssids.iter().collect();
    ours.sort();
    let ours: Vec<Name> = ours.into_iter().map(|o| Name::new(o)).collect();
    // Every security our own networks show in scans, to compare copies
    // against: one name can have several (WPA3 on 6 GHz, WPA2 elsewhere), and
    // a copy matching any of them is not called different. Sorted, so the
    // detail names them the same way whatever order the rows came in.
    let mut expected: HashMap<&str, Vec<&str>> = HashMap::new();
    for h in &a.heard {
        if let (Some(e), Some(s)) = (&h.essid, &h.security)
            && own.contains_key(h.bssid.as_str())
        {
            expected.entry(e.as_str()).or_default().push(s.as_str());
        }
    }
    for v in expected.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    let watched_for = a.now - a.watching_since;
    let ap_name = |mac: &str| a.aps.get(mac).cloned().flatten();

    let mut by_bssid: BTreeMap<&str, Vec<&Heard>> = BTreeMap::new();
    for h in &a.heard {
        by_bssid.entry(&h.bssid).or_default().push(h);
    }

    // Which of our names each network name passes for, and why: worked out
    // once per name, however many BSSIDs broadcast it.
    let mut lookalikes: HashMap<&str, Option<(&str, &'static str)>> = HashMap::new();
    let mut out = Vec::new();
    for (bssid, rows) in by_bssid {
        let all = seen(&rows);
        let (latest, best) = (all.latest, all.best);
        // `rows` are the sightings the finding rests on, `s` what they add up to.
        let mut push = |kind: Kind, severity: Severity, target: Option<String>, detail: String, rows: &[&Heard], s: &Seen| {
            // The nearest first.
            let mut rows = rows.to_vec();
            rows.sort_by_key(|&h| std::cmp::Reverse(nearness(s.latest.last_seen, h.last_seen, h.signal, &h.ap_mac)));
            let heard_by: Vec<HeardBy> = rows.iter().map(|h| HeardBy { mac: h.ap_mac.clone(), name: ap_name(&h.ap_mac), signal: h.signal }).collect();
            out.push(Finding {
                kind,
                severity,
                bssid: bssid.to_string(),
                essid: s.latest.essid.clone(),
                security: s.latest.security.clone(),
                channel: s.latest.channel,
                radio: s.latest.radio.clone(),
                best_signal: s.best,
                heard_by,
                first_seen: s.first,
                last_seen: s.latest.last_seen,
                target,
                detail,
                first_reported: a.reported.get(&kind).and_then(|m| m.get(bssid)).copied(),
                acknowledged: ack_of(&a.acks, kind, bssid).cloned(),
            });
        };

        if let Some(o) = own.get(bssid) {
            // Our own BSSID: only suspicious when it shows up looking unlike our AP,
            // in a scan taken after our AP last changed channel or name.
            let fresh: Vec<&Heard> = rows.iter().copied().filter(|h| h.ap_mac != o.ap_mac && h.last_seen > o.changed_at + CHANGE_SLACK).collect();
            let odd_channel: Vec<&Heard> = fresh.iter().copied().filter(|h| matches!((h.channel, o.channel), (Some(x), Some(y)) if x != y)).collect();
            let odd_name: Vec<&Heard> = fresh
                .iter()
                .copied()
                .filter(|h| matches!((&h.essid, &o.essid), (Some(x), Some(y)) if !x.is_empty() && x != y))
                .collect();
            let owner = ap_name(&o.ap_mac).unwrap_or_else(|| o.ap_mac.clone());
            if let Some(h) = odd_channel.first() {
                push(
                    Kind::SpoofedBssid,
                    Severity::High,
                    Some(owner.clone()),
                    format!(
                        "Uses the address of {owner}'s \"{}\" network, but was heard on channel {} while {owner} is on {}. Something may be cloning your AP.",
                        o.essid.as_deref().unwrap_or("?"),
                        h.channel.unwrap_or_default(),
                        o.channel.unwrap_or_default()
                    ),
                    &odd_channel,
                    &seen(&odd_channel),
                );
            } else if let Some(h) = odd_name.first() {
                push(
                    Kind::SpoofedBssid,
                    Severity::High,
                    Some(owner.clone()),
                    format!(
                        "Uses the address of {owner}'s \"{}\" network, but calls itself \"{}\". Something may be cloning your AP.",
                        o.essid.as_deref().unwrap_or("?"),
                        h.essid.as_deref().unwrap_or("")
                    ),
                    &odd_name,
                    &seen(&odd_name),
                );
            }
            continue;
        }

        let num = mac_num(bssid);
        let family = num.is_some_and(is_family);
        let essid = latest.essid.as_deref().filter(|e| !e.is_empty());
        if let Some(e) = essid {
            if a.ssids.contains(e) {
                let theirs = latest.security.as_deref();
                let ours = expected.get(e).filter(|o| !o.is_empty());
                let open = theirs.is_some_and(|s| s.to_ascii_lowercase().contains("open") || s.eq_ignore_ascii_case("none"));
                let detail = if family {
                    format!("Broadcasts your network \"{e}\" from an address next to one of your APs'. It is probably your AP with an SSID apctl has not seen yet; if not, it is imitating it.")
                } else if open {
                    format!("Broadcasts your network name \"{e}\" with no password. Devices that join it can have their traffic intercepted: a classic evil twin.")
                } else if let (Some(t), Some(o)) = (theirs, ours)
                    && !o.contains(&t)
                {
                    format!("Broadcasts your network name \"{e}\" from a device that is not yours, with different security ({t}, yours is {}).", o.join(" or "))
                } else {
                    format!("Broadcasts your network name \"{e}\" from a device that is not one of your APs.")
                };
                push(Kind::Impersonation, if family { Severity::Medium } else { Severity::High }, Some(e.to_string()), detail, &rows, &all);
                continue;
            }
            if !family
                && let Some((ours, why)) = *lookalikes.entry(e).or_insert_with(|| {
                    let name = Name::new(e);
                    ours.iter().find_map(|o| similar(&name, o).map(|w| (o.raw, w)))
                })
            {
                push(Kind::Lookalike, Severity::Medium, Some(ours.to_string()), format!("\"{e}\" {why} (\"{ours}\")."), &rows, &all);
                continue;
            }
        }
        if family {
            continue;
        }
        if let Some(n) = num
            && let Some((mac, name)) = client_near(n)
        {
            let who = name.cloned().unwrap_or_else(|| mac.to_string());
            push(
                Kind::Bridged,
                Severity::Medium,
                Some(mac.to_string()),
                format!(
                    "Its address is next to that of your client {who}, so {who} probably broadcasts it: a phone hotspot, a Wi-Fi extender or the device's own setup network. Extenders and hotspots can bridge other devices onto your network."
                ),
                &rows,
                &all,
            );
            continue;
        }
        if watched_for > 2 * 86400 && all.first > a.now - 86400 && best.is_some_and(|s| s >= -60) {
            push(Kind::NewNearby, Severity::Low, None, format!("A strong network ({} dBm) that first appeared in the last day.", best.unwrap_or_default()), &rows, &all);
        }
    }
    out.sort_by(|x, y| x.severity.cmp(&y.severity).then(y.best_signal.cmp(&x.best_signal)));
    out
}

/// How long after our AP last changed channel or name another AP may still
/// hear the old ones in its scans and be counted as hearing them: our AP reports
/// the change at its next inform, up to the longest interval later, and the
/// write takes a few seconds more. A new finding stands this long before it is
/// announced (see [`Standing`]), for the same reason.
const CHANGE_SLACK: Ts = crate::active::MAX_INFORM_INTERVAL + 5;

/// How far back the sightings of neighbouring networks are assessed.
const HEARD_SECS: Ts = 7 * 86400;

/// How long the BSSIDs our APs used, and when each last changed, are reused
/// before they are read from the metrics again (the checks run every minute).
const CACHE_SECS: Ts = 600;

/// What `gather` last worked out from the metrics.
#[derive(Default)]
struct Cache {
    /// Per BSSID: its last change, as last worked out.
    changes: HashMap<String, Change>,
    /// When `clients` and `watching_since` were read.
    names_at: Ts,
    /// Every client ever seen, with its stored name, ready for [`assess`].
    clients: Arc<[Client]>,
    /// When the first neighbouring network still kept was recorded.
    watching_since: Option<Ts>,
}

/// A BSSID our APs used: (bssid, AP, network name).
pub(crate) type UsedBss = (String, String, Option<String>);

/// The BSSIDs our APs used in the last 30 days, and when they were read.
#[derive(Default)]
struct Used {
    at: Ts,
    bssids: Arc<[UsedBss]>,
}

/// When one of our BSSIDs last changed, for the AP, radio, channel and name it
/// had when that was worked out (`at`).
struct Change {
    of: (String, Option<String>, Option<i64>, Option<String>),
    at: Ts,
    changed_at: Ts,
}

/// What the threat checks keep between runs: the slow reads, the findings
/// last worked out and the acknowledgements. One for the process, held in
/// `AppState` and shared with [`watch`]; a test makes its own.
#[derive(Default)]
pub struct ThreatState {
    cache: Mutex<Cache>,
    /// Apart from `cache`, which `gather` holds across its reads: the neighbour
    /// list and the channel plan wait only for a read of these.
    used: Mutex<Used>,
    latest: Mutex<Option<Latest>>,
    /// Read from the database once, then kept here as [`ack`] changes them,
    /// so what is served shows a change at once. Shared with the assessments
    /// made since, and copied only for a change while one holds them.
    acks: Mutex<Option<Arc<Acks>>>,
}

impl ThreatState {
    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The BSSIDs our APs used in the last 30 days, also those of APs not heard
    /// from in this run: read from the metrics when the last read is older than
    /// [`CACHE_SECS`], else as last read.
    pub(crate) fn used_bssids(&self, store: &Store, now: Ts) -> anyhow::Result<Arc<[UsedBss]>> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if !(0..CACHE_SECS).contains(&(now - used.at)) {
            used.bssids = store.read(Db::Metrics, |c| Ok(used_bssids(c, now)?))?.into();
            used.at = now;
        }
        Ok(used.bssids.clone())
    }

    fn latest(&self) -> MutexGuard<'_, Option<Latest>> {
        self.latest.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn acks(&self) -> MutexGuard<'_, Option<Arc<Acks>>> {
        self.acks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the acknowledgements, read from the database the first time.
    fn with_acks<T>(&self, store: &Store, f: impl FnOnce(&mut Arc<Acks>) -> T) -> anyhow::Result<T> {
        let mut acks = self.acks();
        if acks.is_none() {
            *acks = Some(Arc::new(store.read(Db::Config, |c| Ok(load_acks(c)?))?));
        }
        Ok(f(acks.as_mut().expect("read above")))
    }

    /// Serves findings gathered at `at`, unless newer ones are served already
    /// (a request and `watch` can gather at once). Ones from the future, from
    /// before the clock stepped back, are replaced.
    fn publish(&self, at: Ts, findings: Arc<[Finding]>, watching_since: Ts) {
        let mut l = self.latest();
        if l.as_ref().is_none_or(|l| !(at + 1..at + LATEST_SECS).contains(&l.at)) {
            *l = Some(Latest { at, findings, watching_since });
        }
    }
}

/// Loads what `assess` needs from the database and live state.
pub fn gather(store: &Store, state: &ThreatState, live: &SharedLive, now: Ts) -> anyhow::Result<Assessment> {
    let mut a = Assessment { now, ..Default::default() };
    let mut own: BTreeMap<String, OwnBss> = BTreeMap::new();
    // The radio each of our live BSSIDs is on.
    let mut radios: HashMap<String, Option<String>> = HashMap::new();
    {
        let live = live.read().unwrap();
        for (mac, d) in &live.devices {
            for v in &d.snapshot.vaps {
                own.insert(
                    v.bssid.clone(),
                    OwnBss { bssid: v.bssid.clone(), ap_mac: mac.to_string(), essid: v.essid.clone(), channel: v.channel, changed_at: 0 },
                );
                radios.insert(v.bssid.clone(), v.radio.clone());
            }
        }
        if let Some(state) = &live.state {
            // This site's networks only: an import may hold other sites' too. Enabled
            // ones (as the render reads it: a text "false" is off too).
            for w in crate::settings::docs(state, "wlanconf") {
                if apcfg::flag(w, "enabled", true)
                    && let Some(n) = w["name"].as_str()
                {
                    a.ssids.insert(n.to_string());
                }
            }
        }
    }

    let used = state.used_bssids(store, now)?;
    let mut cache = state.cache();
    store.read(Db::Metrics, |c| {
        for (bssid, ap, essid) in used.iter() {
            if !ap.is_empty() {
                a.aps.entry(ap.clone()).or_insert(None);
            }
            if let Some(e) = essid {
                a.ssids.insert(e.clone());
            }
            own.entry(bssid.clone()).or_insert_with(|| OwnBss { bssid: bssid.clone(), ap_mac: ap.clone(), essid: essid.clone(), channel: None, changed_at: 0 });
        }
        // Read only when a BSSID's last change has to be worked out again: in
        // full, or only the last hour's rows (`recent`) for one whose key is unchanged.
        let (mut history, mut recent): (Option<History>, Option<History>) = (None, None);
        for b in own.values_mut() {
            if let Some(e) = &b.essid {
                a.ssids.insert(e.clone());
            }
            let radio = radios.get(&b.bssid).cloned().flatten();
            let key = (b.ap_mac.clone(), radio, b.channel, b.essid.clone());
            b.changed_at = match cache.changes.get(&b.bssid) {
                Some(ch) if ch.of == key && (0..CACHE_SECS).contains(&(now - ch.at)) => ch.changed_at,
                // Expired, its key unchanged: only rows written since it was worked out
                // (and a little before, for late ones) can move it, all of them raw.
                Some(ch) if ch.of == key && (0..History::RECENT_SECS - 300).contains(&(now - ch.at)) => {
                    let h = match &mut recent {
                        Some(h) => h,
                        None => recent.insert(History::load_recent(c, now)?),
                    };
                    let changed_at = ch.changed_at.max(h.last_change(b, key.1.as_deref()));
                    cache.changes.insert(b.bssid.clone(), Change { of: key, at: now, changed_at });
                    changed_at
                }
                _ => {
                    let h = match &mut history {
                        Some(h) => h,
                        None => history.insert(History::load(c, now)?),
                    };
                    let changed_at = h.last_change(b, key.1.as_deref());
                    cache.changes.insert(b.bssid.clone(), Change { of: key, at: now, changed_at });
                    changed_at
                }
            };
        }
        cache.changes.retain(|k, _| own.contains_key(k));
        Ok(())
    })?;
    a.own = own.into_values().collect();

    store.read(Db::Config, |c| {
        // The names and the first network heard change slowly, and reading them takes scans.
        if !(0..CACHE_SECS).contains(&(now - cache.names_at)) {
            cache.clients = stored_clients(c)?.into();
            cache.watching_since = c.query_row("SELECT MIN(first_seen) FROM neighbors", [], |r| r.get::<_, Option<Ts>>(0))?;
            cache.names_at = now;
        }
        a.watching_since = cache.watching_since.unwrap_or(now);
        let mut stmt = c.prepare_cached(
            "SELECT bssid, ap_mac, radio, essid, channel, security, signal, best_signal, first_seen, last_seen FROM neighbors WHERE last_seen >= ?1",
        )?;
        a.heard = stmt
            .query_map([now - HEARD_SECS], |r| {
                Ok(Heard {
                    bssid: r.get(0)?,
                    ap_mac: r.get(1)?,
                    radio: r.get(2)?,
                    essid: r.get(3)?,
                    channel: r.get(4)?,
                    security: r.get(5)?,
                    signal: r.get(6)?,
                    best_signal: r.get(7)?,
                    first_seen: r.get(8)?,
                    last_seen: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut stmt = c.prepare_cached("SELECT kind, bssid, first_reported FROM network_threats")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?)))? {
            let (k, b, t) = row?;
            if let Some(k) = Kind::parse(&k) {
                a.reported.entry(k).or_default().insert(b, t);
            }
        }
        Ok(())
    })?;
    // Our APs and every Wi-Fi client ever seen, with their names (aliases
    // first): the stored clients as they were read, what is live on top.
    a.clients = cache.clients.clone();
    drop(cache);
    a.acks = state.with_acks(store, |acks| acks.clone())?;
    let live = live.read().unwrap();
    for mac in live.devices.keys().chain(live.known_devices.keys()) {
        let e = a.aps.entry(mac.to_string()).or_insert(None);
        if let Some(name) = crate::series::ap_name_of(&live, mac) {
            *e = Some(name);
        }
    }
    a.live_clients = live_clients(&live, &a.clients);
    Ok(a)
}

/// The clients `live` has that [`assess`] needs on top of the stored ones,
/// in address order: of those connected now and those with an alias, the ones
/// with a name now (an alias, else what they report) and those not stored yet.
/// A client that is neither is as the stored list has it, read at most
/// [`CACHE_SECS`] ago: only one that came and went since is found a little later.
/// Walked under the live lock, so not over every client of the year.
fn live_clients(live: &Live, stored: &[Client]) -> Vec<Client> {
    let aliased = live.aliases.iter().filter(|(_, a)| a.alias.is_some()).map(|(m, _)| m);
    let mut out: Vec<Client> = live
        .connected_clients()
        .map(|(m, _)| m)
        .chain(aliased)
        .filter_map(|mac| {
            let (num, name) = (hardware_num(mac), client_name(live, Some(*mac)));
            let is_stored = || stored[stored.partition_point(|c| c.num < num)..].iter().take_while(|c| c.num == num).any(|c| c.mac == *mac);
            (name.is_some() || !is_stored()).then(|| Client { num, mac: *mac, name: name.map(str::to_string) })
        })
        .collect();
    out.sort_unstable_by_key(|c| (c.num, c.mac));
    // A connected client with an alias is walked twice.
    out.dedup_by_key(|c| (c.num, c.mac));
    out
}

/// The BSSIDs in one tier of `vap_stats` since `?1`, for [`used_bssids`]. The
/// upper bound (`?2`, no limit) keeps SQLite on the `ts` index: with a lower
/// bound alone it reads the whole table in BSSID order to group it.
fn used_bssids_sql(suffix: &str) -> String {
    format!("SELECT bssid, ap_mac, essid, MAX(ts) FROM vap_stats{suffix} WHERE ts >= ?1 AND ts <= ?2 GROUP BY bssid")
}

/// BSSIDs our APs used in the last 30 days, with their AP and latest name.
/// The hourly tier covers all but the last hour or so (the roll-ups run every
/// five minutes, on complete buckets), the five-minute tier the last two
/// hours and the raw one the last twenty minutes; the finest tier's name wins.
fn used_bssids(c: &Connection, now: Ts) -> rusqlite::Result<Vec<UsedBss>> {
    let mut out: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    // A rolled-up row carries its bucket's start: the hour holding `now - 30 days` counts too.
    for (suffix, since) in [("", now - 20 * 60), ("_5m", now - 2 * 3600), ("_1h", now - 30 * 86400 - 3599)] {
        let mut stmt = c.prepare_cached(&used_bssids_sql(suffix))?;
        for row in stmt.query_map([since, Ts::MAX], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?)))? {
            let (bssid, ap, essid) = row?;
            out.entry(bssid).or_insert((ap.unwrap_or_default(), essid));
        }
    }
    Ok(out.into_iter().map(|(b, (ap, e))| (b, ap, e)).collect())
}

/// When each radio last ran each channel, and each BSSID had each name (and
/// the radios it was on), from the raw and five-minute tiers: one grouped
/// query per table and tier, for all of our BSSIDs.
///
/// Only the last [`HISTORY_SECS`] count: a change before any scan result that
/// is still looked at (the last seven days) cannot change a finding. The raw
/// tier covers the last hour, which the five-minute roll-ups may not have
/// reached yet; before that, a five-minute row counts as lasting to its
/// bucket's end, so a change is never placed earlier than it happened.
#[derive(Default)]
struct History {
    /// (AP, radio) -> (channel, when last on it); a five-minute row's channel is the last one in its bucket.
    channels: HashMap<(String, String), Vec<(f64, Ts)>>,
    /// BSSID -> (name, when it last had it)
    names: HashMap<String, Vec<(String, Ts)>>,
    /// BSSID -> the radios it was on
    radios: HashMap<String, HashSet<String>>,
}

/// How far back [`History`] reads: the scan results' seven days and a day to spare.
const HISTORY_SECS: Ts = 8 * 86400;

impl History {
    /// The channels and the names in one tier since `?1`, each row's time
    /// moved `end` on. The upper bound (`?2`, no limit) keeps SQLite on the
    /// `ts` index: with a lower bound alone it reads the whole table.
    fn sql(suffix: &str, end: Ts) -> [String; 2] {
        [
            format!("SELECT mac, radio, channel, MAX(ts) + {end} FROM radio_stats{suffix} WHERE ts >= ?1 AND ts <= ?2 AND channel IS NOT NULL GROUP BY mac, radio, channel"),
            format!("SELECT bssid, essid, radio, MAX(ts) + {end} FROM vap_stats{suffix} WHERE ts >= ?1 AND ts <= ?2 GROUP BY bssid, essid, radio"),
        ]
    }

    /// How far back the raw tier is read.
    const RECENT_SECS: Ts = 3600;

    fn load(c: &Connection, now: Ts) -> rusqlite::Result<History> {
        History::load_tiers(c, &[("", now - History::RECENT_SECS, 0), ("_5m", now - HISTORY_SECS, 299)])
    }

    /// The raw tier's rows alone, as [`History::load`] reads them.
    fn load_recent(c: &Connection, now: Ts) -> rusqlite::Result<History> {
        History::load_tiers(c, &[("", now - History::RECENT_SECS, 0)])
    }

    /// `tiers`: (table suffix, since, added to a row's time to reach the end of what it covers).
    fn load_tiers(c: &Connection, tiers: &[(&str, Ts, Ts)]) -> rusqlite::Result<History> {
        let mut h = History::default();
        for &(suffix, since, end) in tiers {
            let [channels, names] = History::sql(suffix, end);
            for row in c.prepare_cached(&channels)?.query_map([since, Ts::MAX], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, f64>(2)?, r.get::<_, Ts>(3)?)))? {
                let (mac, radio, ch, ts) = row?;
                h.channels.entry((mac, radio)).or_default().push((ch, ts));
            }
            for row in c.prepare_cached(&names)?.query_map([since, Ts::MAX], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Ts>(3)?)))? {
                let (bssid, essid, radio, ts) = row?;
                if let Some(e) = essid {
                    h.names.entry(bssid.clone()).or_default().push((e, ts));
                }
                if let Some(r) = radio {
                    h.radios.entry(bssid).or_default().insert(r);
                }
            }
        }
        Ok(h)
    }

    /// When this BSSID's radio last ran another channel, or the BSSID had
    /// another name. Without its radio: the radios the BSSID was on.
    fn last_change(&self, b: &OwnBss, radio: Option<&str>) -> Ts {
        let mut latest: Ts = 0;
        if let Some(ch) = b.channel {
            let radios: Vec<&str> = match radio {
                Some(r) => vec![r],
                None => self.radios.get(&b.bssid).into_iter().flatten().map(String::as_str).collect(),
            };
            for r in radios {
                let other = self.channels.get(&(b.ap_mac.clone(), r.to_string())).into_iter().flatten().filter(|(c, _)| *c != ch as f64);
                latest = latest.max(other.map(|(_, t)| *t).max().unwrap_or(0));
            }
        }
        if let Some(e) = &b.essid {
            let other = self.names.get(&b.bssid).into_iter().flatten().filter(|(n, _)| n != e);
            latest = latest.max(other.map(|(_, t)| *t).max().unwrap_or(0));
        }
        latest
    }
}

/// The findings last worked out (by [`watch`] every minute, or for a request),
/// which `list` serves while they are fresh rather than gathering them again.
struct Latest {
    /// When what they rest on was gathered.
    at: Ts,
    findings: Arc<[Finding]>,
    watching_since: Ts,
}

/// How long [`Latest`] is served: a little over `watch`'s minute.
const LATEST_SECS: Ts = 90;

fn load_acks(c: &Connection) -> rusqlite::Result<Acks> {
    let mut acks = Acks::new();
    let mut stmt = c.prepare("SELECT kind, bssid, note, ts FROM network_acks")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?, r.get(3)?)))? {
        let (k, b, note, ts) = row?;
        if let Some(k) = Kind::parse(&k) {
            acks.entry(k).or_default().insert(b, Ack { note, ts });
        }
    }
    Ok(acks)
}

async fn findings(s: &AppState) -> Result<(Arc<[Finding]>, Ts), ApiError> {
    let now = clock::now_ts();
    if let Some(l) = s.threats.latest().as_ref().filter(|l| (0..LATEST_SECS).contains(&(now - l.at))) {
        return Ok((l.findings.clone(), l.watching_since));
    }
    let (store, state, live) = (s.store.clone(), s.threats.clone(), s.live.clone());
    let (list, watching_since) = tokio::task::spawn_blocking(move || {
        let a = gather(&store, &state, &live, now)?;
        Ok::<_, anyhow::Error>((Arc::<[Finding]>::from(assess(&a)), a.watching_since))
    })
    .await?
    .map_err(ApiError::from)?;
    s.threats.publish(now, list.clone(), watching_since);
    Ok((list, watching_since))
}

/// A finding as `list` sends it: with its acknowledgement as it is now, and
/// the vendor of its BSSID.
#[derive(Serialize)]
struct Served<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    acknowledged: Option<&'a Ack>,
    vendor: Option<&'a str>,
}

/// GET /api/rf/threats
pub async fn list(State(s): State<AppState>) -> Result<Response, ApiError> {
    let (list, watching_since) = findings(&s).await?;
    // Each finding's acknowledgement as it is now, copied out so that the lock
    // is not held for the vendor lookups and the writing out. Read with the
    // findings, unless that failed: then as the findings had them.
    let acks: Option<Vec<Option<Ack>>> = {
        let acks = s.threats.acks();
        acks.as_ref().map(|a| list.iter().map(|f| ack_of(a, f.kind, &f.bssid).cloned()).collect())
    };
    let items: Vec<Served> = list
        .iter()
        .enumerate()
        .map(|(i, f)| Served {
            finding: f,
            acknowledged: acks.as_ref().map_or(f.acknowledged.as_ref(), |a| a[i].as_ref()),
            // Vendors help tell a neighbour's router from a laptop or phone.
            vendor: s.vendors.lookup_str(&f.bssid),
        })
        .collect();
    #[derive(Serialize)]
    struct Body<'a> {
        watching_since: Ts,
        findings: Vec<Served<'a>>,
    }
    // Written out here: what is sent borrows the findings and acknowledgements.
    let body = serde_json::to_string(&Body { watching_since, findings: items }).map_err(anyhow::Error::from)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

#[derive(Deserialize)]
pub struct AckBody {
    kind: String,
    bssid: String,
    /// False to un-acknowledge.
    #[serde(default = "yes")]
    ack: bool,
    note: Option<String>,
}

fn yes() -> bool {
    true
}

/// PUT /api/rf/threats/ack
pub async fn ack(State(s): State<AppState>, Json(b): Json<AckBody>) -> Result<Json<Value>, ApiError> {
    let Some(kind) = Kind::parse(&b.kind) else {
        return Err(ApiError::bad("unknown kind"));
    };
    let bssid: Mac = b.bssid.parse().map_err(|_| ApiError::bad("invalid BSSID"))?;
    let note = b.note.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
    if note.as_ref().is_some_and(|n| n.chars().count() > 200) {
        return Err(ApiError::bad("note is too long (200 characters at most)"));
    }
    let (ts, bssid) = (clock::now_ts(), bssid.to_string());
    let ack = b.ack.then_some(Ack { note, ts });
    let (store, state, writer) = (s.store.clone(), s.threats.clone(), s.writer.clone());
    tokio::task::spawn_blocking(move || set_ack(&store, &state, &writer, kind, bssid, ack)).await?.map_err(ApiError::from)?;
    Ok(Json(json!({ "ok": true })))
}

/// Acknowledges a finding (`Some`) or withdraws the acknowledgement: in memory
/// and in the database in one step, so the two never disagree, and what is
/// served shows it at once, however old the findings are.
fn set_ack(store: &Store, state: &ThreatState, writer: &Writer, kind: Kind, bssid: String, ack: Option<Ack>) -> anyhow::Result<()> {
    state.with_acks(store, |acks| {
        let acks = Arc::make_mut(acks);
        let k = Sql::Text(kind.as_str().into());
        match ack {
            Some(a) => {
                let sql = "INSERT OR REPLACE INTO network_acks (kind, bssid, note, ts) VALUES (?1, ?2, ?3, ?4)";
                writer.exec(Db::Config, sql, vec![k, Sql::Text(bssid.clone()), a.note.clone().map_or(Sql::Null, Sql::Text), Sql::Integer(a.ts)]);
                acks.entry(kind).or_default().insert(bssid, a);
            }
            None => {
                writer.exec(Db::Config, "DELETE FROM network_acks WHERE kind = ?1 AND bssid = ?2", vec![k, Sql::Text(bssid.clone())]);
                if let Some(m) = acks.get_mut(&kind) {
                    m.remove(&bssid);
                }
            }
        }
    })
}

/// Forgets the findings about networks no longer heard at all (the networks
/// heard are kept 30 days), so the list of reported findings does not grow
/// for ever; a network heard again later is reported again.
fn prune(writer: &Writer) {
    writer.exec(Db::Config, "DELETE FROM network_threats WHERE bssid NOT IN (SELECT bssid FROM neighbors)", vec![]);
}

/// How long no assessment may find a reported finding before it is forgotten
/// (see [`Absent`]): a day, so one that drops out for a while (a scan that
/// crossed our AP's change of channel, an AP restarting) is not announced again.
const ABSENT_SECS: Ts = 86400;

/// Since when each reported finding has been missing from the assessments, on
/// the monotonic clock; in memory alone, so after a start the absence counts
/// from the start.
#[derive(Default)]
struct Absent(HashMap<(Kind, String), Instant>);

impl Absent {
    /// The (kind, BSSID) of the findings reported over [`HEARD_SECS`] ago that
    /// no assessment has found for [`ABSENT_SECS`] up to `found` (assessed at
    /// `at`): forgotten, so each is announced again if it returns (at most once
    /// in that time). Remembers since when each reported one is missing (one
    /// found starts again).
    fn gone(&mut self, a: &Assessment, found: &[Finding], at: Instant) -> Vec<(Kind, String)> {
        let found: HashSet<(Kind, &str)> = found.iter().map(|f| (f.kind, f.bssid.as_str())).collect();
        let mut missing = HashMap::new();
        let mut gone = Vec::new();
        for (&k, m) in &a.reported {
            for (b, &t) in m.iter().filter(|(b, _)| !found.contains(&(k, b.as_str()))) {
                let since = self.0.get(&(k, b.clone())).copied().unwrap_or(at);
                if t < a.now - HEARD_SECS && at.duration_since(since) >= Duration::from_secs(ABSENT_SECS as u64) {
                    gone.push((k, b.clone()));
                }
                missing.insert((k, b.clone()), since);
            }
        }
        self.0 = missing;
        gone
    }
}

/// Deletes what [`Absent::gone`] found, still only as reported before `before`.
fn forget(writer: &Writer, gone: Vec<(Kind, String)>, before: Ts) {
    for (k, b) in gone {
        let sql = "DELETE FROM network_threats WHERE kind = ?1 AND bssid = ?2 AND first_reported < ?3";
        writer.exec(Db::Config, sql, vec![Sql::Text(k.as_str().into()), Sql::Text(b), Sql::Integer(before)]);
    }
}

/// The unreported findings of the last assessment, with when each was first
/// found in the assessments running up to it, on the monotonic clock (a step of
/// the wall clock neither holds one back nor brings one forward). One is announced
/// once it has stood for longer than [`CHANGE_SLACK`], so one that lasts only until
/// our AP reports its own change of channel or name (a scan that crossed it) is
/// listed but raises nothing.
#[derive(Default)]
struct Standing(HashMap<(Kind, String), Instant>);

impl Standing {
    /// The indices of `list`'s unreported findings that have stood for longer
    /// than [`CHANGE_SLACK`] at `at`; remembers this assessment's for the next
    /// (one it lacks starts again).
    fn due(&mut self, list: &[Finding], at: Instant) -> Vec<usize> {
        let mut due = Vec::new();
        let mut standing = HashMap::new();
        for (i, f) in list.iter().enumerate().filter(|(_, f)| f.first_reported.is_none()) {
            let k = (f.kind, f.bssid.clone());
            let since = self.0.get(&k).copied().unwrap_or(at);
            if at.duration_since(since) > Duration::from_secs(CHANGE_SLACK as u64) {
                due.push(i);
            }
            standing.insert(k, since);
        }
        self.0 = standing;
        due
    }
}

/// Re-assesses every minute and reports each new finding (its event only when
/// unacknowledged) once it has stood for longer than an inform can take to come
/// (see [`Standing`]); forgets the reported ones gone (see [`Absent`]).
pub fn watch(store: Arc<Store>, state: Arc<ThreatState>, live: SharedLive, engine: tokio::sync::mpsc::Sender<Input>, writer: Writer) {
    tokio::spawn(async move {
        // Give the APs a few informs to report their networks first.
        tokio::time::sleep(Duration::from_secs(90)).await;
        let mut every = tokio::time::interval(Duration::from_secs(60));
        let mut pruned: Ts = 0;
        let mut standing = Standing::default();
        let mut absent = Absent::default();
        loop {
            every.tick().await;
            if clock::now_ts() - pruned >= 3600 {
                prune(&writer);
                pruned = clock::now_ts();
            }
            let (st, th, lv, now) = (store.clone(), state.clone(), live.clone(), clock::now_ts());
            let found = tokio::task::spawn_blocking(move || {
                gather(&st, &th, &lv, now).map(|a| (assess(&a), a))
            })
            .await;
            let (mut list, a) = match found {
                Ok(Ok(l)) => l,
                Ok(Err(e)) => {
                    tracing::warn!("network threat check failed: {e:#}");
                    continue;
                }
                Err(e) => {
                    tracing::error!("network threat check crashed: {e}");
                    continue;
                }
            };
            let gone = absent.gone(&a, &list, Instant::now());
            if !gone.is_empty() {
                forget(&writer, gone, now - HEARD_SECS);
            }
            let watching_since = a.watching_since;
            drop(a);
            for i in standing.due(&list, Instant::now()) {
                let f = &mut list[i];
                let device = f.heard_by.first().and_then(|h| h.mac.parse().ok());
                let notify = f.acknowledged.is_none();
                let data = json!({
                    "kind": f.kind, "severity": f.severity, "bssid": f.bssid, "essid": f.essid, "target": f.target,
                    "signal": f.best_signal, "channel": f.channel, "detail": f.detail,
                });
                let input = Input::ThreatFound { ts: now, kind: f.kind, bssid: f.bssid.clone(), device_mac: device, data, notify };
                if engine.send(input).await.is_err() {
                    return;
                }
                // As the engine records it.
                f.first_reported = Some(now);
            }
            state.publish(now, list.into(), watching_since);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::{TestDir, TestStore, flushed};

    const UP: &str = "02:00:00:3c:51:ac";
    const DOWN: &str = "02:00:00:3c:52:bc";

    fn heard(bssid: &str, by: &str, essid: &str, channel: i64, security: &str, signal: i64) -> Heard {
        Heard {
            bssid: bssid.into(),
            ap_mac: by.into(),
            radio: Some("na".into()),
            essid: Some(essid.into()),
            channel: Some(channel),
            security: Some(security.into()),
            signal: Some(signal),
            best_signal: Some(signal),
            first_seen: 1_000,
            last_seen: 10_000,
        }
    }

    fn site() -> Assessment {
        let mut a = Assessment { now: 400_000, watching_since: 1_000, ..Default::default() };
        a.aps.insert(UP.into(), Some("Upstairs".into()));
        a.aps.insert(DOWN.into(), Some("Garage".into()));
        for (b, ap, e, ch) in [
            ("02:00:00:3c:51:ae", UP, "Home", 44),
            ("02:00:00:3c:51:af", UP, "Home IoT", 1),
            ("02:00:00:3c:52:be", DOWN, "Home", 48),
            ("02:00:00:3c:52:bf", DOWN, "Home IoT", 1),
        ] {
            a.own.push(OwnBss { bssid: b.into(), ap_mac: ap.into(), essid: Some(e.into()), channel: Some(ch), changed_at: 0 });
            a.ssids.insert(e.into());
        }
        a.clients = sorted_clients([("3c:55:76:00:00:03".parse().unwrap(), Some("phone".into()))]).into();
        // Our APs hear each other normally.
        a.heard.push(heard("02:00:00:3c:52:be", UP, "Home", 48, "WPA2-Personal (AES/CCMP)", -81));
        a.heard.push(heard("02:00:00:3c:51:ae", DOWN, "Home", 44, "WPA2-Personal (AES/CCMP)", -84));
        // A neighbour.
        a.heard.push(heard("2a:00:00:00:00:07", UP, "Neighbour Net", 44, "WPA2-Personal (AES/CCMP)", -74));
        a
    }

    fn kinds(a: &Assessment) -> Vec<(Kind, Severity, String)> {
        assess(a).into_iter().map(|f| (f.kind, f.severity, f.bssid)).collect()
    }

    #[test]
    fn a_normal_site_has_no_findings() {
        assert!(kinds(&site()).is_empty());
    }

    #[test]
    fn copies_of_our_network_name_are_impersonation() {
        let mut a = site();
        a.heard.push(heard("02:11:22:33:44:55", DOWN, "Home", 6, "Open", -55));
        let f = assess(&a);
        assert_eq!((f[0].kind, f[0].severity), (Kind::Impersonation, Severity::High));
        assert!(f[0].detail.contains("no password"), "{}", f[0].detail);
        // Different security is called out.
        let mut a = site();
        a.heard.push(heard("02:11:22:33:44:55", DOWN, "Home", 6, "WPA-Personal (TKIP)", -70));
        assert!(assess(&a)[0].detail.contains("different security"));
        // A name ours broadcast with two securities: a copy with either is not
        // called different, whichever row comes last, and one with neither
        // names both.
        let mut a = site();
        a.heard.push(heard("02:00:00:3c:52:be", UP, "Home", 48, "WPA3-Personal", -81));
        for (sec, different) in [("WPA2-Personal (AES/CCMP)", false), ("WPA3-Personal", false), ("WPA-Personal (TKIP)", true)] {
            for order in [false, true] {
                let mut a = Assessment { heard: a.heard.clone(), own: a.own.clone(), ssids: a.ssids.clone(), aps: a.aps.clone(), now: a.now, ..Default::default() };
                if order {
                    a.heard.reverse();
                }
                a.heard.push(heard("02:11:22:33:44:55", DOWN, "Home", 6, sec, -70));
                let detail = assess(&a).remove(0).detail;
                assert_eq!(detail.contains("different security"), different, "{sec}: {detail}");
                if different {
                    assert!(detail.contains("yours is WPA2-Personal (AES/CCMP) or WPA3-Personal"), "{detail}");
                }
            }
        }
        // Next to our AP's own addresses: probably ours, so only medium.
        let mut a = site();
        a.heard.push(heard("02:00:00:3c:52:c0", UP, "Home", 48, "WPA2-Personal (AES/CCMP)", -80));
        assert_eq!(kinds(&a), vec![(Kind::Impersonation, Severity::Medium, "02:00:00:3c:52:c0".into())]);
    }

    #[test]
    fn heard_by_starts_with_the_ap_the_neighbour_list_names_nearest() {
        let mut a = site();
        // The garage heard the copy strongest, but days ago; upstairs hears it now.
        a.heard.push(Heard { last_seen: 10_000 - 5 * 86_400, ..heard("02:11:22:33:44:55", DOWN, "Home", 6, "Open", -50) });
        a.heard.push(heard("02:11:22:33:44:55", UP, "Home", 6, "Open", -72));
        let order = |a: &Assessment| assess(a)[0].heard_by.iter().map(|h| (h.mac.clone(), h.signal)).collect::<Vec<_>>();
        assert_eq!(order(&a), [(UP.to_string(), Some(-72)), (DOWN.to_string(), Some(-50))]);
        // Heard within the window of the latest sighting: the strongest first.
        let n = a.heard.len();
        a.heard[n - 2].last_seen = 10_000 - NEAREST_WINDOW;
        assert_eq!(order(&a), [(DOWN.to_string(), Some(-50)), (UP.to_string(), Some(-72))]);
        // As strong as each other: the more recent sighting first, as the neighbour list names it,
        // in whichever order the rows come; heard at once, the lower MAC.
        a.heard[n - 2].signal = Some(-72);
        assert_eq!(order(&a), [(UP.to_string(), Some(-72)), (DOWN.to_string(), Some(-72))]);
        a.heard.swap(n - 2, n - 1);
        assert_eq!(order(&a), [(UP.to_string(), Some(-72)), (DOWN.to_string(), Some(-72))]);
        a.heard[n - 1].last_seen = 10_000;
        assert_eq!(order(&a), [(UP.to_string(), Some(-72)), (DOWN.to_string(), Some(-72))]);
        assert!(nearness(10_000, 10_000, Some(-72), UP) > nearness(10_000, 10_000, Some(-72), DOWN));
    }

    #[test]
    fn our_bssid_on_another_channel_is_spoofing_unless_we_moved() {
        let mut a = site();
        a.heard.push(heard("02:00:00:3c:52:be", UP, "Home", 149, "WPA2-Personal (AES/CCMP)", -60));
        // (replaces the normal sighting: one row per BSSID and hearing AP)
        a.heard.retain(|h| !(h.bssid == "02:00:00:3c:52:be" && h.channel == Some(48)));
        assert_eq!(kinds(&a), vec![(Kind::SpoofedBssid, Severity::High, "02:00:00:3c:52:be".into())]);
        // The scan predates our own channel change: not reported.
        a.own.iter_mut().find(|o| o.bssid == "02:00:00:3c:52:be").unwrap().changed_at = 20_000;
        assert!(kinds(&a).is_empty());
        // Our BSSID with someone else's name.
        let mut a = site();
        a.heard.retain(|h| h.bssid != "02:00:00:3c:52:be");
        a.heard.push(heard("02:00:00:3c:52:be", UP, "Free WiFi", 48, "Open", -60));
        assert!(assess(&a)[0].detail.contains("calls itself \"Free WiFi\""));
    }

    #[test]
    fn lookalike_names() {
        assert!(lookalike("H0me", "Home").is_some());
        assert!(lookalike("home", "Home").is_some());
        assert!(lookalike("Home WiFi_5G", "Home WiFi").is_some());
        // Spacing and punctuation are told as such, not as look-alike characters.
        for name in ["HomeWiFi", "Home-WiFi", "Home_WiFi", " home wifi", "Home\u{a0}WiFi"] {
            assert_eq!(lookalike(name, "Home WiFi"), Some("the same name with different capitals, spacing or punctuation"), "{name}");
        }
        assert_eq!(lookalike("H0me WiFi", "Home WiFi"), Some("looks the same, with look-alike characters swapped in (such as 0 for O)"));
        assert!(lookalike("Home WіFi", "Home WiFi").is_some()); // Cyrillic i
        assert!(lookalike("Home WiFii", "Home WiFi").is_some());
        assert!(lookalike("Housing Office", "Home WiFi").is_none());
        assert!(lookalike("Neighbour Net", "Home WiFi").is_none());
        assert!(lookalike("Home", "Home").is_none());
        // Short names only match closely.
        assert!(lookalike("Hone", "Home").is_some());
        assert!(lookalike("Hide", "Home").is_none());
        let mut a = site();
        a.heard.push(heard("02:aa:bb:cc:dd:ee", UP, "H0me", 36, "Open", -70));
        assert_eq!(kinds(&a), vec![(Kind::Lookalike, Severity::Medium, "02:aa:bb:cc:dd:ee".into())]);
    }

    #[test]
    fn hotspots_next_to_a_client_address_are_bridged() {
        let mut a = site();
        a.heard.push(heard("3e:55:76:00:00:04", UP, "phone hotspot", 6, "WPA2-Personal (AES/CCMP)", -50));
        let f = assess(&a);
        assert_eq!((f[0].kind, f[0].target.as_deref()), (Kind::Bridged, Some("3c:55:76:00:00:03")));
        assert!(f[0].detail.contains("phone"));
        // A live name (an alias) wins over the stored one; a live client with
        // none keeps the stored one.
        a.live_clients = sorted_clients([("3c:55:76:00:00:03".parse().unwrap(), Some("Ann's phone".into()))]);
        assert!(assess(&a)[0].detail.contains("Ann's phone"));
        a.live_clients = sorted_clients([("3c:55:76:00:00:03".parse().unwrap(), None)]);
        assert!(assess(&a)[0].detail.contains("phone"));
        // Of two clients next to it, the first by MAC is named, wherever it is listed.
        a.live_clients = sorted_clients([("3c:55:76:00:00:02".parse().unwrap(), Some("tablet".into()))]);
        assert_eq!(assess(&a)[0].target.as_deref(), Some("3c:55:76:00:00:02"));
        // A client only seen live counts too.
        a.clients = Arc::from([]);
        assert_eq!(assess(&a)[0].target.as_deref(), Some("3c:55:76:00:00:02"));
    }

    #[test]
    fn live_clients_are_the_named_and_the_not_yet_stored() {
        use crate::engine::{Alias, ClientView};
        let stored = sorted_clients([("3c:55:76:00:00:01".parse().unwrap(), Some("old name".into())), ("3c:55:76:00:00:02".parse().unwrap(), None)]);
        let mut live = Live::default();
        for (mac, hostname) in [("3c:55:76:00:00:01", None), ("3c:55:76:00:00:02", Some("laptop")), ("3c:55:76:00:00:03", None)] {
            let sample = crate::model::ClientSample { mac: mac.parse().unwrap(), hostname: hostname.map(Into::into), ..Default::default() };
            live.put_client(ClientView { sample: Arc::new(sample), connected: true, first_seen: 0, last_seen: 0, assoc_start: None, tx_retry_pct: None });
        }
        // Gone since the stored list was read: as the list has it (here: not at all).
        let gone = crate::model::ClientSample { mac: "3c:55:76:00:00:05".parse().unwrap(), hostname: Some("gone".into()), ..Default::default() };
        live.put_client(ClientView { sample: Arc::new(gone), connected: false, first_seen: 0, last_seen: 0, assoc_start: None, tx_retry_pct: None });
        live.aliases.insert("3c:55:76:00:00:04".parse().unwrap(), Alias { alias: Some("tablet".into()), note: None });
        live.aliases.insert("3c:55:76:00:00:02".parse().unwrap(), Alias { alias: Some("my laptop".into()), note: None });
        let got = live_clients(&live, &stored);
        let got: Vec<(String, Option<&str>)> = got.iter().map(|c| (c.mac.to_string(), c.name.as_deref())).collect();
        // The first is stored and has no name now: what is stored stands.
        let want = [("3c:55:76:00:00:02", Some("my laptop")), ("3c:55:76:00:00:03", None), ("3c:55:76:00:00:04", Some("tablet"))];
        assert_eq!(got, want.map(|(m, n)| (m.to_string(), n)));
    }

    #[test]
    fn new_strong_networks_once_we_have_watched_a_while() {
        let mut a = site();
        let mut n = heard("02:00:00:00:00:01", UP, "Neighbour", 36, "WPA2-Personal (AES/CCMP)", -55);
        n.first_seen = a.now - 3600;
        n.last_seen = a.now;
        a.heard.push(n.clone());
        assert_eq!(kinds(&a), vec![(Kind::NewNearby, Severity::Low, "02:00:00:00:00:01".into())]);
        // Weak ones are not interesting.
        a.heard.last_mut().unwrap().best_signal = Some(-80);
        assert!(kinds(&a).is_empty());
        // Nothing is "new" in the first two days of watching.
        let mut a = site();
        a.watching_since = a.now - 86400;
        a.heard.push(n);
        assert!(kinds(&a).is_empty());
    }

    #[test]
    fn our_bssids_and_their_changes_come_from_every_tier() {
        let t = TestStore::new("threats");
        let c = t.db(Db::Metrics);
        let now = 1_000_000_000;
        let vap = |suffix: &str, bssid: &str, ts: Ts, essid: &str, radio: &str| {
            let sql = format!("INSERT INTO vap_stats{suffix} (bssid, ts, ap_mac, essid, radio) VALUES (?1, ?2, ?3, ?4, ?5)");
            c.execute(&sql, rusqlite::params![bssid, ts, UP, essid, radio]).unwrap();
        };
        // Last heard 20 days ago (hourly tier only); an hour ago, renamed since; just now.
        vap("_1h", "02:00:00:00:00:01", now - 20 * 86400, "Old", "ng");
        vap("_1h", "02:00:00:00:00:02", now - 86400, "Home", "na");
        vap("_5m", "02:00:00:00:00:02", now - 3600, "Home", "na");
        vap("", "02:00:00:00:00:02", now - 60, "Home 2", "na");
        vap("", "02:00:00:00:00:03", now - 60, "IoT", "ng");
        // Too old for any tier's window.
        vap("_1h", "02:00:00:00:00:04", now - 31 * 86400 - 3600, "Gone", "ng");
        let radio = |suffix: &str, ts: Ts, radio: &str, ch: f64| {
            let sql = format!("INSERT INTO radio_stats{suffix} (mac, radio, ts, channel) VALUES (?1, ?2, ?3, ?4)");
            c.execute(&sql, rusqlite::params![UP, radio, ts, ch]).unwrap();
        };
        radio("_5m", now - 7200, "na", 40.0); // an older roll-up's average of a bucket that saw a move from 36 to 44
        radio("_5m", now - 3600, "na", 44.0);
        radio("", now - 60, "na", 44.0);
        radio("_5m", now - 600, "ng", 6.0);
        radio("", now - 120, "ng", 1.0);
        // Raw rows past the last hour are left to the five-minute tier, and
        // nothing before the scan results' window counts.
        radio("", now - 2 * 3600, "na", 36.0);
        radio("_5m", now - 9 * 86400, "na", 52.0);
        vap("_5m", "02:00:00:00:00:02", now - 9 * 86400, "Ancient", "na");
        let (used, h) = t.store.read(Db::Metrics, |c| Ok((used_bssids(c, now)?, History::load(c, now)?))).unwrap();
        let names: Vec<(&str, Option<&str>)> = used.iter().map(|(b, _, e)| (b.as_str(), e.as_deref())).collect();
        assert_eq!(names, [("02:00:00:00:00:01", Some("Old")), ("02:00:00:00:00:02", Some("Home 2")), ("02:00:00:00:00:03", Some("IoT"))]);
        let own = |bssid: &str, essid: &str, channel: i64| OwnBss { bssid: bssid.into(), ap_mac: UP.into(), essid: Some(essid.into()), channel: Some(channel), changed_at: 0 };
        // Called "Home" an hour ago, and on channel 44 since the bucket with the move
        // before; a five-minute row lasts to its bucket's end.
        assert_eq!(h.last_change(&own("02:00:00:00:00:02", "Home", 44), Some("na")), now - 60, "the rename");
        assert_eq!(h.last_change(&own("02:00:00:00:00:02", "Home 2", 44), Some("na")), now - 3600 + 299);
        assert_eq!(h.last_change(&own("02:00:00:00:00:02", "Home 2", 36), Some("na")), now - 60);
        // Without its radio: the radios the BSSID was on.
        assert_eq!(h.last_change(&own("02:00:00:00:00:03", "IoT", 6), None), now - 120);
        assert_eq!(h.last_change(&own("02:00:00:00:00:03", "IoT", 1), Some("ng")), now - 600 + 299);
        assert_eq!(h.last_change(&own("02:00:00:00:00:01", "Old", 6), None), 0, "only in the hourly tier");
    }

    #[test]
    fn a_bssids_last_change_is_brought_up_to_date_from_the_raw_rows_alone() {
        let t = TestStore::new("threats-recent");
        let c = t.db(Db::Metrics);
        let (live, state): (SharedLive, ThreatState) = Default::default();
        let now = 1_000_000_000;
        let vap = |suffix: &str, ts: Ts, essid: &str| {
            let sql = format!("INSERT INTO vap_stats{suffix} (bssid, ts, ap_mac, essid) VALUES ('02:00:00:00:00:02', ?1, ?2, ?3)");
            c.execute(&sql, rusqlite::params![ts, UP, essid]).unwrap();
        };
        vap("", now - 1000, "Old");
        vap("", now - 500, "Home");
        let changed = |at: Ts| gather(&t.store, &state, &live, at).unwrap().own[0].changed_at;
        assert_eq!(changed(now), now - 1000);
        // Renamed and back while the entry was kept; then a five-minute row that only a full read would see.
        vap("", now + 300, "Other");
        vap("", now + 400, "Home");
        vap("_5m", now + 350, "Rolled");
        assert_eq!(changed(now + 60), now - 1000, "kept");
        assert_eq!(changed(now + CACHE_SECS), now + 300, "the same key: the raw rows since");
    }

    #[test]
    fn findings_about_networks_no_longer_heard_are_forgotten() {
        let dir = TestDir::new("threats-prune");
        let (store, writer) = Store::open(&dir).unwrap();
        let sql = "INSERT INTO neighbors (bssid, ap_mac, first_seen, last_seen) VALUES ('02:00:00:00:00:01', ?1, 1, 2)";
        writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Text(UP.into())]);
        for (kind, bssid) in [("lookalike", "02:00:00:00:00:01"), ("bridged", "02:00:00:00:00:01"), ("new_nearby", "02:00:00:00:00:02")] {
            let sql = "INSERT INTO network_threats (kind, bssid, first_reported) VALUES (?1, ?2, 1)";
            writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Text(kind.into()), rusqlite::types::Value::Text(bssid.into())]);
        }
        prune(&writer);
        flushed(&writer);
        let left: Vec<String> = store
            .read(Db::Config, |c| Ok(c.prepare("SELECT kind FROM network_threats ORDER BY kind")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?))
            .unwrap();
        assert_eq!(left, ["bridged", "lookalike"]);
    }

    #[test]
    fn a_finding_is_announced_once_it_has_stood_for_longer_than_an_inform_can_take() {
        let mut a = site();
        a.heard.push(heard("02:aa:bb:cc:dd:ee", UP, "H0me", 36, "Open", -70));
        let mut standing = Standing::default();
        let start = Instant::now();
        let at = |secs: Ts| start + Duration::from_secs(secs as u64);
        assert_eq!(assess(&a).len(), 1, "listed at once");
        // Assessed a minute apart: not announced at 0 or 60 s, which an AP's inform may not yet cover; at 120 s it is.
        assert!(standing.due(&assess(&a), at(0)).is_empty(), "but not announced");
        assert!(standing.due(&assess(&a), at(60)).is_empty(), "nor on the second assessment");
        assert_eq!(standing.due(&assess(&a), at(120)), [0]);
        // Missed by one assessment: its time starts again, and must pass the longest interval and a late inform's slack.
        assert!(standing.due(&assess(&site()), at(180)).is_empty());
        assert!(standing.due(&assess(&a), at(240)).is_empty());
        assert!(standing.due(&assess(&a), at(240 + 95)).is_empty());
        assert_eq!(standing.due(&assess(&a), at(240 + 96)), [0]);
        // Reported: not again.
        a.reported.entry(Kind::Lookalike).or_default().insert("02:aa:bb:cc:dd:ee".into(), a.now);
        assert!(standing.due(&assess(&a), at(400)).is_empty());
        assert!(standing.due(&assess(&a), at(600)).is_empty());
    }

    #[test]
    fn our_bssid_heard_on_its_old_channel_within_an_inform_interval_of_the_move_is_not_spoofing() {
        let mut a = site();
        a.heard.retain(|h| h.bssid != "02:00:00:3c:52:be");
        // Heard on 149 until 80 s after the last row on it: our AP reports the move at its next inform.
        a.heard.push(Heard { last_seen: 10_080, ..heard("02:00:00:3c:52:be", UP, "Home", 149, "WPA2-Personal (AES/CCMP)", -60) });
        a.own.iter_mut().find(|o| o.bssid == "02:00:00:3c:52:be").unwrap().changed_at = 10_000;
        assert!(kinds(&a).is_empty());
        a.heard.last_mut().unwrap().last_seen = 10_000 + CHANGE_SLACK + 1;
        assert_eq!(kinds(&a), vec![(Kind::SpoofedBssid, Severity::High, "02:00:00:3c:52:be".into())]);
    }

    #[test]
    fn a_reported_finding_gone_for_a_day_a_week_after_it_was_reported_is_forgotten() {
        let dir = TestDir::new("threats-gone");
        let (store, writer) = Store::open(&dir).unwrap();
        let mut a = site();
        a.heard.push(heard("02:aa:bb:cc:dd:ee", UP, "H0me", 36, "Open", -70));
        let old = a.now - HEARD_SECS - 1;
        for (k, b, t) in [
            (Kind::Lookalike, "02:aa:bb:cc:dd:ee", old),
            (Kind::Impersonation, "02:aa:bb:cc:dd:ee", old),
            (Kind::SpoofedBssid, "02:00:00:3c:52:be", old),
            (Kind::Bridged, "02:00:00:00:00:09", a.now - HEARD_SECS + 1),
        ] {
            a.reported.entry(k).or_default().insert(b.into(), t);
            let sql = "INSERT INTO network_threats (kind, bssid, first_reported) VALUES (?1, ?2, ?3)";
            writer.exec(Db::Config, sql, vec![Sql::Text(k.as_str().into()), Sql::Text(b.into()), Sql::Integer(t)]);
        }
        // Started now: the absence counts from here, so nothing is forgotten at once, nor a minute before the day is out.
        let mut absent = Absent::default();
        let start = Instant::now();
        let at = |secs: Ts| start + Duration::from_secs(secs as u64);
        assert!(absent.gone(&a, &assess(&a), at(0)).is_empty(), "not at the start");
        assert!(absent.gone(&a, &assess(&a), at(ABSENT_SECS - 60)).is_empty());
        let mut g = absent.gone(&a, &assess(&a), at(ABSENT_SECS));
        g.sort_by_key(|(k, _)| k.as_str());
        // Still found, or reported less than a week ago: kept.
        assert_eq!(g, [(Kind::Impersonation, "02:aa:bb:cc:dd:ee".to_string()), (Kind::SpoofedBssid, "02:00:00:3c:52:be".to_string())]);
        forget(&writer, g, a.now - HEARD_SECS);
        flushed(&writer);
        let left: Vec<String> = store
            .read(Db::Config, |c| Ok(c.prepare("SELECT kind FROM network_threats ORDER BY kind")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?))
            .unwrap();
        assert_eq!(left, ["bridged", "lookalike"]);
    }

    #[test]
    fn a_week_old_finding_missing_for_a_while_is_kept_and_one_missing_for_a_day_is_announced_again_when_it_returns() {
        let mut a = site();
        // Our BSSID heard on another channel, reported over a week ago; `without`: heard on its own channel alone.
        let key = (Kind::SpoofedBssid, "02:00:00:3c:52:be".to_string());
        a.heard.retain(|h| h.bssid != key.1);
        a.heard.push(heard(&key.1, UP, "Home", 149, "WPA2-Personal (AES/CCMP)", -60));
        assert_eq!(kinds(&a), vec![(Kind::SpoofedBssid, Severity::High, key.1.clone())]);
        a.reported.entry(key.0).or_default().insert(key.1.clone(), a.now - HEARD_SECS - 1);
        let without = Assessment { reported: a.reported.clone(), ..site() };
        assert!(kinds(&without).is_empty());
        let (mut absent, mut standing) = (Absent::default(), Standing::default());
        let start = Instant::now();
        let at = |secs: Ts| start + Duration::from_secs(secs as u64);
        // Found, then missing from one assessment (our AP's change of channel), then found again: kept, and not announced again.
        for (t, now) in [(0, &a), (60, &without), (120, &a), (180, &a)] {
            let list = assess(now);
            assert!(absent.gone(now, &list, at(t)).is_empty(), "at {t} s");
            assert!(standing.due(&list, at(t)).is_empty(), "at {t} s");
        }
        // Missing for an hour, then for a day less a minute: kept; found again, the absence starts over.
        for t in (240..=240 + 3600).step_by(60) {
            assert!(absent.gone(&without, &assess(&without), at(t)).is_empty(), "at {t} s");
        }
        assert!(absent.gone(&a, &assess(&a), at(4000)).is_empty());
        assert!(absent.gone(&without, &assess(&without), at(4060)).is_empty());
        assert!(absent.gone(&without, &assess(&without), at(4060 + ABSENT_SECS - 60)).is_empty());
        // Missing for a day: forgotten.
        assert_eq!(absent.gone(&without, &assess(&without), at(4060 + ABSENT_SECS)), [key]);
        // Its row deleted, it returns: listed at once, announced once it has stood two assessments.
        a.reported.clear();
        let back = 4060 + ABSENT_SECS + 60;
        let list = assess(&a);
        assert_eq!(list.len(), 1);
        assert!(list[0].first_reported.is_none());
        assert!(absent.gone(&a, &list, at(back)).is_empty());
        assert!(standing.due(&list, at(back)).is_empty());
        assert!(standing.due(&assess(&a), at(back + 60)).is_empty());
        assert_eq!(standing.due(&assess(&a), at(back + 120)), [0]);
    }

    #[test]
    fn edit_distance_with_a_limit() {
        let c = |s: &str| s.chars().collect::<Vec<char>>();
        assert!(within_edits(&c("home"), &c("hone"), 1));
        assert!(within_edits(&c("homewifi"), &c("homewlfii"), 2));
        assert!(!within_edits(&c("home"), &c("hide"), 1));
        assert!(!within_edits(&c("home"), &c("homewifi"), 2), "lengths too far apart");
        assert!(within_edits(&c(""), &c("ab"), 2));
    }

    #[test]
    fn findings_are_sent_with_their_acknowledgement_as_it_is_now() {
        let mut a = site();
        a.heard.push(heard("02:aa:bb:cc:dd:ee", UP, "H0me", 36, "Open", -70));
        let f = assess(&a).remove(0);
        let ack = Ack { note: Some("the neighbours".into()), ts: 5 };
        let sent = serde_json::to_value(Served { finding: &f, acknowledged: Some(&ack), vendor: Some("Acme") }).unwrap();
        // The same fields as a finding has (but when it was reported), and the vendor.
        let mut keys: Vec<&str> = sent.as_object().unwrap().keys().map(String::as_str).collect();
        let mut want = vec![
            "kind", "severity", "bssid", "essid", "security", "channel", "radio", "best_signal", "heard_by", "first_seen", "last_seen", "target", "detail", "acknowledged", "vendor",
        ];
        want.sort();
        keys.sort();
        assert_eq!(keys, want);
        assert_eq!((sent["kind"].as_str(), sent["acknowledged"]["note"].as_str(), sent["vendor"].as_str()), (Some("lookalike"), Some("the neighbours"), Some("Acme")));
        assert!(serde_json::to_value(Served { finding: &f, acknowledged: None, vendor: None }).unwrap()["acknowledged"].is_null());
    }

    #[test]
    fn older_findings_do_not_replace_newer_ones() {
        let s = ThreatState::default();
        let at = || s.latest().as_ref().map(|l| l.at);
        s.publish(1_000, Arc::from([]), 0);
        s.publish(990, Arc::from([]), 0);
        assert_eq!(at(), Some(1_000), "gathered before the ones served");
        s.publish(1_030, Arc::from([]), 0);
        assert_eq!(at(), Some(1_030));
        // Served ones far ahead are from before the clock stepped back.
        s.publish(500, Arc::from([]), 0);
        assert_eq!(at(), Some(500));
    }

    #[test]
    fn acknowledgements_and_slow_reads_are_kept_in_memory() {
        let dir = TestDir::new("threats-acks");
        let (store, writer) = Store::open(&dir).unwrap();
        let (live, state): (SharedLive, ThreatState) = Default::default();
        let exec = |sql: &'static str| writer.exec(Db::Config, sql, vec![]);
        exec("INSERT INTO network_acks (kind, bssid, note, ts) VALUES ('lookalike', '02:00:00:00:00:01', 'stored', 1)");
        exec("INSERT INTO neighbors (bssid, ap_mac, first_seen, last_seen) VALUES ('02:00:00:00:00:01', 'x', 100, 200)");
        exec("INSERT INTO clients (mac, hostname) VALUES ('02:00:00:00:01:01', 'phone')");
        flushed(&writer);
        let now = 1_000_000;
        let a = gather(&store, &state, &live, now).unwrap();
        assert_eq!(a.acks[&Kind::Lookalike]["02:00:00:00:00:01"].note.as_deref(), Some("stored"));
        assert_eq!((a.watching_since, a.clients.len()), (100, 1));
        // Acknowledging shows in the next gather, and is written.
        set_ack(&store, &state, &writer, Kind::Bridged, "02:00:00:00:00:02".into(), Some(Ack { note: None, ts: 7 })).unwrap();
        set_ack(&store, &state, &writer, Kind::Lookalike, "02:00:00:00:00:01".into(), None).unwrap();
        exec("INSERT INTO neighbors (bssid, ap_mac, first_seen, last_seen) VALUES ('02:00:00:00:00:03', 'x', 50, 200)");
        exec("INSERT INTO clients (mac, hostname) VALUES ('02:00:00:00:01:02', 'laptop')");
        flushed(&writer);
        let a = gather(&store, &state, &live, now + 60).unwrap();
        assert_eq!(a.acks.iter().flat_map(|(k, m)| m.keys().map(move |b| (*k, b.as_str()))).collect::<Vec<_>>(), [(Kind::Bridged, "02:00:00:00:00:02")]);
        let stored: Vec<String> = store.read(Db::Config, |c| Ok(c.prepare("SELECT kind FROM network_acks")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)).unwrap();
        assert_eq!(stored, ["bridged"]);
        // The first network heard and the clients are read again only now and then.
        assert_eq!((a.watching_since, a.clients.len()), (100, 1));
        let a = gather(&store, &state, &live, now + CACHE_SECS).unwrap();
        assert_eq!((a.watching_since, a.clients.len()), (50, 2));
    }

    #[test]
    fn only_this_sites_network_names_are_ours() {
        let dir = TestDir::new("threats-sites");
        let (store, _writer) = Store::open(&dir).unwrap();
        let (live, state): (SharedLive, ThreatState) = Default::default();
        live.write().unwrap().state = Some(Arc::new(json!({
            "devices": [{ "mac": UP, "site_id": "s1" }],
            "wlanconf": [{ "name": "Home", "site_id": "s1" }, { "name": "Shared" }, { "name": "Office", "site_id": "s2" }, { "name": "Off", "site_id": "s1", "enabled": false }, { "name": "Off too", "site_id": "s1", "enabled": "false" }],
        })));
        let a = gather(&store, &state, &live, 1_000_000).unwrap();
        let mut ssids: Vec<&str> = a.ssids.iter().map(String::as_str).collect();
        ssids.sort();
        assert_eq!(ssids, ["Home", "Shared"], "another site's networks are not ours");
    }

    #[test]
    fn acknowledgements_are_per_kind_and_bssid() {
        let mut a = site();
        a.heard.push(heard("02:aa:bb:cc:dd:ee", UP, "H0me", 36, "Open", -70));
        Arc::make_mut(&mut a.acks).entry(Kind::Lookalike).or_default().insert("02:aa:bb:cc:dd:ee".into(), Ack { note: Some("the neighbours".into()), ts: 5 });
        assert_eq!((Kind::parse("lookalike"), json!(Kind::NewNearby)), (Some(Kind::Lookalike), json!("new_nearby")), "named as stored");
        let f = assess(&a);
        assert_eq!(f[0].acknowledged.as_ref().and_then(|x| x.note.as_deref()), Some("the neighbours"));
        // The same BSSID copying our name exactly is a different finding.
        a.heard.last_mut().unwrap().essid = Some("Home".into());
        assert!(assess(&a)[0].acknowledged.is_none());
    }

    #[test]
    fn the_history_and_our_bssids_are_read_through_the_ts_index() {
        let t = TestStore::new("threats-plan");
        let c = t.db(Db::Metrics);
        // How SQLite finds the rows: the first step of its plan.
        let plan = |sql: &str| -> String { c.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [0, Ts::MAX], |r| r.get(3)).unwrap() };
        for suffix in ["", "_5m", "_1h"] {
            let p = plan(&used_bssids_sql(suffix));
            assert_eq!(p, format!("SEARCH vap_stats{suffix} USING INDEX vap_stats{suffix}_ts (ts>? AND ts<?)"));
        }
        for suffix in ["", "_5m"] {
            let [channels, names] = History::sql(suffix, 299);
            assert_eq!(plan(&channels), format!("SEARCH radio_stats{suffix} USING INDEX radio_stats{suffix}_ts (ts>? AND ts<?)"));
            assert_eq!(plan(&names), format!("SEARCH vap_stats{suffix} USING INDEX vap_stats{suffix}_ts (ts>? AND ts<?)"));
        }
    }
}
