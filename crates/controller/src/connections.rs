//! Wi-Fi connection attempts and roams, from the APs' connection-tracking
//! notifications (`STA_ASSOC_TRACKER`), following the official controller's
//! rules:
//!
//! - An attempt is a `success`, `failure`, `soft failure` or `fixup` report. It
//!   succeeded unless it is a failure, when it was a roam (soft failure with
//!   an IP kept by roaming), saw traffic and DNS answers, or (older firmware)
//!   saw a DNS response. A failure is placed at the furthest stage any of its
//!   failure counters belongs to; failures on a signal below -75 dBm, or with
//!   no signal reported, are left out. A later `fixup` for the same client, AP, network and event id
//!   (within 20 minutes) merges into the attempt, which then succeeded if
//!   either part did.
//! - Timings come from the cumulative microsecond deltas: association, then
//!   authentication (the first of WPA/RADIUS/open auth after association),
//!   DHCP, DNS/first traffic, each kept only when between 0 and 60 s.
//! - A roam pairs a `sta_roam`/`sta_leave` on one AP (with its average signal)
//!   with a report of the client joining another AP of the same network (with
//!   the signal it joined at) from 10 s before to 15 s after it: the highest
//!   band, then the nearest in time, each join paired once. It succeeded if the
//!   AP called it a roam or the client was back within a second; 802.11r ("ft")
//!   and the AP's roaming triggers (minimum RSSI, roaming assistant) are recorded.
//! - A roam is also what the APs' client listings show: a client listed by another AP of
//!   the same network in a newer association, while it was listed by the old one or no
//!   more than [`LISTED_WITHIN`] after it last was (the live view's `client_roamed`, or
//!   its `client_disconnected` and then `client_connected`). The official controller
//!   records such a move as a successful roam unless its reports paired a successful one
//!   within 15 s (a failed one they paired stands beside it); so does apctl
//!   ([`listed_roams`]), unless one of the reports' successful roams of the client to that
//!   AP joined within [`SAME_ROAM`] of the association.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, Json, Query};
use crate::engine::Live;
use crate::api::read;
use crate::series::{RangeQuery, ap_name, client_name, memo_read, memo_with, window, window_at};
use crate::model::Ts;
use crate::store::Db;

/// One field of a notification, as the AP sent it.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    Null,
    Int(i64),
    Float(f64),
    Str(String),
    /// Anything else (true/false, a list, an object), kept for comparisons only.
    Other(Value),
}

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Field, D::Error> {
        Ok(match Value::deserialize(d)? {
            Value::Null => Field::Null,
            Value::Number(n) => n.as_i64().map_or_else(|| Field::Float(n.as_f64().unwrap_or(f64::NAN)), Field::Int),
            Value::String(s) => Field::Str(s),
            v => Field::Other(v),
        })
    }
}

impl Field {
    /// A number, sent as one or as a string.
    fn num(&self) -> Option<f64> {
        match self {
            Field::Int(i) => Some(*i as f64),
            Field::Float(f) => Some(*f),
            Field::Str(s) => s.parse().ok(),
            _ => None,
        }
    }
}

/// A present field, even `null` (`None` is for an absent one).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Field>, D::Error> {
    Field::deserialize(d).map(Some)
}

fn num(f: &Option<Field>) -> Option<f64> {
    f.as_ref().and_then(Field::num)
}

fn text(f: &Option<Field>) -> Option<&str> {
    match f {
        Some(Field::Str(s)) => Some(s),
        _ => None,
    }
}

fn int(f: &Option<Field>) -> Option<i64> {
    match f {
        Some(Field::Int(i)) => Some(*i),
        _ => None,
    }
}

/// The fields of a connection-tracking report apctl reads, each parsed once
/// (`None`: not in the report), and how a fixup's fields update a failure's.
macro_rules! detail {
    ($($f:ident),* $(,)?) => {
        #[derive(Debug, Clone, Default, PartialEq, Deserialize)]
        pub struct ConnDetail {
            $(#[serde(default, deserialize_with = "present")] pub $f: Option<Field>,)*
        }

        impl ConnDetail {
            /// Takes every field `other` has.
            fn merge(&mut self, other: &ConnDetail) {
                $(if other.$f.is_some() {
                    self.$f.clone_from(&other.$f);
                })*
            }
        }
    };
}

detail!(
    event_id, ip_assign_type, dns_resp_seen, traffic_delta, dns_responses, assoc_failures, auth_failures, wpa_auth_failures, radius_auth_status, ip_failures,
    dns_timeouts, traffic_failures, assoc_delta, wpa_auth_delta, radius_auth_delta, auth_delta, ip_delta, auth_rssi, avg_rssi, x_channel, x_bw, sta_dc_reason,
    assoc_status, auth_algo,
);

/// One connection-tracking notification from an AP.
#[derive(Debug, Clone)]
pub struct ConnEvent {
    pub ts: Ts,
    pub ap: String,
    pub client: String,
    pub vap: Option<String>,
    pub essid: Option<String>,
    pub radio: Option<String>,
    pub event_type: Report,
    pub n: ConnDetail,
}

/// What a connection-tracking notification reports, from its `event_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    Failure,
    SoftFailure,
    Success,
    /// A later report that corrects a failure (see `merge_fixups`).
    Fixup,
    /// The client left for another AP (`sta_roam`) or left (`sta_leave`).
    Roam,
    Leave,
    /// Any other (an association, ...): neither an attempt nor a leave.
    Other,
}

impl Report {
    /// Each type but `Other`, with its `event_type` as the APs send it.
    const NAMES: [(Report, &str); 6] = [
        (Report::Failure, "failure"), (Report::SoftFailure, "soft failure"), (Report::Success, "success"), (Report::Fixup, "fixup"),
        (Report::Roam, "sta_roam"), (Report::Leave, "sta_leave"),
    ];

    pub fn parse(event_type: &str) -> Report {
        Report::NAMES.iter().find(|(_, n)| *n == event_type).map_or(Report::Other, |(r, _)| *r)
    }

    fn is_failure(self) -> bool {
        matches!(self, Report::Failure | Report::SoftFailure)
    }
}

/// Connection stages in the order a client passes them.
pub const STAGES: [&str; 6] = ["association", "authentication", "dhcp", "dns", "traffic", "success"];

/// A counter above zero.
fn pos(f: &Option<Field>) -> bool {
    num(f).is_some_and(|v| v > 0.0)
}

/// Whether a report shows a failure.
type Shows = fn(&ConnDetail) -> bool;

/// The failures a report can show, as (stage 1-5, label, whether it shows
/// it), by stage. Within a stage the later one wins: WPA over plain
/// authentication, RADIUS over both, a missing DNS response over a timeout.
const FAILURES: [(usize, &str, Shows); 8] = [
    (1, "Association", |n| pos(&n.assoc_failures)),
    (2, "Authentication", |n| pos(&n.auth_failures)),
    (2, "WPA authentication", |n| pos(&n.wpa_auth_failures)),
    (2, "RADIUS authentication", |n| text(&n.radius_auth_status) == Some("failure")),
    (3, "DHCP timeout", |n| pos(&n.ip_failures)),
    (4, "DNS timeout", |n| pos(&n.dns_timeouts)),
    (4, "DNS response not seen", |n| text(&n.dns_resp_seen) == Some("no")),
    (5, "Traffic failure", |n| pos(&n.traffic_failures)),
];

/// The furthest failure a report shows, as (stage, label).
fn failure(n: &ConnDetail) -> Option<(usize, &'static str)> {
    FAILURES.iter().rev().find(|f| (f.2)(n)).map(|f| (f.0, f.1))
}

/// Below this signal (dBm), a client's signal is weak: a failure at it is not
/// the network's fault, so not counted; also the overview's weak-signal count
/// (GET /api/status), and the UI's "fair" threshold.
pub const WEAK_SIGNAL: i64 = -75;

/// The signal a report was made at.
pub(crate) fn rssi(n: &ConnDetail) -> Option<f64> {
    num(&n.auth_rssi).or_else(|| num(&n.avg_rssi))
}

/// The furthest failure an attempt that did not succeed is counted with:
/// none if it shows none, or was made at a weak signal or at none reported
/// (the official controller drops the failure counters of both).
fn counted_failure(n: &ConnDetail) -> Option<(usize, &'static str)> {
    if rssi(n).is_none_or(|r| r < WEAK_SIGNAL as f64) { None } else { failure(n) }
}

/// A failure or success report as it comes in, by the connection views' rules:
/// the label of the failure they count it with, or none if they count it as a
/// success or not at all. (A fixup that comes later can still make a failure
/// report a success; a fixup itself is left out, as it corrects an earlier one.)
pub(crate) fn reported_failure(event_type: Report, n: &ConnDetail) -> Option<&'static str> {
    if !(event_type.is_failure() || event_type == Report::Success) || succeeded(event_type, n) {
        return None;
    }
    counted_failure(n).map(|(_, label)| label)
}

/// Whether a report is of a join the AP's MAC filter refused (see `refused`).
pub(crate) fn refused_by_filter(event_type: &str, n: &ConnDetail) -> bool {
    event_type == "deny" && num(&n.assoc_status).is_some_and(|s| s as i64 & 1 != 0)
}

/// The attempts to authenticate that a report counts as failed.
pub(crate) fn auth_failures(n: &ConnDetail) -> i64 {
    num(&n.auth_failures).unwrap_or(0.0) as i64
}

/// A soft failure that kept its IP by roaming: `ip_assign_type` exactly "roam", as the official controller reads it.
fn roamed(event_type: Report, n: &ConnDetail) -> bool {
    event_type == Report::SoftFailure && text(&n.ip_assign_type) == Some("roam")
}

fn succeeded(event_type: Report, n: &ConnDetail) -> bool {
    event_type != Report::Failure
        && (roamed(event_type, n) || (n.traffic_delta.is_none() && text(&n.dns_resp_seen) == Some("yes")) || (pos(&n.traffic_delta) && pos(&n.dns_responses)))
}

/// Milliseconds per stage, from the cumulative microsecond deltas.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Timings {
    pub association: Option<f64>,
    pub authentication: Option<f64>,
    pub dhcp: Option<f64>,
    pub dns: Option<f64>,
    pub total: Option<f64>,
}

fn timings(n: &ConnDetail) -> Timings {
    // Deltas over a minute are not believable; they are dropped.
    let d = |f: &Option<Field>| num(f).filter(|v| *v > 0.0 && *v <= 60_000_000.0);
    let ms = |us: f64| (us / 100.0).round() / 10.0;
    let assoc = d(&n.assoc_delta);
    let auth = [&n.wpa_auth_delta, &n.radius_auth_delta, &n.auth_delta].into_iter().find_map(|f| d(f).filter(|a| assoc.is_none_or(|x| *a > x)));
    let ip = d(&n.ip_delta);
    let traffic = d(&n.traffic_delta);
    Timings {
        association: assoc.map(ms),
        authentication: auth.zip(assoc).map(|(a, s)| ms(a - s)),
        dhcp: ip.zip(auth).filter(|(i, a)| i > a).map(|(i, a)| ms(i - a)),
        dns: traffic.zip(ip).filter(|(t, i)| t > i).map(|(t, i)| ms(t - i)),
        total: traffic.map(ms),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Attempt {
    pub ts: Ts,
    pub client: String,
    pub ap: String,
    pub essid: Option<String>,
    pub radio: Option<String>,
    pub channel: Option<i64>,
    pub bw: Option<i64>,
    pub success: bool,
    /// Furthest stage reached (1 association .. 6 success).
    pub stage: usize,
    /// Why it failed, for failures.
    pub failure: Option<&'static str>,
    pub rssi: Option<f64>,
    pub timings: Timings,
    /// The AP reported a roam (soft failure) rather than a fresh connection.
    pub roam: bool,
    /// A failure the AP later corrected.
    pub fixed_up: bool,
    /// The AP's own disconnect/failure reason text, when it gave one.
    pub reason: Option<String>,
}

/// How far back a fixup reaches for the failure it corrects.
const FIXUP_WITHIN: Ts = 1200;

/// The reports that are connection attempts (or fix one up).
const ATTEMPT_TYPES: [Report; 4] = [Report::Failure, Report::SoftFailure, Report::Success, Report::Fixup];

/// An event id as a fixup is matched to a failure by it: equal as [`Field`]s
/// are (so a NaN matches nothing).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum EventId<'a> {
    Int(i64),
    Float(u64),
    Str(&'a str),
    Other(&'a Value),
}

/// What a fixup and the failure it corrects share: client, AP, network and
/// event id. None for a report without an event id.
type FixupKey<'a> = (&'a str, &'a str, Option<&'a str>, EventId<'a>);

fn fixup_key(e: &ConnEvent) -> Option<FixupKey<'_>> {
    let id = match e.n.event_id.as_ref()? {
        Field::Null => return None,
        Field::Int(i) => EventId::Int(*i),
        Field::Float(f) if f.is_nan() => return None,
        // 0.0 and -0.0 are equal.
        Field::Float(f) => EventId::Float(if *f == 0.0 { 0 } else { f.to_bits() }),
        Field::Str(s) => EventId::Str(s),
        Field::Other(v) => EventId::Other(v),
    };
    Some((&e.client, &e.ap, e.vap.as_deref(), id))
}

/// The reports (sorted by time) with each fixup merged into the latest
/// failure it corrects, as (report, succeeded on its own, merged with a
/// fixup); a fixup that corrects none is kept as it is.
fn merge_fixups(mut events: Vec<ConnEvent>) -> Vec<(ConnEvent, bool, bool)> {
    // Per report, the failure it corrects (fixups only): the latest one of the
    // same key in the last 20 minutes. The failures are kept by key, the latest
    // of each, until 20 minutes after them.
    let mut into: Vec<Option<usize>> = vec![None; events.len()];
    {
        let mut open: HashMap<FixupKey, usize> = HashMap::new();
        let mut queue: std::collections::VecDeque<(usize, FixupKey)> = std::collections::VecDeque::new();
        for (i, e) in events.iter().enumerate() {
            while let Some(&(f, k)) = queue.front()
                && e.ts - events[f].ts > FIXUP_WITHIN
            {
                queue.pop_front();
                if open.get(&k) == Some(&f) {
                    open.remove(&k);
                }
            }
            let Some(k) = fixup_key(e) else { continue };
            if e.event_type == Report::Fixup {
                into[i] = open.get(&k).copied();
            } else if e.event_type.is_failure() {
                open.insert(k, i);
                queue.push_back((i, k));
            }
        }
    }
    let mut ok: Vec<bool> = events.iter().map(|e| succeeded(e.event_type, &e.n)).collect();
    let mut fixed = vec![false; events.len()];
    for (i, f) in into.iter().enumerate() {
        if let Some(f) = *f {
            let (before, after) = events.split_at_mut(i);
            before[f].n.merge(&after[0].n);
            ok[f] = ok[f] || ok[i];
            fixed[f] = true;
        }
    }
    events.into_iter().zip(ok).zip(fixed).zip(into).filter(|(_, into)| into.is_none()).map(|(((e, ok), fixed), _)| (e, ok, fixed)).collect()
}

/// Connection attempts from the notifications, oldest first.
pub fn attempts(mut events: Vec<ConnEvent>) -> Vec<Attempt> {
    events.retain(|e| ATTEMPT_TYPES.contains(&e.event_type));
    events.sort_by_key(|e| e.ts);
    merge_fixups(events)
        .into_iter()
        .filter_map(|(e, ok, fixed)| {
            let n = &e.n;
            let rssi = rssi(n);
            let (stage, failure) = if ok {
                (6, None)
            } else {
                let (stage, label) = counted_failure(n)?;
                (stage, Some(label))
            };
            Some(Attempt {
                ts: e.ts,
                roam: roamed(e.event_type, n),
                channel: int(&n.x_channel),
                bw: int(&n.x_bw),
                success: ok,
                stage,
                failure,
                rssi,
                timings: timings(n),
                fixed_up: fixed,
                reason: text(&n.sta_dc_reason).filter(|r| !r.is_empty() && !ok).map(str::to_string),
                client: e.client,
                ap: e.ap,
                essid: e.essid,
                radio: e.radio,
            })
        })
        .collect()
}

/// How many clients made attempts and succeeded in none: the site's "never
/// connected" figure and the health alert's.
pub(crate) fn failed_clients<'a>(attempts: impl IntoIterator<Item = &'a Attempt>) -> usize {
    let mut ok: HashMap<&str, bool> = HashMap::new();
    for a in attempts {
        *ok.entry(a.client.as_str()).or_default() |= a.success;
    }
    ok.values().filter(|ok| !**ok).count()
}

/// Connection success per client: each client counts once, at the furthest
/// stage any of its attempts reached; timings are averaged over the attempts
/// that have them.
pub fn connectivity_stats(attempts: &[Attempt], band: Option<&str>) -> Value {
    let list: Vec<&Attempt> = attempts.iter().filter(|a| band.is_none_or(|b| a.radio.as_deref() == Some(b))).collect();
    let mut furthest: HashMap<&str, usize> = HashMap::new();
    for a in &list {
        let f = furthest.entry(a.client.as_str()).or_insert(0);
        *f = (*f).max(a.stage);
    }
    // Clients by the furthest stage they reached (1 association .. 6 success).
    let mut at = [0usize; STAGES.len() + 1];
    for s in furthest.values() {
        at[*s] += 1;
    }
    let clients = furthest.len();
    let pct = |past: usize| (clients > 0).then(|| (100.0 * at[past + 1..].iter().sum::<usize>() as f64 / clients as f64).round());
    let avg = |f: fn(&Timings) -> Option<f64>| {
        let (sum, n) = list.iter().filter_map(|a| f(&a.timings)).fold((0.0, 0usize), |(sum, n), x| (sum + x, n + 1));
        (n > 0).then(|| (sum / n as f64).round())
    };
    json!({
        "attempts": list.len(),
        "clients": clients,
        "failed_clients": failed_clients(list.iter().copied()),
        "association_pct": pct(1), "authentication_pct": pct(2), "dhcp_pct": pct(3), "dns_pct": pct(4),
        "success_pct": pct(5),
        "failed_at": STAGES.iter().take(5).enumerate().map(|(i, k)| (k.to_string(), json!(at[i + 1]))).collect::<serde_json::Map<_, _>>(),
        "latency_ms": {
            "association": avg(|t| t.association), "authentication": avg(|t| t.authentication), "dhcp": avg(|t| t.dhcp),
            "dns": avg(|t| t.dns), "total": avg(|t| t.total),
        },
    })
}

/// Where a roam went: the network and channel the client joined, and its signal.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RoamEnd {
    pub ap: String,
    pub essid: Option<String>,
    pub radio: Option<String>,
    pub channel: Option<i64>,
    pub bw: Option<i64>,
    pub rssi: Option<f64>,
}

/// Where a roam left: the AP, band and signal (the network is the one joined).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RoamFrom {
    pub ap: String,
    pub radio: Option<String>,
    pub rssi: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Roam {
    /// The later of the leave and the join; of a roam the listings show ([`listed_roams`]), its join, or
    /// [`LISTED_LATE`] before the listing that showed it where that is later (a listing that late: apctl
    /// was stopped in between). The window that holds it has the roam ([`Window::holds`]: not one that ends at it, unless that ends now).
    pub ts: Ts,
    /// The join's own time: the client's attempt on `to.ap` at this time, if
    /// the join was one, is the one this roam paired; of a roam the listings show, when its new
    /// association began.
    pub join_ts: Ts,
    pub client: String,
    pub from: RoamFrom,
    pub to: RoamEnd,
    pub success: bool,
    /// Seconds without a connection, for failed roams.
    pub gap_s: Option<i64>,
    /// 802.11r fast transition.
    pub fast: bool,
    /// The AP pushed the client off: its signal fell below the minimum RSSI.
    pub min_rssi: bool,
    /// The AP's roaming assistant steered the client.
    pub assistant: bool,
}

fn band_rank(radio: Option<&str>) -> u8 {
    match radio {
        Some("6e") => 3,
        Some("na") => 2,
        _ => 1,
    }
}

/// The reports of a client leaving an AP.
const LEAVE_TYPES: [Report; 2] = [Report::Roam, Report::Leave];

/// Roams: a client leaving one AP paired with it joining another.
pub fn roams(events: &[ConnEvent]) -> Vec<Roam> {
    let mut by_client: BTreeMap<&str, Vec<&ConnEvent>> = BTreeMap::new();
    for e in events {
        by_client.entry(e.client.as_str()).or_default().push(e);
    }
    let mut out = Vec::new();
    for (client, mut evs) in by_client {
        evs.sort_by_key(|e| e.ts);
        // Whether each event is a leave, and whether it carries the signal a join needs.
        let leave: Vec<bool> = evs.iter().map(|e| LEAVE_TYPES.contains(&e.event_type)).collect();
        let joined: Vec<bool> = evs.iter().zip(&leave).map(|(e, l)| !l && num(&e.n.auth_rssi).is_some()).collect();
        // The joins already paired with a leave.
        let mut used = vec![false; evs.len()];
        for (li, l) in evs.iter().enumerate() {
            if !leave[li] || num(&l.n.avg_rssi).is_none() {
                continue;
            }
            // The join: another AP on the same network, with the signal it joined at,
            // from 10 s before to 15 s after the leave.
            let (lo, hi) = (evs.partition_point(|j| j.ts < l.ts - 10), evs.partition_point(|j| j.ts <= l.ts + 15));
            let join = (lo..hi)
                .map(|ji| (ji, evs[ji]))
                .filter(|(ji, j)| joined[*ji] && !used[*ji] && j.ap != l.ap && (j.essid.is_none() || l.essid.is_none() || j.essid == l.essid))
                .max_by_key(|(_, j)| (band_rank(j.radio.as_deref()), std::cmp::Reverse((j.ts - l.ts).abs())));
            let Some((ji, j)) = join else { continue };
            used[ji] = true;
            let gap = j.ts - l.ts;
            let success = l.event_type == Report::Roam || gap.abs() <= 1;
            let status = num(&l.n.assoc_status).unwrap_or(0.0) as i64;
            out.push(Roam {
                ts: j.ts.max(l.ts),
                join_ts: j.ts,
                client: client.to_string(),
                from: RoamFrom { ap: l.ap.clone(), radio: l.radio.clone(), rssi: num(&l.n.avg_rssi) },
                to: RoamEnd { ap: j.ap.clone(), essid: j.essid.clone(), radio: j.radio.clone(), channel: int(&j.n.x_channel), bw: int(&j.n.x_bw), rssi: num(&j.n.auth_rssi) },
                success,
                gap_s: (!success).then_some(gap.max(0)),
                fast: text(&j.n.auth_algo) == Some("ft"),
                min_rssi: status & 16 != 0,
                assistant: status & 8192 != 0,
            });
        }
    }
    out.sort_by_key(|r| r.ts);
    out
}

/// How long after a client was last listed by one AP a newer association with another AP
/// of the same network is still a roam: the official controller forgets a client no AP
/// lists after three times (its longest inform interval, 90 s, and 10 s), checked every minute.
pub const LISTED_WITHIN: Ts = 300;

/// How far apart (s) the association of a roam the listings show and the join of one the
/// reports paired may be for the two to be one roam: the 15 s for which the official
/// controller waits for its reports to confirm a move it saw in the listings.
pub const SAME_ROAM: Ts = 15;

/// How long after a client's association began an AP lists it at the latest: an inform interval and the
/// grace. [`listed_roams`] reads the listing events this far past a window, for the roams joined in it.
const LISTED_LATE: Ts = crate::active::MAX_INFORM_INTERVAL + crate::engine::CLIENT_GRACE_SECS;

/// The live view's client events a roam is read from ([`listed_roams`]): every connect, and a
/// disconnect or roam of a listing of this run (one that says when its association began,
/// `joined`; a roam also when the old one did, `from.joined`). The others make no roam and end
/// none: a client's roam or disconnect comes while it is listed, after a connect or roam of it,
/// which already ended what a disconnect before it began (the ping-pong of two APs listing a
/// client without its uptime is such roams). Read through the `kind` (or `client`) index, each
/// event's data looked at in SQL; a disconnect or roam whose data is not JSON is left out (as
/// one without `joined`), not an error that fails the read.
const LISTED: &str = "kind IN ('client_roamed', 'client_connected', 'client_disconnected') \
    AND (kind = 'client_connected' OR json_valid(data) AND json_extract(data, '$.joined') IS NOT NULL AND (kind = 'client_disconnected' OR json_extract(data, '$.from.joined') IS NOT NULL))";

/// The events of [`LISTED`] from `?1` to `?2` with their ids, client by client, oldest first; of
/// one client (`?3`) with [`CLIENT_LISTINGS`].
fn listings_sql(client: bool) -> String {
    format!("SELECT ts, kind, device_mac, client_mac, data, id FROM events WHERE {LISTED} AND ts >= ?1 AND ts <= ?2{} ORDER BY client_mac, ts, id", if client { CLIENT_LISTINGS } else { "" })
}
const CLIENT_LISTINGS: &str = " AND client_mac = ?3";

/// Each client's last event of [`LISTED`] (with its id) from its own time to `?2`, as
/// [`listings_sql`] reads them: `?1` is a JSON list of `[client, time]`. A client without
/// one is left out.
fn last_listings_sql() -> String {
    format!(
        "SELECT e.ts, e.kind, e.device_mac, e.client_mac, e.data, e.id FROM json_each(?1) AS p JOIN events AS e ON e.id = \
         (SELECT id FROM events WHERE {LISTED} AND client_mac = p.value ->> 0 AND ts >= p.value ->> 1 AND ts <= ?2 ORDER BY ts DESC, id DESC LIMIT 1)"
    )
}

/// The roams the APs' client listings show joined in the window `w`, from `from` to `to` (optionally one client's),
/// oldest first (at one time, in the order of their events), each at its join (`ts` is `join_ts`, as a
/// roam the reports pair is at about its join): the events are read to [`LISTED_LATE`] past `to`, as an AP
/// lists a new association that late. One listed later than that after its join (as when apctl was stopped
/// in between) is at [`LISTED_LATE`] before its event instead (`ts`; its `join_ts` is still the join), so
/// that every roam is in one of two windows that meet, whatever their edge, and at a time in it ([`Window::holds`]). A roam is a `client_roamed` to another AP from a listing of this run (one whose
/// association's start is known: `from.joined`, which a view restored at a start lacks) whose
/// new association began within [`LISTED_WITHIN`] of the old listing (`from.last_seen`), and a
/// `client_connected` on another AP than the `client_disconnected` before it (of a listing of
/// this run: one with `joined`) whose association began within [`LISTED_WITHIN`] of when the
/// client was last listed there (not an older association another AP still lists); of the same
/// network, where both ends name one. So after a start, an AP still listing a client gone to
/// another while apctl was stopped makes no roam, nor does the first listing of a client let go
/// of the view restored at the start. Each is a success, as the official controller records it, with the band and
/// signal of either listing; its join is when the new association began. A connect whose AP
/// listed it late (its association began less than [`LISTED_WITHIN`] after the read's start) is
/// read with the client's last event before the read, the disconnect it may follow (those of all
/// such clients in one statement). Only events that carry that time (`joined`, written by versions
/// after 0.19.0) make a roam or end one ([`LISTED`]): older ones may hold the ping-pong of two APs
/// listing one client that 0.18 took for roams.
pub fn listed_roams(c: &rusqlite::Connection, w: Window, client: Option<&str>) -> rusqlite::Result<Vec<Roam>> {
    let Window { from, to, .. } = w;
    let mut stmt = c.prepare_cached(&listings_sql(client.is_some()))?;
    let since = from - LISTED_WITHIN - crate::engine::CLIENT_GRACE_SECS - crate::active::MAX_INFORM_INTERVAL;
    /// An event's time, kind, AP, client, data and id.
    type Listing = (Ts, String, Option<String>, Option<String>, Value, i64);
    let read = |r: &rusqlite::Row| -> rusqlite::Result<Listing> {
        let data = r.get_ref(4)?.as_str_or_null()?.and_then(|d| serde_json::from_str(d).ok()).unwrap_or(Value::Null);
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, data, r.get(5)?))
    };
    let until = to.saturating_add(LISTED_LATE);
    let rows: Vec<_> = match client {
        Some(m) => stmt.query_map(rusqlite::params![since, until, m], read)?.collect::<rusqlite::Result<_>>()?,
        None => stmt.query_map(rusqlite::params![since, until], read)?.collect::<rusqlite::Result<_>>()?,
    };
    // The clients whose first event in the read is a connect of an association that began less than `LISTED_WITHIN` after the
    // read's start (as when its AP listed it late), from when it may have been let go: the disconnect before it may be before the
    // read, so their last events before it are read, in one statement.
    let late: Vec<(&str, Ts)> = rows
        .chunk_by(|a, b| a.3 == b.3)
        .filter_map(|rows| match &rows[0] {
            (_, kind, Some(_), Some(client), d, _) if kind == "client_connected" => d["joined"].as_i64().filter(|j| j - LISTED_WITHIN < since).map(|j| (client.as_str(), j - LISTED_WITHIN)),
            _ => None,
        })
        .collect();
    let mut before: HashMap<String, Listing> = HashMap::new();
    if !late.is_empty() {
        let mut stmt = c.prepare_cached(&last_listings_sql())?;
        let late = serde_json::to_string(&late).expect("a list of pairs");
        for l in stmt.query_map(rusqlite::params![late, since - 1], read)? {
            let l = l?;
            if let Some(client) = l.3.clone() {
                before.insert(client, l);
            }
        }
    }
    let same_network = |a: &Value, b: &Value| a.as_str().is_none() || b.as_str().is_none() || a == b;
    /// Where a disconnect on `ap` says the client was last listed before it was let go (of a listing of this run): AP, band, signal, network, and when.
    type Left<'a> = (&'a str, &'a Value, &'a Value, &'a Value, Ts);
    fn left_at<'a>(ap: &'a str, d: &'a Value) -> Option<Left<'a>> {
        d["last_seen"].as_i64().filter(|_| d["joined"].is_i64()).map(|seen| (ap, &d["radio"], &d["last_signal"], &d["essid"], seen))
    }
    // Each roam with the id of the event it was read from, read client by client.
    let mut out: Vec<(i64, Roam)> = Vec::new();
    for rows in rows.chunk_by(|a, b| a.3 == b.3) {
        let Some(client) = rows[0].3.as_deref() else { continue };
        // Where the client was last listed before it was let go ([`Left`]).
        let mut left: Option<Left> = None;
        for (i, (ts, kind, ap, _, d, id)) in rows.iter().enumerate() {
            let Some(ap) = ap.as_deref() else { continue };
            let joined = d["joined"].as_i64();
            let roam = |from_ap: &str, from_radio: &Value, from_signal: &Value, to: &Value, joined: Ts| (*id, Roam {
                ts: joined.max(ts - LISTED_LATE),
                join_ts: joined,
                client: client.to_string(),
                from: RoamFrom { ap: from_ap.to_string(), radio: from_radio.as_str().map(str::to_string), rssi: from_signal.as_f64() },
                to: RoamEnd {
                    ap: ap.to_string(), essid: to["essid"].as_str().map(str::to_string), radio: to["radio"].as_str().map(str::to_string), channel: to["channel"].as_i64(), bw: None,
                    rssi: to["signal"].as_f64(),
                },
                success: true, gap_s: None, fast: false, min_rssi: false, assistant: false,
            });
            match kind.as_str() {
                "client_disconnected" => left = left_at(ap, d),
                "client_roamed" => {
                    left = None;
                    let (f, t) = (&d["from"], &d["to"]);
                    if let (Some(joined), Some(from_ap), Some(_), Some(seen)) = (joined, f["ap"].as_str(), f["joined"].as_i64(), f["last_seen"].as_i64())
                        && from_ap != ap
                        && (joined - seen).abs() <= LISTED_WITHIN
                        && same_network(&f["essid"], &t["essid"])
                    {
                        out.push(roam(from_ap, &f["radio"], &f["signal"], t, joined));
                    }
                }
                _ => {
                    // The client's first event in the read, of an association that began less than `LISTED_WITHIN` after the read's
                    // start (`late`): the disconnect before it may be its last event before the read.
                    let left = match (left.take(), joined) {
                        (None, Some(joined)) if i == 0 && joined - LISTED_WITHIN < since => {
                            before.get(client).filter(|b| b.1 == "client_disconnected").and_then(|(_, _, ap, _, d, _)| left_at(ap.as_deref()?, d))
                        }
                        (left, _) => left,
                    };
                    if let (Some(joined), Some((from_ap, radio, signal, essid, seen))) = (joined, left)
                        && from_ap != ap
                        && (joined - seen).abs() <= LISTED_WITHIN
                        && same_network(essid, &d["essid"])
                    {
                        out.push(roam(from_ap, radio, signal, d, joined));
                    }
                }
            }
        }
    }
    out.retain(|(_, r)| w.holds(r.ts));
    out.sort_unstable_by_key(|(id, r)| (r.ts, *id));
    Ok(out.into_iter().map(|(_, r)| r).collect())
}

/// A window of roams, from `from` to `to`, and whether it ends now (`live`): decided once for a request, when its window
/// is ([`Window::of`]), so that both sources ([`listed_roams`], [`report_roams`]) and every part of it ([`window_roams`])
/// agree on its end however late they are read.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub from: Ts,
    pub to: Ts,
    pub live: bool,
}

impl Window {
    /// The window of a query as of `now` ([`window_at`]), ending now when its end is `now`, and its tier.
    fn of(q: &RangeQuery, now: Ts) -> (Window, usize) {
        let (from, to, tier) = window_at(q, now);
        (Window { from, to, live: to >= now }, tier)
    }

    /// A window that ended before now.
    pub fn ended(from: Ts, to: Ts) -> Window {
        Window { from, to, live: false }
    }

    /// Whether the window has a roam at `ts`: from its start up to, not at, its end, but at its end too when it ends now,
    /// so that it has a roam of this second. So a roam at the moment two windows meet is in the later one alone, whichever
    /// source has it, and a window ending now misses none. `/api/connections` lists its attempts by the same rule ([`newest`]),
    /// so a roam's join is listed in the window that has the roam. (The other views' windows, the connectivity figures'
    /// attempts among them, hold both ends: a roam is counted in one window of two, as their sum is.)
    fn holds(self, ts: Ts) -> bool {
        self.from <= ts && (ts < self.to || self.live && ts == self.to)
    }

    /// The last second the window has a roam or an attempt at ([`Window::holds`]): its end when it ends now, else the one before.
    fn last(self) -> Ts {
        if self.live { self.to } else { self.to - 1 }
    }
}

/// How far before and after a span the reports are read for the roams they pair whose time
/// (`ts`, the later of the leave and the join) is in it ([`report_roams`]): a roam's leave and
/// join are at most 15 s apart, its join is chosen among the reports from 10 s before its leave to
/// 15 s after it, and the leaves up to 25 s before its leave may have taken some of those.
const REPORTS_BEFORE: Ts = 15 + 25;
const REPORTS_AFTER: Ts = 15;

/// How long after a window's end rows that change its roams ([`all_roams`]) can still come in and be
/// committed: the listings to [`LISTED_LATE`] past it, the reports to [`REPORTS_AFTER`], and
/// [`WRITER_SLACK`] for the last of them to be stored.
const ROAMS_SETTLE: Ts = (if LISTED_LATE > REPORTS_AFTER { LISTED_LATE } else { REPORTS_AFTER }) + WRITER_SLACK;

/// How long after its time an event is committed, at most but for a slow disk: the writer's batch
/// ([`crate::store::BATCH`]) and a few seconds for a commit or maintenance under way (a write queued
/// meanwhile waits for it, then a batch). A longer maintenance holds back a row past it.
const WRITER_SLACK: Ts = crate::store::BATCH.as_secs() as Ts + 5;

/// The tier whose memo life the roams of a window ending at `to`, read on `tier`, are kept for as of `now`:
/// the raw tier's while the window ends now or ended less than [`ROAMS_SETTLE`] ago (rows that
/// change its roams still come in), whatever its tier; then its own.
fn roams_life(to: Ts, tier: usize, now: Ts) -> usize {
    if to.saturating_add(ROAMS_SETTLE) > now { 0 } else { tier }
}

/// The roams the reports pair ([`roams`]) whose time is in one of these spans (oldest first, and
/// apart as [`report_spans`] gives them), oldest first, as a read of all the reports would pair
/// them: so a roam whose leave and join lie across the edge of two windows that meet is in the one
/// that holds the later of them. One statement whatever the spans' number.
fn report_roams(c: &rusqlite::Connection, spans: &[(Ts, Ts)], client: Option<&str>) -> rusqlite::Result<Vec<Roam>> {
    let reads: Vec<(Ts, Ts)> = spans.iter().map(|&(lo, hi)| (lo - REPORTS_BEFORE, hi.saturating_add(REPORTS_AFTER))).collect();
    let rows = roam_rows(c, &reads, client)?;
    // Each span's rows (the reads are apart, so a row is of one), paired as a read of that span alone pairs them.
    let mut out = Vec::new();
    let mut rest = rows.as_slice();
    for (&(lo, hi), &(_, until)) in spans.iter().zip(&reads) {
        let (these, after) = rest.split_at(rest.partition_point(|e| e.ts <= until));
        out.extend(roams(these).into_iter().filter(|r| (lo..=hi).contains(&r.ts)));
        rest = after;
    }
    Ok(out)
}

/// What [`all_roams`] reads the reports' roams of: the window, and [`SAME_ROAM`] around each of
/// `joins` (a report roam's time is up to 10 s after its join), oldest first, merged where their
/// reads ([`report_roams`]) would meet. So for a roam the listings show long after its join (as
/// when apctl was stopped in between) only the reports around its join are read, not those since.
fn report_spans(from: Ts, to: Ts, joins: impl IntoIterator<Item = Ts>) -> Vec<(Ts, Ts)> {
    let mut cores: Vec<(Ts, Ts)> = joins.into_iter().map(|j| (j - SAME_ROAM, j + SAME_ROAM + 10)).chain([(from, to)]).collect();
    cores.sort_unstable();
    let mut spans: Vec<(Ts, Ts)> = Vec::with_capacity(cores.len());
    for (lo, hi) in cores {
        match spans.last_mut() {
            Some(last) if lo - REPORTS_BEFORE <= last.1.saturating_add(REPORTS_AFTER) => last.1 = last.1.max(hi),
            _ => spans.push((lo, hi)),
        }
    }
    spans
}

/// The roams of a window (optionally one client's), oldest first: those the reports pair
/// ([`report_roams`]), and those the listings show ([`listed_roams`]) that no successful one of
/// them is (no successful roam of the client to that AP joined within [`SAME_ROAM`] of the
/// association), wherever that one is. As in the official controller, whose wait for its reports
/// to confirm a move the listings showed ends only at a successful roam: a move the reports paired
/// as failed is that failed roam and the listings' successful one. Each source places its roams in
/// one window of two that meet ([`Window::holds`]), and which one wins is the same in both, so a move is in one of them.
fn all_roams(c: &rusqlite::Connection, w: Window, client: Option<&str>) -> rusqlite::Result<Vec<Roam>> {
    let listed = listed_roams(c, w, client)?;
    // The reports' roams of the window, and for the pairing those around each listed join ([`report_spans`]), in a window
    // before or after it as well.
    let mut out = report_roams(c, &report_spans(w.from, w.to, listed.iter().map(|l| l.join_ts)), client)?;
    // Whether each listed roam is one of them.
    let paired: Vec<bool> = {
        // The joins of the reports' successful roams per client and AP roamed to, earliest first.
        let mut joins: HashMap<(&str, &str), Vec<Ts>> = HashMap::new();
        for r in out.iter().filter(|r| r.success) {
            joins.entry((&r.client, &r.to.ap)).or_default().push(r.join_ts);
        }
        joins.values_mut().for_each(|j| j.sort_unstable());
        let paired = |l: &Roam| joins.get(&(l.client.as_str(), l.to.ap.as_str())).is_some_and(|j| j.get(j.partition_point(|t| *t < l.join_ts - SAME_ROAM)).is_some_and(|t| *t <= l.join_ts + SAME_ROAM));
        listed.iter().map(paired).collect()
    };
    out.retain(|r| w.holds(r.ts));
    out.extend(listed.into_iter().zip(paired).filter_map(|(l, paired)| (!paired).then_some(l)));
    out.sort_by_key(|r| r.ts);
    Ok(out)
}

/// The settled part of a window's roams ([`settled_roams`]): those of `[start, edge)` ([`Window::holds`]), oldest
/// first, the newest so many of them at most.
struct Settled {
    start: Ts,
    edge: Ts,
    roams: Vec<Roam>,
}

/// The roams of `[start, edge)` ([`all_roams`]; a window that ended), the newest `keep` of them at most.
fn settled_read(c: &rusqlite::Connection, start: Ts, edge: Ts, client: Option<&str>, keep: usize) -> rusqlite::Result<Settled> {
    let mut roams = all_roams(c, Window::ended(start, edge), client)?;
    roams.drain(..roams.len().saturating_sub(keep));
    Ok(Settled { start, edge, roams })
}

/// How many of its tier's memo lives long a window must be for [`settled_roams`] to keep its settled part apart.
const SPLIT_LIVES: Ts = 4;

/// The settled part of the roams of a window `w` on `tier` that has not settled as of `now` ([`roams_life`]), on a tier
/// whose memo life is longer than the raw tier's (`/api/roaming`'s and `/api/connections`' query `q`, under
/// `view`): the roams ([`settled_read`]) of the window up to `edge`, the last multiple of that life at least
/// [`ROAMS_SETTLE`] ago (no row that changes them is still to come). Kept for that life by the query and `edge`,
/// as read for the first query's window (whose start is at or before the later ones'): so a window ending now,
/// read again every raw tier's life, reads all its rows once a life and only the short rest past `edge` each
/// time ([`window_roams`]); the part's roams are held that long. None for a window that has settled, one on the raw tier, or one shorter than
/// [`SPLIT_LIVES`] lives.
async fn settled_roams(s: &AppState, view: &'static str, q: &RangeQuery, (w, tier, now): (Window, usize, Ts), client: Option<String>, keep: usize) -> Result<Option<Arc<Settled>>, ApiError> {
    let life = crate::store::TIERS[tier].memo_secs as Ts;
    let edge = (now - ROAMS_SETTLE).div_euclid(life) * life;
    if tier == 0 || roams_life(w.to, tier, now) != 0 || edge - w.from < SPLIT_LIVES * life {
        return Ok(None);
    }
    let key = RangeQuery { range: q.range, from: q.from, to: Some(edge), band: None, mac: q.mac };
    Ok(Some(memo_read(s, Db::Config, view, &key, tier, move |c| Ok(settled_read(c, w.from, edge, client.as_deref(), keep)?)).await?))
}

/// The roams of a window (optionally one client's) as [`all_roams`] reads them, oldest first; those before
/// the edge of `settled` taken from it where it starts no later than the window (the roams of two windows that
/// meet are those of both as one, [`Window::holds`]), so only the rest is read, ending now if the window does. With a
/// part kept to its newest so many, the newest as many are those of the window.
fn window_roams(c: &rusqlite::Connection, w: Window, client: Option<&str>, settled: Option<&Settled>) -> rusqlite::Result<Vec<Roam>> {
    match settled {
        Some(p) if p.start <= w.from => {
            let mut out = p.roams[p.roams.partition_point(|r| r.ts < w.from)..].to_vec();
            out.extend(all_roams(c, Window { from: p.edge, ..w }, client)?);
            Ok(out)
        }
        _ => all_roams(c, w, client),
    }
}

/// Roams per pair of APs (either direction), with per-direction counts. In
/// alphabetical order, as `json!` writes keys.
#[derive(Debug, Serialize)]
pub struct RoamPair {
    pub ap_1: String,
    pub ap_2: String,
    pub attempts: u64,
    /// From `ap_2` to `ap_1`.
    pub backward: RoamDir,
    /// From `ap_1` to `ap_2`.
    pub forward: RoamDir,
    pub success_pct: f64,
    /// The [`TOP_CLIENTS_LISTED`] clients with the most roams between the two.
    pub top_clients: Vec<TopClient>,
}

/// A [`RoamPair`]'s roams one way.
#[derive(Debug, Default, Serialize)]
pub struct RoamDir {
    pub assistant: u64,
    pub attempts: u64,
    pub fast: u64,
    pub min_rssi: u64,
    /// For the pair's `success_pct`.
    #[serde(skip_serializing)]
    pub successes: u64,
}

#[derive(Debug, Serialize)]
pub struct TopClient {
    pub mac: String,
    pub roams: u64,
}

/// Roams per pair of APs (see [`RoamPair`]), in AP order.
pub fn roam_pairs(roams: &[Roam]) -> Vec<RoamPair> {
    // (AP, AP) -> (first to second, second to first, roams per client)
    type Pair<'a> = (RoamDir, RoamDir, HashMap<&'a str, u64>);
    let mut pairs: BTreeMap<(&str, &str), Pair> = BTreeMap::new();
    for r in roams {
        let (a, b) = (r.from.ap.as_str(), r.to.ap.as_str());
        let forward = a <= b;
        let key = if forward { (a, b) } else { (b, a) };
        let e = pairs.entry(key).or_default();
        let d = if forward { &mut e.0 } else { &mut e.1 };
        d.attempts += 1;
        d.successes += u64::from(r.success);
        d.fast += u64::from(r.fast);
        d.assistant += u64::from(r.assistant);
        d.min_rssi += u64::from(r.min_rssi);
        *e.2.entry(r.client.as_str()).or_default() += 1;
    }
    pairs
        .into_iter()
        .map(|((a, b), (forward, backward, clients))| {
            let attempts = forward.attempts + backward.attempts;
            let successes = forward.successes + backward.successes;
            let mut top: Vec<(&str, u64)> = clients.into_iter().collect();
            top.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
            top.truncate(TOP_CLIENTS_LISTED);
            RoamPair {
                ap_1: a.to_string(), ap_2: b.to_string(), attempts,
                success_pct: if attempts > 0 { (100.0 * successes as f64 / attempts as f64).round() } else { 0.0 },
                forward, backward,
                top_clients: top.into_iter().map(|(c, roams)| TopClient { mac: c.to_string(), roams }).collect(),
            }
        })
        .collect()
}

/// A client's roams (see [`roam_clients`]). In alphabetical order, as `json!` writes keys.
#[derive(Debug, Serialize)]
pub struct RoamClient {
    pub avg_leave_rssi: Option<f64>,
    pub failed: usize,
    pub mac: String,
    pub quick_returns: usize,
    pub roams: usize,
    pub to_weaker: usize,
}

/// Per client, most roams first (by MAC among equals): roams, failures, the
/// signal it left at, and (apctl's own measures, not in the official
/// controller) roams to a clearly weaker AP and quick returns to the AP it
/// just left ("ping-pong").
pub fn roam_clients(roams: &[Roam]) -> Vec<RoamClient> {
    let mut per: BTreeMap<&str, Vec<&Roam>> = BTreeMap::new();
    for r in roams {
        per.entry(&r.client).or_default().push(r);
    }
    let mut per: Vec<(&str, Vec<&Roam>)> = per.into_iter().collect();
    per.sort_by_key(|(_, rs)| std::cmp::Reverse(rs.len()));
    per.into_iter()
        .map(|(c, mut rs)| {
            rs.sort_by_key(|r| r.ts);
            let sig: Vec<f64> = rs.iter().filter_map(|r| r.from.rssi).collect();
            RoamClient {
                mac: c.to_string(), roams: rs.len(), failed: rs.iter().filter(|r| !r.success).count(),
                avg_leave_rssi: (!sig.is_empty()).then(|| (sig.iter().sum::<f64>() / sig.len() as f64).round()),
                to_weaker: rs.iter().filter(|r| matches!((r.from.rssi, r.to.rssi), (Some(f), Some(t)) if t < f - 3.0)).count(),
                quick_returns: rs.windows(2).filter(|w| w[1].to.ap == w[0].from.ap && w[1].ts - w[0].ts <= 120).count(),
            }
        })
        .collect()
}

/// The columns of a notification [`event_of`] reads (the last four only for rows without `detail`).
const EVENT_COLUMNS: &str = "ts, ap_mac, client_mac, vap, essid, radio, event_type, detail, ip_assign_type, dns_responses, dns_timeouts, rssi";

/// A notification, from a row of [`EVENT_COLUMNS`].
fn event_of(r: &rusqlite::Row) -> rusqlite::Result<ConnEvent> {
    let detail = r.get_ref(7)?.as_str_or_null()?;
    // Rows from before the full notification was kept: rebuild what we can. Every row
    // written since `detail` was added (2026-10-13) has it, so under the 90-day
    // retention the last rows without it are gone by 2027-01-11 (90 days after the
    // upgrade to that version, where it came later). The fallback, and the four columns
    // it reads, can then go.
    let n = detail.and_then(|d| serde_json::from_str(d).ok()).unwrap_or_else(|| ConnDetail {
        ip_assign_type: r.get::<_, Option<String>>(8).ok().flatten().map(Field::Str),
        dns_responses: r.get::<_, Option<i64>>(9).ok().flatten().map(Field::Int),
        dns_timeouts: r.get::<_, Option<i64>>(10).ok().flatten().map(Field::Int),
        avg_rssi: r.get::<_, Option<i64>>(11).ok().flatten().map(Field::Int),
        ..Default::default()
    });
    Ok(ConnEvent { ts: r.get(0)?, ap: r.get(1)?, client: r.get(2)?, vap: r.get(3)?, essid: r.get(4)?, radio: r.get(5)?, event_type: Report::parse(r.get_ref(6)?.as_str()?), n })
}

/// The notifications ([`EVENT_COLUMNS`]) in a window, optionally one client's, that also
/// meet `cond`: oldest first, or with `newest` at most that many, newest first.
fn query_rows(c: &rusqlite::Connection, from: Ts, to: Ts, client: Option<&str>, cond: &str, newest: Option<usize>) -> rusqlite::Result<Vec<ConnEvent>> {
    // Two statements: `(?4 IS NULL OR client_mac = ?4)` would keep SQLite off the per-client index.
    let filter = if client.is_some() { "client_mac = ?4 AND ts >= ?1 AND ts <= ?2" } else { "ts >= ?1 AND ts <= ?2" };
    let order = if newest.is_some() { "ORDER BY ts DESC, id DESC" } else { "ORDER BY ts, id" };
    // A negative limit is none: the same few statements, kept prepared, whatever the limit.
    let limit = newest.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX));
    let mut stmt = c.prepare_cached(&format!("SELECT {EVENT_COLUMNS} FROM connections WHERE {filter} {cond} {order} LIMIT ?3"))?;
    let params: Vec<&dyn rusqlite::ToSql> = match &client {
        Some(m) => vec![&from, &to, &limit, m],
        None => vec![&from, &to, &limit],
    };
    stmt.query_map(params.as_slice(), event_of)?.collect()
}

/// Only the reports [`attempts`] reads ([`ATTEMPT_TYPES`]). The failed attempts
/// only need them all too: a `success` report may show a failure (DNS answers
/// not seen) and is then one.
const ATTEMPTS_ONLY: &str = "AND event_type IN ('failure', 'soft failure', 'success', 'fixup')";

/// The reports [`attempts`] reads in a window, oldest first.
pub fn load_rows(c: &rusqlite::Connection, from: Ts, to: Ts) -> rusqlite::Result<Vec<ConnEvent>> {
    // The other reports (associations, leaves) are not parsed for nothing.
    query_rows(c, from, to, None, ATTEMPTS_ONLY, None)
}

/// Only a client's reports from 10 s before to 15 s after one of its leaves ([`LEAVE_TYPES`]).
const NEAR_A_LEAVE: &str = "AND EXISTS (SELECT 1 FROM connections l WHERE l.client_mac = connections.client_mac AND l.ts >= connections.ts - 15 \
                            AND l.ts <= connections.ts + 10 AND l.event_type IN ('sta_roam', 'sta_leave'))";

/// The notifications in these spans (oldest first, apart) [`roams`] can pair (optionally one
/// client's), oldest first: the client's leaves, and its reports from 10 s before to 15 s after
/// one of them. The rest cannot be part of a roam, so the roams of these are the roams of all the
/// reports in the spans. One statement whatever the spans' number.
fn roam_rows(c: &rusqlite::Connection, spans: &[(Ts, Ts)], client: Option<&str>) -> rusqlite::Result<Vec<ConnEvent>> {
    let mut stmt = c.prepare_cached(&roam_rows_sql(client.is_some()))?;
    let spans = serde_json::to_string(spans).expect("a list of pairs");
    match client {
        Some(m) => stmt.query_map(rusqlite::params![spans, m], event_of)?.collect(),
        None => stmt.query_map([spans], event_of)?.collect(),
    }
}

/// The query of [`roam_rows`]: the spans are a JSON list of `[from, to]` (`?1`), and with `client` the client is `?2`. Span
/// by span (a `CROSS JOIN` keeps the spans the outer loop), through the `ts` index (or the per-client one); each row looks
/// for a leave nearby through the per-client index; only the rows kept are parsed.
fn roam_rows_sql(client: bool) -> String {
    let filter = if client { "client_mac = ?2 AND " } else { "" };
    format!("SELECT {EVENT_COLUMNS} FROM json_each(?1) AS p CROSS JOIN connections WHERE {filter}ts >= p.value ->> 0 AND ts <= p.value ->> 1 {NEAR_A_LEAVE} ORDER BY ts, connections.id")
}

/// The newest `limit` attempts in the window (failed ones only with `failed`), newest
/// first: those it holds as it holds roams ([`Window::holds`]). Attempts are read newest
/// first, a growing batch at a time, until the list is full or the window is read: of a batch, only what lies more than [`FIXUP_WITHIN`]
/// after its oldest row counts, as a fixup can still merge into a failure that long before it.
fn newest(c: &rusqlite::Connection, w: Window, client: Option<&str>, limit: usize, failed: bool) -> rusqlite::Result<Vec<Attempt>> {
    let mut batch = (limit * 4).max(2000);
    let list = loop {
        let mut events = query_rows(c, w.from, w.last(), client, ATTEMPTS_ONLY, Some(batch))?;
        let all = events.len() < batch;
        // The oldest time read may have more rows than were read.
        let oldest = events.last().map_or(w.from, |e| e.ts);
        let settled = |ts: Ts| all || ts > oldest.saturating_add(FIXUP_WITHIN);
        events.reverse();
        let list: Vec<Attempt> = attempts(events).into_iter().rev().filter(|a| settled(a.ts) && (!failed || !a.success)).take(limit).collect();
        if all || list.len() == limit {
            break list;
        }
        batch *= 4;
    };
    Ok(list)
}

/// The most attempts and roams `/api/connections` lists.
const MOST_LISTED: usize = 5000;

/// The newest [`MOST_LISTED`] roams in the window, newest first, of [`all_roams`] (through [`window_roams`],
/// with the window's `settled` part): the whole window is read (and what that looks at around it), every
/// listing event in it that can make or end a roam and the reports around each of its leaves (not the other
/// reports), as `/api/roaming` reads it for its totals. Not
/// newest first in batches as the attempts ([`newest`]): the read is reused for a while whatever
/// the `limit` ([`list`]), and a window rarely holds [`MOST_LISTED`] roams, so a batched read would
/// end at the window's start all the same.
fn newest_roams(c: &rusqlite::Connection, w: Window, client: Option<&str>, settled: Option<&Settled>) -> rusqlite::Result<Vec<Roam>> {
    Ok(window_roams(c, w, client, settled)?.into_iter().rev().take(MOST_LISTED).collect())
}

/// Stored client hostnames by MAC, for the clients that are stored.
type StoredNames = HashMap<String, Option<String>>;

/// The hostnames of a JSON list of clients: one statement whatever their number.
const CLIENT_NAMES: &str = "SELECT mac, hostname FROM clients WHERE mac IN (SELECT value FROM json_each(?1))";

/// The stored hostnames of these clients ([`CLIENT_NAMES`]). The APs' names
/// are in the live view (see `series::ap_name_of`).
fn stored_client_names(c: &rusqlite::Connection, clients: &BTreeSet<&str>) -> anyhow::Result<StoredNames> {
    let mut stmt = c.prepare_cached(CLIENT_NAMES)?;
    Ok(stmt.query_map([serde_json::to_string(clients)?], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?.collect::<rusqlite::Result<_>>()?)
}

/// Display names of these APs and clients, for the ones that have one: a
/// client's is its alias, else what it reports now, else what was stored.
fn names<'a>(stored: &StoredNames, live: &Live, aps: impl IntoIterator<Item = &'a str>, clients: impl IntoIterator<Item = &'a str>) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let aps = aps.into_iter().filter_map(|m| Some((m.to_string(), ap_name(live, m)?))).collect();
    let client = |m: &str| client_name(live, m.parse().ok()).map(str::to_string).or_else(|| stored.get(m).cloned().flatten());
    let clients = clients.into_iter().filter_map(|m| Some((m.to_string(), client(m)?))).collect();
    (aps, clients)
}

/// The APs and the clients of every attempt and both ends of every roam.
fn macs_of<'a>(attempts: &'a [Attempt], roams: &'a [Roam]) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
    let a = attempts.iter().map(|a| (a.ap.as_str(), a.client.as_str()));
    a.chain(roams.iter().flat_map(|r| [(r.from.ap.as_str(), r.client.as_str()), (r.to.ap.as_str(), r.client.as_str())])).unzip()
}

/// GET /api/site/connectivity: connection success per client and stage, for
/// all bands and each band.
pub async fn connectivity(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Arc<Value>>, ApiError> {
    let (from, to, tier) = window(&q);
    // Every report in the window is read and parsed: the result is reused for a while.
    let got = memo_read(&s, Db::Config, "connectivity", &q, tier, move |c| {
        let list = attempts(load_rows(c, from, to)?);
        let mut bands = serde_json::Map::new();
        // All bands, and each band with attempts.
        for b in [None, Some("ng"), Some("na"), Some("6e")] {
            if b.is_none_or(|b| list.iter().any(|a| a.radio.as_deref() == Some(b))) {
                bands.insert(b.unwrap_or("all").into(), connectivity_stats(&list, b));
            }
        }
        Ok(json!({ "bands": bands }))
    })
    .await?;
    Ok(Json(got))
}

#[derive(Deserialize)]
pub struct ListQuery {
    range: Option<Ts>,
    from: Option<Ts>,
    to: Option<Ts>,
    /// One client only, in any form a MAC is written in (else 400).
    client: Option<inform::Mac>,
    /// Only failed attempts.
    #[serde(default)]
    failed: bool,
    limit: Option<usize>,
    /// `false`: attempts only (`roams` comes back empty), so fewer rows are read; so too with a `limit` of 0.
    roams: Option<bool>,
}

/// The roams `/api/connections` reuses for a while ([`newest_roams`]), and the window they were read for.
struct WindowRoams {
    w: Window,
    roams: Vec<Roam>,
}

/// GET /api/connections: connection attempts and roams, newest first. The roams, read from
/// every listing event and report around a leave in the window, are reused for a while as
/// `/api/roaming`'s are (by window and client: the query's `mac` keys the client), whatever the
/// `limit`: for the raw tier's memo life while the window has not settled ([`roams_life`]), then
/// its tier's; while it has not, the part of a long one that has is kept apart for its tier's
/// ([`settled_roams`], asked for only when the roams are read again), so only the rest is read each time. The attempts, read only as far back as
/// the list needs, are read each time, for the window the roams were read for: one that ends now
/// moves on while they are reused, and an attempt after its end may be the join of a roam they do
/// not have yet, and as that window holds them ([`Window::holds`]), so an attempt that is a roam's join is listed with
/// it. So the list is of a window that ended no more than the raw tier's memo life ago,
/// or of roams read no more than that long ago, while rows that change them still come in.
pub async fn list(State(s): State<AppState>, Query(q): Query<ListQuery>) -> Result<Response, ApiError> {
    let range = RangeQuery { range: q.range, from: q.from, to: q.to, band: None, mac: q.client };
    let now = crate::clock::now_ts();
    let (w, tier) = Window::of(&range, now);
    let client = q.client.map(|m| m.to_string());
    let limit = q.limit.unwrap_or(500).min(MOST_LISTED);
    let roams = if q.roams.unwrap_or(true) && limit > 0 {
        // The settled part is asked for only when the roams are not reused.
        let read_roams = || async {
            let settled = settled_roams(&s, "connection-roams-settled", &range, (w, tier, now), client.clone(), MOST_LISTED).await?;
            let client = client.clone();
            read(&s.store, Db::Config, move |c| Ok(WindowRoams { w, roams: newest_roams(c, w, client.as_deref(), settled.as_deref())? })).await
        };
        Some(memo_with(&s, "connection-roams", &range, 0, roams_life(w.to, tier, now), read_roams).await?)
    } else {
        None
    };
    let w = roams.as_ref().map_or(w, |r| r.w);
    /// The newest `limit` of the roams.
    fn listed(r: &Option<Arc<WindowRoams>>, limit: usize) -> &[Roam] {
        r.as_ref().map_or(&[], |r| &r.roams[..r.roams.len().min(limit)])
    }
    let live = s.live.clone();
    let shown = roams.clone();
    let (list, aps, clients) = read(&s.store, Db::Config, move |c| {
        let list = newest(c, w, client.as_deref(), limit, q.failed)?;
        let (aps, clients) = macs_of(&list, listed(&shown, limit));
        let stored = stored_client_names(c, &clients)?;
        let (aps, clients) = names(&stored, &live.read().unwrap(), aps, clients);
        Ok((list, aps, clients))
    })
    .await?;
    /// The response, written out from the lists as they are (keys in alphabetical order, as `json!` has them).
    #[derive(Serialize)]
    struct Out<'a> {
        ap_names: BTreeMap<String, String>,
        attempts: Vec<Attempt>,
        client_names: BTreeMap<String, String>,
        roams: &'a [Roam],
    }
    Ok(Json(Out { ap_names: aps, attempts: list, client_names: clients, roams: listed(&roams, limit) }).into_response())
}

/// Roams, successful ones and fast (802.11r) ones; the clients that roamed (`clients`, from
/// [`roam_clients`]), and their roams to a weaker AP and quick returns.
fn roam_totals(roams: &[Roam], clients: &[RoamClient]) -> Value {
    json!({
        "roams": roams.len(), "successes": roams.iter().filter(|r| r.success).count(), "fast": roams.iter().filter(|r| r.fast).count(),
        "clients": clients.len(), "to_weaker": clients.iter().map(|c| c.to_weaker).sum::<usize>(),
        "quick_returns": clients.iter().map(|c| c.quick_returns).sum::<usize>(),
    })
}

#[derive(Deserialize)]
pub struct RoamingQuery {
    range: Option<Ts>,
    from: Option<Ts>,
    to: Option<Ts>,
}

/// The newest roams `/api/roaming` lists (the totals count them all).
const ROAMS_LISTED: usize = 100;
/// The clients `/api/roaming` lists: those with the most roams (the totals count them all).
const CLIENTS_LISTED: usize = 10;
/// The clients with the most roams it lists for each pair of APs.
const TOP_CLIENTS_LISTED: usize = 3;

/// GET /api/roaming: the newest roams in the window (default two days), with totals and
/// per-AP-pair figures over all of them, and the clients with the most roams. Reused for a
/// while: for the raw tier's memo life while the window has not settled ([`roams_life`]), so it
/// is not short of roams `/api/connections` lists, then its tier's. While it has not, the part of a
/// long one that has is kept apart for its tier's ([`settled_roams`], asked for only when the figures are
/// read again): only the rest is read each time, and the figures are of the two parts' roams as one list.
pub async fn roaming(State(s): State<AppState>, Query(q): Query<RoamingQuery>) -> Result<Response, ApiError> {
    let range = RangeQuery { range: q.range.or(Some(2 * 86400)), from: q.from, to: q.to, ..Default::default() };
    let now = crate::clock::now_ts();
    let (w, tier) = Window::of(&range, now);
    // The settled part is asked for only when the figures are not reused.
    let figures = || async {
        let settled = settled_roams(&s, "roaming-settled", &range, (w, tier, now), None, usize::MAX).await?;
        read(&s.store, Db::Config, move |c| roaming_figures(c, window_roams(c, w, None, settled.as_deref())?)).await
    };
    let got = memo_with(&s, "roaming", &range, 0, roams_life(w.to, tier, now), figures).await?;
    let RoamingFigures { roams, total, pairs, clients, stored, aps, shown } = &*got;
    let (ap_names, client_names) = names(stored, &s.live.read().unwrap(), aps.iter().map(String::as_str), shown.iter().map(String::as_str));
    /// The response, written out from the memoised parts as they are (keys in alphabetical order, as `json!` has them).
    #[derive(Serialize)]
    struct Out<'a> {
        ap_names: BTreeMap<String, String>,
        client_names: BTreeMap<String, String>,
        clients: &'a [RoamClient],
        pairs: &'a [RoamPair],
        roams: &'a [Roam],
        total: &'a Value,
    }
    Ok(Json(Out { ap_names, client_names, clients, pairs, roams, total }).into_response())
}

/// What `/api/roaming` reuses for a while (see [`roaming_figures`]).
struct RoamingFigures {
    /// The newest roams that may be listed ([`ROAMS_LISTED`]), newest first.
    roams: Vec<Roam>,
    total: Value,
    pairs: Vec<RoamPair>,
    /// The [`CLIENTS_LISTED`] clients with the most roams.
    clients: Vec<RoamClient>,
    /// The stored hostnames of the `shown` clients.
    stored: StoredNames,
    /// The APs of every roam (the pairs name them all).
    aps: Vec<String>,
    /// The clients the response names: `clients`, the pairs' top clients and those of `roams`.
    shown: Vec<String>,
}

/// The figures of these roams (oldest first) and what naming the listed ones needs.
fn roaming_figures(c: &rusqlite::Connection, mut roams: Vec<Roam>) -> anyhow::Result<RoamingFigures> {
    let mut clients = roam_clients(&roams);
    let total = roam_totals(&roams, &clients);
    clients.truncate(CLIENTS_LISTED);
    let pairs = roam_pairs(&roams);
    let aps = macs_of(&[], &roams).0.into_iter().map(str::to_string).collect();
    roams.reverse();
    roams.truncate(ROAMS_LISTED);
    let tops = pairs.iter().flat_map(|p| p.top_clients.iter().map(|t| t.mac.as_str()));
    let shown: BTreeSet<&str> = clients.iter().map(|c| c.mac.as_str()).chain(tops).chain(roams.iter().map(|r| r.client.as_str())).collect();
    let stored = stored_client_names(c, &shown)?;
    let shown = shown.into_iter().map(str::to_string).collect();
    Ok(RoamingFigures { roams, total, pairs, clients, stored, aps, shown })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::TestStore;

    /// What `/api/connections` lists from the window, read as one: its attempts, and with `with_roams` its roams.
    fn listed(c: &rusqlite::Connection, w: Window, client: Option<&str>, limit: usize, failed: bool, with_roams: bool) -> rusqlite::Result<(Vec<Attempt>, Vec<Roam>)> {
        let r = if with_roams { newest_roams(c, w, client, None)?.into_iter().take(limit).collect() } else { Vec::new() };
        Ok((newest(c, w, client, limit, failed)?, r))
    }

    fn conn(ts: Ts, client: &str, ap: &str, event_type: &str, n: Value) -> ConnEvent {
        ConnEvent {
            ts,
            ap: ap.into(),
            client: client.into(),
            vap: Some("wifi1ap0".into()),
            essid: Some("Home".into()),
            radio: Some("na".into()),
            event_type: Report::parse(event_type),
            n: serde_json::from_value(n).unwrap(),
        }
    }

    #[test]
    fn connectivity_counts_clients_at_their_furthest_stage() {
        let ok = json!({ "traffic_delta": 120000, "dns_responses": 1, "dns_resp_seen": "yes" });
        let events = vec![
            // a: failed DHCP, then connected: counts as a success.
            conn(10, "a", "ap", "failure", json!({ "ip_failures": 1, "auth_rssi": -60 })),
            conn(20, "a", "ap", "success", ok.clone()),
            // b: failed at DNS only.
            conn(10, "b", "ap", "failure", json!({ "dns_timeouts": 2, "auth_rssi": -60 })),
            // c: a roam reported as a soft failure is a success.
            conn(10, "c", "ap", "soft failure", json!({ "ip_assign_type": "roam" })),
            // d: failed authentication on a weak signal: not the network's fault, ignored.
            conn(10, "d", "ap", "failure", json!({ "auth_failures": 1, "auth_rssi": -82 })),
            // e: association events are not attempts.
            conn(10, "e", "ap", "association", json!({})),
        ];
        let list = attempts(events);
        assert_eq!(list.len(), 4);
        assert_eq!(list.iter().find(|a| a.client == "b").unwrap().failure, Some("DNS timeout"));
        assert!(list.iter().find(|a| a.client == "c").unwrap().roam);
        let v = connectivity_stats(&list, None);
        assert_eq!(v["clients"], 3);
        assert_eq!(v["failed_clients"], 1);
        assert_eq!((v["association_pct"].as_f64(), v["dhcp_pct"].as_f64(), v["dns_pct"].as_f64()), (Some(100.0), Some(100.0), Some(67.0)));
        assert_eq!(v["success_pct"].as_f64(), Some(67.0));
        assert_eq!(v["failed_at"]["dns"], 1);
        assert_eq!(connectivity_stats(&list, Some("ng"))["clients"], 0);
    }

    #[test]
    fn client_names_are_read_through_the_key() {
        let t = TestStore::new("names-plan");
        let plan: String = t.db(Db::Config).query_row(&format!("EXPLAIN QUERY PLAN {CLIENT_NAMES}"), ["[\"a\"]"], |r| r.get(3)).unwrap();
        assert!(plan.contains("(mac=?)"), "{plan}");
    }

    #[test]
    fn the_report_conditions_name_the_report_types() {
        let names = |types: &[Report]| types.iter().map(|t| Report::NAMES.iter().find(|(r, _)| r == t).unwrap().1).collect::<Vec<_>>().join("', '");
        assert_eq!(ATTEMPTS_ONLY, format!("AND event_type IN ('{}')", names(&ATTEMPT_TYPES)));
        assert!(NEAR_A_LEAVE.ends_with(&format!("l.event_type IN ('{}'))", names(&LEAVE_TYPES))), "{NEAR_A_LEAVE}");
        for (r, name) in Report::NAMES {
            assert_eq!(Report::parse(name), r);
        }
        assert_eq!(Report::parse("failure2"), Report::Other, "no type matched by a part of its name");
    }

    #[test]
    fn a_failure_is_placed_at_its_furthest_and_most_specific_stage() {
        let f = |n: Value| failure(&serde_json::from_value(n).unwrap());
        assert_eq!(f(json!({ "auth_failures": 1, "wpa_auth_failures": 2 })), Some((2, "WPA authentication")));
        assert_eq!(f(json!({ "wpa_auth_failures": 2, "radius_auth_status": "failure", "assoc_failures": 1 })), Some((2, "RADIUS authentication")));
        assert_eq!(f(json!({ "dns_timeouts": 1, "dns_resp_seen": "no" })), Some((4, "DNS response not seen")));
        assert_eq!(f(json!({ "assoc_failures": 1, "traffic_failures": 1 })), Some((5, "Traffic failure")));
        assert_eq!(f(json!({ "dns_timeouts": 0, "dns_resp_seen": "yes" })), None);
    }

    #[test]
    fn a_fixup_turns_a_failure_into_a_success() {
        let fail = conn(100, "a", "ap", "failure", json!({ "event_id": 7, "dns_timeouts": 1, "auth_rssi": -50 }));
        let fixup = conn(1000, "a", "ap", "fixup", json!({ "event_id": 7, "dns_timeouts": 0, "dns_responses": 3, "traffic_delta": 90000 }));
        let list = attempts(vec![fail.clone(), fixup.clone()]);
        assert_eq!(list.len(), 1);
        assert!(list[0].success && list[0].fixed_up);
        // Over twenty minutes later: no longer merged.
        let mut late = fixup.clone();
        late.ts = 100 + 1300;
        assert_eq!(attempts(vec![fail.clone(), late]).len(), 2);
        // Another network on the same AP: a different attempt.
        let mut other = fixup;
        other.vap = Some("wifi0ap0".into());
        assert_eq!(attempts(vec![fail, other]).len(), 2);
    }

    #[test]
    fn fixups_merge_as_a_look_back_over_the_last_twenty_minutes_does() {
        // The merging as first written: each fixup looks back through the reports of the last 20 minutes.
        fn by_scan(events: Vec<ConnEvent>) -> Vec<(ConnEvent, bool, bool)> {
            let mut merged: Vec<(ConnEvent, bool, bool)> = Vec::new();
            for e in events {
                let ok = succeeded(e.event_type, &e.n);
                if e.event_type == Report::Fixup
                    && let Some(id) = e.n.event_id.as_ref().filter(|v| **v != Field::Null)
                    && let Some(prev) = merged.iter_mut().rev().take_while(|(p, _, _)| e.ts - p.ts <= FIXUP_WITHIN).find(|(p, _, _)| {
                        p.ap == e.ap && p.client == e.client && p.vap == e.vap && p.n.event_id.as_ref() == Some(id) && p.event_type.is_failure()
                    })
                {
                    prev.0.n.merge(&e.n);
                    prev.1 = prev.1 || ok;
                    prev.2 = true;
                    continue;
                }
                merged.push((e, ok, false));
            }
            merged
        }
        let mut seed = 3u64;
        let mut rnd = |n: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        let ids = [json!(1), json!(2), json!(2.0), json!(-0.0), json!(0.0), json!("2"), json!(null), json!([1]), json!(true)];
        let (mut events, mut ts) = (Vec::new(), 0);
        for _ in 0..4000 {
            // Often several at the same second, sometimes over twenty minutes apart.
            ts += if rnd(40) == 0 { 1300 } else { [0, 0, 0, 1, 1, 5, 30, 60][rnd(8) as usize] };
            let kind = ["failure", "soft failure", "success", "fixup", "fixup"][rnd(5) as usize];
            let mut n = json!({ "dns_timeouts": rnd(2), "dns_responses": rnd(3), "traffic_delta": rnd(3) * 9000, "auth_rssi": -60 });
            if rnd(8) > 0 {
                n["event_id"] = ids[rnd(ids.len() as u64) as usize].clone();
            }
            let mut e = conn(ts, ["a", "b"][rnd(2) as usize], ["A", "B"][rnd(2) as usize], kind, n);
            e.vap = [None, Some("wifi0ap0".to_string()), Some("wifi1ap0".to_string())][rnd(3) as usize].clone();
            events.push(e);
        }
        let merged = merge_fixups(events.clone());
        let n = merged.iter().filter(|m| m.2).count();
        assert!(n > 100, "a fair test merges many, not {n}");
        assert_eq!(format!("{merged:?}"), format!("{:?}", by_scan(events)));
    }

    #[test]
    fn timings_split_the_cumulative_deltas() {
        let t = timings(&serde_json::from_value(json!({ "assoc_delta": 10000, "wpa_auth_delta": 40000, "ip_delta": 120000, "traffic_delta": 150000 })).unwrap());
        assert_eq!(t, Timings { association: Some(10.0), authentication: Some(30.0), dhcp: Some(80.0), dns: Some(30.0), total: Some(150.0) });
        // Over a minute is dropped; DHCP without a later IP time is unknown.
        let t = timings(&serde_json::from_value(json!({ "assoc_delta": 10000, "auth_delta": 20000, "ip_delta": 70_000_000 })).unwrap());
        assert_eq!((t.authentication, t.dhcp), (Some(10.0), None));
    }

    #[test]
    fn a_failure_needs_a_fair_signal_reported_and_a_roam_says_exactly_roam() {
        let soft = |client: &str, how: &str| conn(10, client, "ap", "soft failure", json!({ "ip_assign_type": how, "ip_failures": 1, "auth_rssi": -60 }));
        let events = vec![
            // No signal reported: dropped, as on a weak one.
            conn(10, "f", "ap", "failure", json!({ "ip_failures": 1 })),
            conn(10, "g", "ap", "failure", json!({ "ip_failures": 1, "avg_rssi": -70 })),
            soft("r", "roam"),
            soft("s", "roamed"),
        ];
        let list = attempts(events);
        let got: Vec<_> = list.iter().map(|a| (a.client.as_str(), a.success, a.roam, a.failure)).collect();
        assert_eq!(got, [("g", false, false, Some("DHCP timeout")), ("r", true, true, None), ("s", false, false, Some("DHCP timeout"))]);
        assert_eq!(reported_failure(Report::Failure, &serde_json::from_value(json!({ "ip_failures": 1 })).unwrap()), None);
    }

    #[test]
    fn roam_totals_count_successes_and_fast_roams() {
        let end = |ap: &str| RoamEnd { ap: ap.into(), essid: None, radio: None, channel: None, bw: None, rssi: None };
        let roam = |success, fast| Roam { ts: 1, join_ts: 1, client: "c".into(), from: RoamFrom { ap: "a".into(), radio: None, rssi: None }, to: end("b"), success, gap_s: None, fast, min_rssi: false, assistant: false };
        let r = [roam(true, true), roam(true, false), roam(false, false)];
        let t = roam_totals(&r, &roam_clients(&r));
        assert_eq!(t, json!({ "roams": 3, "successes": 2, "fast": 1, "clients": 1, "to_weaker": 0, "quick_returns": 0 }));
    }

    #[test]
    fn roaming_lists_the_busiest_clients_and_totals_them_all() {
        let t = TestStore::new("roaming");
        let end = |ap: &str, rssi| RoamEnd { ap: ap.into(), essid: None, radio: None, channel: None, bw: None, rssi: Some(rssi) };
        let from = |ap: &str, rssi| RoamFrom { ap: ap.into(), radio: None, rssi: Some(rssi) };
        // Client i roams i + 1 times from A to B, each time to a weaker signal.
        let mut r = Vec::new();
        for i in 0..12 {
            for k in 0..=i {
                r.push(Roam { ts: 1000 * k + i, join_ts: 1000 * k + i, client: format!("c{i:02}"), from: from("A", -60.0), to: end("B", -70.0), success: true, gap_s: None, fast: false, min_rssi: false, assistant: false });
            }
        }
        r.sort_by_key(|x| x.ts);
        let f = t.store.read(Db::Config, |c| roaming_figures(c, r)).unwrap();
        assert_eq!((&f.total["roams"], &f.total["clients"], &f.total["to_weaker"], &f.total["quick_returns"]), (&json!(78), &json!(12), &json!(78), &json!(0)));
        assert_eq!(f.clients.iter().map(|c| c.mac.as_str()).collect::<Vec<_>>(), ["c11", "c10", "c09", "c08", "c07", "c06", "c05", "c04", "c03", "c02"]);
        assert_eq!(json!(f.pairs[0].top_clients), json!([{ "mac": "c11", "roams": 12 }, { "mac": "c10", "roams": 11 }, { "mac": "c09", "roams": 10 }]));
        assert_eq!(f.shown.len(), 12, "the listed clients, the pairs' top ones among them, and those of the 78 roams listed");
        assert_eq!((f.aps.as_slice(), f.roams.len(), f.roams[0].ts), (["A".to_string(), "B".to_string()].as_slice(), 78, 11_011), "newest first");
    }

    #[test]
    fn a_roam_names_the_time_of_its_join_which_its_attempt_has_too() {
        // Joined (a fresh connection, not a soft failure) before the leave was reported.
        let events = vec![conn(400, "c", "B", "success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -50 })), conn(405, "c", "A", "sta_leave", json!({ "avg_rssi": -75 }))];
        let r = roams(&events);
        assert_eq!(r.iter().map(|r| (r.ts, r.join_ts)).collect::<Vec<_>>(), [(405, 400)], "at the later of the two, and the join's own time");
        let a = attempts(events);
        assert_eq!(a.iter().filter(|a| a.ts == r[0].join_ts && a.ap == r[0].to.ap && a.client == r[0].client).count(), 1, "the paired attempt");
        assert!(!a[0].roam, "whatever its roam flag");
    }

    #[test]
    fn roams_pair_a_leave_with_a_join_elsewhere() {
        let events = vec![
            conn(100, "c", "A", "sta_roam", json!({ "avg_rssi": -78, "assoc_status": 16 })),
            conn(101, "c", "B", "association", json!({ "auth_rssi": -55, "auth_algo": "ft" })),
            // A leave with the client back only 8 s later: a failed roam.
            conn(200, "c", "B", "sta_leave", json!({ "avg_rssi": -80 })),
            conn(208, "c", "A", "success", json!({ "auth_rssi": -60 })),
            // Same AP again: not a roam.
            conn(300, "c", "A", "sta_leave", json!({ "avg_rssi": -70 })),
            conn(301, "c", "A", "association", json!({ "auth_rssi": -65 })),
        ];
        let r = roams(&events);
        assert_eq!(r.len(), 2);
        assert!(r[0].success && r[0].fast && r[0].min_rssi && !r[0].assistant);
        assert_eq!((r[0].from.rssi, r[0].to.rssi), (Some(-78.0), Some(-55.0)));
        assert!(!r[1].success);
        assert_eq!(r[1].gap_s, Some(8));
        let p = roam_pairs(&r);
        assert_eq!(p.len(), 1);
        // Written as json! wrote it, keys in alphabetical order.
        let pair = json!({
            "ap_1": "A", "ap_2": "B", "attempts": 2, "success_pct": 50.0,
            "forward": { "attempts": 1, "fast": 1, "assistant": 0, "min_rssi": 1 },
            "backward": { "attempts": 1, "fast": 0, "assistant": 0, "min_rssi": 0 },
            "top_clients": [{ "mac": "c", "roams": 2 }],
        });
        assert_eq!(serde_json::to_string(&p[0]).unwrap(), pair.to_string());
        assert_eq!((p[0].forward.successes, p[0].backward.successes), (1, 0), "kept for success_pct, not sent");
        // A -> B at -78 -> -55 (better), then B -> A 107 s later at -80 -> -60 (back to where it was).
        let c = roam_clients(&r);
        assert_eq!((c[0].roams, c[0].to_weaker, c[0].quick_returns), (2, 0, 1));
        assert_eq!(json!(c[0]), json!({ "mac": "c", "roams": 2, "failed": 1, "avg_leave_rssi": -79.0, "to_weaker": 0, "quick_returns": 1 }));
    }

    #[test]
    fn report_fields_are_read_as_sent() {
        let n: ConnDetail = serde_json::from_value(json!({ "dns_timeouts": "2", "auth_rssi": -60.5, "x_channel": 36, "x_bw": "80", "traffic_delta": null, "other": [1] })).unwrap();
        assert_eq!((num(&n.dns_timeouts), num(&n.auth_rssi), int(&n.x_channel), int(&n.x_bw)), (Some(2.0), Some(-60.5), Some(36), None));
        // Present but null is not absent: a report with no traffic time is not "older firmware".
        assert_eq!((n.traffic_delta.clone(), n.dns_resp_seen.clone()), (Some(Field::Null), None));
        let mut f: ConnDetail = serde_json::from_value(json!({ "event_id": 7, "dns_timeouts": 1 })).unwrap();
        f.merge(&serde_json::from_value(json!({ "event_id": 7, "dns_timeouts": 0, "dns_responses": 3 })).unwrap());
        assert_eq!((num(&f.dns_timeouts), num(&f.dns_responses), f.event_id), (Some(0.0), Some(3.0), Some(Field::Int(7))));
    }

    #[test]
    fn the_newest_attempts_and_roams_are_read_from_the_end() {
        let t = TestStore::new("connections");
        let c = t.db(Db::Config);
        // Five clients, one report every 7 s for a day: failures with their fixups up
        // to 20 minutes later, successes (some showing a failure), roams between two
        // APs, and a few old rows without the full report.
        let mut seed = 1u64;
        let mut rnd = |n: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, ip_assign_type, rssi, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5, ?6, ?7)";
        c.execute_batch("BEGIN").unwrap();
        for i in 0..12_000i64 {
            let ts = 1_000_000 + i * 7;
            let client = format!("02:00:00:00:10:0{}", rnd(5));
            let ap = if rnd(2) == 0 { "02:00:00:00:00:a1" } else { "02:00:00:00:00:a2" };
            let id = i / 3;
            let (kind, detail) = match rnd(7) {
                0 => ("failure", json!({ "event_id": id, "dns_timeouts": 1, "auth_rssi": -60 })),
                1 => ("fixup", json!({ "event_id": id - rnd(200) as i64, "dns_responses": 2, "traffic_delta": 9000 })),
                2 => ("success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -55 })),
                3 => ("sta_leave", json!({ "avg_rssi": -78 })),
                4 => ("association", json!({ "auth_rssi": -50 })),
                5 => ("success", json!({ "traffic_delta": 120000, "dns_responses": 0, "dns_timeouts": 2, "auth_rssi": -58 })),
                _ => ("soft failure", json!({ "ip_assign_type": "roam" })),
            };
            let detail = if i < 300 { None } else { Some(detail.to_string()) };
            c.execute(sql, rusqlite::params![ts, ap, client, kind, "roam", -70, detail]).unwrap();
        }
        c.execute_batch("COMMIT").unwrap();
        let (from, to) = (1_000_000 + 3600, 1_000_000 + 12_000 * 7);
        // From the first batch of rows, from several, and from all of them.
        let cases = [
            (None, false, 40, true),
            (Some("02:00:00:00:10:01"), true, 10, true),
            (None, false, 500, true),
            (None, true, 300, true),
            (Some("02:00:00:00:10:03"), false, 200, true),
            (None, false, 0, true),
            (None, false, 9000, true),
            // Attempts only.
            (None, false, 500, false),
            (Some("02:00:00:00:10:02"), true, 50, false),
        ];
        for (client, failed, limit, with_roams) in cases {
            let (list, r) = t.store.read(Db::Config, |c| Ok(listed(c, Window::ended(from, to), client, limit, failed, with_roams)?)).unwrap();
            // The attempts the window holds, as it holds roams: not at its end.
            let all = t.store.read(Db::Config, |c| Ok(query_rows(c, from, to - 1, client, "", None)?)).unwrap();
            // The roams of every report around the window whose time is in it ([`Window::holds`]).
            let around = t.store.read(Db::Config, |c| Ok(query_rows(c, from - REPORTS_BEFORE, to + REPORTS_AFTER, client, "", None)?)).unwrap();
            let mut want_r = if with_roams { roams(&around) } else { Vec::new() };
            want_r.retain(|r| Window::ended(from, to).holds(r.ts));
            want_r.reverse();
            want_r.truncate(limit);
            let mut want = attempts(all);
            want.retain(|a| !failed || !a.success);
            want.reverse();
            want.truncate(limit);
            assert_eq!(json!(list), json!(want), "{client:?} {failed} {limit}");
            assert_eq!(json!(r), json!(want_r), "{client:?} {failed} {limit}");
            assert_eq!(list.len(), limit.min(want.len()));
        }
    }

    #[test]
    fn a_few_roams_among_many_attempts_are_found_without_reading_them_all() {
        let t = TestStore::new("roams");
        let c = t.db(Db::Config);
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let (a1, a2) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        let (me, other) = ("02:00:00:00:10:01", "02:00:00:00:10:02");
        let row = |ts: i64, ap: &str, client: &str, kind: &str, detail: Value| c.execute(sql, rusqlite::params![ts, ap, client, kind, detail.to_string()]).unwrap();
        c.execute_batch("BEGIN").unwrap();
        // A success every 5 s for a day, two clients taking turns.
        for i in 0..17_280i64 {
            let client = if i % 2 == 0 { me } else { other };
            row(1_000_000 + i * 5, a1, client, "success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -55 }));
        }
        // Three roams of one client; the other leaves too but comes back to the same AP.
        for t in [1_010_002, 1_040_002, 1_080_002] {
            row(t, a1, me, "sta_roam", json!({ "avg_rssi": -76 }));
            row(t + 1, a2, me, "association", json!({ "auth_rssi": -58, "auth_algo": "ft" }));
        }
        row(1_050_003, a1, other, "sta_leave", json!({ "avg_rssi": -70 }));
        row(1_050_009, a1, other, "association", json!({ "auth_rssi": -60 }));
        c.execute_batch("COMMIT").unwrap();
        let (from, to) = (1_000_000, 1_000_000 + 86400);
        for client in [Some(me), None] {
            let (list, r) = t.store.read(Db::Config, |c| Ok(listed(c, Window::ended(from, to), client, 100, false, true)?)).unwrap();
            let all = t.store.read(Db::Config, |c| Ok(query_rows(c, from, to, client, "", None)?)).unwrap();
            let mut want = roams(&all);
            want.reverse();
            assert_eq!(json!(r), json!(want), "{client:?}");
            assert_eq!(r.len(), 3);
            assert_eq!(list.len(), 100);
            // Only the leaves and the reports around them were read.
            let read = t.store.read(Db::Config, |c| Ok(roam_rows(c, &[(from, to)], client)?)).unwrap();
            assert!(read.len() < 40, "{} rows", read.len());
        }
    }

    #[test]
    fn a_move_the_listings_show_is_a_roam_unless_the_reports_paired_it() {
        let t = TestStore::new("listed-roams");
        let c = t.db(Db::Config);
        let (a1, a2, a3) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:00:a3");
        let me = "02:00:00:00:10:01";
        let event = |ts: Ts, kind: &str, ap: &str, data: Value| {
            c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, ?2, ?3, ?4, ?5)", rusqlite::params![ts, kind, ap, me, data.to_string()]).unwrap();
        };
        // A move to an association that began at `joined`, from one that began 10 minutes before, last listed then.
        let moved = |from: &str, to: &str, essid: &str, joined: Option<Ts>| {
            let mut d = json!({ "from": { "ap": from, "radio": "na", "signal": -74, "essid": "Home" }, "to": { "ap": to, "radio": "ng", "signal": -61, "essid": essid, "channel": 6 } });
            if let Some(j) = joined {
                (d["joined"], d["from"]["joined"], d["from"]["last_seen"]) = (json!(j), json!(j - 600), json!(j));
            }
            d
        };
        // As the Galaxy on the two APs: taking turns between a1 and a2, each move seen in the listings.
        event(1000, "client_roamed", a2, moved(a1, a2, "Home", Some(995)));
        event(2000, "client_roamed", a1, moved(a2, a1, "Home", Some(1990)));
        event(3000, "client_roamed", a2, moved(a1, a2, "Home", Some(2992)));
        // Written before the association time was: may be the ping-pong of 0.18, left out.
        event(500, "client_roamed", a2, moved(a1, a2, "Home", None));
        // To another network on a3, or another band of the same AP: no roam.
        event(4000, "client_roamed", a3, moved(a2, a3, "Guest", Some(3999)));
        event(4500, "client_roamed", a3, moved(a3, a3, "Home", Some(4499)));
        c.execute_batch("UPDATE events SET data = json_set(data, '$.from.ap', '02:00:00:00:00:a3') WHERE ts = 4500").unwrap();
        // From a view restored at a start (its association unknown), or to an association that began over
        // 300 s before the old one was last listed (as after a start, the old AP still listing it): no roam.
        let mut restored = moved(a2, a1, "Home", Some(4598));
        restored["from"].as_object_mut().unwrap().remove("joined");
        event(4600, "client_roamed", a1, restored);
        let mut before = moved(a1, a2, "Home", Some(4300));
        before["from"]["last_seen"] = json!(4690);
        event(4700, "client_roamed", a2, before);
        // The reports paired the second move (a leave on a2, the join on a1 3 s after the association began).
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        c.execute(sql, rusqlite::params![1992, a2, me, "sta_roam", json!({ "avg_rssi": -76 }).to_string()]).unwrap();
        c.execute(sql, rusqlite::params![1993, a1, me, "association", json!({ "auth_rssi": -58, "auth_algo": "ft" }).to_string()]).unwrap();
        let (list, roams) = t.store.read(Db::Config, |c| Ok(listed(c, Window::ended(0, 5000), Some(me), 100, false, true)?)).unwrap();
        assert!(list.is_empty());
        let seen: Vec<_> = roams.iter().map(|r| (r.ts, r.join_ts, r.from.ap.as_str(), r.to.ap.as_str(), r.fast)).collect();
        assert_eq!(seen, [(2992, 2992, a1, a2, false), (1993, 1993, a2, a1, true), (995, 995, a1, a2, false)], "newest first, each at its join, the paired one once, as the reports have it");
        assert_eq!((roams[0].from.rssi, &roams[0].to), (Some(-74.0), &RoamEnd { ap: a2.into(), essid: Some("Home".into()), radio: Some("ng".into()), channel: Some(6), bw: None, rssi: Some(-61.0) }));
        // /api/roaming counts them all: three roams of one client, a1 <-> a2 both ways, the client back where it was twice.
        let f = t.store.read(Db::Config, |c| roaming_figures(c, all_roams(c, Window::ended(0, 5000), None)?)).unwrap();
        assert_eq!((&f.total["roams"], &f.total["successes"], &f.total["fast"], &f.total["clients"]), (&json!(3), &json!(3), &json!(1), &json!(1)));
        assert_eq!((f.pairs.len(), f.pairs[0].forward.attempts, f.pairs[0].backward.attempts), (1, 2, 1));
        // A window that starts after a disconnect still sees it: the return 200 s later on another AP is a roam, 400 s later not.
        event(10_000, "client_disconnected", a1, json!({ "reason": "not_seen", "last_seen": 9930, "last_signal": -80, "essid": "Home", "radio": "na", "joined": 9000 }));
        event(10_130, "client_connected", a2, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": 10_130 }));
        event(10_200, "client_disconnected", a2, json!({ "reason": "not_seen", "last_seen": 10_140, "last_signal": -70, "essid": "Home", "radio": "na", "joined": 10_130 }));
        event(10_545, "client_connected", a1, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": 10_541 }));
        let r = t.store.read(Db::Config, |c| Ok(listed_roams(c, Window::ended(10_100, 11_000), None)?)).unwrap();
        assert_eq!(r.iter().map(|r| (r.ts, r.from.ap.as_str(), r.from.rssi, r.to.ap.as_str())).collect::<Vec<_>>(), [(10_130, a1, Some(-80.0), a2)]);
        // After a start, let go by a1 and then listed by a2 in an association that began an hour before
        // (a2 still listing the client from before it went to a1): no roam.
        event(20_000, "client_disconnected", a1, json!({ "reason": "not_seen", "last_seen": 19_930, "last_signal": -80, "essid": "Home", "radio": "na", "joined": 19_000 }));
        event(20_060, "client_connected", a2, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": 16_330 }));
        assert_eq!(t.store.read(Db::Config, |c| Ok(listed_roams(c, Window::ended(19_000, 21_000), None)?)).unwrap().len(), 0);
        // A disconnect of a view restored at a start (no `joined`: last listed in an earlier run), then a2 listing it: no roam.
        event(30_000, "client_disconnected", a1, json!({ "reason": "not_seen", "last_seen": 29_930, "last_signal": -80, "essid": "Home", "radio": "na", "joined": null }));
        event(30_060, "client_connected", a2, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": 30_000 }));
        assert_eq!(t.store.read(Db::Config, |c| Ok(listed_roams(c, Window::ended(29_000, 31_000), None)?)).unwrap().len(), 0);
        // Let go by a1 (last listed at 40_000) and listed by a2 only 15 minutes later, in an association that began at
        // 40_010: a roam for a window from 40_700 too, whose read begins after the disconnect (listed that late, it is
        // at `LISTED_LATE` before its listing, 40_750, in the window; its join is when the association began).
        event(40_000 + crate::engine::CLIENT_GRACE_SECS, "client_disconnected", a1, json!({ "reason": "not_seen", "last_seen": 40_000, "last_signal": -80, "essid": "Home", "radio": "na", "joined": 39_000 }));
        event(40_900, "client_connected", a2, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": 40_010 }));
        for from in [40_000, 40_700] {
            let r = t.store.read(Db::Config, |c| Ok(listed_roams(c, Window::ended(from, 41_000), Some(me))?)).unwrap();
            assert_eq!(r.iter().map(|r| (r.ts, r.join_ts, r.from.ap.as_str(), r.to.ap.as_str())).collect::<Vec<_>>(), [(40_750, 40_010, a1, a2)], "from {from}");
        }
    }

    #[test]
    fn the_listings_are_read_only_where_they_can_make_a_roam_and_the_late_ones_looked_behind_in_one_statement() {
        let t = TestStore::new("listed-roams-read");
        let mut c = t.db(Db::Config);
        let (a1, a2) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        let tx = c.transaction().unwrap();
        let event = |ts: Ts, kind: &str, ap: &str, client: &str, data: Value| {
            tx.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, ?2, ?3, ?4, ?5)", rusqlite::params![ts, kind, ap, client, data.to_string()]).unwrap();
        };
        let (from, to) = (100_000, 200_000);
        let since = from - LISTED_WITHIN - crate::engine::CLIENT_GRACE_SECS - crate::active::MAX_INFORM_INTERVAL;
        let connected = |joined: Ts| json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": joined });
        let left = |seen: Ts, joined: Option<Ts>| json!({ "reason": "not_seen", "last_seen": seen, "last_signal": -80, "essid": "Home", "radio": "na", "joined": joined });
        // `pp`: two APs listing it without its uptime for the whole window, taking turns (as 0.18 wrote, and later versions
        // without uptimes): 20 000 roams without `joined`, none of them read.
        event(from, "client_connected", a1, "pp", json!({ "essid": "Home", "joined": null }));
        for k in 0..20_000 {
            let (f, t) = if k % 2 == 0 { (a1, a2) } else { (a2, a1) };
            event(from + 1 + k * 5, "client_roamed", t, "pp", json!({ "from": { "ap": f, "essid": "Home", "last_seen": from + k * 5 }, "to": { "ap": t, "essid": "Home" } }));
        }
        // `me`: let go by a1 in the window, and listed by a2 120 s later: a roam, as is one the listings show.
        event(from + 1000, "client_connected", a1, "me", connected(from + 990));
        event(from + 2000, "client_disconnected", a1, "me", left(from + 1940, Some(from + 990)));
        event(from + 2060, "client_connected", a2, "me", connected(from + 2060));
        event(from + 3000, "client_roamed", a1, "me", json!({ "from": { "ap": a2, "radio": "na", "signal": -70, "essid": "Home", "last_seen": from + 2995, "joined": from + 2060 }, "to": { "ap": a1, "radio": "na", "signal": -60, "essid": "Home", "channel": 44 }, "joined": from + 2998 }));
        // Three clients let go before the read, and listed late by another AP in an association that began soon after the read's start.
        let late = ["02:00:00:00:10:00", "02:00:00:00:10:01", "02:00:00:00:10:02"];
        for (k, m) in late.iter().enumerate() {
            let seen = since - 100 - k as Ts;
            event(seen + crate::engine::CLIENT_GRACE_SECS, "client_disconnected", a1, m, left(seen, Some(seen - 3600)));
            event(from + 500, "client_connected", a2, m, connected(seen + 100));
        }
        tx.commit().unwrap();
        let rows = c.prepare(&listings_sql(false)).unwrap().query_map([since, to], |_| Ok(())).unwrap().count();
        // `pp`'s connect, `me`'s four events and the late connects (their disconnects are before the read).
        assert_eq!(rows, 1 + 4 + late.len(), "only the events that can make a roam or end one");
        // The statements a read runs: the range read, and one for the late connects' last events before the read.
        let run = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let traced = run.clone();
        let trace = move |e: rusqlite::trace::TraceEvent| {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = e {
                traced.lock().unwrap().push(sql.to_string());
            }
        };
        c.trace_v2(rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT, Some(trace)).unwrap();
        let r = listed_roams(&c, Window::ended(from, to), None).unwrap();
        let run = run.lock().unwrap().clone();
        assert_eq!(run.len(), 2, "{run:?}");
        c.trace_v2(rusqlite::trace::TraceEventCodes::empty(), None::<fn(rusqlite::trace::TraceEvent)>).unwrap();
        let seen: Vec<_> = r.iter().map(|r| (r.ts, r.join_ts, r.client.as_str(), r.from.ap.as_str(), r.to.ap.as_str())).collect();
        // Each at its join; the late ones, joined before the read and listed over `LISTED_LATE` after, at `LISTED_LATE` before
        // their listing, in the order of their events.
        let mut want: Vec<_> = late.iter().enumerate().map(|(k, m)| (from + 500 - LISTED_LATE, since - k as Ts, *m, a1, a2)).collect();
        want.extend([(from + 2060, from + 2060, "me", a1, a2), (from + 2998, from + 2998, "me", a2, a1)]);
        assert_eq!(seen, want);
        assert_eq!(listed_roams(&c, Window::ended(from, to), Some(late[1])).unwrap().len(), 1);
        // Through the `kind` index site-wide (sorting only what it keeps), the client's for one, and the client's for each late one.
        let plan = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap().query_map(params, |r| r.get(3)).unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(plan(&listings_sql(false), &[&0, &1]), ["SEARCH events USING INDEX events_kind (kind=? AND ts>? AND ts<?)", "USE TEMP B-TREE FOR ORDER BY"]);
        assert_eq!(plan(&listings_sql(true), &[&0, &1, &"x"]), ["SEARCH events USING INDEX events_client (client_mac=? AND ts>? AND ts<?)"]);
        let last = plan(&last_listings_sql(), &[&"[]", &1]);
        assert_eq!(last.last().map(String::as_str), Some("SEARCH events USING INDEX events_client (client_mac=? AND ts>? AND ts<?)"), "{last:?}");
    }

    #[test]
    fn the_roams_the_listings_show_are_oldest_first_across_clients() {
        let t = TestStore::new("listed-roams-order");
        let c = t.db(Db::Config);
        let (a1, a2) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        // Two clients' moves, written in this order: by time, and at one time by when written.
        let moves = [(1000, "02:00:00:00:10:0f"), (2000, "02:00:00:00:10:01"), (3000, "02:00:00:00:10:0f"), (4000, "02:00:00:00:10:0f"), (4000, "02:00:00:00:10:01")];
        for (ts, client) in moves {
            let data = json!({
                "from": { "ap": a1, "radio": "na", "signal": -78, "essid": "Home", "last_seen": ts - 10, "joined": ts - 600 },
                "to": { "ap": a2, "radio": "na", "signal": -60, "essid": "Home", "channel": 44 }, "joined": ts - 5,
            });
            c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, 'client_roamed', ?2, ?3, ?4)", rusqlite::params![ts, a2, client, data.to_string()]).unwrap();
        }
        let r = t.store.read(Db::Config, |c| Ok(listed_roams(c, Window::ended(0, 5000), None)?)).unwrap();
        assert_eq!(r.iter().map(|r| (r.ts + 5, r.client.as_str())).collect::<Vec<_>>(), moves, "each at its join, 5 s before its event");
    }

    #[test]
    fn an_event_whose_data_is_not_json_is_left_out_of_the_listings_not_an_error() {
        let t = TestStore::new("listed-roams-malformed");
        let c = t.db(Db::Config);
        let (a1, a2, me) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:10:01");
        let data = json!({
            "from": { "ap": a1, "radio": "na", "signal": -78, "essid": "Home", "last_seen": 1990, "joined": 1400 },
            "to": { "ap": a2, "radio": "na", "signal": -60, "essid": "Home", "channel": 44 }, "joined": 1995,
        });
        let event = |ts: Ts, kind: &str, data: &str| {
            c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, ?2, ?3, ?4, ?5)", rusqlite::params![ts, kind, a2, me, data]).unwrap();
        };
        event(2000, "client_roamed", &data.to_string());
        // Cut short, of each kind the listings read.
        for (ts, kind) in [(2100, "client_roamed"), (2200, "client_disconnected"), (2300, "client_connected")] {
            event(ts, kind, r#"{"joined": 2"#);
        }
        let r = t.store.read(Db::Config, |c| Ok(all_roams(c, Window::ended(0, 5000), None)?)).unwrap();
        assert_eq!(r.iter().map(|r| (r.ts, r.client.as_str())).collect::<Vec<_>>(), [(1995, me)]);
    }

    #[test]
    fn a_move_the_reports_paired_as_a_failed_roam_is_the_listings_successful_roam_too() {
        let t = TestStore::new("listed-roams-failed");
        let c = t.db(Db::Config);
        let (a1, a2, me) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:10:01");
        // The listings: on a2 from 1995, last listed on a1 at 1990. The reports: it left a1 at 1990 and joined a2 5 s later.
        let data = json!({
            "from": { "ap": a1, "radio": "na", "signal": -78, "essid": "Home", "last_seen": 1990, "joined": 1400 },
            "to": { "ap": a2, "radio": "na", "signal": -60, "essid": "Home", "channel": 44 }, "joined": 1995,
        });
        c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (2000, 'client_roamed', ?1, ?2, ?3)", rusqlite::params![a2, me, data.to_string()]).unwrap();
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        c.execute(sql, rusqlite::params![1990, a1, me, "sta_leave", json!({ "avg_rssi": -80 }).to_string()]).unwrap();
        c.execute(sql, rusqlite::params![1995, a2, me, "association", json!({ "auth_rssi": -60 }).to_string()]).unwrap();
        let roams = t.store.read(Db::Config, |c| Ok(all_roams(c, Window::ended(0, 5000), None)?)).unwrap();
        let seen: Vec<_> = roams.iter().map(|r| (r.ts, r.join_ts, r.from.ap.as_str(), r.to.ap.as_str(), r.success, r.gap_s)).collect();
        assert_eq!(seen, [(1995, 1995, a1, a2, false, Some(5)), (1995, 1995, a1, a2, true, None)]);
        let f = t.store.read(Db::Config, |c| roaming_figures(c, roams)).unwrap();
        assert_eq!((&f.total["roams"], &f.total["successes"]), (&json!(2), &json!(1)));
    }

    #[test]
    fn a_move_across_the_edge_of_two_windows_is_in_one_of_them_whichever_source_has_it() {
        let t = TestStore::new("roams-edge");
        let c = t.db(Db::Config);
        let (a1, a2) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        // Two windows that meet at `b`.
        let b = 10_000;
        let (first, second) = ((b - 1000, b), (b, b + 1000));
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        // A client's move from a1 to a2 as the reports have it: its leave at `left`, its join at `joined`.
        let reported = |client: &str, left: Ts, joined: Ts| {
            c.execute(sql, rusqlite::params![left, a1, client, "sta_roam", json!({ "avg_rssi": -76 }).to_string()]).unwrap();
            c.execute(sql, rusqlite::params![joined, a2, client, "association", json!({ "auth_rssi": -58 }).to_string()]).unwrap();
        };
        // The same move as a2's listing at `listed` has it, in an association that began at `began`.
        let listed = |client: &str, began: Ts, listed: Ts| {
            let data = json!({
                "from": { "ap": a1, "radio": "na", "signal": -76, "essid": "Home", "last_seen": began - 5, "joined": began - 600 },
                "to": { "ap": a2, "radio": "na", "signal": -58, "essid": "Home", "channel": 44 }, "joined": began,
            });
            c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, 'client_roamed', ?2, ?3, ?4)", rusqlite::params![listed, a2, client, data.to_string()]).unwrap();
        };
        let m = |n: u8| format!("02:00:00:00:10:{n:02x}");
        // Listed before the edge, in an association that began before it, and paired by the reports just after it.
        listed(&m(1), b - 8, b - 2);
        reported(&m(1), b + 1, b + 2);
        // Paired by the reports just before the edge, and listed after it in an association that began after it.
        reported(&m(2), b - 6, b - 5);
        listed(&m(2), b + 3, b + 30);
        // The reports' leave before the edge and their join after it, listed in an association that began after it, or before.
        reported(&m(3), b - 3, b + 2);
        listed(&m(3), b + 1, b + 40);
        reported(&m(4), b - 3, b + 2);
        listed(&m(4), b - 2, b + 20);
        // Only listed, after the edge, in an association that began before it.
        listed(&m(5), b - 1, b + 60);
        // Only reported: the leave before the edge and the join after it; the join before it and the leave after it.
        reported(&m(6), b - 3, b + 2);
        c.execute(sql, rusqlite::params![b - 4, a2, m(7), "association", json!({ "auth_rssi": -58 }).to_string()]).unwrap();
        c.execute(sql, rusqlite::params![b + 1, a1, m(7), "sta_roam", json!({ "avg_rssi": -76 }).to_string()]).unwrap();
        // At the edge itself: listed only, in an association that began at it; reported only, joined at it.
        listed(&m(8), b, b + 20);
        reported(&m(9), b - 3, b);
        // Each window's roams, by client: client and time; of a window that ended, or one that ends now.
        let seen_as = |w: Window| {
            let r = t.store.read(Db::Config, |c| Ok(all_roams(c, w, None)?)).unwrap();
            let mut r: Vec<_> = r.iter().map(|r| (r.client.clone(), r.ts)).collect();
            r.sort();
            r
        };
        let seen = |(from, to): (Ts, Ts)| seen_as(Window::ended(from, to));
        // A window has a roam at its end only when it ends now.
        let live = |(from, to): (Ts, Ts)| Window { from, to, live: true };
        assert_eq!([Window::ended(first.0, first.1).holds(b), Window::ended(second.0, second.1).holds(b), live(first).holds(b)], [false, true, true]);
        let (one, two) = (seen(first), seen(second));
        for n in 1..=9 {
            let count = |w: &[(String, Ts)]| w.iter().filter(|r| r.0 == m(n)).count();
            assert_eq!(count(&one) + count(&two), 1, "client {n}: {one:?} {two:?}");
        }
        // The reviewer's case: the reports pair the move after the edge, so the listings' roam is not in the first window.
        assert_eq!(one, [(m(2), b - 5), (m(5), b - 1)]);
        assert_eq!(two, [(m(1), b + 2), (m(3), b + 2), (m(4), b + 2), (m(6), b + 2), (m(7), b + 1), (m(8), b), (m(9), b)]);
        // The first window as one ending now, decided before the read (which comes after the clock passed its end): the roams
        // at its end too, whichever source has them; so also with its settled part kept apart, whose rest is read ending now.
        let mut ending_now = [one.clone(), vec![(m(8), b), (m(9), b)]].concat();
        ending_now.sort();
        assert_eq!(seen_as(live(first)), ending_now);
        let part = settled_read(&c, first.0, b - 300, None, usize::MAX).unwrap();
        let mut split: Vec<_> = window_roams(&c, live(first), None, Some(&part)).unwrap().iter().map(|r| (r.client.clone(), r.ts)).collect();
        split.sort();
        assert_eq!(split, ending_now);
        // Over both windows as one, the same roams.
        let mut both = [one, two].concat();
        both.sort();
        assert_eq!(seen((first.0, second.1)), both);
    }

    #[test]
    fn a_window_from_a_moment_with_no_end_ends_now() {
        // The web's range until now ("Today"): `from` alone, as `/api/connections` and `/api/roaming` (with its default
        // `range`) ask, and the series and insights read it (`window_at`).
        let now = 1_000_000;
        for range in [None, Some(2 * 86400)] {
            let q = RangeQuery { range, from: Some(now - 7200), ..Default::default() };
            let (w, _) = Window::of(&q, now);
            assert_eq!((w.from, w.to, w.live), (now - 7200, now, true), "{range:?}");
            let (from, to, _) = window_at(&q, now);
            assert_eq!((from, to), (now - 7200, now));
            // A window that started under ten minutes ago starts ten minutes back.
            let (w, _) = Window::of(&RangeQuery { range, from: Some(now - 60), ..Default::default() }, now);
            assert_eq!((w.from, w.to, w.live), (now - 600, now, true));
        }
    }

    #[test]
    fn a_roam_joined_at_the_end_of_a_window_is_listed_with_its_join_in_one_window() {
        let t = TestStore::new("roam-join-edge");
        let c = t.db(Db::Config);
        let (a1, a2, me) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:10:01");
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        // A move from a1 to a2 the reports pair: the leave before `b`, and the join, a successful attempt, at `b`.
        let b = 10_000;
        c.execute(sql, rusqlite::params![b - 3, a1, me, "sta_roam", json!({ "avg_rssi": -76 }).to_string()]).unwrap();
        c.execute(sql, rusqlite::params![b, a2, me, "success", json!({ "auth_rssi": -58, "traffic_delta": 120000, "dns_responses": 1, "dns_resp_seen": "yes" }).to_string()]).unwrap();
        // What `/api/connections` lists of a window: its attempts' times, and its roams' times and joins.
        let seen = |w: Window| {
            let (list, roams) = t.store.read(Db::Config, |c| Ok(listed(c, w, None, 100, false, true)?)).unwrap();
            (list.iter().map(|a| a.ts).collect::<Vec<_>>(), roams.iter().map(|r| (r.ts, r.join_ts)).collect::<Vec<_>>())
        };
        // The window that ended at `b` lists neither the join nor its roam; the next lists both, the roam's join the attempt
        // listed (the page folds it into the roam). A window ending now at `b` lists both too.
        assert_eq!(seen(Window::ended(b - 1000, b)), (vec![], vec![]));
        assert_eq!(seen(Window::ended(b, b + 1000)), (vec![b], vec![(b, b)]));
        assert_eq!(seen(Window { from: b - 1000, to: b, live: true }), (vec![b], vec![(b, b)]));
    }

    #[test]
    fn a_move_an_ap_listed_long_after_its_join_is_in_one_window_at_a_time_in_it_with_its_join_kept() {
        let t = TestStore::new("roams-restart");
        let c = t.db(Db::Config);
        let (a1, a2, me) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:10:01");
        let event = |ts: Ts, kind: &str, ap: &str, data: Value| {
            c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, ?2, ?3, ?4, ?5)", rusqlite::params![ts, kind, ap, me, data.to_string()]).unwrap();
        };
        // Let go by a1, last listed at `at`; apctl stopped then, and on its start an hour later a2 lists the client in an
        // association that began 10 s after it was last listed on a1.
        let at = 50_000;
        event(at + crate::engine::CLIENT_GRACE_SECS, "client_disconnected", a1, json!({ "reason": "not_seen", "last_seen": at, "last_signal": -80, "essid": "Home", "radio": "na", "joined": at - 3000 }));
        event(at + 3600, "client_connected", a2, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": at + 10 }));
        let seen = |from: Ts, to: Ts| {
            let r = t.store.read(Db::Config, |c| Ok(all_roams(c, Window::ended(from, to), None)?)).unwrap();
            r.iter().map(|r| (r.ts, r.join_ts, r.from.ap.clone(), r.to.ap.clone())).collect::<Vec<_>>()
        };
        // At `LISTED_LATE` before the listing, its join kept.
        let edge = at + 3600 - LISTED_LATE;
        let roam = (edge, at + 10, a1.to_string(), a2.to_string());
        assert_eq!(seen(at - 1000, at + 4000), std::slice::from_ref(&roam));
        // A window of its join does not read that far after it: the one that holds `LISTED_LATE` before the listing has it, at a
        // time in it.
        assert_eq!((seen(at - 1000, edge - 1), seen(edge, at + 4000)), (vec![], vec![roam]));
    }

    #[test]
    fn a_roam_listed_days_after_its_join_has_the_reports_around_its_join_read_not_those_since() {
        let t = TestStore::new("roams-late-reports");
        let mut c = t.db(Db::Config);
        let (a1, a2) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        let (me, you, busy) = ("02:00:00:00:10:01", "02:00:00:00:10:02", "02:00:00:00:10:03");
        let tx = c.transaction().unwrap();
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        // A client's move from a1 to a2 as the reports have it: its leave at `left`, its join a second later.
        let reported = |client: &str, left: Ts| {
            tx.execute(sql, rusqlite::params![left, a1, client, "sta_roam", json!({ "avg_rssi": -76 }).to_string()]).unwrap();
            tx.execute(sql, rusqlite::params![left + 1, a2, client, "association", json!({ "auth_rssi": -58 }).to_string()]).unwrap();
        };
        // `me` and `you` let go by a1 at `at`; apctl stopped then, and on its start a week later a2 lists both in associations that
        // began 10 s after it. The reports paired `me`'s move, not `you`'s.
        let (at, week) = (1_000_000, 7 * 86400);
        for client in [me, you] {
            let event = |ts: Ts, kind: &str, ap: &str, data: Value| {
                tx.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, ?2, ?3, ?4, ?5)", rusqlite::params![ts, kind, ap, client, data.to_string()]).unwrap();
            };
            event(at + crate::engine::CLIENT_GRACE_SECS, "client_disconnected", a1, json!({ "reason": "not_seen", "last_seen": at, "last_signal": -80, "essid": "Home", "radio": "na", "joined": at - 3000 }));
            event(at + week, "client_connected", a2, json!({ "essid": "Home", "radio": "na", "channel": 44, "signal": -60, "new": false, "joined": at + 10 }));
        }
        reported(me, at + 9);
        // `busy` moves every hour of the week between, and once in the window.
        for h in 1..7 * 24 {
            reported(busy, at + h * 3600);
        }
        let (from, to) = (at + week - 1000, at + week + 100);
        reported(busy, from + 500);
        tx.commit().unwrap();
        // The report rows a read returns.
        let rows = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = rows.clone();
        let trace = move |e: rusqlite::trace::TraceEvent| {
            if let rusqlite::trace::TraceEvent::Row(s) = e
                && s.sql().contains("connections")
            {
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        };
        c.trace_v2(rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW, Some(trace)).unwrap();
        let r = all_roams(&c, Window::ended(from, to), None).unwrap();
        c.trace_v2(rusqlite::trace::TraceEventCodes::empty(), None::<fn(rusqlite::trace::TraceEvent)>).unwrap();
        // `busy`'s move in the window, and `you`'s, which the reports did not pair; `me`'s is the reports' roam at its join.
        let mut seen: Vec<_> = r.iter().map(|r| (r.client.as_str(), r.join_ts)).collect();
        seen.sort();
        assert_eq!(seen, [(you, at + 10), (busy, from + 501)]);
        // The window's two rows and `me`'s two around its join, none of the week's between.
        assert_eq!(rows.load(std::sync::atomic::Ordering::Relaxed), 4);
    }

    #[test]
    fn the_reports_of_a_few_spans_are_read_in_one_statement_span_by_span_through_an_index() {
        assert_eq!(report_spans(1000, 2000, []), [(1000, 2000)]);
        // Joins near the window widen it, a join far before it is read around it, and two joins whose reads meet are read as one.
        assert_eq!(report_spans(1000, 2000, [1990, 1010, 500, 560, 100]), [(85, 125), (485, 585), (995, 2015)]);
        let t = TestStore::new("roam-rows-plan");
        let c = t.db(Db::Config);
        let plan = |client: Option<&str>| -> Vec<String> {
            let sql = format!("EXPLAIN QUERY PLAN {}", roam_rows_sql(client.is_some()));
            let params: Vec<&dyn rusqlite::ToSql> = match &client {
                Some(m) => vec![&"[]", m],
                None => vec![&"[]"],
            };
            c.prepare(&sql).unwrap().query_map(params.as_slice(), |r| r.get(3)).unwrap().map(Result::unwrap).collect()
        };
        let site = ["SCAN p VIRTUAL TABLE INDEX 1:", "SEARCH connections USING INDEX connections_ts (ts>? AND ts<?)"];
        let one = ["SCAN p VIRTUAL TABLE INDEX 1:", "SEARCH connections USING INDEX connections_client (client_mac=? AND ts>? AND ts<?)"];
        let rest = ["SEARCH l EXISTS USING INDEX connections_client (client_mac=? AND ts>? AND ts<?)", "USE TEMP B-TREE FOR ORDER BY"];
        assert_eq!(plan(None), [&site[..], &rest].concat());
        assert_eq!(plan(Some("x")), [&one[..], &rest].concat());
    }

    #[tokio::test]
    async fn the_list_is_the_document_its_parts_make() {
        use crate::model::tests::flushed;
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let (a1, a2, me) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:10:01");
        let rows = [
            (1000, a1, "success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -55 })),
            (1100, a1, "sta_roam", json!({ "avg_rssi": -76 })),
            (1101, a2, "association", json!({ "auth_rssi": -58, "auth_algo": "ft" })),
        ];
        for (ts, ap, kind, detail) in rows {
            let text = |t: &str| rusqlite::types::Value::Text(t.into());
            s.writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Integer(ts), text(ap), text(me), text(kind), text(&detail.to_string())]);
        }
        s.writer.exec(Db::Config, "INSERT INTO clients (mac, hostname) VALUES (?1, 'phone')", vec![rusqlite::types::Value::Text(me.into())]);
        flushed(&s.writer);
        let (list, r) = s.store.read(Db::Config, |c| Ok(listed(c, Window::ended(0, 2000), None, 500, false, true)?)).unwrap();
        assert_eq!((list.len(), r.len()), (1, 1));
        let req = axum::http::Request::get("/api/connections?from=0&to=2000").body(axum::body::Body::empty()).unwrap();
        let res = crate::api::router(s).oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        assert!(body.starts_with(b"{\"ap_names\":{},\"attempts\":[{"), "{}", String::from_utf8_lossy(&body));
        let got: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(got, json!({ "attempts": list, "roams": r, "ap_names": {}, "client_names": { me: "phone" } }));
    }

    #[tokio::test]
    async fn the_lists_roams_are_read_once_for_a_while_by_window_and_client_and_the_attempts_each_time() {
        use crate::model::tests::flushed;
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let (a1, a2, me) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:10:01");
        let rows = [
            (1000, a1, "success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -55 })),
            (1100, a1, "sta_roam", json!({ "avg_rssi": -76 })),
            (1101, a2, "association", json!({ "auth_rssi": -58, "auth_algo": "ft" })),
        ];
        for (ts, ap, kind, detail) in rows {
            let text = |t: &str| rusqlite::types::Value::Text(t.into());
            s.writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Integer(ts), text(ap), text(me), text(kind), text(&detail.to_string())]);
        }
        flushed(&s.writer);
        // How many attempts and roams a query lists.
        let counts = |query: &'static str| {
            let s = s.clone();
            async move {
                let req = axum::http::Request::get(format!("/api/connections?{query}")).body(axum::body::Body::empty()).unwrap();
                let res = crate::api::router(s).oneshot(req).await.unwrap();
                let got: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
                (got["attempts"].as_array().unwrap().len(), got["roams"].as_array().unwrap().len())
            }
        };
        assert_eq!(counts("from=0&to=2000").await, (1, 1));
        assert_eq!(counts("from=0&to=2000&client=02:00:00:00:10:01&limit=5").await, (1, 1));
        // With the reports and the listings' events gone, the roams are as they were read, for the site and the client (in any
        // form, and whatever the limit); the attempts are read again. Another client, or another window, reads them again.
        s.writer.exec(Db::Config, "DELETE FROM connections", Vec::new());
        s.writer.exec(Db::Config, "DELETE FROM events", Vec::new());
        flushed(&s.writer);
        assert_eq!(counts("from=0&to=2000").await, (0, 1));
        assert_eq!(counts("from=0&to=2000&client=02-00-00-00-10-01").await, (0, 1));
        assert_eq!(counts("from=0&to=2000&limit=0").await, (0, 0));
        assert_eq!(counts("from=0&to=2000&roams=false").await, (0, 0));
        assert_eq!(counts("from=0&to=2000&client=02:00:00:00:10:02").await, (0, 0));
        assert_eq!(counts("from=0&to=2100").await, (0, 0));
    }

    #[tokio::test]
    async fn a_list_of_none_reads_no_roams() {
        use crate::model::tests::flushed;
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        // How many attempts and roams a query lists.
        let counts = |query: &'static str| {
            let s = s.clone();
            async move {
                let req = axum::http::Request::get(format!("/api/connections?{query}")).body(axum::body::Body::empty()).unwrap();
                let res = crate::api::router(s).oneshot(req).await.unwrap();
                let got: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
                (got["attempts"].as_array().unwrap().len(), got["roams"].as_array().unwrap().len())
            }
        };
        assert_eq!(counts("from=0&to=2000&limit=0").await, (0, 0));
        // A roam written after it: the list of none kept no roams for the window to reuse.
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let rows = [
            (1000, "02:00:00:00:00:a1", "success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -55 })),
            (1100, "02:00:00:00:00:a1", "sta_roam", json!({ "avg_rssi": -76 })),
            (1101, "02:00:00:00:00:a2", "association", json!({ "auth_rssi": -58, "auth_algo": "ft" })),
        ];
        for (ts, ap, kind, detail) in rows {
            let text = |t: &str| rusqlite::types::Value::Text(t.into());
            s.writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Integer(ts), text(ap), text("02:00:00:00:10:01"), text(kind), text(&detail.to_string())]);
        }
        flushed(&s.writer);
        assert_eq!(counts("from=0&to=2000&limit=5").await, (1, 1));
    }

    #[test]
    fn a_window_settles_once_the_writer_has_committed_its_last_rows() {
        // A listing at the last second it can change a window's roams may still be in the writer's batch for one more:
        // the window has not settled until that is committed, and then has.
        let (to, tier) = (1_000_000, 2);
        let last = to + LISTED_LATE.max(REPORTS_AFTER);
        let stored = last + crate::store::BATCH.as_secs() as Ts;
        for now in [to, last, stored, to + ROAMS_SETTLE - 1] {
            assert_eq!(roams_life(to, tier, now), 0, "settled at {} s past the window", now - to);
        }
        assert_eq!(roams_life(to, tier, to + ROAMS_SETTLE), tier);
    }

    #[tokio::test]
    async fn the_lists_roams_of_a_window_ending_now_or_lately_are_reused_no_longer_than_a_raw_windows_whatever_its_tier() {
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let ask = |query: String| {
            let s = s.clone();
            async move {
                let req = axum::http::Request::get(format!("/api/connections?{query}")).body(axum::body::Body::empty()).unwrap();
                assert_eq!(crate::api::router(s).oneshot(req).await.unwrap().status(), 200);
            }
        };
        // A day, on the 5-minute tier: ending now, ending 100 s ago (late listings may still come in), and ending 1000 s ago.
        ask("range=86400".into()).await;
        let now = crate::clock::now_ts();
        for ago in [100, 1000] {
            ask(format!("from={}&to={}", now - ago - 86400, now - ago)).await;
        }
        let mut lives = s.memo.lives("connection-roams");
        lives.sort();
        let secs = |s| std::time::Duration::from_secs(s);
        let (raw, five) = (secs(crate::store::TIERS[0].memo_secs), secs(crate::store::TIERS[1].memo_secs));
        assert_eq!(lives, [raw, raw, five]);
    }

    #[tokio::test]
    async fn the_roaming_figures_of_a_window_ending_now_or_lately_are_reused_no_longer_than_a_raw_windows_whatever_its_tier() {
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let ask = |query: String| {
            let s = s.clone();
            async move {
                let req = axum::http::Request::get(format!("/api/roaming?{query}")).body(axum::body::Body::empty()).unwrap();
                assert_eq!(crate::api::router(s).oneshot(req).await.unwrap().status(), 200);
            }
        };
        // Two days (the default), on the 5-minute tier: ending now, ending 100 s ago (late listings may still come in), and ending 1000 s ago.
        ask(String::new()).await;
        let now = crate::clock::now_ts();
        for ago in [100, 1000] {
            ask(format!("from={}&to={}", now - ago - 2 * 86400, now - ago)).await;
        }
        let mut lives = s.memo.lives("roaming");
        lives.sort();
        let secs = |s| std::time::Duration::from_secs(s);
        let (raw, five) = (secs(crate::store::TIERS[0].memo_secs), secs(crate::store::TIERS[1].memo_secs));
        assert_eq!(lives, [raw, raw, five]);
    }

    #[tokio::test]
    async fn the_list_of_a_window_ending_now_is_of_one_window_while_its_roams_are_reused() {
        use crate::model::tests::flushed;
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        // How many attempts and roams a query lists.
        let counts = |query: &'static str| {
            let s = s.clone();
            async move {
                let req = axum::http::Request::get(format!("/api/connections?{query}")).body(axum::body::Body::empty()).unwrap();
                let res = crate::api::router(s).oneshot(req).await.unwrap();
                let got: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
                (got["attempts"].as_array().unwrap().len(), got["roams"].as_array().unwrap().len())
            }
        };
        assert_eq!(counts("range=600").await, (0, 0));
        // After the window read, a roam: its leave, and its join, an attempt.
        let read_at = crate::clock::now_ts();
        while crate::clock::now_ts() <= read_at {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let ts = crate::clock::now_ts();
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let me = "02:00:00:00:10:01";
        for (ap, kind, detail) in [("02:00:00:00:00:a1", "sta_roam", json!({ "avg_rssi": -76 })), ("02:00:00:00:00:a2", "success", json!({ "traffic_delta": 120000, "dns_responses": 1, "auth_rssi": -58 }))] {
            let text = |t: &str| rusqlite::types::Value::Text(t.into());
            s.writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Integer(ts), text(ap), text(me), text(kind), text(&detail.to_string())]);
        }
        flushed(&s.writer);
        // While the roams are reused, the list is of the window they were read for: the join is not listed without its roam.
        assert_eq!(counts("range=600").await, (0, 0));
        // Without the roams, the attempts are of the window ending now.
        assert_eq!(counts("range=600&roams=false").await, (1, 0));
    }

    #[test]
    fn the_roams_of_a_window_with_its_settled_part_kept_apart_are_those_of_one_read() {
        let t = TestStore::new("roams-settled");
        let c = t.db(Db::Config);
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let aps = ["02:00:00:00:00:a1", "02:00:00:00:00:a2"];
        let edge = 100_000;
        // Five clients moving back and forth between two APs, one move every 15 s, each client's 75 s apart, around the edge (one leave
        // a second before it, its join at it): as the reports have them (a leave, its join a second later), as a listing has them (in
        // an association begun at that join, listed 30 to 130 s later, or 200 s, late), or both.
        for k in 0..80 {
            let at = edge - 601 + 15 * k;
            let client = format!("02:00:00:00:10:{:02x}", k % 5);
            let (old, new) = if (k / 5) % 2 == 0 { (aps[0], aps[1]) } else { (aps[1], aps[0]) };
            if k % 3 != 1 {
                c.execute(sql, rusqlite::params![at, old, client, "sta_roam", json!({ "avg_rssi": -70 - k % 9 }).to_string()]).unwrap();
                c.execute(sql, rusqlite::params![at + 1, new, client, "association", json!({ "auth_rssi": -60 - k % 7 }).to_string()]).unwrap();
            }
            if k % 3 != 2 {
                let data = json!({
                    "from": { "ap": old, "radio": "na", "signal": -70 - k % 9, "essid": "Home", "last_seen": at - 2, "joined": at - 500 },
                    "to": { "ap": new, "radio": "na", "signal": -60 - k % 7, "essid": "Home", "channel": 44 }, "joined": at + 1,
                });
                let listed = if k % 7 == 0 { at + 200 } else { at + 30 + 25 * (k % 5) };
                c.execute("INSERT INTO events (ts, kind, device_mac, client_mac, data) VALUES (?1, 'client_roamed', ?2, ?3, ?4)", rusqlite::params![listed, new, client, data.to_string()]).unwrap();
            }
        }
        let to = edge + 700;
        let json = |r: &[Roam]| serde_json::to_value(r).unwrap();
        let figures = |r: Vec<Roam>| {
            let f = roaming_figures(&c, r).unwrap();
            json!([json(&f.roams), f.total, serde_json::to_value(&f.pairs).unwrap(), serde_json::to_value(&f.clients).unwrap()])
        };
        for from in [edge - 400, edge - 1000] {
            let all = all_roams(&c, Window::ended(from, to), None).unwrap();
            let after = all.iter().filter(|r| r.ts >= edge).count();
            assert!(after > 0 && after < all.len() && figures(all.clone())[1]["quick_returns"].as_u64() > Some(0), "{all:?}");
            // A part read from the window's start or before it, whole or its newest few: the window's roams, or its newest as many.
            for start in [from, from - 90] {
                let part = settled_read(&c, start, edge, None, usize::MAX).unwrap();
                let split = window_roams(&c, Window::ended(from, to), None, Some(&part)).unwrap();
                assert_eq!(json(&split), json(&all), "from {from}, start {start}");
                assert_eq!(figures(split), figures(all.clone()));
                let few = after + 3;
                let part = settled_read(&c, start, edge, None, few).unwrap();
                let newest: Vec<Roam> = newest_roams(&c, Window::ended(from, to), None, Some(&part)).unwrap().into_iter().take(few).collect();
                assert_eq!(json(&newest), json(&all.iter().rev().take(few).cloned().collect::<Vec<_>>()));
            }
            // A part that starts after the window does is not used.
            let part = settled_read(&c, from + 30, edge, None, usize::MAX).unwrap();
            assert_eq!(json(&window_roams(&c, Window::ended(from, to), None, Some(&part)).unwrap()), json(&all));
        }
    }

    #[tokio::test]
    async fn the_settled_part_of_a_long_window_ending_now_is_reused_for_its_tiers_life_and_only_the_rest_read_each_time() {
        use crate::model::tests::flushed;
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let get = |path: &'static str| {
            let s = s.clone();
            async move {
                let req = axum::http::Request::get(path).body(axum::body::Body::empty()).unwrap();
                let res = crate::api::router(s).oneshot(req).await.unwrap();
                serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap()
            }
        };
        // The roams of ten days ending now (the hourly tier, whose memo life is 300 s), on /api/roaming and /api/connections.
        let counts = || async { (get("/api/roaming?range=864000").await["total"]["roams"].as_u64(), get("/api/connections?range=864000").await["roams"].as_array().map(Vec::len)) };
        let life = crate::store::TIERS[2].memo_secs as Ts;
        let edge = || (crate::clock::now_ts() - ROAMS_SETTLE).div_euclid(life) * life;
        let (a1, a2) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        let sql = "INSERT INTO connections (ts, ap_mac, client_mac, vap, essid, radio, event_type, detail) VALUES (?1, ?2, ?3, 'wifi1ap0', 'Home', 'na', ?4, ?5)";
        let text = |t: &str| rusqlite::types::Value::Text(t.into());
        let got = loop {
            let at = edge();
            s.memo.age("roaming-settled", std::time::Duration::from_secs(1000));
            s.memo.age("connection-roams-settled", std::time::Duration::from_secs(1000));
            s.memo.age("roaming", std::time::Duration::from_secs(1000));
            s.memo.age("connection-roams", std::time::Duration::from_secs(1000));
            // A move three days ago, before the edge, and one a minute ago, past it.
            let now = crate::clock::now_ts();
            for (ts, me) in [(now - 3 * 86400, "02:00:00:00:10:01"), (now - 60, "02:00:00:00:10:02")] {
                s.writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Integer(ts), text(a1), text(me), text("sta_roam"), text(&json!({ "avg_rssi": -76 }).to_string())]);
                s.writer.exec(Db::Config, sql, vec![rusqlite::types::Value::Integer(ts + 1), text(a2), text(me), text("association"), text(&json!({ "auth_rssi": -58 }).to_string())]);
            }
            flushed(&s.writer);
            let first = counts().await;
            // With the rows gone and the figures older than the raw tier's life, the part before the edge is as it was read; the
            // rest is read again.
            s.writer.exec(Db::Config, "DELETE FROM connections", Vec::new());
            flushed(&s.writer);
            s.memo.age("roaming", std::time::Duration::from_secs(20));
            s.memo.age("connection-roams", std::time::Duration::from_secs(20));
            let second = counts().await;
            // Again if the edge moved on meanwhile.
            if edge() == at {
                break (first, second);
            }
        };
        assert_eq!(got, ((Some(2), Some(2)), (Some(1), Some(1))));
        let five = std::time::Duration::from_secs(life as u64);
        assert_eq!((s.memo.lives("roaming-settled"), s.memo.lives("connection-roams-settled")), (vec![five], vec![five]));
    }

    #[tokio::test]
    async fn the_settled_part_is_asked_for_only_when_the_figures_or_roams_are_read_again() {
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        // Ten days ending now (the hourly tier): its settled part is kept apart, on /api/roaming and /api/connections.
        let ask = || async {
            for path in ["/api/roaming?range=864000", "/api/connections?range=864000"] {
                let req = axum::http::Request::get(path).body(axum::body::Body::empty()).unwrap();
                assert_eq!(crate::api::router(s.clone()).oneshot(req).await.unwrap().status(), 200);
            }
        };
        let views = ["roaming-settled", "connection-roams-settled"];
        let long_ago = std::time::Duration::from_secs(1000);
        ask().await;
        // The settled parts past their life, the figures and roams not: these are reused, and the parts not read again (an edge
        // moved on meanwhile would be a read too).
        views.iter().for_each(|v| s.memo.age(v, long_ago));
        ask().await;
        for v in views {
            let ages = s.memo.ages(v);
            assert!(!ages.is_empty() && ages.iter().all(|a| *a >= long_ago), "{v}: {ages:?}");
        }
        // Once the figures and roams are past the raw tier's life, they and their parts are read again.
        ["roaming", "connection-roams"].iter().for_each(|v| s.memo.age(v, std::time::Duration::from_secs(20)));
        ask().await;
        for v in views {
            let ages = s.memo.ages(v);
            assert!(ages.iter().any(|a| *a < long_ago), "{v}: {ages:?}");
        }
    }
}
