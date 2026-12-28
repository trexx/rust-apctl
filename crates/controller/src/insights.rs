//! Site-wide and RF views: activity, airtime, top APs and clients, retry
//! rates, connection success, the radio overview and neighbouring networks.

use std::collections::{BTreeMap, HashMap};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
use rusqlite::params_from_iter;
use rusqlite::types::Value as Sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, Json, Query, read};
use crate::clock;
use crate::engine::{ClientView, Live};
use crate::model::Ts;
use crate::series::{Delta, Loaded, Only, RangeQuery, Samples, Spec, ap_name, ap_name_of, chart_bucket, client_name, cols_at, deltas, increase, interval, load, look_behind, memo_read, own_bssid_map, window};
use crate::store::{self, Db, TIERS};
use crate::threats::nearness;

/// The BSSIDs an AP's SSIDs have had in a tier of `vap_stats` (a BSSID stays
/// on its AP, and its radio): one step through the table's own index per
/// BSSID, rather than a scan of every row for `ap_mac`.
fn bssids_of(c: &Connection, tier: usize, ap: &str) -> rusqlite::Result<Vec<String>> {
    use rusqlite::OptionalExtension;
    let mut stmt = c.prepare_cached(&format!("SELECT bssid, ap_mac FROM vap_stats{} WHERE bssid > ?1 ORDER BY bssid LIMIT 1", TIERS[tier].suffix))?;
    let (mut out, mut after) = (Vec::new(), String::new());
    while let Some((bssid, on)) = stmt.query_row([&after], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))).optional()? {
        if on.as_deref() == Some(ap) {
            out.push(bssid.clone());
        }
        after = bssid;
    }
    Ok(out)
}

/// The SSID counters the site-wide views read: those of activity, top,
/// density and retries, the networks' ([`wlans`]) and the radios' ([`radios`]).
const VAP_COLS: &[&str] = &[
    "tx_bytes", "rx_bytes", "tx_packets", "rx_packets", "tx_retries", "tx_mcast", "rx_mcast", "tx_dropped", "num_sta", "tx_bcast", "rx_bcast",
    "wifi_tx_attempts", "wifi_tx_dropped", "satisfaction", "avg_client_signal", "mac_filter_rejections",
];

/// The text columns the site-wide views read of an SSID, at [`AP`], [`BAND`]
/// and [`ESSID`]: its AP and band first, as [`retry_totals`] reads them
/// ([`AP_BAND`]), then its network name.
const SITE_VAP_EXTRA: &[&str] = &[AP_BAND[AP], AP_BAND[BAND], "essid"];

/// Where an SSID's AP, band and network name are among the text columns it
/// is loaded with ([`AP_BAND`], [`SITE_VAP_EXTRA`]).
const AP: usize = 0;
const BAND: usize = 1;
const ESSID: usize = 2;

/// Every SSID's counters ([`VAP_COLS`]) over the window, with [`SITE_VAP_EXTRA`],
/// given to `f` off the async workers. Read once for the site-wide views (the
/// Overview's activity, top, density and retries, the networks and the radios,
/// which the pages ask for over the same window), each of which works out its
/// own figures from it, and kept as a view's read is (see [`memo_read`]).
async fn with_site_vaps<T: Send + 'static>(s: &AppState, q: &RangeQuery, f: impl FnOnce(&Loaded) -> T + Send + 'static) -> Result<T, ApiError> {
    let (from, to, tier) = window(q);
    let spec = Spec { table: "vap_stats", key: "bssid", extra: SITE_VAP_EXTRA, cols: VAP_COLS, only: None };
    let vaps = memo_read(s, Db::Metrics, "site-vaps", &q.read_by(false), tier, move |c| load(c, spec, tier, from, to)).await?;
    Ok(tokio::task::spawn_blocking(move || f(&vaps)).await?)
}

/// Which parts of [`activity`] a request wants: `parts=activity` leaves the
/// airtime out (an AP's radio page charts its own); both without it.
#[derive(Deserialize, Default)]
pub struct ActivityParts {
    parts: Option<Parts>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Parts {
    Activity,
}

/// GET /api/site/activity: Wi-Fi traffic, retries, clients and multicast,
/// plus airtime (channel use and interference, `null` with `parts=activity`), bucketed,
/// of one `band` (`ng`, `na`, `6e`) or all; and `bands`, those of the SSIDs in the window
/// whichever is asked, for a band picker. With `mac`, one AP's: its page asks with
/// `parts=activity` (each radio's chart has its own airtime), so one AP's airtime is for
/// API callers only.
pub async fn activity(State(s): State<AppState>, Query(q): Query<RangeQuery>, Query(p): Query<ActivityParts>) -> Result<Json<Value>, ApiError> {
    let (from, to, tier) = window(&q);
    let bucket = chart_bucket(&s, &q.read_by(true), from, to, tier).await?;
    let one_band = q.band.clone().filter(|b| b != "all");
    let ap = q.mac.map(|m| m.to_string());
    let band = one_band.clone();
    let (vaps, bands) = match &ap {
        // Site-wide, the SSIDs' counters are those the other site views read.
        None => with_site_vaps(&s, &q, move |vaps| (vap_activity(on_band(vaps, band.as_deref()), from, bucket, false), bands_of(vaps, from))).await?,
        // One AP's SSIDs by their BSSIDs, the table's key (`ap_mac` has no index),
        // read once for all its bands: each radio's chart on its page asks for one.
        Some(a) => {
            let a = a.clone();
            let vaps = memo_read(&s, Db::Metrics, "ap-vaps", &q.read_by(true), tier, move |c| {
                let bssids = bssids_of(c, tier, &a)?;
                load(c, Spec { table: "vap_stats", key: "bssid", extra: &AP_BAND, cols: VAP_COLS, only: Some(Only::In("bssid", &bssids)) }, tier, from, to)
            })
            .await?;
            tokio::task::spawn_blocking(move || (vap_activity(on_band(&vaps, band.as_deref()), from, bucket, true), bands_of(&vaps, from))).await?
        }
    };
    if p.parts == Some(Parts::Activity) {
        return Ok(Json(json!({ "activity": vaps, "airtime": null, "bands": bands })));
    }
    // Airtime from the radios: per bucket, each figure averaged by SQLite over the
    // radios' samples that have it (a bucket where none has it is null, not 0); kept
    // by the bucket, so that it is never wider or narrower than the activity's.
    let airtime = crate::series::memo_read_in(&s, Db::Metrics, "airtime", &q, bucket, tier, move |c| {
        let mut params = vec![Sql::Integer(from), Sql::Integer(to), Sql::Integer(bucket)];
        let mut only = String::new();
        if let Some(b) = one_band {
            params.push(Sql::Text(b));
            only.push_str(&format!(" AND radio = ?{}", params.len()));
        }
        if let Some(a) = ap {
            params.push(Sql::Text(a));
            only.push_str(&format!(" AND mac = ?{}", params.len()));
        }
        let sql = format!(
            "SELECT ts - ts % ?3 AS b, AVG(cu_total), AVG(cu_interf), AVG(cu_self_rx), AVG(cu_self_tx) FROM radio_stats{} WHERE ts >= ?1 AND ts <= ?2{only} GROUP BY b ORDER BY b",
            TIERS[tier].suffix
        );
        let mut stmt = c.prepare_cached(&sql)?;
        let (mut air_ts, mut total, mut external, mut own) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut rows = stmt.query(params_from_iter(params))?;
        while let Some(r) = rows.next()? {
            air_ts.push(r.get::<_, Ts>(0)?);
            total.push(r.get::<_, Option<f64>>(1)?);
            external.push(r.get::<_, Option<f64>>(2)?);
            // Our own traffic: what the radios received and sent.
            own.push(r.get::<_, Option<f64>>(3)?.zip(r.get::<_, Option<f64>>(4)?).map(|(rx, tx)| rx + tx));
        }
        Ok(json!({ "ts": air_ts, "total": total, "external_interference": external, "own_traffic": own }))
    })
    .await?;
    Ok(Json(json!({ "activity": vaps, "airtime": *airtime, "bands": bands })))
}

/// The bands of the SSIDs of `vaps` (loaded with an `extra` that starts with [`AP_BAND`]) with a sample at
/// or after `from`, each once, in name order.
fn bands_of(vaps: &Loaded, from: Ts) -> Vec<String> {
    let bands: std::collections::BTreeSet<&str> = vaps.values().filter(|(ex, s)| !ex[BAND].is_empty() && s.since(from).next().is_some()).map(|(ex, _)| ex[BAND].as_str()).collect();
    bands.into_iter().map(str::to_string).collect()
}

/// The SSIDs of `vaps` (loaded with an `extra` that starts with [`AP_BAND`]) on
/// one band, or all of them.
fn on_band<'a>(vaps: &'a Loaded, band: Option<&'a str>) -> impl Iterator<Item = &'a (Vec<String>, Samples)> {
    vaps.values().filter(move |(ex, _)| band.is_none_or(|b| ex[BAND] == b))
}

/// [`activity`]'s figures from the SSIDs' counters ([`VAP_COLS`]): bucketed
/// traffic, retries, multicast and clients, the bytes moved each way over the
/// window (counted as [`wlans`] counts them), and with `packets` (one AP's
/// radio chart shows them) the packet rates and drops.
fn vap_activity<'a>(vaps: impl Iterator<Item = &'a (Vec<String>, Samples)>, from: Ts, bucket: Ts, packets: bool) -> Value {
    let [tx_bytes, rx_bytes, tx_packets, rx_packets, tx_mcast, rx_mcast, tx_bcast, rx_bcast, tx_dropped, num_sta] =
        cols_at(VAP_COLS, ["tx_bytes", "rx_bytes", "tx_packets", "rx_packets", "tx_mcast", "rx_mcast", "tx_bcast", "rx_bcast", "tx_dropped", "num_sta"]);
    let retry_at = cols_at(VAP_COLS, Retries::COLS);
    // Rates per bucket and SSID (by its place among those loaded), at these places.
    const DOWN: usize = 0;
    const UP: usize = 1;
    const TX_PKTS: usize = 2;
    const RX_PKTS: usize = 3;
    const RETRIES: usize = 4;
    const ATTEMPTS: usize = 5;
    const WIFI_DROPPED: usize = 6;
    const DROPPED: usize = 7;
    const MCAST: usize = 8;
    // Above 0 where an SSID had a step of its retry counters in the bucket ([`Retries::of`]: none where they started again).
    const COUNTED: usize = 9;
    let mut per: BTreeMap<Ts, HashMap<usize, Bucket<10>>> = BTreeMap::new();
    let (mut down_bytes, mut up_bytes) = (0.0, 0.0);
    for (vap, (_, samples)) in vaps.enumerate() {
        for d in deltas(samples, from) {
            down_bytes += d.inc(tx_bytes).unwrap_or(0.0);
            up_bytes += d.inc(rx_bytes).unwrap_or(0.0);
            let a = per.entry(d.ts - d.ts % bucket).or_default().entry(vap).or_default();
            let g = |i: usize| d.rate(i).unwrap_or(0.0);
            let r = &mut a.rates;
            r[DOWN] += g(tx_bytes);
            r[UP] += g(rx_bytes);
            r[TX_PKTS] += g(tx_packets);
            r[RX_PKTS] += g(rx_packets);
            // Multicast and broadcast, both directions.
            r[MCAST] += g(tx_mcast) + g(rx_mcast) + g(tx_bcast) + g(rx_bcast);
            r[DROPPED] += g(tx_dropped);
            if let Some(x) = Retries::of(&d, retry_at, Delta::rate) {
                r[RETRIES] += x.retries;
                r[ATTEMPTS] += x.attempts;
                r[WIFI_DROPPED] += x.dropped;
                r[COUNTED] += 1.0;
            }
            a.intervals += 1.0;
        }
        // Clients as `wlans` counts them: from every sample in the window, an SSID's first included.
        for (t, v) in samples.since(from) {
            let a = per.entry(t - t % bucket).or_default().entry(vap).or_default();
            a.clients += v[num_sta].unwrap_or(0.0);
            a.samples += 1.0;
        }
    }
    let mut ts = Vec::new();
    let (mut down, mut up, mut retry, mut clients, mut mcast) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut tx_pps, mut rx_pps, mut dropped) = (Vec::new(), Vec::new(), Vec::new());
    for (b, m) in &per {
        ts.push(*b);
        // Average per VAP within the bucket, then sum across VAPs.
        let (cl, t) = bucket_total(m.values());
        let (d, u, p, r, mc) = (t[DOWN], t[UP], t[TX_PKTS], t[RETRIES], t[MCAST]);
        let (rp, dr, at, wd) = (t[RX_PKTS], t[DROPPED], t[ATTEMPTS], t[WIFI_DROPPED]);
        tx_pps.push(p);
        rx_pps.push(rp);
        dropped.push(if p + dr > 0.0 { Some(100.0 * dr / (p + dr)) } else { None });
        down.push(d * 8.0);
        up.push(u * 8.0);
        retry.push((t[COUNTED] > 0.0).then(|| Retries { retries: r, attempts: at, dropped: wd }.pct()));
        mcast.push(if p + rp > 0.0 { Some((100.0 * mc / (p + rp)).min(100.0)) } else { None });
        clients.push(cl);
    }
    let mut out = json!({
        "ts": ts, "download_bps": down, "upload_bps": up, "tx_retry_pct": retry, "clients": clients, "multicast_pct": mcast,
        "download_bytes": down_bytes, "upload_bytes": up_bytes,
    });
    if packets {
        out["tx_pps"] = json!(tx_pps);
        out["rx_pps"] = json!(rx_pps);
        out["tx_dropped_pct"] = json!(dropped);
    }
    out
}

/// Bytes moved per key over the window (sum of counter deltas), from the
/// `[tx, rx]` columns.
fn totals(samples: &Samples, [tx, rx]: [usize; 2], from: Ts) -> (f64, f64) {
    deltas(samples, from).fold((0.0, 0.0), |(d, u), x| (d + x.inc(tx).unwrap_or(0.0), u + x.inc(rx).unwrap_or(0.0)))
}

/// GET /api/site/top: APs and clients by traffic over the window.
pub async fn top(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let (from, _, _) = window(&q);
    let ap = q.mac.map(|m| m.to_string());
    // One AP's page lists only its clients: the APs are left out.
    let aps = if ap.is_some() {
        Vec::new()
    } else {
        with_site_vaps(&s, &q, move |vaps| {
            let mut aps: HashMap<String, (f64, f64)> = HashMap::new();
            for (ex, samples) in vaps.values() {
                let (d, u) = totals(samples, cols_at(VAP_COLS, BYTE_COLS), from);
                let e = aps.entry(ex[AP].clone()).or_default();
                e.0 += d;
                e.1 += u;
            }
            // Most traffic first (by MAC among equals); as with the clients, none without any.
            let mut aps: Vec<(String, (f64, f64))> = aps.into_iter().filter(|(_, (d, u))| d + u > 0.0).collect();
            aps.sort_by(|a, b| (b.1.0 + b.1.1).total_cmp(&(a.1.0 + a.1.1)).then_with(|| a.0.cmp(&b.0)));
            aps
        })
        .await?
    };
    // As many as the lists show: the Overview's 15, an AP page's 10.
    let listed = if ap.is_some() { 10 } else { 15 };
    let rises = window_client_rises(&s, &q).await?;
    let clients = busiest(risen_on(&rises.rises, ap.as_deref(), cols_at(&CLIENT_COLS, BYTE_COLS)), listed, |[d, u]| d + u);
    let live = s.live.read().unwrap();
    let ap_list: Vec<Value> = aps.iter().map(|(mac, (d, u))| json!({ "name": ap_name(&live, mac), "mac": mac, "download_bytes": d, "upload_bytes": u })).collect();
    let cl_list: Vec<Value> = clients.iter().map(|(mac, [d, u])| listed_client(&s, &live, mac, |view| json!({ "connected": view.is_some_and(|c| c.connected), "download_bytes": d, "upload_bytes": u }))).collect();
    Ok(Json(json!({ "aps": ap_list, "clients": cl_list })))
}

/// The client counters [`top`] and [`multicast`] add up, in the order of a
/// client's sums ([`ClientRises`]).
const CLIENT_COLS: [&str; 4] = ["tx_bytes", "rx_bytes", "mcast_tx_pkts", "mcast_rx_pkts"];

/// Per client, what its counters ([`CLIENT_COLS`]) rose by over a window on each AP it was on.
pub(crate) type ClientRises = HashMap<String, Vec<(String, [f64; 4])>>;

/// What a window of client samples adds up to ([`client_window`]): what each client's counters
/// rose by per AP, and per AP and band its retries by signal ([`SignalKey`]) and its
/// satisfaction by Wi-Fi generation ([`GenKey`]).
#[derive(Default)]
pub(crate) struct ClientWindow {
    pub rises: ClientRises,
    pub signal: HashMap<SignalKey, SignalSums>,
    pub generations: HashMap<GenKey, GenSums>,
}

/// An AP, a band and a signal category ([`signal_category`]).
pub(crate) type SignalKey = (String, String, u8);

/// The clients' TX retries, attempts and drops in one [`SignalKey`] (the steps with attempt
/// counters only: none without such a step), and their seconds there (every step's).
#[derive(Default, Debug, Clone, Copy, PartialEq)]
pub(crate) struct SignalSums {
    pub retries: Option<Retries>,
    pub secs: f64,
}

/// An AP, a band and a Wi-Fi generation ([`generation`]).
pub(crate) type GenKey = (String, String, &'static str);

/// The satisfaction samples of one [`GenKey`] (their sum and number), and of how many clients.
#[derive(Default, Debug, Clone)]
pub(crate) struct GenSums {
    pub sum: f64,
    pub n: usize,
    pub clients: std::collections::HashSet<String>,
}

/// A client signal's category, as the official controller files its retries: the upper edge of
/// the 10 dB band below 0 dBm it falls in, 40 (above -40 dBm) to 80 (-70 to -79), and 90 for
/// -80 dBm and weaker. Each band holds its upper edge: -50 dBm is in 60, and a roll-up's average
/// of -49.5 in 50 (the page's labels are at whole dBm).
pub(crate) fn signal_category(signal: f64) -> u8 {
    match -signal {
        s if s < 40.0 => 40,
        s if s < 50.0 => 50,
        s if s < 60.0 => 60,
        s if s < 70.0 => 70,
        s if s < 80.0 => 80,
        _ => 90,
    }
}

/// A client's Wi-Fi generation, from the newest standard it uses (`model::ClientSample::wifi_gen`)
/// on its band, as the official controller names it for its per-generation figures, which go
/// from Wi-Fi 4 to 7: 802.11ac counts on 5 and 6 GHz only (a 2.4 GHz client that has it uses
/// 802.11n there). Older ones have none.
pub(crate) fn generation(wifi_gen: &str, radio: &str) -> Option<&'static str> {
    Some(match wifi_gen {
        "be" => "WIFI_7",
        "ax" => "WIFI_6",
        "ac" if radio != "ng" => "WIFI_5",
        "ac" | "n" => "WIFI_4",
        _ => return None,
    })
}

/// How long after a client was last listed the official controller keeps the counters its next
/// listing is stepped from (its last-known stats of a client expire 300 s after they were last
/// read): a raw step of a client longer than that adds nothing to the retries by signal, nor its
/// time ([`client_window`]), as the official's next listing of the client counts none.
const CLIENT_STATS_KEPT: Ts = 300;

/// The counters a client's steps are read for: [`CLIENT_COLS`], then [`Retries::COLS`], then the
/// packets (of [`ASSOCIATION_COLS`] only).
const STEP_COLS: [&str; 9] = ["tx_bytes", "rx_bytes", "mcast_tx_pkts", "mcast_rx_pkts", "tx_retries", "wifi_tx_attempts", "wifi_tx_dropped", "tx_packets", "rx_packets"];

/// The counters of [`STEP_COLS`] that a client's association with its AP keeps, so that one going
/// down is a new association ([`client_window`]): not the multicast totals, the sums over the
/// multicast types the AP lists for the client, which go down when it stops listing one.
const ASSOCIATION_COLS: [&str; 7] = ["tx_bytes", "rx_bytes", "tx_packets", "rx_packets", "tx_retries", "wifi_tx_attempts", "wifi_tx_dropped"];

/// Every client's samples of a tier in a window, in time order and at one time by client: the
/// `ts` index's own order, as it holds the table's key (`mac`, `ts`) after `ts`. A client has one
/// row a second, of one AP (the writer's row of a second AP at the same second replaces the
/// first's), and [`client_window`] walks each client's rows on its own, so rows at one time come in
/// a fixed order that changes nothing.
fn client_rises_sql(suffix: &str) -> String {
    format!("SELECT mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, {} FROM client_stats{suffix} WHERE ts >= ?1 AND ts <= ?2 ORDER BY ts, mac", STEP_COLS.join(", "))
}

/// What each client's counters rose by from `from` to `to`, per AP ([`client_window`]).
#[cfg(test)]
pub(crate) fn client_rises(c: &Connection, tier: usize, from: Ts, to: Ts) -> anyhow::Result<ClientRises> {
    Ok(client_window(c, tier, from, to)?.rises)
}

/// What each client's counters rose by from `from` to `to`, per AP. A step counts
/// for the AP of its later sample. Rolled up, a counter is a total that goes on
/// across a move, so a step is taken between a client's consecutive samples
/// whichever AP each was on; a bucket's sample is of the AP that carried most of its
/// rise (`store::Table::total_counters`, `credit_hour` for an hour), not of one still listing the client. Raw, a client's counters are per association with one
/// AP (`store::Table::raw_per`), so a step is taken from its last sample on the same
/// AP: one that starts again on a move counts nothing, and an AP that still lists a
/// client gone to another counts only what it saw itself; a client back on an AP after
/// time on another counts nothing for the step to its new association there
/// (`store::same_association`). So is a step to a sample
/// rolled up before the tier's totals began (`store::totals_since`), which holds the
/// last value of whichever AP listed the client last. That last sample is looked
/// for among those read (from `look_behind` before the window), and for a client (or,
/// per AP, an AP) first read in the window in the two hours before it
/// (`Table::any_before_sql`, `Table::before_sql`), as the client's chart takes it
/// (`store::series`).
///
/// The same steps, with their seconds, are the retries by signal, as the official controller
/// adds a client's up per inform: each step's TX retries, attempts and drops (those with
/// attempt counters at both ends) and its seconds go to the AP, band and signal category
/// ([`signal_category`]) of its later sample. Its seconds are those since `from`, and rolled up
/// at most the tier's step (a row says the client was there in its bucket); its retries, attempts
/// and drops are the whole step's, the first step's too, as the official adds an inform's whole
/// delta to the stats of the interval the inform is in and reads a window's whole intervals. Raw, a step over
/// [`CLIENT_STATS_KEPT`], or one across a counter of the association that went down (a new one:
/// [`ASSOCIATION_COLS`]), adds nothing, so a client away is not counted for its time away. And each sample in the window with a
/// satisfaction and a Wi-Fi generation ([`generation`]) is one of its AP, band and generation's:
/// the official averages its clients' satisfaction per inform so (a roll-up's sample is the
/// client's average over the bucket, and counts once). A sample without an AP is in neither,
/// as [`density`] leaves it out. Nor, raw, is one of an AP that still lists a client gone to
/// another: as the live view keeps the AP of the newer association (`engine::left_out`), a
/// sample counts only when no other AP that listed the client in the last `store::AWAY_SECS`
/// began its listing later. Without the uptime, a listing's start is its first sample after a
/// gap over that or a counter of the association that went down (a new one), so the AP the client went
/// to is the one that began listing it last; one first read in the read's first `AWAY_SECS` (raw, the
/// read begins twice `AWAY_SECS` before the look-behind) may have been under way when the read began,
/// and is older than one that began later in the read, unless its association's counters rose after
/// the later one was first read while the later one's stood still (as those of an AP still listing a
/// client gone do not): then both count. Of two under way, the newer is the one whose counters rose
/// last so; with no difference, both count. (A roll-up's row is of one AP already.)
pub(crate) fn client_window(c: &Connection, tier: usize, from: Ts, to: Ts) -> anyhow::Result<ClientWindow> {
    const N: usize = STEP_COLS.len();
    /// A sample's time and counters.
    type Sample = (Ts, [Option<f64>; N]);
    /// A client's sums on one AP and band: its retries and seconds per signal category (in the
    /// order of [`SIGNAL_CATEGORIES`]), and its satisfaction samples' sum and number per Wi-Fi
    /// generation (of [`GENERATIONS`]).
    struct Band {
        radio: String,
        signal: [SignalSums; SIGNAL_CATEGORIES.len()],
        generations: [(f64, usize); GENERATIONS.len()],
    }
    /// A client on one AP: its latest sample there, its sums so far, its [`Band`]s, and raw,
    /// when the AP's current listing of it began (`Ts::MIN`: under way when the read began, or rolled up),
    /// when that listing was first read, and when a counter of its association last rose.
    struct On {
        ap: String,
        last: Option<Sample>,
        sums: [f64; 4],
        bands: Vec<Band>,
        since: Ts,
        first: Ts,
        rose: Option<Ts>,
    }
    impl On {
        /// Its sums on `radio`: a string is made only for a band new to it.
        fn band(&mut self, radio: &str) -> &mut Band {
            let i = self.bands.iter().position(|b| b.radio == radio).unwrap_or_else(|| {
                self.bands.push(Band { radio: radio.to_string(), signal: Default::default(), generations: Default::default() });
                self.bands.len() - 1
            });
            &mut self.bands[i]
        }
    }
    /// A client's latest sample and the AP it was on (its place in `on`); and each AP it was on.
    #[derive(Default)]
    struct Client {
        last: Option<Sample>,
        last_on: Option<usize>,
        on: Vec<On>,
    }
    let per_ap_until = store::totals_since(c, &store::CLIENT, tier)?;
    let mut clients: HashMap<String, Client> = HashMap::new();
    let mut stmt = c.prepare_cached(&client_rises_sql(TIERS[tier].suffix))?;
    // The statements for a client's earlier sample, on the same AP and on any, and for its AP; and where `STEP_COLS` are among its counters.
    let (mut before, mut any_before, mut last_of) = (None, None, None);
    let at = STEP_COLS.map(|col| store::CLIENT.counters.iter().position(|c| *c == col).expect("a counter of client_stats"));
    let association = ASSOCIATION_COLS.map(|col| STEP_COLS.iter().position(|c| *c == col).expect("a step counter"));
    // The first of the counters in each row.
    const FIRST: usize = 7;
    // From a sample before the window, so the first step in it is known; raw, from twice `AWAY_SECS`
    // before that too, so that a listing under way at the window's start is known to have begun when
    // it did, or else to have been under way in the read's first `AWAY_SECS` (one range read, not a
    // lookup per client and AP).
    let read_from = from - look_behind(tier) - if tier == 0 { 2 * store::AWAY_SECS } else { 0 };
    let mut rows = stmt.query([read_from, to])?;
    while let Some(r) = rows.next()? {
        let (mac, ts, ap_mac) = (r.get_ref(0)?.as_str()?, r.get::<_, Ts>(1)?, r.get_ref(2)?.as_str_or_null()?);
        let (radio, signal) = (r.get_ref(3)?.as_str_or_null()?, r.get::<_, Option<f64>>(4)?);
        let ap = ap_mac.unwrap_or_default();
        let mut now = [None; N];
        for (i, v) in now.iter_mut().enumerate() {
            *v = r.get(FIRST + i)?;
        }
        // Strings are made only for a new client, an AP new to it, or a band new to it there ([`On::band`]); the window's keys at the end, once per client.
        if !clients.contains_key(mac) {
            clients.insert(mac.to_string(), Client::default());
        }
        let cl = clients.get_mut(mac).expect("just added");
        let i = cl.on.iter().position(|o| o.ap == ap).unwrap_or_else(|| {
            cl.on.push(On { ap: ap.to_string(), last: None, sums: [0.0; 4], bands: Vec::new(), since: Ts::MIN, first: ts, rose: None });
            cl.on.len() - 1
        });
        let on = &mut cl.on[i];
        let per_ap = ts < per_ap_until;
        let sample = |r: &rusqlite::Row| {
            let mut then = [None; N];
            for (v, i) in then.iter_mut().zip(at) {
                *v = r.get(1 + i)?;
            }
            Ok((r.get::<_, Ts>(0)?, then))
        };
        let table = || format!("{}{}", store::CLIENT.name, TIERS[tier].suffix);
        if per_ap && on.last.is_none() && ts >= from {
            let stmt = match &mut before {
                Some(stmt) => stmt,
                None => before.insert(c.prepare_cached(&store::CLIENT.before_sql(&table()))?),
            };
            // A sample without an AP steps from one without (bound as NULL, which `IS` matches).
            on.last = rusqlite::OptionalExtension::optional(stmt.query_row(rusqlite::params![ts, mac, ap_mac], sample))?;
        } else if !per_ap && cl.last.is_none() && ts >= from {
            let stmt = match &mut any_before {
                Some(stmt) => stmt,
                None => any_before.insert(c.prepare_cached(&store::CLIENT.any_before_sql(&table()))?),
            };
            cl.last = rusqlite::OptionalExtension::optional(stmt.query_row(rusqlite::params![ts, mac], sample))?;
        }
        // Whether a counter of the association went down since `prev`: it started again.
        let restarted = |prev: &[Option<f64>; N]| association.iter().any(|&k| prev[k].zip(now[k]).is_some_and(|(p, v)| v < p));
        // Raw, the AP's listing of the client begins at its first sample, after a gap over `AWAY_SECS`, or at a new
        // association; one first read in the read's first `AWAY_SECS` may have been under way before it, and began at an unknown time.
        // A listing that begins is first read then, and its counters have not risen yet: an earlier listing's reads are not its.
        if tier == 0 {
            match on.last {
                None if ts >= read_from + store::AWAY_SECS => (on.since, on.first, on.rose) = (ts, ts, None),
                None => {}
                Some((pt, prev)) if ts - pt > store::AWAY_SECS || restarted(&prev) => (on.since, on.first, on.rose) = (ts, ts, None),
                Some((_, prev)) if association.iter().any(|&k| prev[k].zip(now[k]).is_some_and(|(p, v)| v > p)) => on.rose = Some(ts),
                Some(_) => {}
            }
        }
        let (since, first, rose) = (on.since, on.first, on.rose);
        // Whether counters that last rose at `r` rose after a listing first read at `first`, whose own last rose at `own`, and since it did.
        let rose_over = |r: Option<Ts>, first: Ts, own: Option<Ts>| r.is_some_and(|r| r > first && own.is_none_or(|own| r > own));
        // An AP that lists the client in an older association than another AP still listing it is not where the client is. Of two
        // listings under way at the read's start, the newer is the one whose association's counters rose last, while the other was
        // listed and its own stood still (as an AP's that still lists a client gone do); without a difference, both count. One that
        // began inside the read is newer than one under way, unless the one under way rose so over it: then both count.
        let newer = |o: &On| match (tier, since, o.since) {
            (0, Ts::MIN, Ts::MIN) => rose_over(o.rose, first, rose),
            (0, Ts::MIN, _) => !rose_over(rose, o.first, o.rose),
            _ => o.since > since,
        };
        let newest = !cl.on.iter().any(|o| newer(o) && o.last.is_some_and(|(t, _)| ts - t <= store::AWAY_SECS));
        let on = &mut cl.on[i];
        if ts >= from
            && newest
            && let (Some(_), Some(radio), Some(sat), Some(wifi_gen)) = (ap_mac, radio, r.get::<_, Option<f64>>(5)?, r.get_ref(6)?.as_str_or_null()?)
            && let Some(g) = generation(wifi_gen, radio)
        {
            let e = &mut on.band(radio).generations[GENERATIONS.iter().position(|k| *k == g).expect("a generation")];
            *e = (e.0 + sat, e.1 + 1);
        }
        let before = if per_ap { on.last } else { cl.last };
        if let Some((pt, prev)) = before.filter(|(pt, _)| ts >= from && interval(*pt, ts).is_some()) {
            // On the raw tier, of another AP since: as the client's sample before this one was (read, or else looked up).
            let moved = || -> anyhow::Result<bool> {
                Ok(match cl.last_on {
                    Some(j) => j != i,
                    None => {
                        let stmt = match &mut last_of {
                            Some(stmt) => stmt,
                            None => last_of.insert(c.prepare_cached(&store::CLIENT.last_of_sql(&table()))?),
                        };
                        let last: Option<Option<String>> = rusqlite::OptionalExtension::optional(stmt.query_row(rusqlite::params![ts, mac], |r| r.get(0)))?;
                        last.is_some_and(|l| l.as_deref() != ap_mac)
                    }
                })
            };
            if tier != 0 || store::same_association(pt, ts, moved)? {
                let step: [Option<f64>; N] = std::array::from_fn(|k| prev[k].zip(now[k]).map(|(p, v)| increase(p, v)));
                for (sum, step) in on.sums.iter_mut().zip(step) {
                    *sum += step.unwrap_or(0.0);
                }
                // Raw, a step after the official's last counters of the client are gone, or across a
                // counter that started again (a new association), is in none of the retries by signal.
                let anew = tier == 0 && (ts - pt > CLIENT_STATS_KEPT || restarted(&prev));
                // Any signal is filed, one of 0 or above under the first category, as the official files a client's step by
                // its signal on each inform; the density, as the official's, keeps only signals below 0.
                if !anew && newest && let (Some(_), Some(radio), Some(signal)) = (ap_mac, radio, signal) {
                    let e = &mut on.band(radio).signal[SIGNAL_CATEGORIES.iter().position(|c| *c == signal_category(signal)).expect("a category")];
                    // From the window's start on, and rolled up no more than the row's bucket: the client was there in it, not since its row before.
                    e.secs += (ts - pt.max(from)).min(if tier == 0 { Ts::MAX } else { TIERS[tier].step }) as f64;
                    // The whole step's, as the official's whole delta of an inform is in the window that has the inform; none
                    // across a counter that started again (rolled up, a row of before roll-ups kept totals), as raw.
                    if let (Some(retries), Some(attempts)) = (step[4], step[5]) && !restarted(&prev) {
                        *e.retries.get_or_insert_default() += Retries { retries, attempts, dropped: step[6].unwrap_or(0.0) };
                    }
                }
            }
        }
        on.last = Some((ts, now));
        cl.last = Some((ts, now));
        cl.last_on = Some(i);
    }
    // Each client's sums go into the window's once, under its AP and band.
    let mut out = ClientWindow::default();
    for (mac, cl) in clients {
        let mut rises = Vec::with_capacity(cl.on.len());
        for On { ap, sums, bands, .. } in cl.on {
            for b in bands {
                for (cat, e) in SIGNAL_CATEGORIES.iter().zip(b.signal).filter(|(_, e)| *e != SignalSums::default()) {
                    *out.signal.entry((ap.clone(), b.radio.clone(), *cat)).or_default() += e;
                }
                for (g, (sum, n)) in GENERATIONS.iter().zip(b.generations).filter(|(_, (_, n))| *n > 0) {
                    let o = out.generations.entry((ap.clone(), b.radio.clone(), g)).or_default();
                    (o.sum, o.n) = (o.sum + sum, o.n + n);
                    o.clients.insert(mac.clone());
                }
            }
            rises.push((ap, sums));
        }
        out.rises.insert(mac, rises);
    }
    Ok(out)
}

/// [`client_window`] over the query's window: read once for the views that read
/// clients' samples ([`top`], [`multicast`], [`client_quality`]), site-wide and one AP's alike
/// (an AP's view keeps that AP's share: [`risen_on`]), and kept as a view's read is (see [`memo_read`]).
async fn window_client_rises(s: &AppState, q: &RangeQuery) -> Result<std::sync::Arc<ClientWindow>, ApiError> {
    let (from, to, tier) = window(q);
    memo_read(s, Db::Metrics, "client-rises", &q.read_by(false), tier, move |c| client_window(c, tier, from, to)).await
}

/// Per client, what the counters at `cols` of [`CLIENT_COLS`] rose by on `ap`, or on every AP.
fn risen_on<'a, const N: usize>(rises: &'a ClientRises, ap: Option<&str>, cols: [usize; N]) -> HashMap<&'a str, [f64; N]> {
    let sum = |on: &[(String, [f64; 4])]| {
        let mut sum = [0.0; N];
        for (_, risen) in on.iter().filter(|(a, _)| ap.is_none_or(|ap| ap == a)) {
            for (s, c) in sum.iter_mut().zip(cols) {
                *s += risen[c];
            }
        }
        sum
    };
    rises.iter().map(|(mac, on)| (mac.as_str(), sum(on))).collect()
}

/// The `n` clients with the most of what `amount` counts (none without any),
/// most first and by MAC among equals.
fn busiest<T>(per: HashMap<&str, T>, n: usize, amount: impl Fn(&T) -> f64) -> Vec<(String, T)> {
    let mut list: Vec<(&str, T)> = per.into_iter().filter(|(_, t)| amount(t) > 0.0).collect();
    list.sort_by(|a, b| amount(&b.1).total_cmp(&amount(&a.1)).then_with(|| a.0.cmp(b.0)));
    list.truncate(n);
    list.into_iter().map(|(m, t)| (m.to_string(), t)).collect()
}

/// A client of a top list: its MAC, name and vendor, and the fields of `more`
/// (given what it reports now, if anything).
fn listed_client(s: &AppState, live: &Live, mac: &str, more: impl FnOnce(Option<&ClientView>) -> Value) -> Value {
    let m: Option<inform::Mac> = mac.parse().ok();
    let view = m.and_then(|m| live.clients.get(&m));
    let mut out = json!({ "mac": mac, "name": client_name(live, m), "vendor": m.and_then(|m| s.vendors.lookup(&m)) });
    if let (Value::Object(o), Value::Object(more)) = (&mut out, more(view)) {
        o.extend(more);
    }
    out
}

/// TX retries, attempts and drops (counter increases, or per-second rates),
/// from which every view and the alerts work out a TX retry rate.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub(crate) struct Retries {
    pub retries: f64,
    pub attempts: f64,
    pub dropped: f64,
}

impl Retries {
    /// The counters, in the order [`Retries::of`] takes their columns.
    pub const COLS: [&'static str; 3] = ["tx_retries", "wifi_tx_attempts", "wifi_tx_dropped"];

    /// An interval's retries, attempts and drops, read with `read` ([`Delta::inc`]
    /// or [`Delta::rate`]) from their columns `at` (see [`Retries::COLS`]). `None`
    /// without attempt counters (data from older versions): left out, not read as 100 %;
    /// nor where one of them went down ([`Delta::fell`]: they started again, and what was
    /// sent over the interval is unknown), where one that sent nothing is 0 %.
    pub fn of<'a>(d: &Delta<'a>, at: [usize; 3], read: fn(&Delta<'a>, usize) -> Option<f64>) -> Option<Retries> {
        if at.iter().any(|&c| d.fell(c)) {
            return None;
        }
        let (Some(retries), Some(attempts)) = (read(d, at[0]), read(d, at[1])) else { return None };
        Some(Retries { retries, attempts, dropped: read(d, at[2]).unwrap_or(0.0) })
    }

    /// The TX retry rate as the share of all transmissions: retries / (retries +
    /// attempts + dropped); 0 when nothing was sent, as the official controller's rate
    /// of nothing is. Only counters that are missing or started again ([`Retries::of`]) have no rate.
    pub fn pct(self) -> f64 {
        let all = self.retries + self.attempts + self.dropped;
        if all > 0.0 { 100.0 * self.retries / all } else { 0.0 }
    }
}

impl std::ops::AddAssign for SignalSums {
    fn add_assign(&mut self, o: SignalSums) {
        if let Some(r) = o.retries {
            *self.retries.get_or_insert_default() += r;
        }
        self.secs += o.secs;
    }
}

impl std::ops::AddAssign for Retries {
    fn add_assign(&mut self, o: Retries) {
        self.retries += o.retries;
        self.attempts += o.attempts;
        self.dropped += o.dropped;
    }
}

/// The text columns [`retry_totals`] reads an SSID's AP and band from, at
/// [`AP`] and [`BAND`]: the start of the `extra` of the [`Spec`] its counters
/// are loaded with.
pub(crate) const AP_BAND: [&str; 2] = ["ap_mac", "radio"];

/// Retries, attempts and drops summed per (AP, band) from SSID counters
/// loaded with an `extra` that starts with [`AP_BAND`] (`at`: the columns of [`Retries::COLS`]).
/// An SSID without attempt counters in the window is left out.
pub(crate) fn retry_totals(vaps: &Loaded, at: [usize; 3], from: Ts) -> HashMap<(&str, &str), Retries> {
    let mut out: HashMap<(&str, &str), Retries> = HashMap::new();
    for (ex, samples) in vaps.values() {
        let mut t: Option<Retries> = None;
        for x in deltas(samples, from).filter_map(|d| Retries::of(&d, at, Delta::inc)) {
            *t.get_or_insert_default() += x;
        }
        if let Some(t) = t {
            *out.entry((ex[AP].as_str(), ex[BAND].as_str())).or_default() += t;
        }
    }
    out
}

/// Bytes both ways, in the order `totals` reads them.
const BYTE_COLS: [&str; 2] = ["tx_bytes", "rx_bytes"];

/// The client signals in one tier, for [`density`]: in time order (the `ts`
/// index's own), so that each report is summed up once all its signals are read.
fn density_sql(suffix: &str) -> String {
    format!("SELECT ts, ap_mac, radio, signal FROM client_stats{suffix} WHERE ts >= ?1 AND ts <= ?2 AND signal < 0 AND ap_mac IS NOT NULL ORDER BY ts")
}

/// GET /api/site/density: how well each AP's weakest clients hear it. Per
/// report, the average signal of the weaker half of an AP's clients (per
/// band and overall), averaged over the window.
pub async fn density(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let (from, to, tier) = window(&q);
    let suffix = TIERS[tier].suffix;
    // Worked out where the data is read, off the async workers and the live lock.
    let signals = memo_read(&s, Db::Metrics, "density", &q.read_by(false), tier, move |c| {
        let mut stmt = c.prepare_cached(&density_sql(suffix))?;
        // The few AP and band names, each kept once; a group refers to them by place.
        let (mut names, mut index): (Vec<String>, HashMap<String, usize>) = Default::default();
        let mut name = |v: &str| match index.get(v) {
            Some(i) => *i,
            None => {
                names.push(v.to_string());
                index.insert(v.to_string(), names.len() - 1);
                names.len() - 1
            }
        };
        let all = name("all");
        let mut signals: Signals = HashMap::new();
        // The groups with signals at the report time being read.
        let (mut at, mut open): (Option<Ts>, Vec<(usize, usize)>) = (None, Vec::new());
        let mut rows = stmt.query([from, to])?;
        while let Some(r) = rows.next()? {
            let (ts, ap, radio, sig) = (r.get::<_, Ts>(0)?, name(r.get_ref(1)?.as_str()?), r.get_ref(2)?.as_str_or_null()?.map(&mut name), r.get::<_, f64>(3)?);
            if at != Some(ts) {
                for g in open.drain(..) {
                    signals.get_mut(&g).expect("opened").close();
                }
                at = Some(ts);
            }
            for band in std::iter::once(all).chain(radio) {
                let g = signals.entry((ap, band)).or_default();
                if g.now.is_empty() {
                    open.push((ap, band));
                }
                g.now.push(sig);
            }
        }
        for g in open {
            signals.get_mut(&g).expect("opened").close();
        }
        Ok((signals, names))
    })
    .await?;
    let aps = with_site_vaps(&s, &q, move |vaps| density_of(&signals.0, &signals.1, vaps, from)).await?;
    let live = s.live.read().unwrap();
    let list: Vec<Value> = aps.iter().map(|(mac, groups)| json!({ "name": ap_name(&live, mac), "mac": mac, "bands": groups })).collect();
    Ok(Json(json!({ "aps": list })))
}

/// Client signals per (AP, band), by their places in a list of names; each
/// also counts under the band "all".
type Signals = HashMap<(usize, usize), Reports>;

/// One AP and band's client signals, summed up report by report.
#[derive(Default)]
struct Reports {
    /// Every signal, summed, and how many.
    sum: f64,
    n: usize,
    /// Per report, the average of its weaker half, summed.
    weakest: f64,
    reports: usize,
    /// The signals of the report being read.
    now: Vec<f64>,
}

impl Reports {
    /// Adds the report being read.
    fn close(&mut self) {
        if self.now.is_empty() {
            return;
        }
        self.sum += self.now.iter().sum::<f64>();
        self.n += self.now.len();
        self.now.sort_by(f64::total_cmp);
        let half = (self.now.len() / 2).max(1);
        self.weakest += self.now[..half].iter().sum::<f64>() / half as f64;
        self.reports += 1;
        self.now.clear();
    }
}

/// [`density`] per AP, from the client signals and the VAPs' counters ([`VAP_COLS`]).
fn density_of(signals: &Signals, names: &[String], vaps: &Loaded, from: Ts) -> Vec<(String, Vec<Value>)> {
    // Traffic share per band among APs, and retries.
    let at = cols_at(VAP_COLS, BYTE_COLS);
    let mut bytes: HashMap<(&str, &str), f64> = HashMap::new();
    for (ex, samples) in vaps.values() {
        let (d, u) = totals(samples, at, from);
        for band in ["all", ex[BAND].as_str()] {
            *bytes.entry((ex[AP].as_str(), band)).or_default() += d + u;
        }
    }
    let mut retries = retry_totals(vaps, cols_at(VAP_COLS, Retries::COLS), from);
    let per_band: Vec<(&str, Retries)> = retries.iter().map(|((ap, _), t)| (*ap, *t)).collect();
    for (ap, t) in per_band {
        *retries.entry((ap, "all")).or_default() += t;
    }
    let mut band_total: HashMap<&str, f64> = HashMap::new();
    for ((_, b), v) in &bytes {
        *band_total.entry(b).or_default() += v;
    }
    // By AP, then band.
    let mut signals: Vec<((&str, &str), &Reports)> = signals.iter().map(|(&(ap, band), r)| ((names[ap].as_str(), names[band].as_str()), r)).collect();
    signals.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut out: Vec<(String, Vec<Value>)> = Vec::new();
    for ((ap, band), &Reports { sum, n, weakest, reports: count, .. }) in signals {
        let traffic = bytes.get(&(ap, band)).copied().unwrap_or(0.0);
        let total = band_total.get(band).copied().unwrap_or(0.0);
        let retry = retries.get(&(ap, band)).map(|r| r.pct());
        let group = json!({
            "band": band,
            "weakest_signal": (weakest / count.max(1) as f64).round(),
            "signal_avg": (sum / n.max(1) as f64).round(),
            "clients": ((n as f64 / count.max(1) as f64) * 10.0).round() / 10.0,
            "traffic_pct": if total > 0.0 { 100.0 * traffic / total } else { 0.0 },
            "tx_retry_pct": retry,
        });
        match out.last_mut() {
            Some((a, groups)) if a == ap => groups.push(group),
            _ => out.push((ap.to_string(), vec![group])),
        }
    }
    out
}

/// GET /api/site/retries: each AP radio's TX retry rate over the window (0 for a
/// radio that sent nothing; one whose SSIDs had no attempt counters is left out).
pub async fn retries(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let (from, _, _) = window(&q);
    // By AP and band.
    let totals = with_site_vaps(&s, &q, move |vaps| {
        let mut totals: Vec<((String, String), Retries)> =
            retry_totals(vaps, cols_at(VAP_COLS, Retries::COLS), from).into_iter().map(|((ap, band), t)| ((ap.to_string(), band.to_string()), t)).collect();
        totals.sort_by(|a, b| a.0.cmp(&b.0));
        totals
    })
    .await?;
    let live = s.live.read().unwrap();
    let out: Vec<Value> = totals
        .iter()
        .map(|((ap, band), t)| {
            json!({ "name": ap_name(&live, ap), "mac": ap, "radio": band, "tx_retry_pct": t.pct() })
        })
        .collect();
    Ok(Json(Value::Array(out)))
}

/// The signal categories ([`signal_category`]), strongest first.
const SIGNAL_CATEGORIES: [u8; 6] = [40, 50, 60, 70, 80, 90];

/// Wi-Fi generations ([`generation`]), newest first.
const GENERATIONS: [&str; 4] = ["WIFI_7", "WIFI_6", "WIFI_5", "WIFI_4"];

/// To a tenth, as the official controller rounds its percentages.
fn tenth(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// GET /api/site/client-quality: over the window (all APs, or one with `mac`), per band and
/// for all bands (`radio` "all"), the clients' TX retry rate by signal category and the share
/// of their time in each (`signal`: the six categories of [`signal_category`], strongest
/// first, of each band clients were on), and their average satisfaction by Wi-Fi generation
/// (`generations`: newest first, those with clients). As the official controller weights them:
/// retries, attempts and drops summed per category, time as client-seconds, satisfaction per
/// client sample ([`client_window`]); percentages to a tenth. A category without attempt
/// counters (data from before they were kept) has no rate.
pub async fn client_quality(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let ap = q.mac.map(|m| m.to_string());
    let w = window_client_rises(&s, &q).await?;
    Ok(Json(quality(&w, ap.as_deref())))
}

/// [`client_quality`]'s answer from a window's sums, of every AP or of `ap`.
fn quality(w: &ClientWindow, ap: Option<&str>) -> Value {
    let mine = |a: &str| ap.is_none_or(|ap| ap == a);
    let mut radios: Vec<&str> = w.signal.keys().map(|k| k.1.as_str()).chain(w.generations.keys().map(|k| k.1.as_str())).collect();
    radios.sort_unstable();
    radios.dedup();
    let mut signal = Vec::new();
    let mut generations = Vec::new();
    for radio in std::iter::once("all").chain(radios) {
        let on = |r: &str| radio == "all" || r == radio;
        let per: Vec<SignalSums> = SIGNAL_CATEGORIES
            .iter()
            .map(|cat| {
                let mut sum = SignalSums::default();
                for (_, e) in w.signal.iter().filter(|((a, r, c), _)| mine(a) && on(r) && c == cat) {
                    sum += *e;
                }
                sum
            })
            .collect();
        let secs: f64 = per.iter().map(|e| e.secs).sum();
        if secs > 0.0 {
            for (cat, e) in SIGNAL_CATEGORIES.iter().zip(&per) {
                signal.push(json!({ "radio": radio, "category": cat, "time_pct": tenth(100.0 * e.secs / secs), "tx_retry_pct": e.retries.map(|r| tenth(r.pct())) }));
            }
        }
        for g in GENERATIONS {
            let mut sum = GenSums::default();
            for (_, e) in w.generations.iter().filter(|((a, r, k), _)| mine(a) && on(r) && *k == g) {
                (sum.sum, sum.n) = (sum.sum + e.sum, sum.n + e.n);
                sum.clients.extend(e.clients.iter().cloned());
            }
            if sum.n > 0 {
                generations.push(json!({ "radio": radio, "generation": g, "clients": sum.clients.len(), "satisfaction": (sum.sum / sum.n as f64).round() }));
            }
        }
    }
    json!({ "signal": signal, "generations": generations })
}

/// GET /api/site/multicast: multicast and broadcast by traffic type over time
/// (all APs, or one with `mac`), and the 8 clients with the most multicast
/// traffic (as many as its table shows). `tx` is what the APs delivered to clients, `rx` what clients sent.
pub async fn multicast(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let (from, to, tier) = window(&q);
    let bucket = chart_bucket(&s, &q.read_by(true), from, to, tier).await?;
    let ap = q.mac.map(|m| m.to_string());
    let of = ap.clone();
    // Kept by the bucket too, as the series are bucketed in the read.
    let got = crate::series::memo_read_in(&s, Db::Metrics, "multicast", &q.read_by(true), bucket, tier, move |c| {
        let step = TIERS[tier].step;
        // From a little before the window: what each sample covers starts before it.
        let rows = mcast_rows(c, tier, of.as_deref(), from - if step > 0 { step } else { MCAST_GAP }, to)?;
        Ok(mcast_types(&rows, from, to, bucket, step))
    })
    .await?;
    let (ts, types) = &*got;
    // Most packets first, as many as the list shows.
    let rises = window_client_rises(&s, &q).await?;
    let clients = busiest(risen_on(&rises.rises, ap.as_deref(), cols_at(&CLIENT_COLS, ["mcast_tx_pkts", "mcast_rx_pkts"])), 8, |t| t[0] + t[1]);
    let live = s.live.read().unwrap();
    let list: Vec<Value> = clients
        .iter()
        .map(|(mac, t)| {
            listed_client(&s, &live, mac, |view| {
                let mc = view.and_then(|v| v.sample.multicast.as_ref());
                json!({
                    "ap": view.and_then(|v| ap_name_of(&live, &v.sample.ap_mac)), "tx_pkts": t[0].round(), "rx_pkts": t[1].round(),
                    "services": mc.map(|m| m.services.clone()).unwrap_or_default(),
                    "delivery": mc.and_then(|m| m.delivery()),
                    "memberships": mc.map_or(0, |m| m.memberships.len()),
                })
            })
        })
        .collect();
    Ok(Json(json!({ "ts": ts, "types": types, "clients": list })))
}

use crate::engine::MCAST_GAP;

/// One AP's multicast sample of one type: (AP, type, time, [tx pps, rx pps]).
type McastRow = (String, String, Ts, [f64; 2]);

/// The statements [`mcast_rows`] reads a tier of `mcast_stats` with: the APs it
/// holds, the types it holds of the AP `?1` (each a step through the table's key
/// per name, as [`bssids_of`] walks the BSSIDs), and the samples of the AP `?3`
/// and type `?4` from `?1` to `?2`, oldest first.
fn mcast_sql(suffix: &str) -> [String; 3] {
    let t = format!("mcast_stats{suffix}");
    [
        format!(
            "WITH RECURSIVE a(mac) AS (
                SELECT (SELECT MIN(mac) FROM {t})
                UNION ALL SELECT (SELECT MIN(mac) FROM {t} WHERE mac > a.mac) FROM a WHERE a.mac IS NOT NULL)
             SELECT mac FROM a WHERE mac IS NOT NULL"
        ),
        format!(
            "WITH RECURSIVE k(type) AS (
                SELECT (SELECT MIN(type) FROM {t} WHERE mac = ?1)
                UNION ALL SELECT (SELECT MIN(type) FROM {t} WHERE mac = ?1 AND type > k.type) FROM k WHERE k.type IS NOT NULL)
             SELECT type FROM k WHERE type IS NOT NULL"
        ),
        format!("SELECT ts, tx_pps, rx_pps FROM {t} WHERE mac = ?3 AND type = ?4 AND ts >= ?1 AND ts <= ?2 ORDER BY ts"),
    ]
}

/// The multicast samples of a tier from `from` to `to`, of one AP or of all,
/// ordered by AP, type and time. Each AP's types are named to SQLite, so that it
/// searches the table's whole key (AP, type, time) and reads the window's rows
/// only, already in order: asked for an AP alone it steps through every row the
/// tier keeps of that AP, and for the window alone it sorts what it finds.
fn mcast_rows(c: &Connection, tier: usize, ap: Option<&str>, from: Ts, to: Ts) -> rusqlite::Result<Vec<McastRow>> {
    let [aps, types, samples] = mcast_sql(TIERS[tier].suffix);
    let aps: Vec<String> = match ap {
        Some(ap) => vec![ap.to_string()],
        None => c.prepare_cached(&aps)?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
    };
    let (mut types, mut samples) = (c.prepare_cached(&types)?, c.prepare_cached(&samples)?);
    let mut rows = Vec::new();
    for mac in aps {
        for kind in types.query_map([&mac], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()? {
            let mut found = samples.query(rusqlite::params![from, to, mac, kind])?;
            while let Some(r) = found.next()? {
                let rate = |i: usize| r.get::<_, Option<f64>>(i).map(|v| v.unwrap_or(0.0));
                rows.push((mac.clone(), kind.clone(), r.get(0)?, [rate(1)?, rate(2)?]));
            }
        }
    }
    Ok(rows)
}

/// The bucket times, and per type the packet rates each way per bucket (the
/// average per AP within the bucket, summed over APs) and the packets over
/// the window, from the samples ordered by AP, type and time.
/// A total counts each sample's rate over the time it covers within the
/// window: a raw sample (`step` 0) the time since the one before it (at most
/// [`MCAST_GAP`]; the first of a series, with nothing before it, none), a
/// rolled-up one its `step`-second bucket. Samples before `from` only count
/// for the part of the window they cover.
fn mcast_types(rows: &[McastRow], from: Ts, to: Ts, bucket: Ts, step: Ts) -> (Vec<Ts>, serde_json::Map<String, Value>) {
    // type -> bucket -> AP -> (sum of rates, samples)
    type PerAp<'a> = HashMap<&'a str, ([f64; 2], f64)>;
    let mut acc: BTreeMap<&str, BTreeMap<Ts, PerAp>> = BTreeMap::new();
    let mut totals: HashMap<&str, [f64; 2]> = HashMap::new();
    for (i, (mac, kind, ts, r)) in rows.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| &rows[j]).filter(|p| p.0 == *mac && p.1 == *kind).map(|p| p.2);
        let (start, end) = if step > 0 { (*ts, ts + step) } else { (prev.map_or(*ts, |p| p.max(ts - MCAST_GAP)), *ts) };
        let covered = (end.min(to) - start.max(from)).max(0) as f64;
        for (a, b) in totals.entry(kind.as_str()).or_default().iter_mut().zip(r) {
            *a += b * covered;
        }
        if *ts < from {
            continue;
        }
        let e = acc.entry(kind.as_str()).or_default().entry(ts - ts % bucket).or_default().entry(mac.as_str()).or_default();
        for (a, b) in e.0.iter_mut().zip(r) {
            *a += b;
        }
        e.1 += 1.0;
    }
    let ts: Vec<Ts> = acc.values().flat_map(|b| b.keys().copied()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let mut types = serde_json::Map::new();
    for (kind, buckets) in &acc {
        // Average per AP within the bucket, summed over APs.
        let series = |i: usize| -> Vec<f64> { ts.iter().map(|t| buckets.get(t).map_or(0.0, |aps| aps.values().map(|(r, n)| r[i] / n.max(1.0)).sum::<f64>())).collect() };
        let total = totals.get(kind).copied().unwrap_or_default();
        types.insert(
            kind.to_string(),
            json!({ "tx_pps": series(0), "rx_pps": series(1), "tx_pkts": total[0].round(), "rx_pkts": total[1].round() }),
        );
    }
    (ts, types)
}

/// Non-secret settings of a network from the imported controller settings,
/// read as the render reads them (its defaults, `"true"` as true; the VLAN its
/// clients are tagged with).
fn wlan_settings(state: Option<&Value>, essid: &str) -> Value {
    use crate::settings::{doc_by_id, docs};
    use apcfg::flag;
    let Some(state) = state else { return Value::Null };
    let Some(w) = docs(state, "wlanconf").find(|w| w["name"].as_str() == Some(essid)) else { return Value::Null };
    let network = w["networkconf_id"].as_str().and_then(|id| doc_by_id(state, "networkconf", id)).and_then(|n| n["name"].as_str());
    let security = crate::settings::security_label(w);
    let vlan = apcfg::ssid_vlan(state, crate::settings::site_id(state).unwrap_or_default(), w);
    json!({
        "enabled": flag(w, "enabled", true), "security": security, "hidden": flag(w, "hide_ssid", false), "guest": flag(w, "is_guest", false),
        "network": network, "vlan": vlan, "fast_roaming": flag(w, "fast_roaming_enabled", false), "bss_transition": flag(w, "bss_transition", true),
    })
}

/// GET /api/wlans: each Wi-Fi network (SSID): where it is broadcast, its
/// clients now, its experience score (unweighted mean of its SSIDs' scores,
/// as the official controller shows it), and over the window: peak clients,
/// traffic, TX retries, multicast share, client signal, what its MAC filter
/// refused and a time series.
pub async fn wlans(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let (from, to, tier) = window(&q);
    let bucket = chart_bucket(&s, &q.read_by(false), from, to, tier).await?;
    // The history, summed up per network.
    let per = with_site_vaps(&s, &q, move |vaps| wlan_history(vaps, from, bucket)).await?;
    // Now: per network, the APs and bands broadcasting it (online APs: one gone
    // away keeps its last report), clients and scores; copied, so that the live
    // lock is not held while the list is made.
    #[derive(Default)]
    struct Now {
        /// Where it is broadcast: an entry per SSID.
        broadcast: Vec<Value>,
        /// Its SSIDs' BSSIDs, in the order of `broadcast`.
        bssids: Vec<String>,
        bands: std::collections::BTreeSet<String>,
        /// The experience scores of its SSIDs with clients.
        scores: Vec<f64>,
    }
    let (mut now, connected, state) = {
        let live = s.live.read().unwrap();
        let mut now: BTreeMap<String, Now> = BTreeMap::new();
        for (mac, d) in live.devices.iter().filter(|(_, d)| d.online) {
            for v in &d.snapshot.vaps {
                let Some(e) = v.essid.as_deref().filter(|e| !e.is_empty()) else { continue };
                let n = now.entry(e.to_string()).or_default();
                n.broadcast.push(json!({ "ap": mac, "name": d.snapshot.ap.hostname, "radio": v.radio, "channel": v.channel, "bssid": v.bssid }));
                n.bssids.push(v.bssid.clone());
                if let Some(r) = &v.radio {
                    n.bands.insert(r.clone());
                }
                if let Some(x) = v.satisfaction.filter(|x| *x >= 0 && v.num_sta.unwrap_or(0) > 0) {
                    n.scores.push(x as f64);
                }
            }
        }
        // The clients connected now, per network (each client is listed once).
        let mut connected: HashMap<&str, usize> = HashMap::new();
        for e in live.connected_clients().filter_map(|(_, c)| c.sample.essid.as_deref()) {
            *connected.entry(e).or_default() += 1;
        }
        let connected: HashMap<String, usize> = connected.into_iter().map(|(e, n)| (e.to_string(), n)).collect();
        (now, connected, live.state.clone())
    };
    // How our own SSIDs are heard over the air (our APs scan each other).
    let own: Vec<String> = now.values().flat_map(|n| n.bssids.iter().cloned()).collect();
    let on_air: HashMap<String, String> = if own.is_empty() {
        HashMap::new()
    } else {
        read(&s.store, Db::Config, move |c| {
            // The BSSIDs as one JSON list: one statement whatever their number.
            let rows = c
                .prepare_cached(WLANS_ON_AIR)?
                .query_map([serde_json::to_string(&own)?], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows.into_iter().collect())
        })
        .await?
    };
    let mut names: std::collections::BTreeSet<String> = per.keys().cloned().collect();
    names.extend(now.keys().cloned());
    let mean = |v: &[f64]| (!v.is_empty()).then(|| (v.iter().sum::<f64>() / v.len() as f64).round());
    let list: Vec<Value> = names
        .into_iter()
        .map(|essid| {
            let Now { broadcast, bssids, bands, scores } = now.remove(&essid).unwrap_or_default();
            // The security our APs hear it with, from the first of its SSIDs heard.
            let heard = bssids.iter().find_map(|b| on_air.get(b));
            let clients = connected.get(&essid).copied().unwrap_or(0);
            let agg = per.get(&essid);
            let (ts, series_clients, down_bps, up_bps, peak) = agg.map_or((vec![], vec![], vec![], vec![], 0.0), |a| {
                let mut ts = vec![];
                let (mut cl, mut dn, mut up) = (vec![], vec![], vec![]);
                for (t, m) in &a.series {
                    ts.push(*t);
                    let (c, [d, u]) = bucket_total(m.values());
                    cl.push(c);
                    dn.push(d * 8.0);
                    up.push(u * 8.0);
                }
                let peak = cl.iter().copied().fold(0.0, f64::max);
                (ts, cl, dn, up, peak)
            });
            let retry = agg.and_then(|a| a.retry).map(Retries::pct);
            json!({
                "essid": essid,
                "settings": wlan_settings(state.as_deref(), &essid),
                "security_on_air": heard,
                "broadcast": broadcast,
                "bands": bands,
                "clients": clients,
                "peak_clients": peak.round().max(clients as f64),
                "satisfaction": mean(&scores),
                "satisfaction_avg": agg.and_then(|a| a.sat.get()).map(f64::round),
                "signal_avg": agg.and_then(|a| a.sig.get()).map(f64::round),
                "download_bytes": agg.map_or(0.0, |a| a.down), "upload_bytes": agg.map_or(0.0, |a| a.up),
                "tx_retry_pct": retry,
                "filter_rejections": agg.and_then(|a| a.rejected),
                "multicast_pct": agg.filter(|a| a.pkts > 0.0).map(|a| (100.0 * a.mcast / a.pkts).min(100.0)),
                "series": { "ts": ts, "clients": series_clients, "download_bps": down_bps, "upload_bps": up_bps },
            })
        })
        .collect();
    Ok(Json(json!({ "wlans": list })))
}

/// The security each of a JSON list of BSSIDs is heard with, newest last.
const WLANS_ON_AIR: &str = "SELECT bssid, security FROM neighbors WHERE security IS NOT NULL AND bssid IN (SELECT value FROM json_each(?1)) ORDER BY last_seen";

/// One SSID's share of a time bucket ([`activity`], [`WlanAgg::series`]):
/// rates per second, each summed over its intervals, and its clients.
#[derive(Clone, Copy)]
struct Bucket<const N: usize> {
    rates: [f64; N],
    intervals: f64,
    /// Clients, summed over its samples.
    clients: f64,
    samples: f64,
}

impl<const N: usize> Default for Bucket<N> {
    fn default() -> Self {
        Bucket { rates: [0.0; N], intervals: 0.0, clients: 0.0, samples: 0.0 }
    }
}

impl<const N: usize> Bucket<N> {
    /// Average clients, and each rate averaged over the intervals.
    fn averages(&self) -> (f64, [f64; N]) {
        let i = self.intervals.max(1.0);
        (self.clients / self.samples.max(1.0), self.rates.map(|r| r / i))
    }
}

/// The SSIDs' shares of a bucket, each averaged, then summed: clients and rates.
fn bucket_total<'a, const N: usize>(ssids: impl Iterator<Item = &'a Bucket<N>>) -> (f64, [f64; N]) {
    ssids.map(Bucket::averages).fold((0.0, [0.0; N]), |(mut c, mut r), (bc, br)| {
        c += bc;
        for (r, x) in r.iter_mut().zip(br) {
            *r += x;
        }
        (c, r)
    })
}

/// A running mean: (sum, count).
#[derive(Default, Clone, Copy)]
struct Mean(f64, usize);

impl Mean {
    fn add(&mut self, x: f64) {
        self.0 += x;
        self.1 += 1;
    }

    /// None without values.
    fn get(self) -> Option<f64> {
        (self.1 > 0).then(|| self.0 / self.1 as f64)
    }
}

/// One network's history in [`wlans`].
#[derive(Default)]
struct WlanAgg {
    down: f64,
    up: f64,
    pkts: f64,
    mcast: f64,
    sat: Mean,
    sig: Mean,
    /// bucket -> SSID (its place among the VAPs loaded) -> its share: bytes per second down and up
    series: BTreeMap<Ts, HashMap<usize, Bucket<2>>>,
    /// Retries, attempts and drops over all its SSIDs; none without attempt counters.
    retry: Option<Retries>,
    /// Probes and joins its APs' MAC filters refused; none without the counter.
    rejected: Option<f64>,
}

/// The VAPs' history ([`VAP_COLS`], with [`SITE_VAP_EXTRA`]) summed up per network.
fn wlan_history(vaps: &Loaded, from: Ts, bucket: Ts) -> BTreeMap<String, WlanAgg> {
    let [tx_bytes, rx_bytes, tx_packets, rx_packets, tx_mcast, rx_mcast, tx_bcast, rx_bcast, num_sta, satisfaction, signal] =
        cols_at(VAP_COLS, ["tx_bytes", "rx_bytes", "tx_packets", "rx_packets", "tx_mcast", "rx_mcast", "tx_bcast", "rx_bcast", "num_sta", "satisfaction", "avg_client_signal"]);
    let retry_at = cols_at(VAP_COLS, Retries::COLS);
    let [rejections] = cols_at(VAP_COLS, ["mac_filter_rejections"]);
    let mut per: BTreeMap<String, WlanAgg> = BTreeMap::new();
    for (vap, (ex, samples)) in vaps.values().enumerate() {
        let essid = &ex[ESSID];
        if essid.is_empty() {
            continue;
        }
        if !per.contains_key(essid) {
            per.insert(essid.clone(), WlanAgg::default());
        }
        let a = per.get_mut(essid).expect("just added");
        for d in deltas(samples, from) {
            let g = |i: usize| d.inc(i).unwrap_or(0.0);
            a.down += g(tx_bytes);
            a.up += g(rx_bytes);
            a.pkts += g(tx_packets) + g(rx_packets);
            a.mcast += g(tx_mcast) + g(rx_mcast) + g(tx_bcast) + g(rx_bcast);
            let e = a.series.entry(d.ts - d.ts % bucket).or_default().entry(vap).or_default();
            e.rates[0] += d.rate(tx_bytes).unwrap_or(0.0);
            e.rates[1] += d.rate(rx_bytes).unwrap_or(0.0);
            e.intervals += 1.0;
            if let Some(x) = Retries::of(&d, retry_at, Delta::inc) {
                *a.retry.get_or_insert_default() += x;
            }
            if let Some(x) = d.inc(rejections) {
                *a.rejected.get_or_insert_default() += x;
            }
        }
        for (t, v) in samples.since(from) {
            let e = a.series.entry(t - t % bucket).or_default().entry(vap).or_default();
            e.clients += v[num_sta].unwrap_or(0.0);
            e.samples += 1.0;
            // As "now": a score counts only while the SSID has clients.
            if let Some(x) = v[satisfaction].filter(|x| *x >= 0.0 && v[num_sta].unwrap_or(0.0) > 0.0) {
                a.sat.add(x);
            }
            if let Some(x) = v[signal].filter(|x| *x < -10.0) {
                a.sig.add(x);
            }
        }
    }
    per
}

/// One radio's averages over the window, as `radios` lists them.
#[derive(Default)]
struct RadioAvg {
    utilization: Option<f64>,
    interference: Option<f64>,
    retry_pct: Option<f64>,
    /// Bytes both ways over all its SSIDs.
    usage: f64,
    signal: Mean,
}

/// GET /api/rf/radios: each AP radio with its settings now and its averages
/// over the window (interference, utilisation, traffic, retries, signal).
pub async fn radios(State(s): State<AppState>, Query(q): Query<RangeQuery>) -> Result<Json<Value>, ApiError> {
    let (from, to, tier) = window(&q);
    // Airtime by AP and radio: SQLite averages each radio's samples in the window.
    let airtime = memo_read(&s, Db::Metrics, "radios", &q.read_by(false), tier, move |c| {
        let sql = format!("SELECT mac, radio, AVG(cu_total), AVG(cu_interf) FROM radio_stats{} WHERE ts >= ?1 AND ts <= ?2 GROUP BY mac, radio", TIERS[tier].suffix);
        let mut stmt = c.prepare_cached(&sql)?;
        let mut rows = stmt.query([from, to])?;
        let mut out: Vec<(String, String, Option<f64>, Option<f64>)> = Vec::new();
        while let Some(r) = rows.next()? {
            out.push((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
        }
        Ok(out)
    })
    .await?;
    // By AP, then radio: the SSIDs' figures, then the airtime.
    let mut avgs = with_site_vaps(&s, &q, move |vaps| radio_vap_avgs(vaps, from)).await?;
    for (ap, radio, utilization, interference) in airtime.iter() {
        let e = avgs.entry(ap.clone()).or_default().entry(radio.clone()).or_default();
        (e.utilization, e.interference) = (*utilization, *interference);
    }
    let live = s.live.read().unwrap();
    let mut out = Vec::new();
    // An AP gone offline keeps its last report: its radios are not on the air now.
    for (mac, d) in live.devices.iter().filter(|(_, d)| d.online) {
        let of_ap = avgs.get(&mac.to_string());
        for r in &d.snapshot.radios {
            let a = of_ap.and_then(|m| m.get(&r.radio));
            out.push(json!({
                "mac": mac, "name": d.snapshot.ap.hostname, "radio": r.radio, "channel": r.channel, "bw": r.bw,
                "tx_power": r.tx_power, "eirp": r.tx_power.zip(r.antenna_gain).map(|(p, g)| p + g),
                "clients": r.num_sta, "noise_floor": r.noise_floor,
                "avg_utilization": a.and_then(|a| a.utilization), "avg_interference": a.and_then(|a| a.interference), "tx_retry_pct": a.and_then(|a| a.retry_pct),
                "usage_bytes": a.map_or(0.0, |a| a.usage),
                "avg_client_signal": a.and_then(|a| a.signal.get()),
            }));
        }
    }
    Ok(Json(Value::Array(out)))
}

/// [`radios`]' figures from the SSIDs' counters ([`VAP_COLS`]), by AP, then
/// radio: retries (the radio-level counters stay at 0 on some models), traffic
/// and client signal.
fn radio_vap_avgs(vaps: &Loaded, from: Ts) -> HashMap<String, HashMap<String, RadioAvg>> {
    let mut out: HashMap<String, HashMap<String, RadioAvg>> = HashMap::new();
    for ((ap, band), t) in retry_totals(vaps, cols_at(VAP_COLS, Retries::COLS), from) {
        out.entry(ap.to_string()).or_default().entry(band.to_string()).or_default().retry_pct = Some(t.pct());
    }
    let [tx, rx, signal] = cols_at(VAP_COLS, ["tx_bytes", "rx_bytes", "avg_client_signal"]);
    for (ex, samples) in vaps.values() {
        let e = out.entry(ex[AP].clone()).or_default().entry(ex[BAND].clone()).or_default();
        for d in deltas(samples, from) {
            e.usage += d.inc(tx).unwrap_or(0.0) + d.inc(rx).unwrap_or(0.0);
        }
        // The AP reports 0 or -1 when no client is connected.
        for x in samples.since(from).filter_map(|(_, v)| v[signal]).filter(|v| *v < -10.0) {
            e.signal.add(x);
        }
    }
    out
}

#[derive(Deserialize)]
pub struct NeighborQuery {
    band: Option<String>,
    /// Only networks heard within this many seconds (default one day).
    range: Option<Ts>,
    /// Only our APs' signal to each other (`neighbors` comes back empty).
    #[serde(default)]
    links_only: bool,
    /// Only the networks heard (`own_links` comes back empty).
    #[serde(default)]
    neighbors_only: bool,
}

/// A network one of our APs heard, as `/api/rf/neighbors` lists it (its keys
/// in alphabetical order, as the answer has always had them).
#[derive(Serialize)]
struct Neighbor<'a> {
    /// The AP that heard it: listed as [`Neighbor::nearest_ap`].
    #[serde(skip)]
    ap_mac: String,
    best_signal: Option<i64>,
    bssid: String,
    bw: Option<i64>,
    center_freq: Option<i64>,
    channel: Option<i64>,
    essid: Option<String>,
    last_seen: Ts,
    /// The name of the AP that hears it best lately ([`nearness`]), else its MAC.
    nearest_ap: Option<String>,
    radio: Option<String>,
    security: Option<String>,
    signal: Option<i64>,
    vendor: Option<&'a str>,
}

/// One of our APs heard by another, with the strongest signal heard (its keys
/// in alphabetical order too).
#[derive(Serialize)]
struct OwnLink {
    from: String,
    from_name: Option<String>,
    radio: Option<String>,
    signal: Option<i64>,
    to: String,
    to_name: Option<String>,
}

#[derive(Deserialize)]
pub struct SpectrumQuery {
    band: String,
}

/// One AP's row of the channel scan view: its latest scan of the band, if any.
#[derive(Serialize)]
struct ScanRow {
    mac: String,
    name: Option<String>,
    /// The channel and width the AP is on now, if it reports the band.
    channel: Option<i64>,
    bw: Option<i64>,
    /// When its scan ran (the newest row's time), and its channels as it measured them.
    scanned_at: Option<Ts>,
    cells: Vec<ScanCell>,
    /// A quick scan of this band is under way.
    scanning: bool,
    /// Its latest full scan, if apctl knows of one (see `fullscan`).
    full_scan: Option<crate::fullscan::FullScan>,
    /// Why it cannot run a full scan now, if it cannot.
    full_scan_refusal: Option<&'static str>,
}

#[derive(Serialize)]
struct ScanCell {
    channel: i64,
    width: Option<i64>,
    /// Percent of the time the channel was busy, and its interference level (dBm).
    utilization: Option<i64>,
    interference: Option<i64>,
    /// When the scan that measured it ran: a width a scan did not measure keeps an
    /// earlier scan's figures and time (see `Engine::write_metrics`).
    ts: Ts,
}

/// GET /api/rf/spectrum?band=ng|na: each AP's latest channel scan of the band
/// (utilisation and interference per channel, at the width it scanned), when it
/// ran and the channel the AP is on, beside the band's 20 MHz channels: which the
/// site's country allows (indoor, or outdoor by the site's default) and which
/// need radar detection (DFS). APs that report the band but have not scanned it
/// are listed without cells.
pub async fn spectrum(State(s): State<AppState>, Query(q): Query<SpectrumQuery>) -> Result<Json<Value>, ApiError> {
    let band = q.band;
    if !matches!(band.as_str(), "ng" | "na") {
        return Err(ApiError::bad("band must be ng or na"));
    }
    let b = band.clone();
    let rows = read(&s.store, Db::Config, move |c| {
        let mut stmt = c.prepare("SELECT ap_mac, channel, width, utilization, interference, ts FROM spectrum WHERE radio = ?1 ORDER BY ap_mac, channel")?;
        let rows = stmt.query_map([&b], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get::<_, Ts>(5)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<(String, i64, Option<i64>, Option<i64>, Option<i64>, Ts)>>>()?)
    })
    .await?;
    let live = s.live.read().unwrap();
    let mut aps: BTreeMap<String, ScanRow> = BTreeMap::new();
    let row = |mac: &str| ScanRow { mac: mac.to_string(), name: None, channel: None, bw: None, scanned_at: None, cells: Vec::new(), scanning: false, full_scan: None, full_scan_refusal: None };
    for (mac, d) in &live.devices {
        if let Some(r) = d.snapshot.radios.iter().find(|r| r.radio == band) {
            let a = aps.entry(mac.to_string()).or_insert_with(|| row(&mac.to_string()));
            (a.channel, a.bw) = (r.channel, r.bw);
        }
    }
    for (mac, channel, width, utilization, interference, ts) in rows {
        let a = aps.entry(mac.clone()).or_insert_with(|| row(&mac));
        a.scanned_at = a.scanned_at.max(Some(ts));
        a.cells.push(ScanCell { channel, width, utilization, interference, ts });
    }
    for a in aps.values_mut() {
        let mac = a.mac.parse::<inform::Mac>().ok();
        a.name = mac.and_then(|m| ap_name_of(&live, &m));
        a.scanning = mac.is_some_and(|m| live.scans.get(&m).is_some_and(|sc| sc.band == band));
        a.full_scan = mac.and_then(|m| live.full_scans.get(&m).cloned());
        a.full_scan_refusal = mac.and_then(|m| crate::fullscan::refusal(&live, &m));
    }
    let (country, outdoor) = live.state.as_deref().map_or((None, false), |st| (Some(crate::settings::country(st)), crate::settings::mgmt_flag(st, "outdoor_mode_enabled")));
    drop(live);
    let legal = country.and_then(|c| crate::settings::legal_channels(c, &band, 20, outdoor));
    let channels: Vec<Value> = crate::settings::band_channels(&band, 20)
        .into_iter()
        .map(|ch| json!({ "channel": ch, "allowed": legal.as_ref().is_none_or(|l| l.contains(&ch)), "dfs": band == "na" && apcfg::is_dfs_channel(ch) }))
        .collect();
    let mut aps: Vec<ScanRow> = aps.into_values().collect();
    aps.sort_by(|a, b| (a.name.is_none(), &a.name, &a.mac).cmp(&(b.name.is_none(), &b.name, &b.mac)));
    Ok(Json(json!({ "band": band, "country": country, "channels": channels, "aps": aps })))
}

/// GET /api/rf/neighbors: networks heard by our APs, the AP hearing each best,
/// strongest (the best signal any AP heard) first, and our own APs' signal to
/// each other (AP density), once per pair of APs and band; either list alone
/// with `links_only` or `neighbors_only`.
pub async fn neighbors(State(s): State<AppState>, Query(q): Query<NeighborQuery>) -> Result<Response, ApiError> {
    let now = clock::now_ts();
    let since = now - q.range.unwrap_or(86400).clamp(600, 30 * 86400);
    let band = q.band.clone();
    // The BSSIDs our APs used in the last 30 days, as the threat checks know them:
    // also those of APs not heard from in this run (just after a restart, or down
    // since before it) and retired ones, so that none is listed as a neighbour.
    let used = {
        let (threats, store) = (s.threats.clone(), s.store.clone());
        tokio::task::spawn_blocking(move || threats.used_bssids(&store, now)).await??
    };
    // Our own BSSIDs, each with its AP (to tell our APs apart from the
    // neighbours), and our APs' names, copied so that the live lock is not
    // held while the lists are made.
    let (own, names) = {
        let live = s.live.read().unwrap();
        let own = own_bssid_map(&live, &used);
        // Named as every other view names them: also those not heard from in this run.
        let names: HashMap<String, String> =
            live.devices.keys().chain(live.known_devices.keys()).filter_map(|m| Some((m.to_string(), ap_name_of(&live, m).filter(|n| !n.is_empty())?))).collect();
        (own, names)
    };
    // Our own BSSIDs are the table's key for the rows our APs' signal to each
    // other is read from (every AP hears every other): all of them with
    // `links_only`, none with `neighbors_only`.
    let (links_only, neighbors_only) = (q.links_only, q.neighbors_only);
    let own_list: Vec<String> = if links_only || neighbors_only { own.keys().cloned().collect() } else { Vec::new() };
    let rows = read(&s.store, Db::Config, move |c| {
        if links_only && own_list.is_empty() {
            return Ok(Vec::new());
        }
        let mut cond = "last_seen >= ?1".to_string();
        let mut params = vec![Sql::Integer(since)];
        if let Some(b) = band.filter(|b| b != "all") {
            params.push(Sql::Text(b));
            cond.push_str(" AND radio = ?2");
        }
        // The BSSIDs as one JSON list: one statement whatever their number.
        if !own_list.is_empty() {
            params.push(Sql::Text(serde_json::to_string(&own_list)?));
            cond.push_str(&format!(" AND bssid {}IN (SELECT value FROM json_each(?{}))", if links_only { "" } else { "NOT " }, params.len()));
        }
        let sql = format!("SELECT bssid, ap_mac, radio, essid, channel, bw, center_freq, security, signal, best_signal, last_seen FROM neighbors WHERE {cond}");
        let mut stmt = c.prepare_cached(&sql)?;
        let rows = stmt
            .query_map(params_from_iter(params), |r| {
                Ok(Neighbor {
                    bssid: r.get(0)?, ap_mac: r.get(1)?, radio: r.get(2)?, essid: r.get(3)?, channel: r.get(4)?, bw: r.get(5)?, center_freq: r.get(6)?,
                    security: r.get(7)?, signal: r.get(8)?, best_signal: r.get(9)?, last_seen: r.get(10)?, nearest_ap: None, vendor: None,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .await?;
    let name = |mac: &str| names.get(mac).cloned();
    let mut by_bssid: BTreeMap<String, Vec<Neighbor>> = BTreeMap::new();
    // (from, to, band) -> strongest signal: an AP has a BSSID per SSID.
    let mut links: BTreeMap<(String, &str, Option<String>), Option<i64>> = BTreeMap::new();
    for r in rows {
        if let Some(owner) = own.get(&r.bssid) {
            // One of our APs heard another of ours, on the band the row was heard on.
            if *owner != r.ap_mac && !q.neighbors_only {
                let e = links.entry((r.ap_mac, owner, r.radio)).or_insert(r.signal);
                *e = (*e).max(r.signal);
            }
            continue;
        }
        if q.links_only {
            continue;
        }
        by_bssid.entry(r.bssid.clone()).or_default().push(r);
    }
    // What the network is (name, security, channel) and when it was last heard come
    // from its latest row, and the best signal from every AP's row, as the threat list
    // reads them. The AP nearest to it names it, as its threat finding's `heard_by` is
    // ordered ([`nearness`]), so an AP that has gone quiet does not keep naming it.
    let mut list: Vec<Neighbor> = by_bssid
        .into_values()
        .map(|mut rows| {
            let latest = (0..rows.len()).max_by_key(|&i| rows[i].last_seen).expect("a BSSID has rows");
            let last_seen = rows[latest].last_seen;
            let near = rows.iter().max_by_key(|&r| nearness(last_seen, r.last_seen, r.signal, &r.ap_mac)).map(|r| (r.ap_mac.clone(), r.signal)).expect("a BSSID has rows");
            let best = rows.iter().filter_map(|r| r.best_signal.or(r.signal)).max();
            let mut n = rows.swap_remove(latest);
            ((n.ap_mac, n.signal), n.best_signal) = (near, best);
            n
        })
        .collect();
    for n in &mut list {
        // An AP without a name is shown by its MAC (which is not sent otherwise).
        n.nearest_ap = Some(name(&n.ap_mac).unwrap_or_else(|| n.ap_mac.clone()));
        n.vendor = s.vendors.lookup_str(&n.bssid);
    }
    list.sort_by_key(|n| std::cmp::Reverse(n.best_signal.or(n.signal).unwrap_or(-200)));
    let links: Vec<OwnLink> = links
        .into_iter()
        .map(|((from, to, radio), signal)| OwnLink { from_name: name(&from), to_name: name(to), from, to: to.to_string(), radio, signal })
        .collect();
    /// The answer, written out from the lists as they are: a few hundred networks need no tree made of them first.
    #[derive(Serialize)]
    struct Out<'a> {
        neighbors: &'a [Neighbor<'a>],
        own_links: &'a [OwnLink],
    }
    Ok(Json(Out { neighbors: &list, own_links: &links }).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::TestStore;
    use crate::series::col;

    #[tokio::test]
    async fn the_activity_of_6_ghz_is_of_its_ssids_and_radios_and_lists_every_band_of_the_window() {
        use tower::ServiceExt;
        let (s, _engine, _dir) = crate::api::tests::state();
        let at = crate::clock::now_ts() - 600;
        for (bssid, radio, bytes, busy) in [("02:00:00:00:01:01", "ng", 1000, 20), ("02:00:00:00:01:02", "6e", 6000, 60)] {
            for (dt, k) in [(0, 0), (60, 1)] {
                s.writer.exec(
                    Db::Metrics,
                    "INSERT INTO vap_stats (bssid, ts, ap_mac, essid, radio, tx_bytes, rx_bytes, num_sta) VALUES (?1, ?2, '02:00:00:00:00:01', 'Home', ?3, ?4, 0, 1)",
                    vec![Sql::Text(bssid.into()), Sql::Integer(at + dt), Sql::Text(radio.into()), Sql::Integer(k * bytes)],
                );
            }
            s.writer.exec(Db::Metrics, "INSERT INTO radio_stats (mac, radio, ts, cu_total) VALUES ('02:00:00:00:00:01', ?1, ?2, ?3)", vec![Sql::Text(radio.into()), Sql::Integer(at), Sql::Integer(busy)]);
        }
        crate::model::tests::flushed(&s.writer);
        let ask = |query: &str| {
            let req = axum::http::Request::get(format!("/api/site/activity?{query}")).body(axum::body::Body::empty()).unwrap();
            let app = crate::api::router(s.clone());
            async move {
                let res = app.oneshot(req).await.unwrap();
                assert_eq!(res.status(), 200);
                serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap()
            }
        };
        let six = ask("range=3600&band=6e").await;
        assert_eq!((&six["bands"], &six["activity"]["download_bytes"], &six["airtime"]["total"]), (&json!(["6e", "ng"]), &json!(6000.0), &json!([60.0])));
        let all = ask("range=3600").await;
        assert_eq!((&all["bands"], &all["activity"]["download_bytes"]), (&json!(["6e", "ng"]), &json!(7000.0)));
    }

    #[test]
    fn retries_use_attempts_and_ignore_counter_restarts() {
        let s = |t, r, a, d| (t, vec![Some(r), Some(a), Some(d)]);
        let samples = vec![s(0, 100.0, 1000.0, 0.0), s(10, 130.0, 1100.0, 10.0), s(20, 5.0, 20.0, 0.0), s(30, 25.0, 120.0, 0.0)];
        let mut vaps: Loaded = BTreeMap::new();
        vaps.insert("bss".into(), (vec!["ap".into(), "na".into()], Samples::from_rows(samples)));
        let t = retry_totals(&vaps, [0, 1, 2], 0)[&("ap", "na")];
        // 30+20 retries, 100+100 attempts, 10 dropped; the restart at t=20 adds nothing.
        assert_eq!(t, Retries { retries: 50.0, attempts: 200.0, dropped: 10.0 });
        assert!((t.pct() - 100.0 * 50.0 / 260.0).abs() < 1e-9);
        assert_eq!(Retries::default().pct(), 0.0, "nothing sent: 0, as the official's rate of nothing");
        // Older rows without attempt counters are left out rather than read as 100 %.
        let mut vaps: Loaded = BTreeMap::new();
        vaps.insert("bss".into(), (vec!["ap".into(), "na".into()], Samples::from_rows(vec![(0, vec![Some(1.0), None, None]), (10, vec![Some(9.0), None, None])])));
        assert!(retry_totals(&vaps, [0, 1, 2], 0).is_empty());
    }

    #[test]
    fn a_networks_filter_rejections_add_up_over_its_ssids() {
        let ssid = |ap: &str, counts: [Option<f64>; 4]| {
            let rows = counts.into_iter().enumerate().map(|(i, n)| {
                let mut v = vec![None; VAP_COLS.len()];
                v[col(VAP_COLS, "mac_filter_rejections")] = n;
                (10 * i as Ts, v)
            });
            (vec![ap.into(), "ng".into(), "IoT".into()], Samples::from_rows(rows.collect()))
        };
        // The second one's AP restarts: its count starts again.
        let mut vaps: Loaded = BTreeMap::new();
        vaps.insert("b1".into(), ssid("a1", [Some(100.0), Some(104.0), Some(104.0), Some(110.0)]));
        vaps.insert("b2".into(), ssid("a2", [Some(50.0), Some(51.0), Some(0.0), Some(2.0)]));
        assert_eq!(wlan_history(&vaps, 0, 60)["IoT"].rejected, Some(13.0));
        let old: Loaded = [("b1".to_string(), ssid("a1", [None; 4]))].into();
        assert_eq!(wlan_history(&old, 0, 60)["IoT"].rejected, None, "stored before the counter was");
    }

    #[test]
    fn a_retry_rate_of_nothing_sent_is_0_and_none_only_without_attempt_counters() {
        let row = |t: Ts, retries: f64, attempts: Option<f64>| {
            let mut v = vec![None; VAP_COLS.len()];
            v[col(VAP_COLS, "tx_retries")] = Some(retries);
            v[col(VAP_COLS, "wifi_tx_attempts")] = attempts;
            v[col(VAP_COLS, "num_sta")] = Some(1.0);
            (t, v)
        };
        // An SSID on a1 whose counters stand still, from 0 to 20; one on a2 of an older version, without attempt counters, from 60 to 80.
        let mut vaps: Loaded = BTreeMap::new();
        vaps.insert("idle".into(), (vec!["a1".into(), "na".into(), "Home".into()], Samples::from_rows(vec![row(0, 5.0, Some(50.0)), row(10, 5.0, Some(50.0)), row(20, 5.0, Some(50.0))])));
        vaps.insert("old".into(), (vec!["a2".into(), "na".into(), "Guest".into()], Samples::from_rows(vec![row(60, 5.0, None), row(70, 6.0, None), row(80, 7.0, None)])));
        let totals = retry_totals(&vaps, cols_at(VAP_COLS, Retries::COLS), 0);
        assert_eq!((totals.len(), totals[&("a1", "na")].pct()), (1, 0.0));
        // The chart: 0 in the bucket of the idle SSID, none in the other's.
        assert_eq!(vap_activity(vaps.values(), 0, 60, false)["tx_retry_pct"], json!([0.0, null]));
        // The networks and the radios.
        let wlans = wlan_history(&vaps, 0, 60);
        assert_eq!((wlans["Home"].retry.map(Retries::pct), wlans["Guest"].retry.map(Retries::pct)), (Some(0.0), None));
        let radios = radio_vap_avgs(&vaps, 0);
        assert_eq!((radios["a1"]["na"].retry_pct, radios["a2"]["na"].retry_pct), (Some(0.0), None));
        // The clients' retries by signal: a client listed with counters that stood still is at 0, one without them has none.
        let t = TestStore::new("client-quality-idle");
        let c = t.db(Db::Metrics);
        for ts in [1000, 1030] {
            for (mac, signal, attempts) in [("idle", -65.0, Some(50.0)), ("old", -45.0, None)] {
                c.execute(
                    "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, tx_bytes, tx_retries, wifi_tx_attempts, wifi_tx_dropped) VALUES (?1, ?2, 'a1', 'na', ?3, 0, 5, ?4, 0)",
                    rusqlite::params![mac, ts, signal, attempts],
                )
                .unwrap();
            }
        }
        let v = quality(&client_window(&c, 0, 1000, 2000).unwrap(), None);
        let rate = |cat: u8| v["signal"].as_array().unwrap().iter().find(|e| e["radio"] == "na" && e["category"] == cat).map(|e| e["tx_retry_pct"].clone());
        assert_eq!((rate(70), rate(50)), (Some(json!(0.0)), Some(Value::Null)));
    }

    #[test]
    fn a_step_whose_retry_counters_started_again_has_no_retry_rate() {
        let row = |t: Ts, retries: f64, attempts: f64| {
            let mut v = vec![None; VAP_COLS.len()];
            v[col(VAP_COLS, "tx_retries")] = Some(retries);
            v[col(VAP_COLS, "wifi_tx_attempts")] = Some(attempts);
            v[col(VAP_COLS, "num_sta")] = Some(1.0);
            (t, v)
        };
        // An SSID on a1 that sends in the first minute, starts its counters again in the second (an AP restart) and sends
        // nothing in the third; one on a2 whose only step is a restart.
        let mut vaps: Loaded = BTreeMap::new();
        let busy = vec![row(0, 5.0, 50.0), row(10, 10.0, 100.0), row(70, 2.0, 20.0), row(130, 2.0, 20.0)];
        vaps.insert("busy".into(), (vec!["a1".into(), "na".into(), "Home".into()], Samples::from_rows(busy)));
        vaps.insert("anew".into(), (vec!["a2".into(), "na".into(), "Guest".into()], Samples::from_rows(vec![row(0, 5.0, 50.0), row(10, 1.0, 10.0)])));
        // The chart: a gap in the restart's bucket, 0 in the idle one.
        let first = 100.0 * 5.0 / 55.0;
        assert_eq!(vap_activity(std::iter::once(&vaps["busy"]), 0, 60, false)["tx_retry_pct"], json!([first, null, 0.0]));
        // The window's sums leave the restart out: the SSID with nothing else has no rate.
        let totals = retry_totals(&vaps, cols_at(VAP_COLS, Retries::COLS), 0);
        assert_eq!((totals.len(), totals[&("a1", "na")].pct()), (1, first));
        let wlans = wlan_history(&vaps, 0, 60);
        assert_eq!((wlans["Home"].retry.map(Retries::pct), wlans["Guest"].retry.map(Retries::pct)), (Some(first), None));
        // The clients' retries by signal, rolled up before running totals: a client whose only step is across its counters
        // starting again is there for its time, without a rate.
        let t = TestStore::new("client-quality-anew");
        let c = t.db(Db::Metrics);
        for (ts, retries, attempts) in [(1200, 50, 500), (1500, 2, 20)] {
            c.execute(
                "INSERT INTO client_stats_5m (mac, ts, ap_mac, radio, signal, tx_bytes, tx_retries, wifi_tx_attempts, wifi_tx_dropped) VALUES ('c', ?1, 'a1', 'na', -65, ?2, ?2, ?3, 0)",
                rusqlite::params![ts, retries, attempts],
            )
            .unwrap();
        }
        let v = quality(&client_window(&c, 1, 1200, 2000).unwrap(), None);
        let e = v["signal"].as_array().unwrap().iter().find(|e| e["radio"] == "na" && e["category"] == 70).cloned().unwrap();
        assert_eq!((e["time_pct"].as_f64().is_some_and(|p| p > 0.0), &e["tx_retry_pct"]), (true, &Value::Null));
    }

    #[test]
    fn network_throughput_is_averaged_over_intervals_not_samples() {
        // A new SSID: three reports in the bucket, so two intervals of 100 bytes/s down.
        let row = |t: Ts, tx: f64| {
            let mut v = vec![None; VAP_COLS.len()];
            v[col(VAP_COLS, "tx_bytes")] = Some(tx);
            v[col(VAP_COLS, "num_sta")] = Some(3.0);
            (t, v)
        };
        let mut vaps: Loaded = BTreeMap::new();
        vaps.insert("bss".into(), (vec!["ap".into(), "na".into(), "Home".into()], Samples::from_rows(vec![row(0, 0.0), row(10, 1000.0), row(20, 2000.0)])));
        let per = wlan_history(&vaps, 0, 60);
        let b = per["Home"].series[&0][&0];
        assert_eq!(b.averages(), (3.0, [100.0, 0.0]));
        assert_eq!(per["Home"].down, 2000.0);
    }

    #[test]
    fn the_experience_average_leaves_out_samples_without_clients() {
        // An SSID empty most of the window, scored 100 then: its clients' 60 and 70 are what counts.
        let row = |t: Ts, sta: f64, sat: f64| {
            let mut v = vec![None; VAP_COLS.len()];
            v[col(VAP_COLS, "num_sta")] = Some(sta);
            v[col(VAP_COLS, "satisfaction")] = Some(sat);
            (t, v)
        };
        let mut vaps: Loaded = BTreeMap::new();
        let rows = vec![row(0, 0.0, 100.0), row(10, 2.0, 60.0), row(20, 0.0, 100.0), row(30, 1.0, 70.0), row(40, 0.0, 100.0)];
        vaps.insert("bss".into(), (vec!["ap".into(), "na".into(), "Guest".into()], Samples::from_rows(rows)));
        assert_eq!(wlan_history(&vaps, 0, 60)["Guest"].sat.get(), Some(65.0));
    }

    #[test]
    fn multicast_totals_count_the_time_each_sample_covers_in_the_window() {
        let row = |ap: &str, ts: Ts, tx: f64| (ap.to_string(), "mdns".to_string(), ts, [tx, 0.0]);
        // Raw samples: one before the window (it only starts the next one's interval), the
        // next covering the window's first 10 s, one 5 s later, one 285 s after that (a
        // rate covers 120 s at most), and another AP's first sample (nothing before it).
        let rows = [row("a", 890, 9.0), row("a", 1010, 1.0), row("a", 1015, 2.0), row("a", 1300, 3.0), row("b", 1500, 5.0)];
        let (ts, types) = mcast_types(&rows, 1000, 1600, 60, 0);
        assert_eq!(ts, [960, 1260, 1500]);
        let m = &types["mdns"];
        assert_eq!(m["tx_pps"], json!([1.5, 3.0, 5.0]));
        assert_eq!((m["tx_pkts"].as_f64(), m["rx_pkts"].as_f64()), (Some(10.0 + 10.0 + 360.0), Some(0.0)));
        assert_eq!(m.as_object().unwrap().keys().collect::<Vec<_>>(), ["rx_pkts", "rx_pps", "tx_pkts", "tx_pps"], "packets only: no page reads the bytes");
        // Rolled up: each covers its five minutes, the first and last clipped to the window.
        let rows = [row("a", 900, 1.0), row("a", 1200, 2.0), row("a", 1500, 4.0)];
        let (ts, types) = mcast_types(&rows, 1000, 1600, 300, 300);
        assert_eq!(ts, [1200, 1500]);
        assert_eq!((types["mdns"]["tx_pps"].clone(), types["mdns"]["tx_pkts"].as_f64()), (json!([2.0, 4.0]), Some(200.0 + 600.0 + 400.0)));
    }

    #[test]
    fn multicast_samples_are_read_through_the_whole_key() {
        let t = TestStore::new("mcast-plan");
        let c = t.db(Db::Metrics);
        for (tier, suffix) in TIERS.iter().map(|t| t.suffix).enumerate() {
            // How SQLite finds the rows of the table, in each statement.
            let searches = |sql: &str, params: &[&str]| -> Vec<String> {
                let plan: Vec<String> = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap().query_map(params_from_iter(params), |r| r.get(3)).unwrap().map(Result::unwrap).collect();
                plan.into_iter().filter(|step| step.contains("mcast_stats")).collect()
            };
            let (table, [aps, types, samples]) = (format!("mcast_stats{suffix}"), mcast_sql(suffix));
            assert_eq!(searches(&aps, &[]), [format!("SEARCH {table} USING PRIMARY KEY"), format!("SEARCH {table} USING PRIMARY KEY (mac>?)")]);
            assert_eq!(searches(&types, &["a"]), [format!("SEARCH {table} USING PRIMARY KEY (mac=?)"), format!("SEARCH {table} USING PRIMARY KEY (mac=? AND type>?)")]);
            assert_eq!(searches(&samples, &["0", "9", "a", "mdns"]), [format!("SEARCH {table} USING PRIMARY KEY (mac=? AND type=? AND ts>? AND ts<?)")]);
            // The window's rows of every AP and type, or of one AP, by AP, type and time.
            for (mac, kind, ts) in [("b", "mdns", 50), ("a", "ssdp", 20), ("a", "mdns", 30), ("a", "mdns", 10), ("b", "", 40), ("a", "mdns", 99), ("b", "arp", 5)] {
                c.execute(&format!("INSERT INTO {table} (mac, type, ts, tx_pps) VALUES (?1, ?2, ?3, 1.5)"), rusqlite::params![mac, kind, ts]).unwrap();
            }
            let read = |ap| mcast_rows(&c, tier, ap, 10, 50).unwrap().into_iter().map(|(mac, kind, ts, rates)| (mac, kind, ts, rates[0] + rates[1])).collect::<Vec<_>>();
            let row = |mac: &str, kind: &str, ts| (mac.to_string(), kind.to_string(), ts, 1.5);
            assert_eq!(read(None), [row("a", "mdns", 10), row("a", "mdns", 30), row("a", "ssdp", 20), row("b", "", 40), row("b", "mdns", 50)]);
            assert_eq!(read(Some("a")), [row("a", "mdns", 10), row("a", "mdns", 30), row("a", "ssdp", 20)]);
            assert!(read(Some("c")).is_empty());
        }
    }

    #[test]
    fn client_samples_are_read_in_time_order_through_the_ts_index_without_a_sort() {
        let t = TestStore::new("density-plan");
        let c = t.db(Db::Metrics);
        for suffix in ["", "_5m", "_1h"] {
            for sql in [density_sql(suffix), client_rises_sql(suffix)] {
                let plan: Vec<String> = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap().query_map([0, Ts::MAX], |r| r.get(3)).unwrap().map(Result::unwrap).collect();
                assert_eq!(plan, [format!("SEARCH client_stats{suffix} USING INDEX client_stats{suffix}_ts (ts>? AND ts<?)")], "{sql}");
            }
        }
    }

    #[test]
    fn a_clients_samples_at_one_time_are_one_row_of_one_ap_and_the_clients_come_in_order() {
        let t = TestStore::new("client-rises-same-ts");
        let c = t.db(Db::Metrics);
        for suffix in ["", "_5m", "_1h"] {
            let table = format!("client_stats{suffix}");
            let insert = |or: &str, mac: &str, ap: &str| c.execute(&format!("INSERT {or} INTO {table} (mac, ts, ap_mac) VALUES (?1, 1000, ?2)"), [mac, ap]);
            // Two APs listing one client in the same second: one row, the later one's (as the writer replaces it).
            insert("", "c", "a1").unwrap();
            assert!(insert("", "c", "a2").is_err(), "{table}");
            insert("OR REPLACE", "c", "a2").unwrap();
            insert("", "b", "a1").unwrap();
            let rows: Vec<(String, String)> = c.prepare(&client_rises_sql(suffix)).unwrap().query_map([0, 2000], |r| Ok((r.get(0)?, r.get(2)?))).unwrap().map(Result::unwrap).collect();
            assert_eq!(rows, [("b".to_string(), "a1".to_string()), ("c".to_string(), "a2".to_string())], "{table}");
        }
    }

    #[test]
    fn a_clients_step_counts_for_the_ap_of_its_later_sample() {
        let t = TestStore::new("client-rises");
        let c = t.db(Db::Metrics);
        let row = |table: &str, mac: &str, ts: Ts, ap: &str, tx: f64, mcast: Option<f64>| {
            c.execute(&format!("INSERT INTO {table} (mac, ts, ap_mac, tx_bytes, rx_bytes, mcast_tx_pkts) VALUES (?1, ?2, ?3, ?4, 2 * ?4, ?5)"), rusqlite::params![mac, ts, ap, tx, mcast]).unwrap();
        };
        // Rolled up, a counter is a total that goes on when the client moves to another AP and back.
        c.execute("INSERT INTO rollup_state (name, upto) VALUES ('totals_since:client_stats_5m', 0)", []).unwrap();
        for (ts, ap, tx) in [(0, "a", 100.0), (300, "a", 150.0), (600, "b", 175.0), (900, "b", 200.0), (1200, "a", 260.0), (1500, "a", 300.0)] {
            row("client_stats_5m", "moves", ts, ap, tx, None);
        }
        // Not counted: a step that ends before the window, and one across more than two hours.
        for (ts, tx) in [(300, 10.0), (600, 15.0), (600 + 7201, 40.0)] {
            row("client_stats_5m", "gone", ts, "a", tx, Some(tx));
        }
        let rises = client_rises(&c, 1, 300, 9000).unwrap();
        let on = |rises: &ClientRises, ap: Option<&str>| {
            let mut per: Vec<(String, [f64; 3])> = risen_on(rises, ap, [0, 1, 2]).into_iter().map(|(mac, sums)| (mac.to_string(), sums)).collect();
            per.sort_by(|a, b| a.0.cmp(&b.0));
            per
        };
        assert_eq!(on(&rises, None), [("gone".to_string(), [5.0, 10.0, 5.0]), ("moves".to_string(), [200.0, 400.0, 0.0])]);
        assert_eq!(on(&rises, Some("a")), [("gone".to_string(), [5.0, 10.0, 5.0]), ("moves".to_string(), [150.0, 300.0, 0.0])]);
        assert_eq!(on(&rises, Some("b")), [("gone".to_string(), [0.0; 3]), ("moves".to_string(), [50.0, 100.0, 0.0])]);
        // Raw, a counter starts again at each move: that step counts nothing, the next ones for the new AP.
        for (ts, ap, tx) in [(1000, "a", 1000.0), (1010, "a", 1100.0), (1020, "b", 30.0), (1030, "b", 80.0), (1040, "a", 20.0), (1050, "a", 70.0)] {
            row("client_stats", "moves", ts, ap, tx, None);
        }
        let rises = client_rises(&c, 0, 1000, 2000).unwrap();
        assert_eq!((on(&rises, Some("a")), on(&rises, Some("b"))), (vec![("moves".to_string(), [150.0, 300.0, 0.0])], vec![("moves".to_string(), [50.0, 100.0, 0.0])]));
        // Raw, an AP that still lists a client gone to another: each AP's steps from its own last sample.
        for (ts, ap, tx) in [(3005, "b", 1e5), (3010, "a", 5e9), (3015, "b", 1e5 + 40.0), (3020, "a", 5e9 + 900.0), (3025, "b", 1e5 + 60.0)] {
            row("client_stats", "twice", ts, ap, tx, Some(tx));
        }
        let rises = client_rises(&c, 0, 3000, 4000).unwrap();
        assert_eq!((on(&rises, Some("a")), on(&rises, Some("b"))), (vec![("twice".to_string(), [900.0, 1800.0, 900.0])], vec![("twice".to_string(), [60.0, 120.0, 60.0])]));
        // A sample without an AP steps from the last one without, ten minutes before the window too.
        for (ts, tx) in [(2400, 100.0), (3010, 150.0), (3020, 175.0)] {
            c.execute("INSERT INTO client_stats (mac, ts, ap_mac, tx_bytes, rx_bytes) VALUES ('no-ap', ?1, NULL, ?2, 2 * ?2)", rusqlite::params![ts, tx]).unwrap();
        }
        let rises = client_rises(&c, 0, 3000, 4000).unwrap();
        assert_eq!(rises["no-ap"], [(String::new(), [75.0, 150.0, 0.0, 0.0])]);
    }

    #[test]
    fn signals_and_wifi_generations_fall_in_the_official_controllers_categories() {
        let cats: Vec<u8> = [-30.0, -39.9, -40.0, -49.0, -50.0, -60.0, -69.5, -70.0, -79.9, -80.0, -95.0].map(signal_category).to_vec();
        assert_eq!(cats, [40, 40, 50, 50, 60, 70, 70, 80, 80, 90, 90]);
        let gens: Vec<_> = [("be", "ng"), ("ax", "na"), ("ac", "na"), ("ac", "6e"), ("ac", "ng"), ("n", "na"), ("n", "ng"), ("a", "na"), ("b", "ng")].map(|(g, r)| generation(g, r)).to_vec();
        assert_eq!(gens, [Some("WIFI_7"), Some("WIFI_6"), Some("WIFI_5"), Some("WIFI_5"), Some("WIFI_4"), Some("WIFI_4"), Some("WIFI_4"), None, None]);
    }

    #[test]
    fn a_clients_retries_go_to_the_signal_of_its_later_sample_and_its_satisfaction_to_its_generation() {
        let t = TestStore::new("client-quality");
        let c = t.db(Db::Metrics);
        let row = |mac: &str, ts: Ts, ap: &str, radio: &str, signal: f64, sat: f64, wifi_gen: &str, [retries, attempts]: [Option<f64>; 2]| {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts, wifi_tx_dropped) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, 0)",
                rusqlite::params![mac, ts, ap, radio, signal, sat, wifi_gen, retries, attempts],
            )
            .unwrap();
        };
        // Near the AP on 5 GHz: 10 % retries for a minute at -45 dBm.
        for (ts, n) in [(1000, 0.0), (1030, 1.0), (1060, 2.0)] {
            row("near", ts, "a", "na", -45.0, 90.0, "ax", [Some(10.0 * n), Some(90.0 * n)]);
        }
        // Far on 2.4 GHz, an 802.11ac client: 30 % at -82 dBm, then 25 % at -75 dBm.
        for (ts, sig, sat, counts) in [(1000, -80.0, 40.0, [0.0, 0.0]), (1030, -82.0, 50.0, [30.0, 70.0]), (1060, -75.0, 60.0, [40.0, 100.0])] {
            row("far", ts, "a", "ng", sig, sat, "ac", counts.map(Some));
        }
        // Without attempt counters: its time counts, its retries not.
        for ts in [1000, 1030] {
            row("old", ts, "b", "na", -45.0, 70.0, "n", [Some(500.0 + ts as f64), None]);
        }
        // Without an AP: in neither, as the density leaves it out.
        for ts in [1000, 1030] {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts) VALUES ('no-ap', ?1, NULL, 'na', -45.0, 80.0, 'ax', 0, ?1 / 10, ?1)",
                [ts],
            )
            .unwrap();
        }
        let w = client_window(&c, 0, 1000, 2000).unwrap();
        let near = w.signal[&("a".to_string(), "na".to_string(), 50)];
        assert_eq!(near, SignalSums { retries: Some(Retries { retries: 20.0, attempts: 180.0, dropped: 0.0 }), secs: 60.0 });
        assert_eq!(w.signal[&("a".to_string(), "ng".to_string(), 90)].retries.map(Retries::pct), Some(30.0));
        assert_eq!(w.signal[&("a".to_string(), "ng".to_string(), 80)].retries.map(Retries::pct), Some(25.0));
        assert_eq!(w.signal[&("b".to_string(), "na".to_string(), 50)], SignalSums { retries: None, secs: 30.0 });
        assert_eq!(w.signal.len(), 4);
        assert!(w.generations.keys().all(|(ap, ..)| !ap.is_empty()), "{:?}", w.generations.keys());
        let g = &w.generations[&("a".to_string(), "ng".to_string(), "WIFI_4")];
        assert_eq!((g.sum, g.n, g.clients.len()), (150.0, 3, 1));
        // The answer: per band and for all, every category; satisfaction per generation.
        let v = quality(&w, None);
        let at = |radio: &str, cat: u8| v["signal"].as_array().unwrap().iter().find(|e| e["radio"] == radio && e["category"] == cat).cloned().unwrap();
        assert_eq!(at("all", 50), json!({ "radio": "all", "category": 50, "time_pct": 60.0, "tx_retry_pct": 10.0 }), "90 of 150 client-seconds");
        assert_eq!(at("na", 50), json!({ "radio": "na", "category": 50, "time_pct": 100.0, "tx_retry_pct": 10.0 }));
        assert_eq!((at("ng", 80)["time_pct"].clone(), at("ng", 90)["tx_retry_pct"].clone(), at("ng", 40)), (json!(50.0), json!(30.0), json!({ "radio": "ng", "category": 40, "time_pct": 0.0, "tx_retry_pct": null })));
        assert_eq!(v["signal"].as_array().unwrap().len(), 18, "all, na and ng");
        assert_eq!(
            v["generations"],
            json!([
                { "radio": "all", "generation": "WIFI_6", "clients": 1, "satisfaction": 90.0 }, { "radio": "all", "generation": "WIFI_4", "clients": 2, "satisfaction": 58.0 },
                { "radio": "na", "generation": "WIFI_6", "clients": 1, "satisfaction": 90.0 }, { "radio": "na", "generation": "WIFI_4", "clients": 1, "satisfaction": 70.0 },
                { "radio": "ng", "generation": "WIFI_4", "clients": 1, "satisfaction": 50.0 },
            ])
        );
        // One AP's: `b` had only the client without attempts.
        let b = quality(&w, Some("b"));
        assert_eq!(b["signal"].as_array().unwrap().iter().filter(|e| e["time_pct"] == json!(100.0)).map(|e| (e["radio"].clone(), e["tx_retry_pct"].clone())).collect::<Vec<_>>(), [(json!("all"), Value::Null), (json!("na"), Value::Null)]);
    }

    #[test]
    fn a_clients_time_at_its_signal_is_only_the_time_it_was_listed_in_the_window() {
        let t = TestStore::new("client-quality-time");
        let c = t.db(Db::Metrics);
        let row = |table: &str, mac: &str, ts: Ts, tx: f64| {
            c.execute(
                &format!("INSERT INTO {table} (mac, ts, ap_mac, radio, signal, tx_bytes, tx_retries, wifi_tx_attempts) VALUES (?1, ?2, 'a', 'na', -45.0, ?3, ?3 / 10, ?3)"),
                rusqlite::params![mac, ts, tx],
            )
            .unwrap();
        };
        // The client-seconds at -45 dBm on `a`'s 5 GHz over [from, to], of the one client in it.
        let secs = |tier: usize, from: Ts, to: Ts| client_window(&c, tier, from, to).unwrap().signal.get(&("a".to_string(), "na".to_string(), 50)).map(|e| e.secs);
        // Gone 90 minutes and back on the same AP: the step across the absence adds nothing.
        for (ts, tx) in [(1000, 100.0), (1030, 200.0), (1060, 300.0), (6460, 400.0), (6490, 500.0)] {
            row("client_stats", "away", ts, tx);
        }
        assert_eq!(secs(0, 1000, 7000), Some(60.0 + 30.0));
        // A new association (its counters started again) within 30 s: that step adds nothing either.
        for (ts, tx) in [(11_000, 500.0), (11_030, 600.0), (11_060, 10.0), (11_090, 50.0)] {
            row("client_stats", "anew", ts, tx);
        }
        assert_eq!(secs(0, 11_000, 12_000), Some(30.0 + 30.0));
        // The window's first step counts from its start.
        for (ts, tx) in [(15_950, 100.0), (16_010, 200.0)] {
            row("client_stats", "early", ts, tx);
        }
        assert_eq!(secs(0, 16_000, 17_000), Some(10.0));
        // Its retries and attempts are the whole step's (not a sixth), as the official's whole delta of an inform is in the window that has it.
        let r = client_window(&c, 0, 16_000, 17_000).unwrap().signal[&("a".to_string(), "na".to_string(), 50)].retries;
        assert_eq!(r.map(|r| (r.retries, r.attempts, r.dropped)), Some((10.0, 100.0, 0.0)));
        // A multicast type no longer listed (the multicast totals went down) is no new association: every step counts.
        for (ts, tx, mcast) in [(21_000, 100.0, 50.0), (21_030, 200.0, 60.0), (21_060, 300.0, 5.0), (21_090, 400.0, 8.0)] {
            row("client_stats", "mcast", ts, tx);
            c.execute("UPDATE client_stats SET mcast_tx_pkts = ?1, mcast_rx_pkts = ?1 WHERE mac = 'mcast' AND ts = ?2", rusqlite::params![mcast, ts]).unwrap();
        }
        assert_eq!(secs(0, 21_000, 22_000), Some(90.0));
        // Packets that went down are a new association, whatever the other counters (none here).
        for (ts, n) in [(31_000, 100.0), (31_030, 200.0), (31_060, 10.0), (31_090, 20.0)] {
            c.execute("INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, tx_packets) VALUES ('packets', ?1, 'a', 'na', -45.0, ?2)", rusqlite::params![ts, n]).unwrap();
        }
        assert_eq!(secs(0, 31_000, 32_000), Some(60.0));
        // Rolled up, no more than a bucket a step, and from the window's start.
        c.execute("INSERT INTO rollup_state (name, upto) VALUES ('totals_since:client_stats_5m', 0)", []).unwrap();
        for (ts, tx) in [(0, 100.0), (300, 200.0), (5700, 300.0)] {
            row("client_stats_5m", "rolled", ts, tx);
        }
        assert_eq!(secs(1, 150, 9000), Some(150.0 + 300.0));
    }

    #[test]
    fn a_signal_of_0_or_above_is_filed_above_minus_40_dbm_as_in_the_official() {
        let t = TestStore::new("client-quality-zero");
        let c = t.db(Db::Metrics);
        for (ts, signal, tx) in [(1000, 0.0, 100.0), (1030, 0.0, 200.0), (1060, 3.0, 300.0), (1090, -45.0, 400.0)] {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, tx_bytes, tx_retries, wifi_tx_attempts) VALUES ('c', ?1, 'a', 'na', ?2, ?3, ?3 / 10, ?3)",
                rusqlite::params![ts, signal, tx],
            )
            .unwrap();
        }
        let w = client_window(&c, 0, 1000, 2000).unwrap();
        let at = |cat: u8| w.signal.get(&("a".to_string(), "na".to_string(), cat)).map(|e| (e.secs, e.retries.map_or(0.0, |r| r.retries), e.retries.map_or(0.0, |r| r.attempts)));
        // The steps to the samples at 0 and +3 dBm, and the one to -45 dBm under its own.
        assert_eq!((at(40), at(50)), (Some((60.0, 20.0, 200.0)), Some((30.0, 10.0, 100.0))));
        // The density leaves them out.
        assert!(c.prepare(&density_sql("")).unwrap().query_map([0, 2000], |r| r.get::<_, f64>(3)).unwrap().all(|s| s.unwrap() < 0.0));
    }

    #[test]
    fn an_ap_still_listing_a_client_gone_to_another_adds_nothing_to_its_signal_or_generation() {
        let t = TestStore::new("client-quality-stale");
        let c = t.db(Db::Metrics);
        let row = |ts: Ts, ap: &str, signal: f64, sat: f64, tx: f64| {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts) VALUES ('c', ?1, ?2, 'na', ?3, ?4, 'ax', ?5, ?5 / 10, ?5)",
                rusqlite::params![ts, ap, signal, sat, tx],
            )
            .unwrap();
        };
        // On `a1` at -65 dBm until 1270, on `a2` at -45 dBm from 1300 to 1870, back on `a1` (a new
        // association) from 1890. Each AP that it left lists it 5 minutes on, its counters standing still.
        for k in 0..10 {
            row(1000 + 30 * k, "a1", -65.0, 60.0, 100.0 * (k + 1) as f64);
        }
        for k in 0..10 {
            row(1315 + 30 * k, "a1", -65.0, 60.0, 1000.0);
        }
        for k in 0..20 {
            row(1300 + 30 * k, "a2", -45.0, 90.0, 100.0 * (k + 1) as f64);
        }
        for k in 0..5 {
            row(1900 + 30 * k, "a2", -45.0, 90.0, 2000.0);
            row(1890 + 30 * k, "a1", -65.0, 60.0, 10.0 + 100.0 * k as f64);
        }
        let w = client_window(&c, 0, 1000, 2100).unwrap();
        let signal = |ap: &str, cat: u8| w.signal.get(&(ap.to_string(), "na".to_string(), cat)).map(|e| e.secs);
        let samples = |ap: &str| w.generations.get(&(ap.to_string(), "na".to_string(), "WIFI_6")).map(|g| g.n);
        // `a1`: 9 steps before the move and 4 after the return (the step to it is across 305 s and a new association).
        assert_eq!((signal("a1", 70), samples("a1")), (Some(9.0 * 30.0 + 4.0 * 30.0), Some(10 + 5)));
        assert_eq!((signal("a2", 50), samples("a2")), (Some(19.0 * 30.0), Some(20)));
        assert_eq!(w.signal.len(), 2);
    }

    #[test]
    fn a_listing_that_began_inside_the_read_is_newer_than_one_under_way_at_its_start() {
        let t = TestStore::new("client-quality-read-start");
        let c = t.db(Db::Metrics);
        let row = |mac: &str, ts: Ts, ap: &str, signal: f64, tx: f64| {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts) VALUES (?1, ?2, ?3, 'na', ?4, 80, 'ax', ?5, ?5 / 10, ?5)",
                rusqlite::params![mac, ts, ap, signal, tx],
            )
            .unwrap();
        };
        let (from, to) = (10_000, 10_500);
        // Past the read's first `AWAY_SECS`: a listing first read after it began when it was first read.
        let known = from - look_behind(0) - store::AWAY_SECS;
        // Each client on `a1` at -65 dBm since long before the read, every 30 s, and on `a2` at -45 dBm from `moved` on,
        // `a1` listing the old association 10 minutes on (into the window), its counters standing still: `c` moved 100 s
        // after the read's first `AWAY_SECS`, `d` 5 s after.
        for (mac, first, moved) in [("c", 8005, known + 100), ("d", 8015, known + 5)] {
            let (mut ts, mut tx) = (first, 0.0);
            while ts < moved {
                tx += 100.0;
                row(mac, ts, "a1", -65.0, tx);
                ts += 30;
            }
            while ts < moved + 600 {
                row(mac, ts, "a1", -65.0, tx);
                ts += 30;
            }
            for k in 0..=(to - moved) / 30 {
                row(mac, moved + 30 * k, "a2", -45.0, 100.0 * (k + 1) as f64);
            }
        }
        let w = client_window(&c, 0, from, to).unwrap();
        // `a1`'s samples in the window add nothing; `a2`'s steps from the window's start (10 s and 5 s, then 16 of 30 s each) do.
        assert_eq!(w.signal.keys().collect::<Vec<_>>(), [&("a2".to_string(), "na".to_string(), 50)]);
        assert_eq!(w.signal.values().next().map(|e| e.secs), Some(10.0 + 5.0 + 2.0 * 16.0 * 30.0));
        assert_eq!(w.generations.iter().map(|(k, g)| (k.0.as_str(), g.n)).collect::<Vec<_>>(), [("a2", 34)]);
    }

    #[test]
    fn a_listing_that_began_inside_the_read_is_not_newer_than_one_under_way_whose_counters_rose_over_it() {
        let t = TestStore::new("client-quality-brief");
        let c = t.db(Db::Metrics);
        let row = |ts: Ts, ap: &str, signal: f64, tx: f64| {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts) VALUES ('c', ?1, ?2, 'na', ?3, 80, 'ax', ?4, ?4 / 10, ?4)",
                rusqlite::params![ts, ap, signal, tx],
            )
            .unwrap();
        };
        let (from, to) = (10_000, 10_500);
        // On `a1` at -65 dBm since long before the read, every 30 s, sending all along; `a2` lists it at -45 dBm for 90 s
        // across the window's start, past the read's first `AWAY_SECS`, its counters standing still.
        assert!(from - 60 > from - look_behind(0) - store::AWAY_SECS);
        for k in 0..84 {
            row(8005 + 30 * k, "a1", -65.0, 100.0 * (k + 1) as f64);
        }
        for k in 0..4 {
            row(from - 60 + 30 * k, "a2", -45.0, 500.0);
        }
        let w = client_window(&c, 0, from, to).unwrap();
        let at = |ap: &str, cat: u8| w.signal.get(&(ap.to_string(), "na".to_string(), cat)).map(|e| e.secs);
        let samples = |ap: &str| w.generations.get(&(ap.to_string(), "na".to_string(), "WIFI_6")).map(|g| g.n);
        // `a1`'s 17 samples in the window all count: its first step from the window's start (15 s), then 16 of 30 s. Its counters
        // rose while `a2` listed the client and `a2`'s stood still, so `a2`'s listing is not the newer one; `a2`'s 2 samples count too.
        assert_eq!((at("a1", 70), samples("a1")), (Some(15.0 + 16.0 * 30.0), Some(17)));
        assert_eq!(samples("a2"), Some(2));
    }

    #[test]
    fn each_signal_category_holds_its_upper_edge_and_the_fractions_below_it_as_the_pages_labels_say() {
        // "above −40 dBm", "−40 to −49 dBm" … "−70 to −79 dBm", "−80 dBm and weaker" (web ClientQuality.tsx).
        let cases = [(-1.0, 40), (-39.0, 40), (-39.5, 40), (-40.0, 50), (-49.0, 50), (-49.5, 50), (-50.0, 60), (-59.9, 60), (-60.0, 70), (-70.0, 80), (-79.0, 80), (-79.5, 80), (-80.0, 90), (-95.0, 90)];
        assert_eq!(cases.map(|(s, _)| signal_category(s)), cases.map(|(_, c)| c));
    }

    #[test]
    fn a_listing_that_begins_again_inside_the_read_is_newer_than_one_under_way_from_its_first_sample_on() {
        let t = TestStore::new("client-quality-again");
        let c = t.db(Db::Metrics);
        let row = |mac: &str, ts: Ts, ap: &str, signal: f64, tx: f64| {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts) VALUES (?1, ?2, ?3, 'na', ?4, 80, 'ax', ?5, ?5 / 10, ?5)",
                rusqlite::params![mac, ts, ap, signal, tx],
            )
            .unwrap();
        };
        let (from, to) = (10_000, 10_500);
        let read_from = from - look_behind(0) - 2 * store::AWAY_SECS;
        // Each client on `a1` at -65 dBm since long before the read, every 30 s, sending until it moves to `a2` at `moved`, in
        // the window; `a1` then lists the old association 10 minutes on, its counters standing still. `a2` listed an old
        // association of it in the read's first `AWAY_SECS` (its counters standing still), then not until `moved`. `c` sends
        // on `a2`, `quiet` does not.
        let moved = from + 100;
        assert!(read_from + 70 < read_from + store::AWAY_SECS && moved - (read_from + 70) > store::AWAY_SECS);
        for (mac, rate) in [("c", 100.0), ("quiet", 0.0)] {
            let (mut ts, mut tx) = (8005, 0.0);
            while ts < moved {
                tx += 100.0;
                row(mac, ts, "a1", -65.0, tx);
                ts += 30;
            }
            while ts < moved + 600 {
                row(mac, ts, "a1", -65.0, tx);
                ts += 30;
            }
            for k in 0..3 {
                row(mac, read_from + 10 + 30 * k, "a2", -45.0, 5000.0);
            }
            for k in 0..=(to - moved) / 30 {
                row(mac, moved + 30 * k, "a2", -45.0, 10.0 + rate * k as f64);
            }
        }
        let w = client_window(&c, 0, from, to).unwrap();
        let secs = |ap: &str, cat: u8| w.signal.get(&(ap.to_string(), "na".to_string(), cat)).map(|e| e.secs);
        let samples = |ap: &str| w.generations.get(&(ap.to_string(), "na".to_string(), "WIFI_6")).map(|g| (g.n, g.clients.len()));
        // `a2`'s listing begins at `moved`, first read then, whatever it read in the read's first `AWAY_SECS`: from its first
        // sample there on, it is the newer one, and `a1`'s samples after it (from `moved` + 5 on) count nothing, for either
        // client. `a1`'s 3 samples before it count, 15 + 30 + 30 s each; `a2`'s 14 count, the 13 steps after its first of
        // 30 s each (the step to its first is across a gap: in no signal).
        assert_eq!((secs("a1", 70), samples("a1")), (Some(2.0 * 75.0), Some((6, 2))));
        assert_eq!((secs("a2", 50), samples("a2")), (Some(2.0 * 13.0 * 30.0), Some((28, 2))));
    }

    #[test]
    fn of_two_listings_under_way_when_the_read_began_the_newer_is_the_one_whose_counters_rose_last() {
        let t = TestStore::new("client-quality-under-way");
        let mut c = t.db(Db::Metrics);
        let row = |c: &Connection, mac: &str, ts: Ts, ap: &str, signal: f64, tx: f64| {
            c.execute(
                "INSERT INTO client_stats (mac, ts, ap_mac, radio, signal, satisfaction, wifi_gen, tx_bytes, tx_retries, wifi_tx_attempts) VALUES (?1, ?2, ?3, 'na', ?4, 80, 'ax', ?5, ?5 / 10, ?5)",
                rusqlite::params![mac, ts, ap, signal, tx],
            )
            .unwrap();
        };
        let (from, to) = (10_000, 10_500);
        // Each client on `a1` at -65 dBm since long before the read, every 30 s, and on `a2` at -45 dBm from 530 s before the
        // window on (in the read's first `AWAY_SECS`), `a1` listing the old association 10 minutes on, into the window, its
        // counters standing still. `c` sends all along; `idle` sends nothing in the read, on either AP.
        let moved = from - 530;
        assert!(moved < from - look_behind(0) - store::AWAY_SECS);
        for (mac, rate) in [("c", 100.0), ("idle", 0.0)] {
            let (mut ts, mut tx) = (8005, 0.0);
            while ts < moved {
                tx += rate;
                row(&c, mac, ts, "a1", -65.0, tx);
                ts += 30;
            }
            while ts < moved + 600 {
                row(&c, mac, ts, "a1", -65.0, tx);
                ts += 30;
            }
            for k in 0..=(to - moved) / 30 {
                row(&c, mac, moved + 30 * k, "a2", -45.0, rate * (k + 1) as f64);
            }
        }
        // The statements the read runs.
        let run = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let traced = run.clone();
        let trace = move |e: rusqlite::trace::TraceEvent| {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = e {
                traced.lock().unwrap().push(sql.to_string());
            }
        };
        c.trace_v2(rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT, Some(trace)).unwrap();
        let w = client_window(&c, 0, from, to).unwrap();
        // One range read: no lookup per client and AP.
        let run = run.lock().unwrap().clone();
        assert_eq!(run.len(), 1, "{run:?}");
        let secs = |ap: &str, cat: u8| w.signal.get(&(ap.to_string(), "na".to_string(), cat)).map(|e| e.secs);
        let samples = |ap: &str| w.generations.get(&(ap.to_string(), "na".to_string(), "WIFI_6")).map(|g| (g.n, g.clients.len()));
        // `c`: `a1`'s samples in the window add nothing, as its counters stood still while `a2`'s rose. `idle`: no difference,
        // so both count (`a1`'s 2 samples in the window, its steps 15 + 30 s; `a2`'s 17 each, 10 + 16 · 30 s each).
        assert_eq!((secs("a1", 70), samples("a1")), (Some(15.0 + 30.0), Some((2, 1))));
        assert_eq!((secs("a2", 50), samples("a2")), (Some(10.0 + 10.0 + 2.0 * 16.0 * 30.0), Some((34, 2))));
    }

    #[test]
    fn a_rolled_up_clients_first_step_in_the_window_is_taken_from_its_last_row_before_as_its_chart_does() {
        let t = TestStore::new("client-rises-before");
        let c = t.db(Db::Metrics);
        c.execute("INSERT INTO rollup_state (name, upto) VALUES ('totals_since:client_stats_5m', 0)", []).unwrap();
        // Last heard on `a` 20 minutes before the window (past the look-behind), back on `b` in it.
        let (from, to) = (2700, 9000);
        assert!(from - 1500 > look_behind(1));
        for (ts, ap, tx) in [(1200, "a", 100.0), (1500, "a", 150.0), (3000, "b", 400.0), (3300, "b", 460.0)] {
            c.execute("INSERT INTO client_stats_5m (mac, ts, ap_mac, tx_bytes, rx_bytes, mcast_tx_pkts) VALUES ('late', ?1, ?2, ?3, 2 * ?3, ?3 / 10)", rusqlite::params![ts, ap, tx]).unwrap();
        }
        let rises = client_rises(&c, 1, from, to).unwrap();
        assert_eq!(rises["late"], [("b".to_string(), [310.0, 620.0, 31.0, 0.0])], "the step from 1500 counted, for `b`");
        // What the client's chart draws over the window, from the same row.
        let chart = store::series(&c, &store::CLIENT, &["late".into()], Some(&store::CLIENT.numbers_named("tx_bytes,mcast_tx_pkts").unwrap()), from, to, 1).unwrap();
        let steps: Vec<f64> = chart.ts.iter().scan(1500, |prev, &t| Some((t - std::mem::replace(prev, t)) as f64)).collect();
        let charted = |field: &str| chart.fields[field].iter().zip(&steps).map(|(rate, dt)| rate.unwrap() * dt).sum::<f64>();
        assert!((charted("tx_bytes") - 310.0).abs() < 1e-9 && (charted("mcast_tx_pkts") - 31.0).abs() < 1e-9, "{chart:?}");
    }

    #[test]
    fn our_bssids_are_looked_up_through_the_key() {
        let t = TestStore::new("on-air-plan");
        let plan: String = t.db(Db::Config).query_row(&format!("EXPLAIN QUERY PLAN {WLANS_ON_AIR}"), [r#"["02:00:00:00:01:01"]"#], |r| r.get(3)).unwrap();
        assert!(plan.contains("USING PRIMARY KEY (bssid=?)"), "{plan}");
    }

    #[test]
    fn wlan_settings_from_an_import() {
        let state = json!({
            "wlanconf": [{ "name": "Home", "security": "wpapsk", "wpa_mode": "wpa2", "wpa3_support": true, "wpa3_transition": true,
                "networkconf_id": "abc", "hide_ssid": false, "vlan_enabled": true, "vlan": "30", "fast_roaming_enabled": true, "wlan_bands": ["5g"], "bss_transition": false },
                { "name": "Guest", "security": "open", "is_guest": "true", "networkconf_id": "guest" }],
            "networkconf": [{ "_id": { "$oid": "abc" }, "name": "LAN" }, { "_id": "guest", "name": "Guests", "purpose": "guest", "vlan_enabled": true, "vlan": "20" }],
        });
        // The VLAN is the network's when it is tagged, else the SSID's own; an unset BSS transition is on, as the render has it.
        let h = wlan_settings(Some(&state), "Home");
        assert_eq!((h["security"].as_str(), h["network"].as_str(), h["vlan"].as_i64(), h["fast_roaming"].as_bool()), (Some("WPA2/WPA3 Personal"), Some("LAN"), Some(30), Some(true)));
        assert_eq!(h["bss_transition"], false);
        let g = wlan_settings(Some(&state), "Guest");
        assert_eq!((g["security"].as_str(), g["guest"].as_bool(), g["vlan"].as_i64(), g["bss_transition"].as_bool()), (Some("Open"), Some(true), Some(20), Some(true)));
        assert!(wlan_settings(Some(&state), "Other").is_null());
        // What the Networks page shows, no more (the bands it shows are the top-level ones, as broadcast).
        assert_eq!(h.as_object().unwrap().keys().collect::<Vec<_>>(), ["bss_transition", "enabled", "fast_roaming", "guest", "hidden", "network", "security", "vlan"]);
    }

    /// The views' output on a synthetic site, pinned so that reworking how they
    /// are computed cannot change what they show. Run with `APCTL_WRITE_PIN=1`
    /// to write the expected output again (after a deliberate change).
    mod pin {
        use super::*;
        use crate::channelplan::{PlanQuery, channel_plan};
        use crate::engine::{ClientView, DeviceView, SharedLive};

        const A1: &str = "02:00:00:00:00:a1";
        const A2: &str = "02:00:00:00:00:a2";
        /// (BSSID, AP, network, band)
        const BSS: [(&str, &str, &str, &str); 5] = [
            ("02:00:00:00:01:01", A1, "Home", "ng"),
            ("02:00:00:00:01:02", A1, "Home", "na"),
            ("02:00:00:00:01:03", A1, "IoT", "na"),
            ("02:00:00:00:02:01", A2, "Home", "ng"),
            ("02:00:00:00:02:02", A2, "Home", "na"),
        ];
        const C1: &str = "02:00:00:00:10:01";
        const C2: &str = "02:00:00:00:10:02";
        const C3: &str = "02:00:00:00:10:03";

        /// A small deterministic generator, so the site is the same every run.
        struct Rng(u64);

        impl Rng {
            fn next(&mut self, below: i64) -> i64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                ((self.0 >> 33) % below as u64) as i64
            }
        }

        fn insert(c: &Connection, table: &str, cols: &[&str], rows: Vec<Vec<Sql>>) {
            let sql = format!("INSERT INTO {table} ({}) VALUES ({})", cols.join(", "), vec!["?"; cols.len()].join(", "));
            for r in rows {
                c.execute(&sql, params_from_iter(r)).unwrap();
            }
        }

        fn int(v: i64) -> Sql {
            Sql::Integer(v)
        }

        fn text(v: &str) -> Sql {
            Sql::Text(v.into())
        }

        /// The site: two APs reporting for a little over an hour before `base + 3600`.
        fn site() -> (AppState, Ts, TestStore) {
            let now = clock::now_ts();
            let base = now - now % 3600 - 3600;
            let t = TestStore::new("insights-pin");
            let m = t.db(Db::Metrics);
            let mut rng = Rng(7);
            // Per SSID: cumulative counters, a restart (the second), rows without attempt
            // counters (the third), unreported scores and signals (the fourth), a missing
            // report (the fifth).
            const VAP_COLS: &[&str] = &[
                "bssid", "ts", "ap_mac", "essid", "radio", "num_sta", "satisfaction", "avg_client_signal", "rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
                "tx_retries", "tx_dropped", "tx_mcast", "rx_mcast", "wifi_tx_attempts", "wifi_tx_dropped", "tx_bcast", "rx_bcast",
            ];
            let mut rows = Vec::new();
            for (i, (bssid, ap, essid, radio)) in BSS.iter().enumerate() {
                let mut cum = [0i64; 12];
                for k in 0..13i64 {
                    if i == 4 && k == 5 {
                        continue;
                    }
                    if i == 1 && k == 6 {
                        cum = [0; 12];
                    }
                    let scale = [900_000, 3_000_000, 4000, 6000, 900, 20, 300, 400, 5000, 30, 200, 300];
                    for (c, s) in cum.iter_mut().zip(scale) {
                        *c += rng.next(s);
                    }
                    let ts = base - 50 + k * 300 + (i as i64 * 17) % 40;
                    let satisfaction = if i == 3 && k % 2 == 0 { -1 } else { 50 + rng.next(50) };
                    let signal = if i == 3 && k % 3 == 0 { 0 } else { -40 - rng.next(40) };
                    let attempts = |v: i64| if i == 2 && k < 4 { Sql::Null } else { int(v) };
                    let mut r = vec![text(bssid), int(ts), text(ap), text(essid), text(radio), int(rng.next(10)), int(satisfaction), int(signal)];
                    r.extend(cum[..8].iter().map(|v| int(*v)));
                    r.extend([attempts(cum[8] * 3), attempts(cum[9]), int(cum[10]), int(cum[11])]);
                    rows.push(r);
                }
            }
            insert(&m, "vap_stats", VAP_COLS, rows);
            const RADIO_COLS: &[&str] = &["mac", "radio", "ts", "channel", "bw", "cu_total", "cu_self_rx", "cu_self_tx", "cu_interf", "num_sta", "tx_packets", "tx_retries"];
            let mut rows = Vec::new();
            for (j, (ap, radio)) in [(A1, "ng"), (A1, "na"), (A2, "ng"), (A2, "na")].into_iter().enumerate() {
                let (mut pk, mut re) = (0, 0);
                for k in 0..13i64 {
                    pk += rng.next(5000);
                    re += rng.next(500);
                    let (rx, tx) = (rng.next(20), rng.next(20));
                    // The second AP's 5 GHz radio leaves out its interference now and then.
                    let interf = |v: i64| if j == 3 && k % 5 == 0 { Sql::Null } else { int(v) };
                    rows.push(vec![
                        text(ap), text(radio), int(base - 40 + k * 300 + j as i64 * 7), int(if radio == "ng" { 6 } else { 44 }), int(if radio == "ng" { 20 } else { 80 }),
                        int(rx + tx + rng.next(40)), int(rx), int(tx), interf(rng.next(30)), int(rng.next(8)), int(pk), int(re),
                    ]);
                }
            }
            insert(&m, "radio_stats", RADIO_COLS, rows);
            // Clients: one moves from the first AP to the second half way (its counters restart).
            const CLIENT_COLS: &[&str] = &[
                "mac", "ts", "ap_mac", "bssid", "essid", "radio", "signal", "tx_bytes", "rx_bytes", "mcast_tx_pkts", "mcast_rx_pkts",
            ];
            let mut rows = Vec::new();
            for (j, mac) in [C1, C2, C3].into_iter().enumerate() {
                // cum[4] and cum[5] were the multicast bytes, no longer stored: still drawn, so the pinned views keep their figures.
                let mut cum = [0i64; 6];
                for k in 0..13i64 {
                    let at = match (j, k) {
                        (0, k) if k < 7 => 0,
                        (0, 7) => {
                            cum = [0; 6];
                            4
                        }
                        (0, _) => 4,
                        (1, _) => 1,
                        _ => 3,
                    };
                    for (c, s) in cum.iter_mut().zip([2_000_000, 500_000, 40, 30, 4000, 3000]) {
                        *c += rng.next(s);
                    }
                    let (bssid, ap, essid, radio) = BSS[at];
                    let signal = if j == 2 && k % 4 == 0 { Sql::Null } else { int(-50 - rng.next(30)) };
                    let mcast = |v: i64| if j == 0 { Sql::Null } else { int(v) };
                    rows.push(vec![
                        text(mac), int(base - 30 + k * 300 + j as i64 * 11), text(ap), text(bssid), text(essid), text(radio), signal, int(cum[0]), int(cum[1]),
                        mcast(cum[2]), mcast(cum[3]),
                    ]);
                }
            }
            insert(&m, "client_stats", CLIENT_COLS, rows);
            // Multicast rates per AP and type; the second AP misses a report.
            let mut rows = Vec::new();
            for (j, ap) in [A1, A2].into_iter().enumerate() {
                for kind in ["mdns", "ssdp"] {
                    for k in (0..13i64).filter(|k| j == 0 || *k != 4) {
                        let mut r = vec![text(ap), text(kind), int(base - 20 + k * 300 + j as i64 * 13)];
                        // Five drawn as when the byte rates and sender count were stored, so the pinned views keep their figures.
                        let v: Vec<Sql> = (0..5).map(|_| Sql::Real(rng.next(500) as f64 / 10.0)).collect();
                        r.extend(v.into_iter().take(2));
                        rows.push(r);
                    }
                }
            }
            insert(&m, "mcast_stats", &["mac", "type", "ts", "tx_pps", "rx_pps"], rows);
            let c = t.db(Db::Config);
            let spectrum = [(A1, "na", 36, 80, 30, -75), (A1, "na", 52, 80, 5, -93), (A1, "ng", 1, 20, 50, -55), (A1, "ng", 6, 20, 20, -85), (A2, "na", 36, 80, 40, -85), (A2, "ng", 11, 20, 60, -65)];
            let rows = spectrum.iter().map(|(ap, r, ch, w, u, i)| vec![text(ap), text(r), int(*ch), int(*w), int(*u), int(*i), int(2), int(base + 100)]).collect();
            insert(&c, "spectrum", &["ap_mac", "radio", "channel", "width", "utilization", "interference", "other_bss_count", "ts"], rows);
            let heard = [
                (BSS[4].0, A1, "na", "Home", 44, 80, 5210, -60),
                (BSS[0].0, A2, "ng", "Home", 6, 20, 2437, -65),
                (BSS[3].0, A1, "ng", "Home", 1, 20, 2412, -70),
                ("02:aa:00:00:00:01", A1, "ng", "Neighbour", 6, 20, 2437, -55),
                ("02:aa:00:00:00:02", A2, "na", "Other", 36, 40, 5190, -70),
                ("02:aa:00:00:00:03", A1, "na", "Far", 149, 80, 5775, -80),
            ];
            let rows = heard
                .iter()
                .map(|(b, ap, r, e, ch, bw, cf, sig)| vec![text(b), text(ap), text(r), text(e), int(*ch), int(*bw), int(*cf), text("WPA2-Personal"), int(*sig), int(*sig), int(base - 86400), int(base + 3000)])
                .collect();
            insert(&c, "neighbors", &["bssid", "ap_mac", "radio", "essid", "channel", "bw", "center_freq", "security", "signal", "best_signal", "first_seen", "last_seen"], rows);

            // What the APs report now.
            let live: SharedLive = Default::default();
            {
                let mut l = live.write().unwrap();
                for (ap, name, ch_ng, ch_na) in [(A1, "Hall", 6, 44), (A2, "Attic", 1, 36)] {
                    let vaps: Vec<Value> = BSS
                        .iter()
                        .filter(|b| b.1 == ap)
                        .map(|(bssid, _, essid, radio)| {
                            let sta: Vec<Value> = match *bssid {
                                b if b == BSS[0].0 => vec![json!({ "mac": C1, "signal": -61 })],
                                b if b == BSS[1].0 => vec![json!({ "mac": C2, "signal": -55 })],
                                b if b == BSS[3].0 => vec![json!({ "mac": C3, "signal": -70 })],
                                _ => vec![],
                            };
                            let ch = if *radio == "ng" { ch_ng } else { ch_na };
                            json!({ "bssid": bssid, "essid": essid, "radio": radio, "channel": ch, "bw": if *radio == "ng" { 20 } else { 80 }, "tx_power": 20,
                                "num_sta": sta.len(), "satisfaction": 90, "usage": "user", "sta_table": sta })
                        })
                        .collect();
                    let radios = json!([
                        { "radio": "ng", "name": "wifi0", "athstats": { "cu_total": 30, "cu_interf": 10, "cu_self_rx": 5, "cu_self_tx": 5, "noise_floor": -95 } },
                        { "radio": "na", "name": "wifi1", "athstats": { "cu_total": 20, "cu_interf": 5, "cu_self_rx": 5, "cu_self_tx": 5, "noise_floor": -96 } },
                    ]);
                    let p = json!({ "mac": ap, "hostname": name, "radio_table": radios, "vap_table": vaps });
                    let snapshot = crate::model::parse(base, &p).unwrap();
                    let mac: inform::Mac = ap.parse().unwrap();
                    for c in &snapshot.clients {
                        l.put_client(ClientView { sample: c.clone(), connected: true, first_seen: 0, last_seen: base, assoc_start: None, tx_retry_pct: None });
                    }
                    let d = DeviceView {
                        snapshot, online: true, last_seen: base, interval: 10,
                        last_full_inform: base, last_config_push: None,
                    };
                    l.devices.insert(mac, d);
                    let mut raw = p.clone();
                    raw["radio_table"][1]["spectrum_table"] = json!([{ "channel": 36, "width": 80 }, { "channel": 52, "width": 80 }, { "channel": 100, "width": 80 }]);
                    l.raw_informs.insert(mac, std::sync::Arc::new(raw));
                }
                l.state = Some(std::sync::Arc::new(json!({
                    "devices": [{ "mac": A1, "site_id": "s1" }, { "mac": A2, "site_id": "s1" }],
                    "wlanconf": [{ "name": "Home", "security": "wpapsk", "wpa_mode": "wpa2", "networkconf_id": "n1", "site_id": "s1" }],
                    "networkconf": [{ "_id": "n1", "name": "LAN", "site_id": "s1" }],
                })));
            }
            let auth = std::sync::Arc::new(crate::auth::Auth::new(Default::default(), &t.store, t.writer.clone(), Default::default()).unwrap());
            let (engine, _) = tokio::sync::mpsc::channel(1);
            let (tx, _) = tokio::sync::broadcast::channel(1);
            let s = AppState::new(crate::api::AppStateInner {
                backups: crate::backup::Backups::new(t.dir.to_path_buf(), None),
                store: t.store.clone(), vendors: Default::default(), renderer: crate::dryrun::apcfg_renderer("10.6.106".into()), auth, engine, live, tx, started: 0, source: "none".into(),
                active: false, writer: t.writer.clone(), inform_url: None, syslog_listen: None, keys: Default::default(), memo: Default::default(), clock: Default::default(),
                threats: Default::default(),
                exit: Default::default(),
                uploads: None,
                ssh_key: None,
                ssh_runner: Default::default(),
                link_reads: Default::default(),
                spectral_reads: Default::default(),
            });
            (s, base, t)
        }

        /// Times as offsets from `base`, so the output does not depend on the day.
        fn rebase(v: &mut Value, base: Ts) {
            match v {
                Value::Object(m) => {
                    for (k, x) in m.iter_mut() {
                        match (k.as_str(), &mut *x) {
                            ("ts", Value::Number(n)) => *x = json!(n.as_i64().unwrap() - base),
                            ("ts", Value::Array(a)) => a.iter_mut().for_each(|t| *t = json!(t.as_i64().unwrap() - base)),
                            _ => rebase(x, base),
                        }
                    }
                }
                Value::Array(a) => a.iter_mut().for_each(|x| rebase(x, base)),
                _ => {}
            }
        }

        /// Equal, numbers to within rounding (sums may be added up in another order).
        fn same(a: &Value, b: &Value, at: &str) -> Result<(), String> {
            match (a, b) {
                (Value::Number(x), Value::Number(y)) => {
                    let (x, y) = (x.as_f64().unwrap(), y.as_f64().unwrap());
                    if (x - y).abs() <= 1e-9 * x.abs().max(y.abs()).max(1.0) { Ok(()) } else { Err(format!("{at}: {x} != {y}")) }
                }
                (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x.iter().zip(y).enumerate().try_for_each(|(i, (x, y))| same(x, y, &format!("{at}[{i}]"))),
                (Value::Object(x), Value::Object(y)) if x.len() == y.len() => {
                    x.iter().try_for_each(|(k, v)| y.get(k).ok_or_else(|| format!("{at}.{k} missing")).and_then(|w| same(v, w, &format!("{at}.{k}"))))
                }
                _ if a == b => Ok(()),
                _ => Err(format!("{at}: {a} != {b}")),
            }
        }

        fn ok<T>(r: Result<Json<T>, ApiError>) -> T {
            r.unwrap_or_else(|e| panic!("{}", e.1)).0
        }

        /// The body of an answer written out by its handler.
        async fn body(r: Result<Response, ApiError>) -> Value {
            let bytes = axum::body::to_bytes(r.unwrap_or_else(|e| panic!("{}", e.1)).into_body(), 1 << 22).await.unwrap();
            let out: Value = serde_json::from_slice(&bytes).unwrap();
            // Byte for byte what a tree of the same values is written as (its keys in order).
            assert_eq!(String::from_utf8_lossy(&bytes), out.to_string());
            out
        }

        async fn outputs() -> Value {
            let (s, base, _store) = site();
            let q = |band: Option<&str>, mac: Option<&str>| Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: band.map(Into::into), mac: mac.map(|m| m.parse().unwrap()) });
            let plan = |band: &str, dfs: bool| Query(PlanQuery { band: Some(band.into()), dfs: Some(dfs), widths: None, power: None });
            let st = || State(s.clone());
            let mut out = json!({
                "activity": ok(activity(st(), q(None, None), Query(Default::default())).await),
                "activity_na": ok(activity(st(), q(Some("na"), None), Query(Default::default())).await),
                "activity_a1": ok(activity(st(), q(None, Some(A1)), Query(Default::default())).await),
                "activity_a1_na": ok(activity(st(), q(Some("na"), Some(A1)), Query(Default::default())).await),
                "top": ok(top(st(), q(None, None)).await),
                "top_a2": ok(top(st(), q(None, Some(A2))).await),
                "density": ok(density(st(), q(None, None)).await),
                "retries": ok(retries(st(), q(None, None)).await),
                "multicast": ok(multicast(st(), q(None, None)).await),
                "multicast_a2": ok(multicast(st(), q(None, Some(A2))).await),
                "wlans": ok(wlans(st(), q(None, None)).await),
                "radios": ok(radios(st(), q(None, None)).await),
                "plan_ng": json!(ok(channel_plan(st(), plan("ng", false)).await)),
                "plan_na": json!(ok(channel_plan(st(), plan("na", true)).await)),
            });
            rebase(&mut out, base);
            out
        }

        #[tokio::test]
        async fn views_are_unchanged() {
            let out = outputs().await;
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/testdata/insights-pin.json");
            if std::env::var_os("APCTL_WRITE_PIN").is_some() {
                std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
                std::fs::write(path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
                return;
            }
            let expected: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            for (k, v) in expected.as_object().unwrap() {
                if let Err(e) = same(&out[k], v, k) {
                    panic!("{e}");
                }
            }
            assert_eq!(out.as_object().unwrap().len(), expected.as_object().unwrap().len());
        }

        #[tokio::test]
        async fn the_top_aps_leave_out_those_without_traffic() {
            let (s, base, t) = site();
            // A third AP reporting the same counters all along: no traffic in the window.
            let m = t.db(Db::Metrics);
            let row = |k: i64| vec![text("02:00:00:00:03:09"), int(base + k * 300), text("02:00:00:00:00:a3"), text("Home"), text("ng"), int(500), int(700)];
            insert(&m, "vap_stats", &["bssid", "ts", "ap_mac", "essid", "radio", "rx_bytes", "tx_bytes"], (0..12).map(row).collect());
            let q = Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: None });
            let out = ok(top(State(s), q).await);
            assert_eq!(out["aps"].as_array().unwrap().iter().map(|a| a["mac"].as_str().unwrap()).collect::<Vec<_>>(), [A1, A2]);
        }

        #[tokio::test]
        async fn activity_counts_the_clients_of_an_ssids_first_report() {
            let (s, base, t) = site();
            // A new SSID on 6 GHz, with one report so far: no interval yet, but its clients are known.
            let m = t.db(Db::Metrics);
            insert(&m, "vap_stats", &["bssid", "ts", "ap_mac", "essid", "radio", "num_sta"], vec![vec![text("02:00:00:00:03:01"), int(base + 1810), text(A1), text("Home"), text("6e"), int(4)]]);
            let q = Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: Some("6e".into()), mac: None });
            let out = ok(activity(State(s), q, Query(Default::default())).await);
            assert_eq!((&out["activity"]["clients"], &out["activity"]["download_bps"]), (&json!([4.0]), &json!([0.0])));
        }

        #[tokio::test]
        async fn an_ap_gone_offline_is_not_on_the_air_now() {
            let (s, base, _t) = site();
            let q = || Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: None });
            s.live.write().unwrap().devices.get_mut(&A2.parse().unwrap()).unwrap().online = false;
            let radios = ok(radios(State(s.clone()), q()).await);
            assert!(!radios.as_array().unwrap().is_empty() && radios.as_array().unwrap().iter().all(|r| r["mac"] == A1), "{radios}");
            let wlans = ok(wlans(State(s), q()).await);
            let on = |w: &Value| w["broadcast"].as_array().unwrap().iter().map(|b| b["ap"].as_str().unwrap().to_string()).collect::<std::collections::BTreeSet<_>>();
            let wlans = wlans["wlans"].as_array().unwrap();
            assert!(wlans.iter().any(|w| on(w).contains(A1)) && wlans.iter().all(|w| !on(w).contains(A2)), "{wlans:?}");
        }

        #[tokio::test]
        async fn activity_moves_the_bytes_the_networks_page_counts() {
            let (s, base, _t) = site();
            let q = |mac: Option<&str>| Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: mac.map(|m| m.parse().unwrap()) });
            let site_wide = ok(activity(State(s.clone()), q(None), Query(Default::default())).await);
            let wlans = ok(wlans(State(s.clone()), q(None)).await);
            let sum = |k: &str| wlans["wlans"].as_array().unwrap().iter().map(|w| w[k].as_f64().unwrap()).sum::<f64>();
            let (down, up) = (sum("download_bytes"), sum("upload_bytes"));
            assert!(down > 0.0 && up > 0.0);
            assert_eq!((site_wide["activity"]["download_bytes"].as_f64(), site_wide["activity"]["upload_bytes"].as_f64()), (Some(down), Some(up)));
            let parts: ActivityParts = serde_json::from_value(json!({ "parts": "activity" })).unwrap();
            let one = ok(activity(State(s), q(Some(A1)), Query(parts)).await);
            let (d, u) = (one["activity"]["download_bytes"].as_f64().unwrap(), one["activity"]["upload_bytes"].as_f64().unwrap());
            assert!(d > 0.0 && d < down && u > 0.0 && u < up, "one AP's share: {d} {u}");
        }

        #[tokio::test]
        async fn activity_leaves_the_packet_rates_to_one_aps_charts() {
            let (s, base, _t) = site();
            let q = |mac: Option<&str>| Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: mac.map(|m| m.parse().unwrap()) });
            let site_wide = ok(activity(State(s.clone()), q(None), Query(Default::default())).await);
            let one = ok(activity(State(s), q(Some(A1)), Query(Default::default())).await);
            assert!(site_wide["activity"].get("tx_pps").is_none() && site_wide["activity"].get("tx_dropped_pct").is_none());
            assert!(one["activity"]["tx_pps"].is_array() && one["activity"]["rx_pps"].is_array() && one["activity"]["tx_dropped_pct"].is_array());
        }

        #[tokio::test]
        async fn charts_have_no_bucket_narrower_than_the_longest_inform_interval() {
            let (s, base, _t) = site();
            let q = || Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: None });
            // The bucket times of the hour's charts: activity and airtime, multicast, a network's series.
            async fn times(s: &AppState, q: impl Fn() -> Query<RangeQuery>) -> Vec<Ts> {
                let (activity, multicast, wlans) = (ok(activity(State(s.clone()), q(), Query(Default::default())).await), ok(multicast(State(s.clone()), q()).await), ok(wlans(State(s.clone()), q()).await));
                let lists = [&activity["activity"]["ts"], &activity["airtime"]["ts"], &multicast["ts"], &wlans["wlans"][0]["series"]["ts"]];
                lists.iter().flat_map(|ts| ts.as_array().unwrap().iter().map(|t| t.as_i64().unwrap())).collect()
            }
            // Every AP reports every 10 s: a point a minute.
            let minutes = times(&s, q).await;
            assert!(minutes.iter().all(|t| t % 60 == 0) && minutes.iter().any(|t| t % 120 != 0), "{minutes:?}");
            // Six hours of the raw tier: a point every five minutes, whatever the interval (two minutes is only the floor).
            let six = |shift| move || Query(RangeQuery { range: None, from: Some(base + 3600 - 6 * 3600 + shift), to: Some(base + 3600), band: None, mac: None });
            let fives = times(&s, six(0)).await;
            assert!(fives.len() > 20 && fives.iter().all(|t| t % 300 == 0), "{fives:?}");
            // One reports every 90 s (a site of many APs): a point every two minutes, also for the window asked just now,
            // whose reads are kept: those bucketed in the read (airtime, multicast) are kept by the bucket.
            s.live.write().unwrap().devices.get_mut(&A2.parse().unwrap()).unwrap().interval = 90;
            let two = times(&s, q).await;
            assert!(two.len() > 20 && two.iter().all(|t| t % 120 == 0), "{two:?}");
            assert_eq!(times(&s, six(1)).await, fives);
        }

        #[tokio::test]
        async fn activity_alone_leaves_the_airtime_out() {
            let (s, base, _t) = site();
            let q = || Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: Some("na".into()), mac: Some(A1.parse().unwrap()) });
            let both = ok(activity(State(s.clone()), q(), Query(Default::default())).await);
            let parts: ActivityParts = serde_json::from_value(json!({ "parts": "activity" })).unwrap();
            let alone = ok(activity(State(s), q(), Query(parts)).await);
            assert!(both["airtime"]["ts"].as_array().is_some_and(|t| !t.is_empty()));
            assert_eq!((&alone["activity"], &alone["airtime"]), (&both["activity"], &Value::Null));
            assert!(serde_json::from_value::<ActivityParts>(json!({ "parts": "airtime" })).is_err(), "an unknown part is refused");
        }

        #[tokio::test]
        async fn a_repeated_query_is_answered_from_memory() {
            let (s, base, t) = site();
            let q = |range| Query(RangeQuery { range, from: Some(base), to: Some(base + 3600), band: None, mac: None });
            let first = ok(retries(State(s.clone()), q(None)).await);
            t.db(Db::Metrics).execute("DELETE FROM vap_stats", []).unwrap();
            assert_eq!(ok(retries(State(s.clone()), q(None)).await), first, "read again within the time it is kept");
            // Retries are of every band: asked for one, they are the same read.
            let band = Query(RangeQuery { band: Some("na".into()), mac: "02:00:00:00:00:A1".parse().ok(), ..q(None).0 });
            assert_eq!(ok(retries(State(s.clone()), band).await), first, "the band and AP make no other read");
            assert_eq!(ok(retries(State(s), q(Some(600))).await), json!([]), "another query reads the database");
        }

        #[tokio::test]
        async fn the_lists_of_clients_are_made_from_one_read_of_the_window() {
            let (s, base, t) = site();
            let q = |mac: Option<&str>| Query(RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: mac.map(|m| m.parse().unwrap()) });
            let macs = |list: &Value| list["clients"].as_array().unwrap().iter().map(|c| c["mac"].as_str().unwrap().to_string()).collect::<std::collections::BTreeSet<_>>();
            assert_eq!(macs(&ok(top(State(s.clone()), q(None)).await)), [C1, C2, C3].map(String::from).into());
            // The clients' rows are not read again for one AP's list, nor for the multicast lists.
            t.db(Db::Metrics).execute("DELETE FROM client_stats", []).unwrap();
            assert_eq!(macs(&ok(top(State(s.clone()), q(Some(A2))).await)), [C1, C3].map(String::from).into());
            assert_eq!(macs(&ok(multicast(State(s.clone()), q(None)).await)), [C2, C3].map(String::from).into());
            assert_eq!(macs(&ok(multicast(State(s), q(Some(A2))).await)), [C3].map(String::from).into());
        }

        #[tokio::test]
        async fn a_query_asked_again_while_it_is_read_is_read_once() {
            let (s, base, _store) = site();
            static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let q = RangeQuery { range: None, from: Some(base), to: Some(base + 3600), band: None, mac: None };
            let one = || {
                memo_read(&s, Db::Metrics, "read-once", &q, 0, |_| {
                    READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    Ok(7)
                })
            };
            let (a, b, c) = tokio::join!(one(), one(), one());
            assert_eq!((*a.ok().unwrap(), *b.ok().unwrap(), *c.ok().unwrap()), (7, 7, 7));
            assert_eq!(READS.load(std::sync::atomic::Ordering::Relaxed), 1);
        }

        #[tokio::test]
        async fn our_aps_hearing_each_other_are_listed_once_per_band() {
            let (s, base, t) = site();
            // A2 hears both of A1's 5 GHz SSIDs.
            let c = t.db(Db::Config);
            let row = |bssid: &str, sig: i64| vec![text(bssid), text(A2), text("na"), text("x"), int(44), int(80), int(5210), int(sig), int(base - 60), int(base)];
            insert(&c, "neighbors", &["bssid", "ap_mac", "radio", "essid", "channel", "bw", "center_freq", "signal", "first_seen", "last_seen"], vec![row(BSS[1].0, -62), row(BSS[2].0, -58)]);
            let q = Query(NeighborQuery { band: None, range: Some(30 * 86400), links_only: false, neighbors_only: false });
            let out = body(neighbors(State(s.clone()), q).await).await;
            let links: Vec<(&str, &str, &str, i64)> = out["own_links"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| (l["from"].as_str().unwrap(), l["to"].as_str().unwrap(), l["radio"].as_str().unwrap(), l["signal"].as_i64().unwrap()))
                .collect();
            assert_eq!(links, [(A1, A2, "na", -60), (A1, A2, "ng", -70), (A2, A1, "na", -58), (A2, A1, "ng", -65)]);
            let names: Vec<&str> = out["neighbors"].as_array().unwrap().iter().map(|n| n["essid"].as_str().unwrap()).collect();
            assert_eq!(names, ["Neighbour", "Other", "Far"], "strongest first");
            let q = Query(NeighborQuery { band: None, range: Some(30 * 86400), links_only: true, neighbors_only: false });
            let only = body(neighbors(State(s.clone()), q).await).await;
            assert_eq!((only["neighbors"].as_array().unwrap().len(), &only["own_links"]), (0, &out["own_links"]));
            let q = Query(NeighborQuery { band: None, range: Some(30 * 86400), links_only: false, neighbors_only: true });
            let only = body(neighbors(State(s.clone()), q).await).await;
            assert_eq!((&only["neighbors"], only["own_links"].as_array().unwrap().len()), (&out["neighbors"], 0));
            // Only what the list shows is sent; the AP that heard a network is named, not sent.
            let mut keys: Vec<&str> = out["neighbors"][0].as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort();
            assert_eq!(keys, ["best_signal", "bssid", "bw", "center_freq", "channel", "essid", "last_seen", "nearest_ap", "radio", "security", "signal", "vendor"]);
            // Ordered by the best signal heard, else the signal.
            insert(&c, "neighbors", &["bssid", "ap_mac", "radio", "essid", "signal", "best_signal", "first_seen", "last_seen"], vec![vec![text("02:aa:00:00:00:04"), text(A1), text("na"), text("Once close"), int(-90), int(-50), int(base - 60), int(base)]]);
            let out = body(neighbors(State(s.clone()), Query(NeighborQuery { band: None, range: Some(30 * 86400), links_only: false, neighbors_only: true })).await).await;
            let names: Vec<&str> = out["neighbors"].as_array().unwrap().iter().map(|n| n["essid"].as_str().unwrap()).collect();
            assert_eq!(names, ["Once close", "Neighbour", "Other", "Far"]);
            // "Far" heard by A2 too, stronger, under another name on another channel, but long ago: what
            // the network is and the AP naming it are from its latest sighting (A1's), while the best
            // signal is over both APs' rows.
            let row = vec![text("02:aa:00:00:00:03"), text(A2), text("na"), text("Far (was)"), int(36), int(-75), int(-75), int(base - 86400), int(base - 3600)];
            insert(&c, "neighbors", &["bssid", "ap_mac", "radio", "essid", "channel", "signal", "best_signal", "first_seen", "last_seen"], vec![row]);
            c.execute("UPDATE neighbors SET best_signal = -45 WHERE bssid = '02:aa:00:00:00:03' AND ap_mac = ?1", [A1]).unwrap();
            let far = || async {
                let out = body(neighbors(State(s.clone()), Query(NeighborQuery { band: None, range: Some(30 * 86400), links_only: false, neighbors_only: true })).await).await;
                assert_eq!(out["neighbors"][0]["bssid"], "02:aa:00:00:00:03", "sorted on its best signal over all rows");
                let n = &out["neighbors"][0];
                (n["nearest_ap"].clone(), n["signal"].clone(), n["best_signal"].clone(), n["last_seen"].clone(), n["essid"].clone(), n["channel"].clone(), n["security"].clone())
            };
            let latest = (json!("Far"), json!(149), json!("WPA2-Personal"));
            let (ap, signal, best, last_seen, essid, channel, security) = far().await;
            assert_eq!((ap, signal, best, last_seen), (json!("Hall"), json!(-80), json!(-45), json!(base + 3000)));
            assert_eq!((essid, channel, security), latest);
            // Heard by A2 within the hour before the latest sighting: the stronger AP names it.
            c.execute("UPDATE neighbors SET last_seen = ?1 WHERE bssid = '02:aa:00:00:00:03' AND ap_mac = ?2", rusqlite::params![base + 3000 - crate::threats::NEAREST_WINDOW, A2]).unwrap();
            let (ap, signal, _, last_seen, essid, channel, security) = far().await;
            assert_eq!((ap, signal, last_seen, (essid, channel, security)), (json!("Attic"), json!(-75), json!(base + 3000), latest));
            // As strong as the latest sighting's AP: the more recent sighting names it, as heard_by orders them.
            c.execute("UPDATE neighbors SET signal = -80 WHERE bssid = '02:aa:00:00:00:03' AND ap_mac = ?1", [A2]).unwrap();
            let (ap, signal, ..) = far().await;
            assert_eq!((ap, signal), (json!("Hall"), json!(-80)));
        }

        #[tokio::test]
        async fn a_bssid_of_an_ap_not_heard_from_in_this_run_is_ours_not_a_neighbour() {
            let (s, base, t) = site();
            // A3 broadcast "Home" until recently (its VAP's metrics), but has not informed since apctl started.
            const A3: &str = "02:00:00:00:00:a3";
            insert(&t.db(Db::Metrics), "vap_stats", &["bssid", "ts", "ap_mac", "essid", "radio"], vec![vec![text("02:00:00:00:03:a3"), int(clock::now_ts() - 60), text(A3), text("Home"), text("na")]]);
            let row = vec![text("02:00:00:00:03:a3"), text(A1), text("na"), text("Home"), int(36), int(80), int(5210), int(-55), int(base - 60), int(base)];
            insert(&t.db(Db::Config), "neighbors", &["bssid", "ap_mac", "radio", "essid", "channel", "bw", "center_freq", "signal", "first_seen", "last_seen"], vec![row]);
            let q = |links_only, neighbors_only| Query(NeighborQuery { band: None, range: Some(30 * 86400), links_only, neighbors_only });
            let out = body(neighbors(State(s.clone()), q(false, true)).await).await;
            assert!(out["neighbors"].as_array().unwrap().iter().all(|n| n["bssid"] != "02:00:00:00:03:a3"), "{out}");
            let out = body(neighbors(State(s.clone()), q(true, false)).await).await;
            let link = out["own_links"].as_array().unwrap().iter().find(|l| l["to"] == A3).cloned();
            assert_eq!(link.map(|l| (l["from"].clone(), l["radio"].clone(), l["signal"].clone(), l["to_name"].clone())), Some((json!(A1), json!("na"), json!(-55), Value::Null)));
            // Named as the other views name it, from what is stored of it; an AP without a name by its MAC.
            let known = crate::engine::KnownDevice { hostname: Some("Garage".into()), ..Default::default() };
            s.live.write().unwrap().known_devices.insert(A3.parse().unwrap(), known);
            s.live.write().unwrap().devices.get_mut(&A1.parse().unwrap()).unwrap().snapshot.ap.hostname = None;
            let out = body(neighbors(State(s.clone()), q(true, false)).await).await;
            assert_eq!(out["own_links"].as_array().unwrap().iter().find(|l| l["to"] == A3).map(|l| l["to_name"].clone()), Some(json!("Garage")));
            let out = body(neighbors(State(s), q(false, true)).await).await;
            let heard_by_a1 = out["neighbors"].as_array().unwrap().iter().find(|n| n["nearest_ap"] == A1);
            assert_eq!(heard_by_a1.map(|n| n["nearest_ap"].clone()), Some(json!(A1)), "{out}");
        }

        #[tokio::test]
        async fn plans_leave_out_old_scans() {
            let (s, base, t) = site();
            let before = json!(ok(channel_plan(State(s.clone()), Query(PlanQuery { band: Some("na".into()), dfs: Some(true), widths: None, power: None })).await));
            // A scan from long ago saying the channel the plan picks for A2 is full.
            let c = t.db(Db::Config);
            let row = vec![text(A2), text("na"), int(52), int(80), int(100), int(100), int(9), int(base - 8 * 86400)];
            insert(&c, "spectrum", &["ap_mac", "radio", "channel", "width", "utilization", "interference", "other_bss_count", "ts"], vec![row]);
            let after = json!(ok(channel_plan(State(s), Query(PlanQuery { band: Some("na".into()), dfs: Some(true), widths: None, power: None })).await));
            assert_eq!(before, after);
        }

        #[tokio::test]
        async fn an_outdoor_ap_is_planned_onto_channels_it_may_use_outdoors() {
            let (s, _, _store) = site();
            {
                let mut live = s.live.write().unwrap();
                let mut state = live.state.as_deref().unwrap().clone();
                state["setting"] = json!([{ "key": "country", "code": "276", "site_id": "s1" }]);
                state["devices"][1]["outdoor_mode_override"] = json!("on");
                state["devices"][1]["radio_table"] = json!([{ "radio": "na", "channel": 36, "ht": 80 }]);
                live.state = Some(std::sync::Arc::new(state));
            }
            // A2 sits on 36, which Germany allows indoors only; of what it lists (36, 52, 100) only 100 is left.
            let plan = ok(channel_plan(State(s), Query(PlanQuery { band: Some("na".into()), dfs: Some(true), widths: None, power: None })).await);
            let a2 = plan.plan.iter().find(|p| p.mac == A2).unwrap();
            assert_eq!((a2.current_channel, a2.suggested_channel, a2.not_allowed), (36, 100, true));
            let a1 = plan.plan.iter().find(|p| p.mac == A1).unwrap();
            assert!(!a1.not_allowed, "indoors, 36-48 is fine");
        }
    }
}
