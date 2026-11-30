//! The series the views are drawn from: the window a request asks for, the
//! samples of a metrics table loaded in it and the intervals between them,
//! the names of APs and clients, and the memo of what the views read lately.

use std::collections::{BTreeMap, HashMap};

use rusqlite::Connection;
use rusqlite::params_from_iter;
use rusqlite::types::Value as Sql;
use serde::Deserialize;

use crate::api::{ApiError, AppState, read};
use crate::clock;
use crate::engine::Live;
use crate::model::Ts;
use crate::store::{self, Db, TIERS};

#[derive(Deserialize, Default)]
pub struct RangeQuery {
    /// Seconds back from now (default one day).
    pub range: Option<Ts>,
    /// An explicit window instead of `range` (Unix seconds); without `to`, one ending now (the web's range until now).
    pub from: Option<Ts>,
    pub to: Option<Ts>,
    /// `ng`, `na` or `6e`; all bands when absent.
    pub band: Option<String>,
    /// One AP only (activity, top, multicast), in any form a MAC is written in; another value
    /// is rejected (400).
    pub mac: Option<inform::Mac>,
}

impl RangeQuery {
    /// The query as a view that reads no band, and with `by_ap` its AP, is
    /// answered: what [`memo_read`] keys its read by, so that the same read is
    /// not made and kept again for each band asked.
    pub(crate) fn read_by(&self, by_ap: bool) -> RangeQuery {
        RangeQuery { range: self.range, from: self.from, to: self.to, band: None, mac: self.mac.filter(|_| by_ap) }
    }
}

/// The longest window a request can ask for.
const MAX_WINDOW: Ts = 400 * 86400;

/// The requested window, at least ten minutes and at most 400 days long,
/// ending no later than now (`to`, default now; from `from`, or `range`
/// seconds back from its end); and the storage tier to read it from.
pub fn window(q: &RangeQuery) -> (Ts, Ts, usize) {
    window_at(q, clock::now_ts())
}

/// [`window`] as of `now`, for a caller that decides more by the same moment (whether the window ends now).
pub(crate) fn window_at(q: &RangeQuery, now: Ts) -> (Ts, Ts, usize) {
    let to = q.to.unwrap_or(now).clamp(0, now);
    let from = q.from.map(|f| f.min(to.saturating_sub(600)));
    bounded_at(from, Some(to), q.range.unwrap_or(86400).clamp(600, MAX_WINDOW), now)
}

/// A window ending no later than now (`to`, default now) and starting at
/// most 400 days before its end (`from`, default `range` seconds back from
/// it); and the storage tier to read it from. A `from` after `to` is kept:
/// the window is empty.
pub(crate) fn bounded(from: Option<Ts>, to: Option<Ts>, range: Ts) -> (Ts, Ts, usize) {
    bounded_at(from, to, range, clock::now_ts())
}

/// [`bounded`] as of `now`.
fn bounded_at(from: Option<Ts>, to: Option<Ts>, range: Ts, now: Ts) -> (Ts, Ts, usize) {
    let to = to.unwrap_or(now).clamp(0, now);
    let from = from.unwrap_or(to.saturating_sub(range)).max(to.saturating_sub(MAX_WINDOW));
    (from, to, store::tier_for(from, to, now))
}

/// Bucket width for charts: a few hundred points whatever the range, and no
/// bucket narrower than the tier's samples are apart. On the raw tier that is
/// 60 s while every AP drawn reports at least that often (`interval`: the longest
/// of their inform intervals, see [`chart_bucket`]), else 120 s, which covers
/// the longest there is ([`crate::active::MAX_INFORM_INTERVAL`]): a site-wide
/// series adds up the SSIDs with a sample in the bucket, so a bucket an AP did
/// not report in would count that AP's clients and traffic as none. 120 s is
/// only that floor: a window long enough for wider buckets gets them as usual.
pub(crate) fn bucket_for(range: Ts, tier: usize, interval: Ts) -> Ts {
    let step = TIERS[tier].step;
    let target = (range / 288).max(step);
    let bucket = [60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 86400].into_iter().find(|b| *b >= target).unwrap_or(86400);
    if step == 0 && interval > 60 { bucket.max(120) } else { bucket }
}

/// The longest inform interval among the APs in the live view, `ap` alone or all,
/// that are online or reported at or after `from` (0 without any): the APs whose
/// samples a window from `from` can hold.
pub(crate) fn longest_interval(live: &Live, ap: Option<inform::Mac>, from: Ts) -> Ts {
    let of = |m: &inform::Mac| ap.is_none_or(|a| a == *m);
    live.devices.iter().filter(|(m, d)| of(m) && (d.online || d.last_seen >= from)).map(|(_, d)| d.interval).max().unwrap_or(0)
}

/// The chart bucket of a view of the window [`from`, `to`] in `tier`, asked by `q` as
/// the view reads it ([`RangeQuery::read_by`]), that draws the samples of `q`'s AP (its
/// page, its radios'), or of every AP (see [`bucket_for`]). On the raw tier, where it
/// matters, the interval is the longest in use now ([`longest_interval`]) when the
/// window ends no longer ago than that; an older window goes by its own samples
/// ([`gaps_sql`], kept as a view's read is by `q`: see [`memo_read`]): the longest gap
/// between an AP's consecutive device samples in it, at most
/// [`crate::active::MAX_INFORM_INTERVAL`], or the one in use now without any.
pub(crate) async fn chart_bucket(s: &AppState, q: &RangeQuery, from: Ts, to: Ts, tier: usize) -> Result<Ts, ApiError> {
    let at = |interval| bucket_for(to - from, tier, interval);
    if at(0) == at(Ts::MAX) {
        return Ok(at(0));
    }
    let ap = q.mac;
    let now = longest_interval(&s.live.read().unwrap(), ap, from);
    if now > 0 && clock::now_ts() - to <= now {
        return Ok(at(now));
    }
    let gaps = memo_read(s, Db::Metrics, "gaps", q, tier, move |c| {
        let mut params = vec![Sql::Integer(from), Sql::Integer(to)];
        params.extend(ap.map(|a| Sql::Text(a.to_string())));
        Ok(c.prepare_cached(&gaps_sql(ap.is_some()))?.query_row(params_from_iter(params), |r| r.get::<_, Option<Ts>>(0))?)
    })
    .await?;
    Ok(at(gaps.map_or(now, |g| g.min(crate::active::MAX_INFORM_INTERVAL))))
}

/// The longest gap between consecutive device samples of one AP in [?1, ?2], of the AP
/// ?3 with `by_ap`, else of each; none over two hours (apctl or the AP was down, as
/// [`interval`] counts no step across one), NULL without two samples. One AP's are
/// read through the key, every AP's through the time index.
fn gaps_sql(by_ap: bool) -> String {
    let only = if by_ap { "mac = ?3 AND " } else { "" };
    format!("SELECT MAX(gap) FROM (SELECT ts - LAG(ts) OVER (PARTITION BY mac ORDER BY ts) AS gap FROM ap_stats WHERE {only}ts >= ?1 AND ts <= ?2) WHERE gap <= {}", 2 * 3600)
}

/// One interval between consecutive samples of a series.
pub(crate) struct Delta<'a> {
    /// When the later sample was taken.
    pub ts: Ts,
    /// Seconds since the earlier one.
    pub dt: f64,
    prev: &'a [Option<f64>],
    cur: &'a [Option<f64>],
}

impl Delta<'_> {
    /// How much a counter went up over the interval (see [`increase`]).
    pub fn inc(&self, col: usize) -> Option<f64> {
        self.cur[col].zip(self.prev[col]).map(|(c, p)| increase(p, c))
    }

    /// The same per second.
    pub fn rate(&self, col: usize) -> Option<f64> {
        self.inc(col).map(|d| d / self.dt)
    }

    /// Whether a counter went down over the interval: it started again, and [`increase`] counts nothing.
    pub fn fell(&self, col: usize) -> bool {
        self.cur[col].zip(self.prev[col]).is_some_and(|(c, p)| c < p)
    }
}

/// How much a counter went up from `prev` to `cur`. A counter that went down
/// (restarted) counts nothing, as in the official controller, which takes the
/// new value as its next baseline, for a client's counters as for an AP's, an
/// SSID's and a radio's. So a client's new association loses what it counted
/// before its first report, one report's interval at most.
pub(crate) fn increase(prev: f64, cur: f64) -> f64 {
    (cur - prev).max(0.0)
}

/// The seconds between two consecutive samples of a counter taken at `pt` and
/// `t`, if its increase is counted over them: not across a gap of over two
/// hours (apctl or the AP was down, and when the traffic went is unknown).
pub(crate) fn interval(pt: Ts, t: Ts) -> Option<f64> {
    (t > pt && t - pt <= 2 * 3600).then(|| (t - pt) as f64)
}

/// The intervals between consecutive samples that end in the window (at or
/// after `from`); none across a gap (see [`interval`]).
pub(crate) fn deltas(samples: &Samples, from: Ts) -> impl Iterator<Item = Delta<'_>> {
    samples.ts.windows(2).enumerate().filter_map(move |(i, w)| {
        let (pt, t) = (w[0], w[1]);
        let dt = interval(pt, t).filter(|_| t >= from)?;
        Some(Delta { ts: t, dt, prev: samples.row(i), cur: samples.row(i + 1) })
    })
}

/// Samples of one series: their times, and for each the values of the
/// requested columns (in their order), all in one list.
#[derive(Debug, Default)]
pub(crate) struct Samples {
    width: usize,
    ts: Vec<Ts>,
    vals: Vec<Option<f64>>,
}

impl Samples {
    fn new(width: usize) -> Samples {
        Samples { width, ..Default::default() }
    }

    fn row(&self, i: usize) -> &[Option<f64>] {
        &self.vals[i * self.width..(i + 1) * self.width]
    }

    /// (time, values) of each sample, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = (Ts, &[Option<f64>])> {
        (0..self.ts.len()).map(|i| (self.ts[i], self.row(i)))
    }

    /// The samples at or after `from`.
    pub fn since(&self, from: Ts) -> impl Iterator<Item = (Ts, &[Option<f64>])> {
        self.iter().filter(move |(t, _)| *t >= from)
    }

    #[cfg(test)]
    pub(crate) fn from_rows(rows: Vec<(Ts, Vec<Option<f64>>)>) -> Samples {
        let mut s = Samples::new(rows.first().map_or(0, |r| r.1.len()));
        for (t, v) in rows {
            s.ts.push(t);
            s.vals.extend(v);
        }
        s
    }
}

/// Per key: its text columns and its samples.
pub(crate) type Loaded = BTreeMap<String, (Vec<String>, Samples)>;

/// Which rows of a metrics table to load.
#[derive(Clone, Copy)]
pub(crate) enum Only<'a> {
    /// The rows with one of these values in this column (one AP's SSIDs, by
    /// BSSID: the table's key, so its own index is used).
    In(&'a str, &'a [String]),
}

/// What to load from a metrics table.
pub(crate) struct Spec<'a> {
    pub table: &'a str,
    /// SQL expression for the series key.
    pub key: &'a str,
    /// Text columns returned with each key.
    pub extra: &'a [&'a str],
    /// Numeric columns.
    pub cols: &'a [&'a str],
    /// Only some rows (one AP's); all when `None`.
    pub only: Option<Only<'a>>,
}

/// Where a column is in a column list (a list the caller wrote, so a miss is a bug).
pub(crate) fn col(cols: &[&str], name: &str) -> usize {
    cols.iter().position(|c| *c == name).unwrap_or_else(|| panic!("{name} is not among the loaded columns"))
}

/// Where each named column is in a column list.
pub(crate) fn cols_at<const N: usize>(cols: &[&str], names: [&str; N]) -> [usize; N] {
    names.map(|n| col(cols, n))
}

/// An AP's name (its host name): the one it reports, else, for an AP not
/// reporting since the start, the one stored.
pub(crate) fn ap_name(live: &Live, mac: &str) -> Option<String> {
    ap_name_of(live, &mac.parse().ok()?)
}

/// The same by MAC.
pub(crate) fn ap_name_of(live: &Live, mac: &inform::Mac) -> Option<String> {
    match live.devices.get(mac) {
        Some(d) => d.snapshot.ap.hostname.clone(),
        None => live.known_devices.get(mac).and_then(|k| k.hostname.clone()),
    }
}

/// Our APs' SSIDs (BSSIDs), each with its AP's MAC: the live SSIDs', then those
/// `used` names an AP for ([`crate::threats::ThreatState::used_bssids`]: also
/// those of APs not heard from in this run, and retired ones).
pub(crate) fn own_bssid_map(live: &Live, used: &[crate::threats::UsedBss]) -> HashMap<String, String> {
    let mut own: HashMap<String, String> = live.devices.iter().flat_map(|(m, d)| d.snapshot.vaps.iter().map(move |v| (v.bssid.clone(), m.to_string()))).collect();
    for (bssid, ap, _) in used.iter().filter(|u| !u.1.is_empty()) {
        own.entry(bssid.clone()).or_insert_with(|| ap.clone());
    }
    own
}

/// A client's display name: the alias given in apctl, else the host name it
/// reports; none when it has neither (an empty host name is none).
pub(crate) fn client_name(live: &Live, mac: Option<inform::Mac>) -> Option<&str> {
    let mac = mac?;
    let alias = live.aliases.get(&mac).and_then(|a| a.alias.as_deref());
    alias.or_else(|| live.clients.get(&mac)?.sample.hostname.as_deref()).filter(|n| !n.is_empty())
}

/// How long before a window a tier is read from, so that the sample before the
/// window's first is read too: twice the longest interval between two samples
/// (a raw sample covers at most the longest inform interval before it).
pub(crate) fn look_behind(tier: usize) -> Ts {
    TIERS[tier].step.max(crate::active::MAX_INFORM_INTERVAL) * 2
}

/// Loads a metrics table's samples in range, grouped by key.
pub(crate) fn load(c: &Connection, spec: Spec, tier: usize, from: Ts, to: Ts) -> anyhow::Result<Loaded> {
    let (sql, params) = load_query(&spec, tier, from, to)?;
    let Spec { extra, cols, .. } = spec;
    // In time order; the map groups them per key. The views run the same few
    // statements over and over: the read connections keep them prepared.
    let mut stmt = c.prepare_cached(&sql)?;
    let mut out: Loaded = BTreeMap::new();
    // Adds a row to its key's entry. Strings are made only for a new key, or for text that changed.
    let add = |e: &mut (Vec<String>, Samples), r: &rusqlite::Row| -> rusqlite::Result<()> {
        // The text columns of the latest sample.
        for (i, t) in e.0.iter_mut().enumerate() {
            let v = r.get_ref(2 + i)?.as_str_or_null()?.unwrap_or_default();
            if t != v {
                v.clone_into(t);
            }
        }
        e.1.ts.push(r.get(1)?);
        for i in 0..cols.len() {
            e.1.vals.push(r.get(2 + extra.len() + i)?);
        }
        Ok(())
    };
    let mut rows = stmt.query(params_from_iter(params))?;
    while let Some(r) = rows.next()? {
        // One lookup for a key already seen; a new key is added once.
        let k = r.get_ref(0)?.as_str()?;
        match out.get_mut(k) {
            Some(e) => add(e, r)?,
            None => add(out.entry(k.to_string()).or_insert_with(|| (vec![String::new(); extra.len()], Samples::new(cols.len()))), r)?,
        }
    }
    Ok(out)
}

/// The statement [`load`] runs, and its parameters.
fn load_query(spec: &Spec, tier: usize, from: Ts, to: Ts) -> anyhow::Result<(String, Vec<Sql>)> {
    let &Spec { table, key, extra, cols, only } = spec;
    let suffix = TIERS[tier].suffix;
    let mut params = vec![Sql::Integer(from), Sql::Integer(to), Sql::Integer(look_behind(tier))];
    let only = match only {
        None => String::new(),
        // The values as one JSON list: one statement whatever their number, where a
        // placeholder each made another statement for every count.
        Some(Only::In(c, vs)) => {
            params.push(Sql::Text(serde_json::to_string(vs)?));
            format!(" AND {c} IN (SELECT value FROM json_each(?4))")
        }
    };
    // One sample before the window so the first rate in range is known.
    let sql = format!(
        "SELECT {key}, ts, {}{}{} FROM {table}{suffix} WHERE ts >= ?1 - ?3 AND ts <= ?2{only} ORDER BY ts",
        extra.join(", "),
        if extra.is_empty() { "" } else { ", " },
        cols.join(", "),
    );
    Ok((sql, params))
}

/// A memoised read: its result and when it was read, once read. Whoever finds
/// it empty reads it; the others asking meanwhile wait for that read.
type Slot = std::sync::Arc<tokio::sync::OnceCell<(std::time::Instant, std::sync::Arc<dyn std::any::Any + Send + Sync>)>>;

/// What a memoised read is found by: the view, the type of what it read (so
/// that two views of the same name cannot be handed each other's), the query,
/// and the chart bucket it was read in (0 for a read not bucketed).
#[derive(PartialEq, Eq, Hash)]
struct MemoKey {
    view: &'static str,
    read: std::any::TypeId,
    range: Option<Ts>,
    from: Option<Ts>,
    to: Option<Ts>,
    band: Option<String>,
    mac: Option<inform::Mac>,
    bucket: Ts,
}

/// What the views last read, by view and query (when its slot was made, how
/// long its read is reused, and the slot): several tabs, and each tab's refresh
/// every minute, ask for the same windows again. Kept in `AppState`.
#[derive(Default)]
pub struct Memo(std::sync::Mutex<MemoMap>);

type MemoMap = HashMap<MemoKey, (std::time::Instant, std::time::Duration, Slot)>;

impl Memo {
    fn lock(&self) -> std::sync::MutexGuard<'_, MemoMap> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lets go of each read no longer reused, and of a slot left empty (its read
    /// failed or was given up) as long after it was made.
    fn sweep(m: &mut MemoMap) {
        m.retain(|_, (made, ttl, slot)| slot.get().map_or(*made, |(at, _)| *at).elapsed() < *ttl);
    }

    /// How long each read of `view` kept is reused, in no order.
    #[cfg(test)]
    pub(crate) fn lives(&self, view: &str) -> Vec<std::time::Duration> {
        self.lock().iter().filter(|(k, _)| k.view == view).map(|(_, (_, ttl, _))| *ttl).collect()
    }

    /// How long ago each read of `view` kept was made, in no order (a slot still empty has none).
    #[cfg(test)]
    pub(crate) fn ages(&self, view: &str) -> Vec<std::time::Duration> {
        self.lock().iter().filter(|(k, _)| k.view == view).filter_map(|(_, (_, _, slot))| Some(slot.get()?.0.elapsed())).collect()
    }

    /// Makes each read of `view` kept (and its slot) `by` older, as if it had been made that much earlier.
    #[cfg(test)]
    pub(crate) fn age(&self, view: &str, by: std::time::Duration) {
        let back = |t: std::time::Instant| t.checked_sub(by).unwrap();
        for (_, (made, _, slot)) in self.lock().iter_mut().filter(|(k, _)| k.view == view) {
            *made = back(*made);
            *slot = Slot::new(tokio::sync::OnceCell::new_with(slot.get().map(|(at, v)| (back(*at), v.clone()))));
        }
    }

    /// Sweeps the memo every minute, so what the views read is let go of when the
    /// last tab closes too, not at the next query.
    pub fn spawn_sweep(s: AppState) {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                Memo::sweep(&mut s.memo.lock());
            }
        });
    }
}

/// [`read`] from `db` for `view`, reusing what the same query read less than
/// its tier's `memo_secs` ago (the window then ends that much earlier). Queries
/// made while the same query is being read wait for that read rather than read again.
pub(crate) async fn memo_read<T: Send + Sync + 'static>(
    s: &AppState,
    db: Db,
    view: &'static str,
    q: &RangeQuery,
    tier: usize,
    f: impl FnOnce(&Connection) -> anyhow::Result<T> + Send + 'static,
) -> Result<std::sync::Arc<T>, ApiError> {
    memo_read_in(s, db, view, q, 0, tier, f).await
}

/// [`memo_read`] for a view that reads its series in chart buckets of `bucket` seconds: kept
/// by the bucket too, as [`chart_bucket`] goes by the APs' intervals now, so that a read made
/// at another width is not handed out beside series bucketed at this one. A read is reused
/// while it is younger than both the life it was kept with and the caller's (`tier`'s): a
/// query's life may change as its window ages (`/api/connections` and `/api/roaming` keep a
/// window that has not settled for the raw tier's), and a read kept for a short life is not
/// handed out under a longer one.
pub(crate) async fn memo_read_in<T: Send + Sync + 'static>(
    s: &AppState,
    db: Db,
    view: &'static str,
    q: &RangeQuery,
    bucket: Ts,
    tier: usize,
    f: impl FnOnce(&Connection) -> anyhow::Result<T> + Send + 'static,
) -> Result<std::sync::Arc<T>, ApiError> {
    memo_with(s, view, q, bucket, tier, || read(&s.store, db, f)).await
}

/// [`memo_read_in`] for a read that `init` makes, which may be more than one [`read`]: it is called only when no read kept
/// is reused, so what it asks for (another view's memoised read, as `/api/roaming`'s settled part) is asked only then.
pub(crate) async fn memo_with<T: Send + Sync + 'static, F: Future<Output = Result<T, ApiError>>>(
    s: &AppState,
    view: &'static str,
    q: &RangeQuery,
    bucket: Ts,
    tier: usize,
    init: impl FnOnce() -> F,
) -> Result<std::sync::Arc<T>, ApiError> {
    let RangeQuery { range, from, to, ref band, mac } = *q;
    let key = MemoKey { view, read: std::any::TypeId::of::<T>(), range, from, to, band: band.clone(), mac, bucket };
    let ttl = std::time::Duration::from_secs(TIERS[tier].memo_secs);
    // The slot being read or read recently enough, else a new one.
    let slot = {
        let mut m = s.memo.lock();
        match m.get(&key) {
            Some((_, life, slot)) if slot.get().is_none_or(|(at, _)| at.elapsed() < ttl.min(*life)) => slot.clone(),
            _ => {
                m.remove(&key);
                Memo::sweep(&mut m);
                let slot = Slot::default();
                // Bounded: odd queries (explicit windows) are not all kept.
                if m.len() < 256 {
                    m.insert(key, (std::time::Instant::now(), ttl, slot.clone()));
                }
                slot
            }
        }
    };
    let (_, v) = slot
        .get_or_try_init(|| async {
            let v: std::sync::Arc<dyn std::any::Any + Send + Sync> = std::sync::Arc::new(init().await?);
            Ok::<_, ApiError>((std::time::Instant::now(), v))
        })
        .await?;
    v.clone().downcast::<T>().map_err(|_| ApiError::internal(format!("{view}: memoised as another type")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::TestStore;

    #[test]
    fn a_client_is_named_by_its_alias_else_a_host_name_that_is_not_empty() {
        let mut live = Live::default();
        let (a, b): (inform::Mac, inform::Mac) = ("aa:00:00:00:00:01".parse().unwrap(), "aa:00:00:00:00:02".parse().unwrap());
        for (mac, hostname) in [(a, "phone"), (b, "")] {
            let sample = crate::model::ClientSample { mac, hostname: Some(hostname.into()), ..Default::default() };
            live.put_client(crate::engine::ClientView { sample: std::sync::Arc::new(sample), connected: true, first_seen: 0, last_seen: 0, assoc_start: None, tx_retry_pct: None });
        }
        assert_eq!((client_name(&live, Some(a)), client_name(&live, Some(b)), client_name(&live, None)), (Some("phone"), None, None));
        live.aliases.insert(b, crate::engine::Alias { alias: Some("Tablet".into()), note: None });
        assert_eq!(client_name(&live, Some(b)), Some("Tablet"));
    }

    #[tokio::test]
    async fn a_read_kept_for_a_short_life_is_not_reused_under_a_longer_one() {
        let (s, _engine, _dir) = crate::api::tests::state();
        static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let q = RangeQuery { range: Some(600), ..Default::default() };
        // Which read a query on `tier`'s life is handed.
        let (s, q) = (&s, &q);
        let read = move |tier| async move { *memo_read(s, Db::Config, "aged", q, tier, |_| Ok(READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed))).await.ok().unwrap() };
        let secs = std::time::Duration::from_secs;
        let (raw, five) = (secs(TIERS[0].memo_secs), secs(TIERS[1].memo_secs));
        // Read on the raw tier's life (a window that has not settled), and asked again on the 5-minute tier's once it has:
        // reused while younger than the raw tier's life, then read again, and kept for the longer life.
        assert_eq!(read(0).await, 0);
        s.memo.age("aged", raw - secs(5));
        assert_eq!(read(1).await, 0);
        s.memo.age("aged", secs(10));
        assert_eq!(read(1).await, 1);
        assert_eq!(s.memo.lives("aged"), [five]);
        // Kept for the longer life, it is not handed out past a shorter one asked for.
        s.memo.age("aged", raw + secs(5));
        assert_eq!((read(0).await, s.memo.lives("aged")), (2, vec![raw]));
    }

    #[test]
    fn windows_are_clamped() {
        let q = |range, from, to| RangeQuery { range, from, to, band: None, mac: None };
        let now = clock::now_ts();
        let (f, t, _) = window(&q(Some(3600), None, None));
        assert!(t - f == 3600 && t >= now);
        // An explicit window wins over `range`, and cannot end in the future.
        let (f, t, _) = window(&q(Some(3600), Some(now - 7200), Some(now + 999)));
        assert_eq!(t - f, 7200);
        assert!(t <= clock::now_ts());
        // Too short a window is widened backwards to ten minutes.
        let (f, t, _) = window(&q(None, Some(now - 100), Some(now - 60)));
        assert_eq!((t, t - f), (now - 60, 600));
        // `to` alone: `range` back from it; extreme values neither overflow nor leave the bounds.
        let (f, t, _) = window(&q(Some(3600), None, Some(now - 7200)));
        assert_eq!((t, t - f), (now - 7200, 3600));
        let (f, t, _) = window(&q(None, Some(i64::MIN), Some(i64::MIN)));
        assert_eq!((f, t), (-400 * 86400, 0));
        let (f, t, _) = window(&q(Some(i64::MAX), Some(i64::MAX), Some(i64::MAX)));
        assert!(t <= clock::now_ts() && t - f == 600);
        // The series route's windows have no shortest length, and one that starts after it ends is empty.
        let (f, t, tier) = bounded(Some(now - 5), Some(now + 999), 3600);
        assert!(f == now - 5 && t >= now && t <= clock::now_ts() && tier == 0);
        let (f, t, _) = bounded(None, Some(now - 60), 3600);
        assert_eq!((f, t), (now - 3660, now - 60));
        assert_eq!(bounded(Some(now - 9), Some(now - 10), 3600).0, now - 9);
        assert_eq!(bounded(Some(i64::MIN), Some(0), 3600), (-400 * 86400, 0, 2));
        // A week ago reads the five-minute tier; a day 60 days back reads hourly.
        assert_eq!(window(&q(None, Some(now - 7 * 86400), Some(now - 6 * 86400))).2, 1);
        assert_eq!(window(&q(None, Some(now - 60 * 86400), Some(now - 59 * 86400))).2, 2);
    }

    #[test]
    fn the_raw_tiers_smallest_bucket_is_as_wide_as_the_longest_inform_interval() {
        // An hour's chart has a point a minute while every AP reports within a minute, else one every two.
        assert_eq!([10, 60, 61, 90].map(|interval| bucket_for(3600, 0, interval)), [60, 60, 120, 120]);
        // Wider windows by their length, whatever the interval: 120 s is only the floor.
        assert_eq!([10, 90].map(|interval| bucket_for(6 * 3600, 0, interval)), [300, 300]);
        assert_eq!([10, 90].map(|interval| bucket_for(5 * 3600, 0, interval)), [300, 300]);
        // The roll-ups by their own step.
        assert_eq!([10, 90].map(|interval| (bucket_for(86400, 1, interval), bucket_for(7 * 86400, 1, interval), bucket_for(90 * 86400, 2, interval))), [(300, 3600, 86400); 2]);
        // An hour's window, from `from`.
        let (mut live, from) = (Live::default(), 1_800_000_000);
        assert_eq!(longest_interval(&live, None, from), 0);
        for (mac, interval) in [("02:00:00:00:00:a1", 10), ("02:00:00:00:00:a2", 90), ("02:00:00:00:00:a3", 35)] {
            let snapshot = crate::model::parse(0, &serde_json::json!({ "mac": mac })).unwrap();
            live.devices.insert(mac.parse().unwrap(), crate::engine::DeviceView { snapshot, online: true, last_seen: from + 3600, interval, last_full_inform: 0, last_config_push: None });
        }
        assert_eq!(longest_interval(&live, None, from), 90);
        // Every AP gone (a switch lost power): the window still holds what they reported in it.
        let offline = |live: &mut Live, mac: &str, last_seen: Ts| {
            let d = live.devices.get_mut(&mac.parse().unwrap()).unwrap();
            (d.online, d.last_seen) = (false, last_seen);
        };
        for mac in ["02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:00:a3"] {
            offline(&mut live, mac, from + 600);
        }
        assert_eq!(longest_interval(&live, None, from), 90);
        assert_eq!(bucket_for(3600, 0, longest_interval(&live, None, from)), 120);
        // One last heard before the window counts for nothing.
        offline(&mut live, "02:00:00:00:00:a2", from - 1);
        assert_eq!(longest_interval(&live, None, from), 35);
        offline(&mut live, "02:00:00:00:00:a2", from);
        assert_eq!(longest_interval(&live, None, from), 90);
    }

    #[tokio::test]
    async fn a_raw_charts_bucket_goes_by_the_aps_it_draws_and_a_past_window_by_its_samples() {
        let (s, _engine, _dir) = crate::api::tests::state();
        let now = clock::now_ts();
        let [a1, a2]: [inform::Mac; 2] = ["02:00:00:00:00:a1".parse().unwrap(), "02:00:00:00:00:a2".parse().unwrap()];
        let ap = |interval: Ts| {
            let snapshot = crate::model::parse(0, &serde_json::json!({ "mac": "02:00:00:00:00:a1" })).unwrap();
            crate::engine::DeviceView { snapshot, online: true, last_seen: now, interval, last_full_inform: 0, last_config_push: None }
        };
        s.live.write().unwrap().devices.extend([(a1, ap(10)), (a2, ap(90))]);
        // As a view asks it: with its query for the window [from, to], of one AP or of all.
        let chart_bucket = |s: &AppState, ap: Option<inform::Mac>, from: Ts, to: Ts, tier: usize| {
            let (s, q) = (s.clone(), RangeQuery { range: None, from: Some(from), to: Some(to), band: None, mac: ap });
            async move { chart_bucket(&s, &q, from, to, tier).await }
        };
        // The last hour: one AP's chart by its own interval, the site's by the longest.
        let hour = (now - 3600, now);
        assert_eq!((chart_bucket(&s, Some(a1), hour.0, hour.1, 0).await.ok().unwrap(), chart_bucket(&s, Some(a2), hour.0, hour.1, 0).await.ok().unwrap()), (60, 120));
        assert_eq!(chart_bucket(&s, None, hour.0, hour.1, 0).await.ok().unwrap(), 120);
        // An hour yesterday, when a1 reported every 90 s (a gap of 20 minutes too): every AP is at 10 s now.
        s.live.write().unwrap().devices.insert(a2, ap(10));
        let yesterday = (now - 86400 - 3600, now - 86400);
        for ts in (yesterday.0..=yesterday.1).step_by(90).filter(|ts| !(1200..2400).contains(&(ts - yesterday.0))) {
            s.writer.exec(Db::Metrics, "INSERT INTO ap_stats (mac, ts) VALUES (?1, ?2)", vec![Sql::Text(a1.to_string()), Sql::Integer(ts)]);
        }
        // And a2 every 10 s, a minute's worth; a3 every 90 s for half the hour and every 10 s for the rest (18 s on average).
        for ts in (yesterday.0..yesterday.0 + 60).step_by(10) {
            s.writer.exec(Db::Metrics, "INSERT INTO ap_stats (mac, ts) VALUES (?1, ?2)", vec![Sql::Text(a2.to_string()), Sql::Integer(ts)]);
        }
        let a3: inform::Mac = "02:00:00:00:00:a3".parse().unwrap();
        for ts in (yesterday.0..yesterday.0 + 1800).step_by(90).chain((yesterday.0 + 1800..=yesterday.1).step_by(10)) {
            s.writer.exec(Db::Metrics, "INSERT INTO ap_stats (mac, ts) VALUES (?1, ?2)", vec![Sql::Text(a3.to_string()), Sql::Integer(ts)]);
        }
        crate::model::tests::flushed(&s.writer);
        assert_eq!(store::tier_for(yesterday.0, yesterday.1, now), 0);
        let past = |ap| chart_bucket(&s, ap, yesterday.0, yesterday.1, 0);
        assert_eq!((past(None).await.ok().unwrap(), past(Some(a1)).await.ok().unwrap(), past(Some(a2)).await.ok().unwrap()), (120, 120, 60));
        assert_eq!(past(Some(a3)).await.ok().unwrap(), 120, "by its longest gap, not the average");
        // Asked again within the time a read is kept, the gaps are not read again (without the samples they would be
        // none, and the bucket the interval in use now's).
        s.writer.exec(Db::Metrics, "DELETE FROM ap_stats", vec![]);
        crate::model::tests::flushed(&s.writer);
        assert_eq!((past(None).await.ok().unwrap(), past(Some(a1)).await.ok().unwrap()), (120, 120), "kept");
        assert_eq!(chart_bucket(&s, Some(a1), yesterday.0 + 1, yesterday.1, 0).await.ok().unwrap(), 60, "another window reads the samples");
        assert_eq!(chart_bucket(&s, None, now - 3600, now, 0).await.ok().unwrap(), 60, "now by the intervals in use");
        // Without samples in it, by the interval in use.
        assert_eq!(chart_bucket(&s, None, now - 40 * 3600, now - 39 * 3600, 0).await.ok().unwrap(), 60);
        // Where the interval cannot matter, nothing is read.
        assert_eq!((chart_bucket(&s, None, now - 6 * 3600, now, 0).await.ok().unwrap(), chart_bucket(&s, None, now - 86400, now, 1).await.ok().unwrap()), (300, 300));
        // The samples are read through the key, or the time index.
        let plan = |by_ap: bool| -> String {
            let params: Vec<Sql> = [Sql::Integer(1), Sql::Integer(2), Sql::Text("x".into())].into_iter().take(2 + usize::from(by_ap)).collect();
            let sql = format!("EXPLAIN QUERY PLAN {}", gaps_sql(by_ap));
            s.store.read(Db::Metrics, |c| Ok(c.prepare(&sql)?.query_map(params_from_iter(params), |r| r.get::<_, String>(3))?.collect::<rusqlite::Result<Vec<_>>>()?.join("; "))).unwrap()
        };
        let (one, every) = (plan(true), plan(false));
        assert!(one.contains("PRIMARY KEY (mac=? AND ts>? AND ts<?)") && !one.contains("TEMP B-TREE"), "in order, no sort: {one}");
        assert!(every.contains("ap_stats_ts"), "{every}");
    }

    #[test]
    fn one_aps_ssids_are_read_through_the_key() {
        let t = TestStore::new("insights-plan");
        let c = t.db(Db::Metrics);
        // How SQLite finds the rows: the first step of its plan.
        let plan = |spec: Spec, tier: usize| -> String {
            let (sql, params) = load_query(&spec, tier, 1000, 90_000).unwrap();
            c.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), params_from_iter(params), |r| r.get(3)).unwrap()
        };
        let bssids = ["02:00:00:00:01:01".to_string(), "02:00:00:00:01:02".to_string()];
        for tier in 0..TIERS.len() {
            let p = plan(Spec { table: "vap_stats", key: "bssid", extra: &["radio"], cols: &["tx_bytes"], only: Some(Only::In("bssid", &bssids)) }, tier);
            assert!(p.contains("USING PRIMARY KEY (bssid=?"), "{p}");
        }
    }

    #[test]
    fn the_first_interval_in_the_window_is_counted_at_long_inform_intervals() {
        // A site with many APs: an SSID reports every 75 s, the window starts between two reports.
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE vap_stats (bssid TEXT, ts INTEGER, radio TEXT, tx_bytes INTEGER)").unwrap();
        let from = 10_000;
        for (i, ts) in [from - 145, from - 70, from + 5, from + 80].into_iter().enumerate() {
            c.execute("INSERT INTO vap_stats VALUES ('bss', ?1, 'na', ?2)", [ts, 1000 * i as Ts]).unwrap();
        }
        let vaps = load(&c, Spec { table: "vap_stats", key: "bssid", extra: &["radio"], cols: &["tx_bytes"], only: None }, 0, from, from + 600).unwrap();
        let ends: Vec<(Ts, Option<f64>)> = deltas(&vaps["bss"].1, from).map(|d| (d.ts, d.inc(0))).collect();
        assert_eq!(ends, [(from + 5, Some(1000.0)), (from + 80, Some(1000.0))]);
    }

    #[test]
    fn rates_count_nothing_across_a_counter_restart_or_a_gap() {
        let s = |t, v| (t, vec![Some(v), None]);
        let samples = Samples::from_rows(vec![s(0, 100.0), s(10, 200.0), s(20, 50.0), s(30, 80.0), s(30 + 7201, 90.0), s(30 + 7211, 100.0)]);
        let r: Vec<(Ts, Option<f64>, Option<f64>)> = deltas(&samples, 0).map(|d| (d.ts, d.rate(0), d.inc(1))).collect();
        assert_eq!(r, [(10, Some(10.0), None), (20, Some(0.0), None), (30, Some(3.0), None), (7241, Some(1.0), None)]);
        // Only intervals ending in the window.
        assert_eq!(deltas(&samples, 20).map(|d| d.ts).collect::<Vec<_>>(), [20, 30, 7241]);
        assert_eq!(cols_at(&["a", "b", "c"], ["c", "a"]), [2, 0]);
    }
}
