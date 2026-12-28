//! SQLite storage in three files.
//!
//! - `config.db`: devices, clients, events and config pushes. This is the state worth backing up.
//! - `metrics.db`: time series in raw, 5-minute and 1-hour tiers.
//! - `logs.db`: AP syslog with a full-text index.
//!
//! One writer thread owns the write connections and commits batched
//! transactions about once a second. It also runs the roll-ups and retention,
//! so no two writers ever contend. Readers use a small pool of read-only
//! connections, which WAL mode lets run alongside the writer.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, params_from_iter};
use serde::Serialize;

use crate::model::Ts;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Db {
    Config,
    Metrics,
    Logs,
}

impl Db {
    pub(crate) fn file(self) -> &'static str {
        match self {
            Db::Config => "config.db",
            Db::Metrics => "metrics.db",
            Db::Logs => "logs.db",
        }
    }
}

/// A metric table. One description drives the schema, inserts, roll-ups and queries.
/// A column dropped from a description stays in older databases, NULL from then on
/// (e.g. client_stats' rssi and multicast bytes, vap_stats' ccq and latency_avg,
/// mcast_stats' byte rates and sender count).
pub struct Table {
    pub name: &'static str,
    /// Identify the series, together with `ts`.
    pub keys: &'static [&'static str],
    /// Context that may change over time (e.g. which AP a client is on). Roll-ups keep the
    /// latest, but for a table with a `raw_per` (see `Table::total_counters`, `Table::credit_hour`).
    pub texts: &'static [&'static str],
    /// Numbers that are settings, not measurements (e.g. the channel). Roll-ups
    /// keep the latest too: an average of channels 36 and 149 means nothing.
    pub settings: &'static [&'static str],
    /// Instantaneous values. Roll-ups average them.
    pub gauges: &'static [&'static str],
    /// Counters (bytes, packets), returned as per-second rates. Stored raw as the AP
    /// counts them, from zero again whenever it or a client starts anew; a roll-up
    /// keeps them as running totals, which only rise (`total_counters`).
    pub counters: &'static [&'static str],
    /// A text column the raw counters are kept per, if any: a client's count its
    /// association with one AP, and an AP that still lists a client gone to another
    /// reports its own counts beside the new AP's, so a raw step is taken only from
    /// the series' last row with the same value of it ([`Table::before_sql`]), and
    /// only from one of the same association ([`same_association`]). A roll-up's
    /// running total is one per series, and stepped through row by row from where the
    /// totals began ([`totals_since`]).
    pub raw_per: Option<&'static str>,
}

/// How long a series' raw rows of one `raw_per` (a client's on one AP) may stop while
/// another's (another AP's) go on, and the next still be of the same association. Well
/// over an AP's inform interval (`active::MAX_INFORM_INTERVAL`, 90 s), so that an AP
/// that lists its client between another AP's listings of it (which still lists it
/// after a roam) is stepped through as it reports, a missed inform or two included.
pub(crate) const AWAY_SECS: Ts = 300;

/// Whether a raw step of a series to its row at `ts`, from its last row of the same
/// `raw_per` at `pts`, is taken: not when they are over [`AWAY_SECS`] apart and a row
/// of another value came between them (`moved`, asked only then: whether the series'
/// row before `ts` is of another value). The client left that AP for another, and the row at `ts` is of a
/// new association with it, whose counters started again (no uptime is stored to tell
/// it by): the step counts nothing, as one across a counter that started again does
/// (`series::increase`). A client that left and came back within that time is stepped
/// from its old count, which counts no more than the new association's own.
pub(crate) fn same_association(pts: Ts, ts: Ts, moved: impl FnOnce() -> Result<bool>) -> Result<bool> {
    Ok(ts - pts <= AWAY_SECS || !moved()?)
}

/// A row of a roll-up's source in one bucket: its keys, `raw_per` (or NULL), time and counters.
type BucketRow = (Vec<String>, Option<String>, Ts, Vec<Option<f64>>);

/// A row's time and its `n` counters, from column `at` on.
fn time_and_counters(r: &rusqlite::Row, at: usize, n: usize) -> rusqlite::Result<(Ts, Vec<Option<f64>>)> {
    Ok((r.get(at)?, (0..n).map(|i| r.get(at + 1 + i)).collect::<rusqlite::Result<_>>()?))
}

/// Makes a series' roll-up row of the bucket starting at `bucket` (`series`: the bucket's source
/// rows of the series, oldest first) that of the value of `raw_per` that carried the most of its
/// rise (`carried`: per value, what its steps rose by, all its counters summed), the last row's on
/// a tie or without a rise; `credit` is the last statement of [`Table::totals_sql`].
fn credit_most<'a>(c: &Connection, credit: &str, bucket: Ts, step: i64, series: &[BucketRow], carried: impl Iterator<Item = (&'a Option<String>, f64)>) -> Result<()> {
    let last = &series[series.len() - 1].1;
    let by = carried.max_by(|(a, x), (b, y)| x.total_cmp(y).then_with(|| (*a == last).cmp(&(*b == last))));
    let per = by.map(|(per, _)| per.as_ref().map_or(Value::Null, |p| Value::Text(p.clone())));
    let keys = series[0].0.iter().map(|k| Value::Text(k.clone()));
    let params = [Value::Integer(bucket), Value::Integer(bucket + step)].into_iter().chain(per).chain(keys);
    c.prepare_cached(credit)?.execute(params_from_iter(params))?;
    Ok(())
}

impl Table {
    fn create_sql(&self, suffix: &str) -> String {
        let mut cols: Vec<String> = self.keys.iter().map(|k| format!("{k} TEXT NOT NULL")).collect();
        cols.push("ts INTEGER NOT NULL".into());
        cols.extend(self.texts.iter().map(|c| format!("{c} TEXT")));
        cols.extend(self.numbers().map(|c| format!("{c} REAL")));
        let pk: Vec<&str> = self.keys.iter().copied().chain(["ts"]).collect();
        format!(
            "CREATE TABLE IF NOT EXISTS {}{suffix} ({}, PRIMARY KEY ({})) WITHOUT ROWID;\n\
             CREATE INDEX IF NOT EXISTS {}{suffix}_ts ON {}{suffix} (ts);",
            self.name,
            cols.join(", "),
            pk.join(", "),
            self.name,
            self.name
        )
    }

    /// The numeric columns, in column order.
    fn numbers(&self) -> impl Iterator<Item = &'static str> {
        self.settings.iter().chain(self.gauges).chain(self.counters).copied()
    }

    /// The numeric columns named in `list` (comma-separated), as their places in
    /// column order; else the first name that is none of them.
    pub fn numbers_named<'a>(&self, list: &'a str) -> Result<Vec<usize>, &'a str> {
        let mut picked = list.split(',').map(|f| self.numbers().position(|n| n == f).ok_or(f)).collect::<Result<Vec<_>, _>>()?;
        picked.sort_unstable();
        picked.dedup();
        Ok(picked)
    }

    /// How many values a metric row has: one for every column but `ts`.
    fn width(&self) -> usize {
        self.keys.len() + self.texts.len() + self.settings.len() + self.gauges.len() + self.counters.len()
    }

    /// Every column, in the order a metric row's values come in.
    fn columns(&self) -> Vec<&'static str> {
        self.keys.iter().copied().chain(["ts"]).chain(self.texts.iter().copied()).chain(self.numbers()).collect()
    }

    fn insert_sql(&self) -> String {
        let cols = self.columns();
        let marks = vec!["?"; cols.len()].join(", ");
        format!("INSERT OR REPLACE INTO {} ({}) VALUES ({marks})", self.name, cols.join(", "))
    }

    /// The insert statement, built once per table (the writer runs it for every metric row).
    fn insert(&'static self) -> &'static str {
        // Every table is in TABLES.
        static INSERTS: LazyLock<HashMap<&'static str, String>> = LazyLock::new(|| TABLES.iter().map(|t| (t.name, t.insert_sql())).collect());
        &INSERTS[self.name]
    }

    /// A series' rows from `tier`, oldest first, each with its `raw_per` (or NULL):
    /// `?1` and `?2` bound the time, the keys follow from `?3` in key order. One row
    /// before `?1` comes too, so the first counter rate in range can be computed.
    fn series_sql(&self, tier: Tier) -> String {
        let (name, suffix) = (self.name, tier.suffix);
        let where_keys: Vec<String> = self.keys.iter().enumerate().map(|(i, k)| format!("{k} = ?{}", i + 3)).collect();
        let where_keys = where_keys.join(" AND ");
        format!(
            "SELECT ts, {}, {} FROM {name}{suffix} WHERE {where_keys} AND ts >= (SELECT COALESCE(MAX(ts), ?1) FROM {name}{suffix} WHERE {where_keys} AND ts < ?1) AND ts <= ?2 ORDER BY ts",
            self.raw_per.unwrap_or("NULL"),
            self.numbers().collect::<Vec<_>>().join(", "),
        )
    }

    /// The series statement for each tier, built once per table (as `insert`).
    fn series(&'static self, tier: usize) -> &'static str {
        static SERIES: LazyLock<HashMap<(&'static str, usize), String>> =
            LazyLock::new(|| TABLES.iter().flat_map(|t| TIERS.iter().enumerate().map(move |(i, tier)| ((t.name, i), t.series_sql(*tier)))).collect());
        &SERIES[&(self.name, tier)]
    }

    /// Aggregates `from` rows into `step`-second buckets of `to`. Gauges are
    /// averaged; counters, settings and texts take the bucket's last value
    /// (counters rolled up from raw rows are then made totals, and a row of more
    /// than one `raw_per` taken from that of the one that carried its rise: `total_counters`,
    /// and `credit_hour` above the 5m tier).
    /// SQLite gives bare columns the values of the row holding the single `MAX(ts)`.
    fn rollup_sql(&self, from: &str, to: &str, step: i64) -> String {
        let keys = self.keys.join(", ");
        let mut select: Vec<String> = self.keys.iter().map(|k| k.to_string()).collect();
        select.push(format!("(ts / {step}) * {step}"));
        select.extend(self.texts.iter().chain(self.settings).map(|c| c.to_string()));
        select.extend(self.gauges.iter().map(|g| format!("AVG({g})")));
        select.extend(self.counters.iter().map(|c| c.to_string()));
        let cols = self.columns();
        // Wrap so the trailing MAX(ts) helper column is dropped.
        let inner_cols: Vec<String> = cols.iter().enumerate().map(|(i, _)| format!("c{i}")).collect();
        let aliased: Vec<String> = select.iter().enumerate().map(|(i, s)| format!("{s} AS c{i}")).collect();
        format!(
            "INSERT OR REPLACE INTO {to} ({}) SELECT {} FROM (SELECT {}, MAX(ts) FROM {from} \
             WHERE ts >= ?1 AND ts < ?2 GROUP BY {keys}, (ts / {step}))",
            cols.join(", "),
            inner_cols.join(", "),
            aliased.join(", "),
        )
    }

    /// Makes running totals of the counters in `dst`'s rows of the bucket starting
    /// at `bucket`, which `rollup_sql` has just made from `src`'s raw rows: a
    /// series' previous roll-up value plus the counter's increase over the bucket,
    /// counted as the views count it in `src` (`series::increase` between
    /// consecutive rows, of the same `raw_per` where the table has one, the first
    /// from the series' last such row before the bucket, none across a gap:
    /// `series::interval`). So a counter that starts again inside a bucket costs
    /// the roll-ups what it costs the raw tier, one report's interval, where the
    /// bucket's last value alone would lose the whole bucket; and an AP that still
    /// lists a client gone to another adds only what it counted itself, and a client
    /// back on an AP after time on another counts nothing for the step to its new
    /// association ([`same_association`]).
    /// A counter that never went down gets the bucket's last value either way, but
    /// for a bucket whose last row lacks it. One that no row of the bucket has stays
    /// unknown, as on the raw tier; where the series' previous roll-up row lacks it,
    /// it goes on from its last roll-up value in the two hours before (no further:
    /// `series::interval`), and a series with no earlier value of it starts from the
    /// bucket's last.
    ///
    /// Where a series' rows in the bucket are of more than one `raw_per` (a client two APs
    /// list, one after it left; or one that roamed), its row is that value's whose raw steps
    /// carried the most of the bucket's rise (its counters' increases summed, so bytes decide
    /// whenever any moved), the last row's on a tie or without a rise: the texts and settings
    /// of its last row, its gauges averaged over its rows only. A view that splits a
    /// client's rows by AP gives each roll-up step to the row's AP, so the bucket's rise
    /// goes to the AP that carried it, not to an AP still listing the client meanwhile.
    fn total_counters(&self, c: &Connection, src: &str, dst: &str, bucket: Ts, step: i64) -> Result<()> {
        use rusqlite::OptionalExtension;
        let n = self.counters.len();
        if n == 0 {
            return Ok(());
        }
        let read = |r: &rusqlite::Row, at: usize| time_and_counters(r, at, n);
        let [before_src, before_dst, update, rows, last_known, credit] = self.totals_sql(src, dst);
        let last_of = self.last_of_sql(src);
        let (mut before_src, mut before_dst, mut update) = (c.prepare_cached(&before_src)?, c.prepare_cached(&before_dst)?, c.prepare_cached(&update)?);
        /// The time and counters of a row a step is taken from.
        type Before<'a> = (Ts, std::borrow::Cow<'a, [Option<f64>]>);
        let rows = self.bucket_rows(c, &rows, bucket, step)?;
        for series in rows.chunk_by(|a, b| a.0 == b.0) {
            let (keys, last) = (series[0].0.iter().map(|k| Value::Text(k.clone())), &series[series.len() - 1].3);
            let at = || [Value::Integer(bucket)].into_iter().chain(keys.clone());
            let total = before_dst.query_row(params_from_iter(at()), |r| read(r, 0)).optional()?.map(|(_, total)| total);
            // Per value of `raw_per` (one for a table without), its last row: before the bucket for its first in it.
            let mut prev: Vec<(&Option<String>, Option<Before>)> = Vec::new();
            let mut risen = vec![0.0; n];
            // Per value of `raw_per`, as `prev`: what its steps rose by, all its counters summed.
            let mut carried: Vec<f64> = Vec::new();
            // The `raw_per` of the series' row before this one in the bucket.
            let mut latest: Option<&Option<String>> = None;
            for (_, per, ts, values) in series {
                let i = match prev.iter().position(|(p, _)| *p == per) {
                    Some(i) => i,
                    None => {
                        let per_value = self.raw_per.map(|_| per.clone().map_or(Value::Null, Value::Text));
                        let earlier = before_src.query_row(params_from_iter(at().chain(per_value)), |r| read(r, 0)).optional()?;
                        prev.push((per, earlier.map(|(ts, values)| (ts, values.into()))));
                        carried.push(0.0);
                        prev.len() - 1
                    }
                };
                if let Some((pts, before)) = prev[i].1.as_ref().filter(|(pts, _)| crate::series::interval(*pts, *ts).is_some()) {
                    // Of another value since: for the bucket's first row, as the series' row before the bucket is.
                    let moved = || -> Result<bool> {
                        Ok(match latest {
                            Some(l) => l != per,
                            None => c.prepare_cached(&last_of)?.query_row(params_from_iter(at()), |r| r.get::<_, Option<String>>(0)).optional()?.is_some_and(|l| l != *per),
                        })
                    };
                    if self.raw_per.is_none() || same_association(*pts, *ts, moved)? {
                        for ((sum, p), v) in risen.iter_mut().zip(before.iter()).zip(values) {
                            let step = p.zip(*v).map_or(0.0, |(p, v)| crate::series::increase(p, v));
                            *sum += step;
                            carried[i] += step;
                        }
                    }
                }
                prev[i].1 = Some((*ts, values.as_slice().into()));
                latest = Some(per);
            }
            // Rows of more than one `raw_per`: the row is of the one that carried the most of the rise.
            if prev.len() > 1 {
                credit_most(c, &credit, bucket, step, series, prev.iter().map(|(per, _)| *per).zip(carried.iter().copied()))?;
            }
            // Without an earlier roll-up row, the counters start from the bucket's last values.
            let Some(mut total) = total else { continue };
            // A counter no row of the bucket has stays unknown. One the previous roll-up row
            // lacks goes on from its last value before that, if any (a rare read, so only then).
            let seen: Vec<bool> = (0..n).map(|i| series.iter().any(|(_, _, _, values)| values[i].is_some())).collect();
            if total.iter().zip(&seen).any(|(total, seen)| total.is_none() && *seen) {
                let known = c.prepare_cached(&last_known)?.query_row(params_from_iter(at()), |r| (0..n).map(|i| r.get(i)).collect::<rusqlite::Result<Vec<Option<f64>>>>())?;
                for (total, known) in total.iter_mut().zip(known) {
                    *total = total.or(known);
                }
            }
            // A counter the bucket's last row lacks keeps its total and what it rose by before
            // that row, so the next bucket goes on from it rather than from the raw value; one
            // with no total yet takes the last value, or stays unknown without one.
            let totals: Vec<Option<f64>> = (0..n).map(|i| if seen[i] { total[i].map_or(last[i], |t| Some(t + risen[i])) } else { None }).collect();
            if totals != *last {
                let totals = totals.into_iter().map(|v| v.map_or(Value::Null, Value::Real));
                update.execute(params_from_iter(totals.chain([Value::Integer(bucket)]).chain(keys)))?;
            }
        }
        Ok(())
    }

    /// The statements of `total_counters`: a series' last raw row the bucket's rows step
    /// from (see `before_sql`), and its last row in `dst` before the bucket (`?1` the bucket,
    /// the keys from `?2`: one step back through the table's key); the update of a series'
    /// row in `dst` (the counters, then its time and keys); the bucket's rows in `src` (`?1`
    /// to `?2`) with their `raw_per` (or NULL), series by series, each oldest first; each
    /// counter's last value in `dst` in the two hours before the bucket (as the second); and
    /// the update of a series' row in `dst` from the bucket's rows (`?1` to `?2`) of one value
    /// of `raw_per` (`?3`, `IS`, as it may be NULL): texts and settings from their last row,
    /// gauges averaged over them (as `rollup_sql`), the keys from `?4`.
    fn totals_sql(&self, src: &str, dst: &str) -> [String; 6] {
        let (n, keys, counters) = (self.counters.len(), self.keys.join(", "), self.counters.join(", "));
        // The series' keys, as parameters from `first` on.
        let where_keys = |first: usize| self.keys.iter().enumerate().map(|(i, k)| format!("{k} = ?{}", first + i)).collect::<Vec<_>>().join(" AND ");
        let sets = self.counters.iter().enumerate().map(|(i, k)| format!("{k} = ?{}", i + 1)).collect::<Vec<_>>().join(", ");
        let last_known = |c: &str| format!("(SELECT {c} FROM {dst} WHERE {} AND ts < ?1 AND ts >= ?1 - 7200 AND {c} IS NOT NULL ORDER BY ts DESC LIMIT 1)", where_keys(2));
        [
            self.before_sql(src),
            format!("SELECT ts, {counters} FROM {dst} WHERE {} AND ts < ?1 ORDER BY ts DESC LIMIT 1", where_keys(2)),
            format!("UPDATE {dst} SET {sets} WHERE ts = ?{} AND {}", n + 1, where_keys(n + 2)),
            format!("SELECT {keys}, {}, ts, {counters} FROM {src} WHERE ts >= ?1 AND ts < ?2 ORDER BY {keys}, ts", self.raw_per.unwrap_or("NULL")),
            format!("SELECT {}", self.counters.iter().map(|c| last_known(c)).collect::<Vec<_>>().join(", ")),
            self.credit_sql(src, dst, &where_keys(4)),
        ]
    }

    /// Where a series' 5m rows of the hour starting at `bucket` are of more than one `raw_per`
    /// (a client on two APs in the hour), makes its row of the hour in `dst`, which `rollup_sql`
    /// has just made from them, that value's whose 5m rows carried the most of the hour's rise,
    /// as `total_counters` does a 5m row: a 5m row's rise is its counters' steps from the
    /// series' row before it, of any value (they are running totals: [`totals_since`]), the
    /// first from its last row before the hour, none across a gap (`series::interval`). The
    /// row's counters stay the hour's last.
    fn credit_hour(&self, c: &Connection, src: &str, dst: &str, bucket: Ts, step: i64) -> Result<()> {
        use rusqlite::OptionalExtension;
        let n = self.counters.len();
        let [.., rows, _, credit] = self.totals_sql(src, dst);
        let mut before = c.prepare_cached(&self.any_before_sql(src))?;
        let rows = self.bucket_rows(c, &rows, bucket, step)?;
        for series in rows.chunk_by(|a, b| a.0 == b.0).filter(|s| s.iter().any(|r| r.1 != s[0].1)) {
            let at = [Value::Integer(bucket)].into_iter().chain(series[0].0.iter().map(|k| Value::Text(k.clone())));
            let mut prev = before.query_row(params_from_iter(at), |r| time_and_counters(r, 0, n)).optional()?;
            let mut carried: Vec<(&Option<String>, f64)> = Vec::new();
            for (_, per, ts, values) in series {
                let steps = |p: &[Option<f64>]| p.iter().zip(values).map(|(p, v)| p.zip(*v).map_or(0.0, |(p, v)| crate::series::increase(p, v))).sum::<f64>();
                let rise = prev.filter(|(pts, _)| crate::series::interval(*pts, *ts).is_some()).map_or(0.0, |(_, p)| steps(&p));
                match carried.iter_mut().find(|(p, _)| *p == per) {
                    Some((_, sum)) => *sum += rise,
                    None => carried.push((per, rise)),
                }
                prev = Some((*ts, values.clone()));
            }
            credit_most(c, &credit, bucket, step, series, carried.into_iter())?;
        }
        Ok(())
    }

    /// `src`'s rows of the bucket starting at `bucket` (`rows`, a statement of
    /// [`Table::totals_sql`]), series by series, each oldest first.
    fn bucket_rows(&self, c: &Connection, rows: &str, bucket: Ts, step: i64) -> Result<Vec<BucketRow>> {
        let (k, n) = (self.keys.len(), self.counters.len());
        let mut stmt = c.prepare_cached(rows)?;
        let rows = stmt.query_map([bucket, bucket + step], |r| {
            let (ts, values) = time_and_counters(r, k + 1, n)?;
            Ok(((0..k).map(|i| r.get(i)).collect::<rusqlite::Result<_>>()?, r.get(k)?, ts, values))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The last statement of [`Table::totals_sql`], for `where_keys` (the series' keys from `?4`).
    fn credit_sql(&self, src: &str, dst: &str, where_keys: &str) -> String {
        let cols: Vec<&str> = self.texts.iter().chain(self.settings).chain(self.gauges).copied().collect();
        let mut select: Vec<String> = self.texts.iter().chain(self.settings).map(|c| c.to_string()).collect();
        select.extend(self.gauges.iter().map(|g| format!("AVG({g})")));
        let aliased: Vec<String> = select.iter().enumerate().map(|(i, s)| format!("{s} AS c{i}")).collect();
        let inner: Vec<String> = (0..select.len()).map(|i| format!("c{i}")).collect();
        let per = self.raw_per.unwrap_or("NULL");
        // SQLite gives bare columns the values of the row holding the single `MAX(ts)`, as in `rollup_sql`.
        format!(
            "UPDATE {dst} SET ({}) = (SELECT {} FROM (SELECT {}, MAX(ts) FROM {src} WHERE {where_keys} AND {per} IS ?3 AND ts >= ?1 AND ts < ?2)) WHERE ts = ?1 AND {where_keys}",
            cols.join(", "),
            inner.join(", "),
            aliased.join(", "),
        )
    }

    /// The raw row of a series a counter's step to a raw row at `?1` is taken from: its
    /// last row before `?1`, with the same `raw_per` (`?` after the keys; `IS`, as it may
    /// be NULL) where the table has one, and no more than two hours before (a step across
    /// more counts nothing: `series::interval`); the keys from `?2`. Its time and counters.
    pub(crate) fn before_sql(&self, table: &str) -> String {
        self.row_before_sql(table, self.raw_per)
    }

    /// As [`Table::before_sql`], but the series' last row whatever its `raw_per` (none is
    /// bound): what a step is taken from past [`totals_since`].
    pub(crate) fn any_before_sql(&self, table: &str) -> String {
        self.row_before_sql(table, None)
    }

    /// The `raw_per` (NULL without one) of a series' last row before `?1`, no more than
    /// two hours before (as [`Table::before_sql`]); the keys from `?2`. Whether a row of
    /// another value came after the series' last row of one ([`same_association`]).
    pub(crate) fn last_of_sql(&self, table: &str) -> String {
        let terms: Vec<String> = self.keys.iter().enumerate().map(|(i, k)| format!("{k} = ?{}", i + 2)).collect();
        format!("SELECT {} FROM {table} WHERE {} AND ts < ?1 AND ts >= ?1 - 7200 ORDER BY ts DESC LIMIT 1", self.raw_per.unwrap_or("NULL"), terms.join(" AND "))
    }

    fn row_before_sql(&self, table: &str, per: Option<&str>) -> String {
        let mut terms: Vec<String> = self.keys.iter().enumerate().map(|(i, k)| format!("{k} = ?{}", i + 2)).collect();
        terms.extend(per.map(|p| format!("{p} IS ?{}", self.keys.len() + 2)));
        format!("SELECT ts, {} FROM {table} WHERE {} AND ts < ?1 AND ts >= ?1 - 7200 ORDER BY ts DESC LIMIT 1", self.counters.join(", "), terms.join(" AND "))
    }
}

pub const AP: Table = Table {
    name: "ap_stats",
    keys: &["mac"],
    texts: &[],
    settings: &[],
    // The gateway's round trip, jitter (ms) and loss (%) as the AP pings it.
    gauges: &["cpu", "mem", "load1", "load5", "load15", "mem_used", "mem_total", "uptime", "satisfaction", "num_sta", "gw_latency", "gw_jitter", "gw_loss"],
    counters: &[],
    raw_per: None,
};
pub const UPLINK: Table = Table {
    name: "uplink_stats",
    keys: &["mac"],
    texts: &[],
    settings: &[],
    gauges: &["speed"],
    counters: &["rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"],
    raw_per: None,
};
pub const RADIO: Table = Table {
    name: "radio_stats",
    keys: &["mac", "radio"],
    texts: &[],
    settings: &["channel", "bw", "tx_power"],
    gauges: &["cu_total", "cu_self_rx", "cu_self_tx", "cu_interf", "noise_floor", "num_sta"],
    // Driver counters: transmit and carrier-sense timeouts, radio resets.
    counters: &["tx_packets", "tx_retries", "tx_timeouts", "cs_timeouts", "resets"],
    raw_per: None,
};
pub const VAP: Table = Table {
    name: "vap_stats",
    keys: &["bssid"],
    texts: &["ap_mac", "essid", "radio"],
    settings: &[],
    gauges: &["num_sta", "satisfaction", "avg_client_signal"],
    counters: &[
        "rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "tx_retries", "tx_dropped", "tx_mcast", "rx_mcast", "wifi_tx_attempts", "wifi_tx_dropped", "tx_bcast",
        "rx_bcast", "mac_filter_rejections",
    ],
    raw_per: None,
};
pub const CLIENT: Table = Table {
    name: "client_stats",
    keys: &["mac"],
    texts: &["ap_mac", "bssid", "essid", "radio", "wifi_gen"],
    settings: &["channel"],
    // `latency_avg`: Wi-Fi transmit latency, in ms (the AP's `wifi_tx_latency_mov.avg`; only
    // its `max` is in µs), as the TCP round trips are.
    gauges: &["signal", "noise", "tx_rate", "rx_rate", "satisfaction", "latency_avg", "tcp_tx_latency", "tcp_rx_latency"],
    counters: &["tx_bytes", "rx_bytes", "tx_packets", "rx_packets", "tx_retries", "mcast_tx_pkts", "mcast_rx_pkts", "wifi_tx_attempts", "wifi_tx_dropped"],
    raw_per: Some("ap_mac"),
};
/// Multicast and broadcast per AP and traffic type, as packet rates: `tx`
/// delivered to clients (once per network), `rx` sent by clients (summed).
pub const MCAST: Table = Table {
    name: "mcast_stats",
    keys: &["mac", "type"],
    texts: &[],
    settings: &[],
    gauges: &["tx_pps", "rx_pps"],
    counters: &[],
    raw_per: None,
};

pub const TABLES: [&Table; 6] = [&AP, &UPLINK, &RADIO, &VAP, &CLIENT, &MCAST];

pub fn table(name: &str) -> Option<&'static Table> {
    TABLES.iter().copied().find(|t| t.name == name || t.name.trim_end_matches("_stats") == name)
}

/// A resolution tier of the metric tables.
#[derive(Clone, Copy)]
pub struct Tier {
    /// What the tier's tables add to the table's name.
    pub suffix: &'static str,
    /// What `Series` calls it.
    pub name: &'static str,
    /// Bucket seconds (0 for raw samples).
    pub step: i64,
    /// Retention seconds.
    pub keep: i64,
    /// How long a view's read of a window on this tier is reused (seconds, see
    /// `series::memo_read`): the raw tier grows with each report, the roll-ups
    /// every five minutes.
    pub memo_secs: u64,
}

/// The tiers, finest first; a tier is known by its index here.
pub const TIERS: [Tier; 3] = [
    Tier { suffix: "", name: "raw", step: 0, keep: 48 * 3600, memo_secs: 15 },
    Tier { suffix: "_5m", name: "5m", step: 300, keep: 30 * 86400, memo_secs: 60 },
    Tier { suffix: "_1h", name: "1h", step: 3600, keep: 365 * 86400, memo_secs: 300 },
];

const CONFIG_SCHEMA: &str = "
-- name, cfgversion and online are no longer written; old databases have them filled.
-- offline: reported offline and not back since.
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY, name TEXT, hostname TEXT, model TEXT, model_display TEXT, version TEXT,
    ip TEXT, serial TEXT, hash_id TEXT, first_seen INTEGER, last_seen INTEGER, uptime INTEGER,
    cfgversion TEXT, online INTEGER NOT NULL DEFAULT 0, offline INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS clients (
    mac TEXT PRIMARY KEY, hostname TEXT, ip TEXT, first_seen INTEGER, last_seen INTEGER,
    ap_mac TEXT, bssid TEXT, essid TEXT, radio TEXT, connected INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
    device_mac TEXT, client_mac TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_device ON events (device_mac, ts);
CREATE INDEX IF NOT EXISTS events_client ON events (client_mac, ts);
CREATE INDEX IF NOT EXISTS events_kind ON events (kind, ts);
-- An AP's events of some kinds (the Config and Events pages, with an AP chosen).
CREATE INDEX IF NOT EXISTS events_device_kind ON events (device_mac, kind, ts);
CREATE TABLE IF NOT EXISTS neighbors (
    bssid TEXT NOT NULL, ap_mac TEXT NOT NULL, radio TEXT, essid TEXT, channel INTEGER, bw INTEGER, center_freq INTEGER,
    security TEXT, signal INTEGER, best_signal INTEGER, noise INTEGER, is_unifi INTEGER NOT NULL DEFAULT 0, ap_name TEXT,
    model TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (bssid, ap_mac)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS neighbors_seen ON neighbors (last_seen);
CREATE TABLE IF NOT EXISTS firmware_releases (
    platform TEXT PRIMARY KEY, version TEXT NOT NULL, url TEXT NOT NULL, md5 TEXT, sha256 TEXT, size INTEGER, created TEXT, checked INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS firmware_check (id INTEGER PRIMARY KEY CHECK (id = 1), ts INTEGER NOT NULL, error TEXT);
CREATE TABLE IF NOT EXISTS backup_settings (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, ts INTEGER NOT NULL, key TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, entity TEXT NOT NULL,
    title TEXT NOT NULL, message TEXT NOT NULL, link TEXT, tag TEXT NOT NULL, resolved_ts INTEGER, read INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
CREATE INDEX IF NOT EXISTS alerts_unread ON alerts (read) WHERE read = 0;
CREATE INDEX IF NOT EXISTS alerts_open ON alerts (resolved_ts) WHERE resolved_ts IS NULL;
CREATE TABLE IF NOT EXISTS network_acks (
    kind TEXT NOT NULL, bssid TEXT NOT NULL, note TEXT, ts INTEGER NOT NULL, PRIMARY KEY (kind, bssid)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS network_threats (
    kind TEXT NOT NULL, bssid TEXT NOT NULL, first_reported INTEGER NOT NULL, PRIMARY KEY (kind, bssid)) WITHOUT ROWID;
-- One row per channel and width (no width is 20): a scan can measure a channel at two.
CREATE TABLE IF NOT EXISTS spectrum (
    ap_mac TEXT NOT NULL, radio TEXT NOT NULL, channel INTEGER NOT NULL, width INTEGER NOT NULL, utilization INTEGER,
    interference INTEGER, other_bss_count INTEGER, ts INTEGER NOT NULL, PRIMARY KEY (ap_mac, radio, channel, width)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ap_mac TEXT NOT NULL, client_mac TEXT NOT NULL, vap TEXT, essid TEXT,
    radio TEXT, event_type TEXT NOT NULL, auth_algo TEXT, assoc_ms INTEGER, auth_ms INTEGER, ip_ms INTEGER,
    ip_assign_type TEXT, dns_responses INTEGER, dns_timeouts INTEGER, rssi INTEGER, reason TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS connections_ts ON connections (ts);
CREATE INDEX IF NOT EXISTS connections_client ON connections (client_mac, ts);
CREATE TABLE IF NOT EXISTS controller_state (
    id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL, imported_at INTEGER NOT NULL);
-- cfgversion is no longer written; old databases have it filled.
CREATE TABLE IF NOT EXISTS dryrun_results (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, mac TEXT NOT NULL, cfgversion TEXT,
    matches INTEGER NOT NULL, comparison TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS dryrun_ts ON dryrun_results (ts);
CREATE TABLE IF NOT EXISTS managed_devices (
    mac TEXT PRIMARY KEY, cfgversion TEXT, content TEXT, gcm INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL);
-- cred: which of its user's hash lines the session was made under (see `auth::Users::cred`).
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, cred TEXT);
CREATE TABLE IF NOT EXISTS client_aliases (
    mac TEXT PRIMARY KEY, alias TEXT, note TEXT, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS device_config (
    mac TEXT PRIMARY KEY, ts INTEGER, cfgversion TEXT, mgmt_cfg TEXT, system_cfg TEXT);
";

const LOGS_SCHEMA: &str = "
-- facility is no longer written; old databases have it filled.
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, device_mac TEXT, src_ip TEXT,
    facility INTEGER, severity INTEGER, program TEXT, msg TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS logs_ts ON logs (ts);
CREATE INDEX IF NOT EXISTS logs_device ON logs (device_mac, ts);
CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5 (msg, program, content='logs', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS logs_ai AFTER INSERT ON logs BEGIN
    INSERT INTO logs_fts (rowid, msg, program) VALUES (new.id, new.msg, new.program);
END;
CREATE TRIGGER IF NOT EXISTS logs_ad AFTER DELETE ON logs BEGIN
    INSERT INTO logs_fts (logs_fts, rowid, msg, program) VALUES ('delete', old.id, old.msg, old.program);
END;
";

const LOG_RETENTION: Ts = 14 * 86400;
const EVENT_RETENTION: Ts = 365 * 86400;
const DRYRUN_RETENTION: Ts = 90 * 86400;
const CONNECTION_RETENTION: Ts = 90 * 86400;
/// Neighbours not heard for this long are forgotten.
const NEIGHBOR_RETENTION: Ts = 30 * 86400;
/// Clients not seen for this long are forgotten, unless they have a name (an
/// alias). The same rule as a backup's history trim; the engine drops them
/// from its live view too.
pub const CLIENT_RETENTION: Ts = 365 * 86400;
/// The clients last seen before ?1 that have no name, the names read from
/// `db`'s client_aliases (`main`, or a backup's `live`): what the retention
/// above forgets, and a backup's history trim leaves out.
pub fn old_clients(db: &str) -> String {
    format!("COALESCE(last_seen, 0) < ?1 AND mac NOT IN (SELECT mac FROM {db}.client_aliases)")
}
/// Resolved alerts are kept this long; open ones until they resolve.
const ALERT_RETENTION: Ts = 90 * 86400;
/// The alerts raised and resolved before ?1 (an open one is kept, so that it
/// neither comes again nor loses when it started): what the retention above
/// forgets, and a backup's history trim leaves out.
pub const OLD_ALERTS: &str = "ts < ?1 AND resolved_ts < ?1";
/// One of config.db's history tables (see `CONFIG_HISTORY`).
pub struct History {
    pub table: &'static str,
    /// The column its rows' time is in (never null).
    pub time: &'static str,
    /// How long `maintenance` keeps its rows; None for spectrum, whose rows are replaced, not aged out
    /// (so a backup's history trim takes them whole: one per channel an AP scanned, dated by the scan).
    pub keep: Option<Ts>,
    rows: Rows,
}

/// config.db's history: what `maintenance` deletes once older than its
/// retention, and what a backup's history trim keeps only the newer rows of;
/// but spectrum (no retention, see `keep`), which a backup with any history
/// takes whole and a settings-only one leaves out.
pub const CONFIG_HISTORY: [History; 5] = [
    History { table: "events", time: "ts", keep: Some(EVENT_RETENTION), rows: Rows::Rowid },
    History { table: "connections", time: "ts", keep: Some(CONNECTION_RETENTION), rows: Rows::Rowid },
    History { table: "neighbors", time: "last_seen", keep: Some(NEIGHBOR_RETENTION), rows: Rows::WithoutRowid },
    History { table: "spectrum", time: "ts", keep: None, rows: Rows::WithoutRowid },
    History { table: "dryrun_results", time: "ts", keep: Some(DRYRUN_RETENTION), rows: Rows::Rowid },
];

fn open_rw(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    // temp_store=MEMORY: SQLite's temporary files (sorters, statement journals)
    // stay in memory. The container's root filesystem is read-only, so there is
    // no writable temp directory (SQLITE_IOERR_GETTEMPPATH, error 6410).
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY;")?;
    // The writer runs some 30 distinct statements on config.db; rusqlite keeps 16
    // prepared by default, so most would be compiled again on every batch.
    conn.set_prepared_statement_cache_capacity(64);
    Ok(conn)
}

fn open_ro(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("opening {} read-only", path.display()))?;
    conn.execute_batch("PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY;")?;
    // The series route alone prepares some 18 statements (6 tables in 3 tiers) and the
    // insights views some 30 more on metrics.db, besides the background checks': room
    // for them all, so the pool's most used connection keeps them compiled.
    conn.set_prepared_statement_cache_capacity(64);
    Ok(conn)
}

/// Columns added to config tables after their first release.
const CONFIG_COLUMNS: [(&str, &str, &str); 3] = [("connections", "detail", "TEXT"), ("devices", "offline", "INTEGER NOT NULL DEFAULT 0"), ("sessions", "cred", "TEXT")];

/// Brings a config.db's tables, indexes and columns up to date: the live one's at
/// every start, and a settings-only backup's before a restore copies the current
/// history into it (see `backup::keep_history`).
pub fn update_config_schema(config: &Connection) -> Result<()> {
    config.execute_batch(CONFIG_SCHEMA)?;
    for (table, col, ty) in CONFIG_COLUMNS {
        let has: bool = config.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = ?1"), [col], |r| r.get::<_, i64>(0))? > 0;
        if !has {
            config.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {ty}"))?;
        }
    }
    Ok(())
}

fn migrate(dir: &Path) -> Result<()> {
    let config = open_rw(&dir.join(Db::Config.file()))?;
    update_config_schema(&config)?;
    // Upgrade events carry no firmware link (a custom one may hold a credential, and the
    // event log is open to read-only users): it goes from those stored before.
    config.execute(
        "UPDATE events SET data = json_remove(data, '$.url') WHERE kind = 'ap_upgrade_sent' AND json_valid(data) AND json_extract(data, '$.url') IS NOT NULL",
        [],
    )?;
    // Crash and process-restart events as live ones are stored: a crash with lines has
    // its summary, a restart's exit status is a number or absent. Only rows stored
    // before either was so are picked, so a start without them reads no rows.
    rewrite_events(
        &config,
        "SELECT id, data FROM events WHERE kind = 'ap_crash' AND json_valid(data) AND json_extract(data, '$.summary') IS NULL AND json_array_length(data, '$.lines') > 0",
        |d| {
            let lines: Vec<&str> = d["lines"].as_array().into_iter().flatten().filter_map(serde_json::Value::as_str).collect();
            if let Some(summary) = crate::logevents::crash_summary(&lines).map(str::to_string) {
                d["summary"] = summary.into();
            }
        },
    )?;
    rewrite_events(
        &config,
        "SELECT id, data FROM events WHERE kind = 'ap_process_restarted' AND json_valid(data) AND json_type(data, '$.exit_status') != 'integer'",
        crate::engine::numeric_exit_status,
    )?;
    drop(config);
    open_rw(&dir.join(Db::Logs.file()))?.execute_batch(LOGS_SCHEMA)?;
    let metrics = open_rw(&dir.join(Db::Metrics.file()))?;
    metrics.execute_batch("CREATE TABLE IF NOT EXISTS rollup_state (name TEXT PRIMARY KEY, upto INTEGER NOT NULL)")?;
    for t in TABLES {
        for Tier { suffix, .. } in TIERS {
            let name = format!("{}{suffix}", t.name);
            metrics.execute_batch(&t.create_sql(suffix))?;
            // Columns added in later versions (CREATE IF NOT EXISTS keeps old tables as they are).
            let existing: Vec<String> = metrics
                .prepare(&format!("SELECT name FROM pragma_table_info('{name}')"))?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for c in t.texts.iter().copied().chain(t.numbers()) {
                if !existing.iter().any(|e| e == c) {
                    let ty = if t.texts.contains(&c) { "TEXT" } else { "REAL" };
                    metrics.execute_batch(&format!("ALTER TABLE {name} ADD COLUMN {c} {ty}"))?;
                }
            }
        }
    }
    // Older databases have an index of the roll-ups' client rows by AP. Nothing reads
    // through it: one AP's clients are picked from the window's rows of every client.
    for Tier { suffix, .. } in &TIERS[1..] {
        metrics.execute_batch(&format!("DROP INDEX IF EXISTS client_stats{suffix}_ap"))?;
    }
    Ok(())
}

/// Rewrites with `fix` the data of the events `select` picks (their `id, data`).
fn rewrite_events(c: &Connection, select: &str, fix: impl Fn(&mut serde_json::Value)) -> Result<()> {
    let rows: Vec<(i64, String)> = c.prepare(select)?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
    if rows.is_empty() {
        return Ok(());
    }
    let tx = c.unchecked_transaction()?;
    for (id, data) in rows {
        let Ok(mut d) = serde_json::from_str(&data) else { continue };
        fix(&mut d);
        tx.execute("UPDATE events SET data = ?2 WHERE id = ?1", rusqlite::params![id, d.to_string()])?;
    }
    tx.commit()?;
    Ok(())
}

/// A write for the writer thread.
pub enum Write {
    /// One metric row; values in the table's column order (keys, texts, settings, gauges, counters).
    Metric { table: &'static Table, ts: Ts, values: Vec<Value> },
    /// Arbitrary statement against one database.
    Exec { db: Db, sql: &'static str, params: Vec<Value> },
}

impl Write {
    fn db(&self) -> Db {
        match self {
            Write::Metric { .. } => Db::Metrics,
            Write::Exec { db, .. } => *db,
        }
    }
}

/// Writes by the database they go to, in the order given.
fn by_db(writes: impl IntoIterator<Item = Write>) -> [Vec<Write>; 3] {
    let mut by_db: [Vec<Write>; 3] = Default::default();
    for w in writes {
        by_db[w.db() as usize].push(w);
    }
    by_db
}

/// What the writer thread is sent.
enum Msg {
    Write(Write),
    /// Commit everything queued so far, then answer whether every batch since the
    /// last answer committed.
    Flush(Sender<bool>),
}

/// What the writer thread tells every `Writer` about itself.
#[derive(Default)]
struct Health {
    /// Set when the writer thread has stopped: nothing sent is stored any more.
    stopped: AtomicBool,
    /// Write batches lost in a row (their transaction rolled back: disk full, an I/O
    /// error, a read-only file system); back to 0 once one commits.
    lost_batches: AtomicU32,
    /// The writes queued and not yet taken by the writer thread, and since when the count
    /// has been over the limit: changed together, so the time is there exactly while the
    /// count is over it. The lock is held for a few instructions (and a clock read).
    backlog: Mutex<Backlog>,
}

#[derive(Default)]
struct Backlog {
    queued: usize,
    /// Since when ([`mono_ms`]) `queued` has been over [`BACKLOG_LIMIT`] without a break.
    over_since: Option<u64>,
}

impl Health {
    fn backlog(&self) -> std::sync::MutexGuard<'_, Backlog> {
        self.backlog.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A write is about to be queued; `now` gives the time ([`mono_ms`]), asked only over the limit.
    fn queued(&self, now: impl FnOnce() -> u64) {
        let mut b = self.backlog();
        b.queued += 1;
        if b.queued > BACKLOG_LIMIT && b.over_since.is_none() {
            // From the write that took the backlog over the limit.
            b.over_since = Some(now());
        }
    }

    /// The writer thread took a write off its queue.
    fn taken(&self) {
        let mut b = self.backlog();
        b.queued = b.queued.saturating_sub(1);
        if b.queued <= BACKLOG_LIMIT {
            b.over_since = None;
        }
    }

    /// See [`Writer::behind`]; `now` as [`mono_ms`] gives it.
    fn behind(&self, now: u64) -> bool {
        self.over_for(now, BEHIND_AFTER)
    }

    /// Whether the backlog has stayed over [`BACKLOG_LIMIT`] for `grace` at `now` ([`mono_ms`]).
    fn over_for(&self, now: u64, grace: Duration) -> bool {
        self.backlog().over_since.is_some_and(|since| now.saturating_sub(since) >= grace.as_millis() as u64)
    }
}

/// Milliseconds on the monotonic clock, counted from an hour before its first use, so
/// a test can name a time before the first.
fn mono_ms() -> u64 {
    static BASE: LazyLock<Instant> = LazyLock::new(Instant::now);
    3_600_000 + BASE.elapsed().as_millis() as u64
}

/// Queued writes past which the writer is too far behind for more syslog: the
/// engine stores no plain log line the listener received, nor one the capture
/// took from an address that is no AP's, once the backlog has stayed over it for
/// [`SHED_AFTER`] (see `Engine::datagram`; the lines an AP's key opened and a
/// capture's from an AP's address are kept), so the queue, which has no bound of
/// its own, is not filled by the one input any host on the network can send
/// without limit. Some 30 MB of log rows.
pub const BACKLOG_LIMIT: usize = 100_000;

/// How long the backlog stays over [`BACKLOG_LIMIT`] before [`Writer::behind`]
/// says so: a burst the writer works off, or one long maintenance, is not yet a
/// writer that is stuck. /healthz also waits this long after a shadow capture was
/// replayed (`shadow::Clock::since_replay`).
pub const BEHIND_AFTER: Duration = Duration::from_secs(60);

/// How long the backlog stays over [`BACKLOG_LIMIT`] before [`Writer::shedding`] says
/// so: a writer busy for a moment (the first maintenance after a long outage) loses
/// no syslog line. Shorter than [`BEHIND_AFTER`], as a real flood must still be cut
/// quickly: the queue holds all it sends meanwhile.
pub const SHED_AFTER: Duration = Duration::from_secs(10);

/// Batches lost in a row (about a second each) before [`Writer::failing`] says so:
/// one bad batch is not yet a disk that takes nothing.
const FAILING_AFTER: u32 = 3;

#[derive(Clone)]
pub struct Writer {
    tx: Sender<Msg>,
    health: Arc<Health>,
}

impl Writer {
    pub fn send(&self, w: Write) {
        // Counted before it is queued, so the writer never takes one not counted yet.
        self.health.queued(mono_ms);
        // Fails only once the writer has stopped, which `stopped` reports.
        if self.tx.send(Msg::Write(w)).is_err() {
            self.health.taken();
        }
    }

    pub fn exec(&self, db: Db, sql: &'static str, params: Vec<Value>) {
        self.send(Write::Exec { db, sql, params });
    }

    /// Commits the writes queued so far, waiting at most `timeout`. False if
    /// they could not be committed in time, if a batch since the last flush was
    /// rolled back (its writes are lost), or if the writer has stopped.
    pub fn flush(&self, timeout: Duration) -> bool {
        let (ack, done) = channel();
        self.tx.send(Msg::Flush(ack)).is_ok() && done.recv_timeout(timeout) == Ok(true)
    }

    /// True once the writer thread has stopped (an error opening the databases,
    /// or a panic): the process can no longer store anything.
    pub fn stopped(&self) -> bool {
        self.health.stopped.load(Ordering::Relaxed)
    }

    /// True while the last [`FAILING_AFTER`] write batches were all rolled back:
    /// nothing is being stored, though the writer keeps trying.
    pub fn failing(&self) -> bool {
        self.health.lost_batches.load(Ordering::Relaxed) >= FAILING_AFTER
    }

    /// The writes queued and not yet taken by the writer thread.
    #[cfg(test)]
    pub(crate) fn backlog(&self) -> usize {
        self.health.backlog().queued
    }

    /// True once the backlog has stayed over [`BACKLOG_LIMIT`] for [`BEHIND_AFTER`]:
    /// the writer is stuck (a volume that hangs), or far slower than what is queued.
    pub fn behind(&self) -> bool {
        self.health.behind(mono_ms())
    }

    /// True once the backlog has stayed over [`BACKLOG_LIMIT`] for [`SHED_AFTER`]: the
    /// engine then drops the listener's plain (unencrypted) syslog.
    pub fn shedding(&self) -> bool {
        self.health.over_for(mono_ms(), SHED_AFTER)
    }

    /// As the writer thread ending raises it.
    #[cfg(test)]
    pub(crate) fn mark_stopped(&self) {
        self.health.stopped.store(true, Ordering::Relaxed);
    }

    /// As the writer thread taking `n` writes off its queue would lower the backlog.
    #[cfg(test)]
    pub(crate) fn taken(&self, n: usize) {
        (0..n).for_each(|_| self.health.taken());
    }

    /// Makes the backlog look over its limit for `by` longer.
    #[cfg(test)]
    pub(crate) fn age_backlog(&self, by: Duration) {
        let mut b = self.health.backlog();
        let since = b.over_since.as_mut().expect("the backlog is not over its limit");
        *since -= by.as_millis() as u64;
    }
}

/// The read-only connections kept per database once a read is done. The
/// Overview and Radios pages ask for some 8 things at once, nearly all from
/// metrics.db; a read beyond the kept ones opens a connection (the pragmas,
/// the schema parsed, no prepared statements) and closes it after. A pool only
/// grows to the reads seen at once, each connection with up to SQLite's
/// default page cache (2 MB): some 16 MB per database at most.
const READ_POOL: usize = 8;

pub struct Store {
    dir: PathBuf,
    pools: [Mutex<Vec<Connection>>; 3],
}

impl Store {
    /// Creates the databases if needed and starts the writer thread.
    pub fn open(dir: &Path) -> Result<(std::sync::Arc<Store>, Writer)> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        migrate(dir)?;
        let (tx, rx) = channel();
        let health = Arc::new(Health::default());
        let writer_dir = dir.to_path_buf();
        let shared = health.clone();
        std::thread::Builder::new()
            .name("sqlite-writer".into())
            .spawn(move || {
                // Raised however the thread ends, a panic included.
                struct Stopped(Arc<Health>);
                impl Drop for Stopped {
                    fn drop(&mut self) {
                        self.0.stopped.store(true, Ordering::Relaxed);
                    }
                }
                let stopped = Stopped(shared);
                if let Err(e) = writer_loop(&writer_dir, rx, &stopped.0) {
                    tracing::error!("sqlite writer stopped, nothing more will be stored: {e:#}");
                }
            })?;
        let store = Store { dir: dir.to_path_buf(), pools: Default::default() };
        Ok((std::sync::Arc::new(store), Writer { tx, health }))
    }

    /// Runs `f` with a pooled read-only connection. Call from a blocking context.
    pub fn read<T>(&self, db: Db, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let idx = db as usize;
        let conn = self.pools[idx].lock().unwrap().pop();
        let conn = match conn {
            Some(c) => c,
            None => open_ro(&self.dir.join(db.file()))?,
        };
        let result = f(&conn);
        let mut pool = self.pools[idx].lock().unwrap();
        if pool.len() < READ_POOL {
            pool.push(conn);
        }
        result
    }
}

/// The writer's connections, indexed by `Db as usize`.
type Conns = [Connection; 3];

fn open_all(dir: &Path) -> Result<Conns> {
    Ok([open_rw(&dir.join(Db::Config.file()))?, open_rw(&dir.join(Db::Metrics.file()))?, open_rw(&dir.join(Db::Logs.file()))?])
}

/// How long a batch collects writes, from its first one: one inform's writes,
/// queued together, share one transaction.
pub(crate) const BATCH: Duration = Duration::from_secs(1);

/// How often the writer does its maintenance (see `maintenance`).
const MAINTENANCE: Duration = Duration::from_secs(300);

/// How long after its start the writer does its first maintenance, with the hourly retention.
const FIRST_MAINTENANCE: Duration = Duration::from_secs(60);

/// When the writer's maintenance is due: [`FIRST_MAINTENANCE`] after its `start` until
/// one has run, then [`MAINTENANCE`] after the `last` one.
fn maintenance_due(start: Instant, last: Option<Instant>) -> Instant {
    last.map_or(start + FIRST_MAINTENANCE, |t| t + MAINTENANCE)
}

/// The channel to the writer stays unbounded: the engine and the request
/// handlers must never block on the disk, and the writer drains a second's
/// worth of writes per commit, far more than the APs produce. Its backlog is
/// counted instead (`Health::backlog`): past [`BACKLOG_LIMIT`] for [`SHED_AFTER`]
/// the engine queues no more plain syslog lines from the listener, and /healthz
/// reports one that stays there for [`BEHIND_AFTER`].
///
/// A batch is committed once its first write is [`BATCH`] old, at 5000 writes,
/// or for a Flush: any write is committed within about a second of being queued
/// (later only behind a commit or maintenance already under way). The page,
/// told of a stored row on the live socket as soon as its write is queued,
/// reads it 1.5 s later.
fn writer_loop(dir: &Path, rx: Receiver<Msg>, health: &Health) -> Result<()> {
    let mut conns = open_all(dir)?;
    let mut pending: Vec<Write> = Vec::new();
    let mut acks: Vec<Sender<bool>> = Vec::new();
    // Whether every batch since the last answer to a Flush committed.
    let mut committed = true;
    // When the pending batch's first write came; None while nothing is pending.
    let mut batch_since: Option<Instant> = None;
    let start = Instant::now();
    let mut last_maintenance: Option<Instant> = None;
    let mut last_hourly: Option<Instant> = None;
    loop {
        // Until the pending batch is due; with none, until the next maintenance.
        let wait = batch_since.map_or_else(|| maintenance_due(start, last_maintenance).saturating_duration_since(Instant::now()), |t| BATCH.saturating_sub(t.elapsed()));
        match rx.recv_timeout(wait) {
            Ok(Msg::Flush(ack)) => acks.push(ack),
            Ok(Msg::Write(w)) => {
                health.taken();
                batch_since.get_or_insert_with(Instant::now);
                pending.push(w);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                commit(&mut conns, &mut pending, health);
                return Ok(());
            }
        }
        if !acks.is_empty() || batch_since.is_some_and(|t| t.elapsed() >= BATCH) || pending.len() >= 5000 {
            committed &= commit(&mut conns, &mut pending, health);
            batch_since = None;
            if !acks.is_empty() {
                for ack in acks.drain(..) {
                    let _ = ack.send(committed);
                }
                committed = true;
            }
        }
        if Instant::now() >= maintenance_due(start, last_maintenance) {
            committed &= commit(&mut conns, &mut pending, health);
            batch_since = None;
            let hourly = last_hourly.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600));
            maintenance(&mut conns, crate::clock::now_ts(), hourly);
            let done = Instant::now();
            last_maintenance = Some(done);
            if hourly {
                last_hourly = Some(done);
            }
        }
    }
}

/// Commits what is pending, if anything, and keeps count of the batches lost in a
/// row. False if the batch was lost.
fn commit(conns: &mut Conns, pending: &mut Vec<Write>, health: &Health) -> bool {
    if pending.is_empty() {
        return true;
    }
    // Each database's transaction commits, or its whole batch is lost.
    let mut committed = true;
    for (conn, writes) in conns.iter_mut().zip(by_db(pending.drain(..))) {
        if writes.is_empty() {
            continue;
        }
        if let Err(e) = apply(conn, writes) {
            tracing::error!("write batch failed: {e:#}");
            committed = false;
        }
    }
    if committed {
        health.lost_batches.store(0, Ordering::Relaxed);
    } else {
        health.lost_batches.fetch_add(1, Ordering::Relaxed);
    }
    committed
}

/// Commits a batch in one transaction. A write that fails (e.g. a constraint)
/// is logged and skipped; SQLite undoes just that statement, so the rest of
/// the batch is still stored. Only an error that ends the transaction itself
/// (disk full, I/O) loses the batch. Returns how many writes failed.
fn apply(conn: &mut Connection, writes: Vec<Write>) -> Result<usize> {
    let tx = conn.transaction()?;
    let (mut failed, mut first_error) = (0, None);
    // Each metric table's insert, taken from the statement cache once per batch
    // rather than looked up by its text for every row (a handful of tables).
    let mut inserts: Vec<(&'static str, rusqlite::CachedStatement)> = Vec::with_capacity(TABLES.len());
    for w in writes {
        let result = match &w {
            // A row of the wrong length is the engine's mistake: refused, not stored in the wrong columns.
            Write::Metric { table, values, .. } if values.len() != table.width() => Err(rusqlite::Error::InvalidParameterCount(values.len() + 1, table.width() + 1)),
            Write::Metric { table, ts, values } => {
                let n_keys = table.keys.len();
                let ts = Value::Integer(*ts);
                let params = values[..n_keys].iter().chain([&ts]).chain(&values[n_keys..]);
                let i = match inserts.iter().position(|(name, _)| *name == table.name) {
                    Some(i) => Ok(i),
                    None => tx.prepare_cached(table.insert()).map(|s| {
                        inserts.push((table.name, s));
                        inserts.len() - 1
                    }),
                };
                i.and_then(|i| inserts[i].1.execute(params_from_iter(params)))
            }
            Write::Exec { sql, params, .. } => tx.prepare_cached(sql).and_then(|mut s| s.execute(params_from_iter(params))),
        };
        if let Err(e) = result {
            if tx.is_autocommit() {
                return Err(anyhow::Error::from(e).context("the transaction was rolled back"));
            }
            failed += 1;
            first_error.get_or_insert_with(|| match &w {
                Write::Metric { table, .. } => format!("{}: {e}", table.name),
                Write::Exec { sql, .. } => format!("{}: {e}", sql.split_whitespace().take(4).collect::<Vec<_>>().join(" ")),
            });
        }
    }
    drop(inserts);
    tx.commit()?;
    if let Some(e) = first_error {
        tracing::error!("{failed} write(s) failed and were skipped, the first: {e}");
    }
    Ok(failed)
}

/// A config pushed to an AP.
#[derive(Debug, Clone, Default)]
pub struct PushedConfig {
    /// Empty when not known: no push with one was seen (one can be
    /// management-only), or, in the live view (`Live::last_config`), not known
    /// in full in this run (only the stored copy, with its secrets masked, has
    /// it): readers then go to the stored copy. See `complete`.
    pub mgmt_cfg: String,
    pub system_cfg: String,
    pub cfgversion: Option<String>,
}

impl PushedConfig {
    /// Both configs are known: the AP's whole config as pushed, which is what
    /// a comparison needs. In the live view, it can stand for it without the
    /// stored copy; a stored copy without it is no config seen.
    pub fn complete(&self) -> bool {
        !self.mgmt_cfg.is_empty() && !self.system_cfg.is_empty()
    }
}

const STORED_PUSH: &str = "SELECT mgmt_cfg, system_cfg, cfgversion, ts, mac FROM device_config";

fn stored_push_row(r: &rusqlite::Row) -> rusqlite::Result<PushedConfig> {
    Ok(PushedConfig { mgmt_cfg: r.get::<_, Option<String>>(0)?.unwrap_or_default(), system_cfg: r.get::<_, Option<String>>(1)?.unwrap_or_default(), cfgversion: r.get(2)? })
}

/// One AP's last stored push, with its secrets masked, and when it was stored.
pub fn stored_push_at(c: &Connection, mac: &inform::Mac) -> rusqlite::Result<Option<(PushedConfig, Option<Ts>)>> {
    use rusqlite::OptionalExtension;
    c.prepare_cached(&format!("{STORED_PUSH} WHERE mac = ?1"))?.query_row([mac.to_string()], |r| Ok((stored_push_row(r)?, r.get(3)?))).optional()
}

/// Every AP's last stored push, or only those of the APs in `of`, with its
/// secrets masked.
pub fn stored_pushes(c: &Connection, of: Option<&[inform::Mac]>) -> rusqlite::Result<HashMap<inform::Mac, PushedConfig>> {
    // The MACs as one JSON list: one statement whatever their number.
    let of = of.map(|macs| serde_json::to_string(macs).expect("MACs serialise"));
    let mut stmt = match of {
        None => c.prepare_cached(STORED_PUSH)?,
        Some(_) => c.prepare_cached(&format!("{STORED_PUSH} WHERE mac IN (SELECT value FROM json_each(?1))"))?,
    };
    let mut rows = match &of {
        None => stmt.query([])?,
        Some(of) => stmt.query([of])?,
    };
    let mut out = HashMap::new();
    while let Some(r) = rows.next()? {
        // A row whose MAC does not parse is no AP's.
        if let Ok(mac) = r.get::<_, String>(4)?.parse() {
            out.insert(mac, stored_push_row(r)?);
        }
    }
    Ok(out)
}

/// Rolls complete buckets up into the coarser tiers, then applies retention.
/// Each step runs on its own: one that fails is logged and the rest still run.
/// The retention of a year of clients, of alerts and of sessions only runs
/// when `hourly`: an hour's delay is nothing to them, and the clients' (by
/// `last_seen`, which has no index) reads the whole table. Last, the logs'
/// full-text index is merged a little (see `merge_log_index`).
///
/// Both go by the wall clock. A capture replayed from the past writes raw rows
/// that are older than the roll-up's progress mark (or than the raw tier's
/// retention), so they are never rolled up; the raw tier still shows them
/// while they are kept.
fn maintenance(conns: &mut Conns, now: Ts, hourly: bool) {
    let step = |what: &str, result: Result<()>| {
        if let Err(e) = result {
            tracing::warn!("{what} failed: {e:#}");
        }
    };
    let [config, metrics, logs] = conns;
    // The roll-ups found marked as done well past now that went on below the mark, or whose
    // note of where their totals begin was past now and was made again (see `rollup`).
    let mut ahead = 0;
    for t in TABLES {
        for w in TIERS.windows(2) {
            step(&format!("rolling up {}{}", t.name, w[1].suffix), rollup(metrics, t, &w[0], &w[1], now).map(|again| ahead += usize::from(again)));
        }
        for Tier { suffix, keep, .. } in TIERS {
            let table = format!("{}{suffix}", t.name);
            step(&format!("retention of {table}"), delete_before(metrics, &table, "ts", Rows::WithoutRowid, now - keep));
        }
    }
    if ahead > 0 {
        tracing::warn!(
            "{ahead} roll-ups were marked done, or their totals begun, past the present (the clock was ahead when they ran): \
             they went on from their tier's last row before now (one filled up to now waits for now to reach its mark)"
        );
    }
    step("retention of logs", delete_before(logs, "logs", "ts", Rows::Rowid, now - LOG_RETENTION));
    // With nothing due, one probe of the time index each.
    for History { table, time, keep, rows } in CONFIG_HISTORY {
        if let Some(keep) = keep {
            step(&format!("retention of {table}"), delete_before(config, table, time, rows, now - keep));
        }
    }
    if hourly {
        step("expiring sessions", config.execute("DELETE FROM sessions WHERE expires < ?1", [now]).map(drop).map_err(Into::into));
        step("retention of clients", config.execute(&format!("DELETE FROM clients WHERE {}", old_clients("main")), [now - CLIENT_RETENTION]).map(drop).map_err(Into::into));
        step("retention of alerts", config.execute(&format!("DELETE FROM alerts WHERE {OLD_ALERTS}"), [now - ALERT_RETENTION]).map(drop).map_err(Into::into));
    }
    step("merging the log index", merge_log_index(logs, metrics, now, hourly, LOG_MERGE_BUDGET));
}

/// Once a day the logs' full-text index is merged into one segment, a few steps
/// in each maintenance run. Every expired line leaves a delete marker in it, and
/// FTS5 drops a line's entries and its marker only when it merges the index's
/// oldest segments: left to do that when it comes to it, the index swings between
/// its merged size and about six times that. In one statement the merge of a large
/// index would hold the writer for minutes, so a run does at most `steps` steps of
/// `pages` pages written each (FTS5's 'merge'), and none that would end it past a
/// second, going by the step before; the next runs go on where it stopped (a
/// positive 'merge' carries on the one begun; only the first step, a negative one,
/// gathers every segment into it). A merge is begun only in an `hourly` run a day
/// after the last one ended, and has ended when a step finds nothing to do. When it
/// began and when the last one ended are kept with the roll-ups' marks (an end past
/// now was made while the clock was ahead, and counts for nothing).
fn merge_log_index(logs: &Connection, metrics: &Connection, now: Ts, hourly: bool, (pages, steps): (i64, usize)) -> Result<()> {
    let begun = read_state(metrics, LOG_INDEX_MERGING)?;
    let due = || -> Result<bool> { Ok(hourly && !(0..LOG_INDEX_MERGE_SECS).contains(&(now - read_state(metrics, LOG_INDEX_MERGED)?))) };
    if begun == 0 && !due()? {
        return Ok(());
    }
    let start = Instant::now();
    for i in 0..steps {
        let (first, step) = (begun == 0 && i == 0, Instant::now());
        let before = logs.total_changes();
        logs.execute("INSERT INTO logs_fts (logs_fts, rank) VALUES ('merge', ?1)", [if first { -pages } else { pages }])?;
        // FTS5's own test of a step that merged nothing: under two rows changed.
        if logs.total_changes() - before < 2 {
            write_state(metrics, LOG_INDEX_MERGED, now)?;
            return write_state(metrics, LOG_INDEX_MERGING, 0);
        }
        if first {
            write_state(metrics, LOG_INDEX_MERGING, now)?;
        }
        // Not another step that would end past the second, going by this one.
        if start.elapsed() + step.elapsed() > Duration::from_secs(1) {
            break;
        }
    }
    Ok(())
}

/// How often the logs' full-text index is merged (see `merge_log_index`), the
/// names its marks are kept under, and a run's pages per step and steps: a
/// thousand pages take 0.1 s on an index of 400,000 lines, 0.3 s (up to 0.6 s)
/// on one of 1.5 million.
const LOG_INDEX_MERGE_SECS: Ts = 86400;
const LOG_INDEX_MERGED: &str = "merged:logs_fts";
const LOG_INDEX_MERGING: &str = "merging:logs_fts";
const LOG_MERGE_BUDGET: (i64, usize) = (1000, 10);

/// How long after a bucket ends it is rolled up: rows still queued in the
/// engine or the writer, or from a shadow capture running a little behind, are
/// written by then. A row that arrives later is never rolled up.
const ROLLUP_GRACE_SECS: Ts = 150;

/// Rolls the complete buckets of `t` in the `src` tier not done yet into the
/// `dst` tier, a bucket at a time and oldest first: a counter's total builds
/// on the bucket before.
///
/// A mark more than a bucket past what is complete now was made while the clock
/// was ahead (a host started with a wrong clock, put right since); waiting for
/// the present to reach it would leave the tier without rows for as long as the
/// clock was ahead, so it goes on from the bucket after the tier's last row
/// before the present (a bucket done twice is replaced), and from no bucket that
/// `src` has begun to delete: one the source keeps only part of would be
/// rewritten from what is left. A tier the runs ahead already filled up to the
/// present (the clock was ahead for longer than it was ahead by) has nothing to
/// go on with, and waits until the present reaches the mark: its rows of that
/// time keep what was rolled up then, as the source's rows of it mix two times.
/// A mark one bucket ahead is only a clock set back a little, and is waited for.
/// True if it went on below such a mark and rolled up a bucket, or noted again where
/// the tier's totals begin (below).
///
/// For a table with a `raw_per`, a tier's first roll-up under the running-total rule
/// notes where its totals begin ([`totals_since`]): the 5m tier rolls up again from
/// the start of the hour it was in, so that the 1h tier, which takes each hour's last
/// 5m row's counters, begins at the same time and has no hour made of rows of both rules
/// (from then on, the hour's row of a series on more than one `raw_per` in it is of the
/// one that carried most of its rise: `Table::credit_hour`). A note
/// more than a bucket past what is complete now was made while the clock was ahead:
/// left, it would have the tier's rows from before it, totals all, read as the old
/// rule's, so the tier's next roll-up notes it again as its first one does.
fn rollup(metrics: &mut Connection, t: &Table, src: &Tier, dst: &Tier, now: Ts) -> Result<bool> {
    let (src_table, dst_table, step) = (format!("{}{}", t.name, src.suffix), format!("{}{}", t.name, dst.suffix), dst.step);
    let state_key = format!("rollup:{dst_table}");
    // Not knowing how far it got (a transient error) skips this round: assuming
    // nothing was done would redo the source's whole retention window.
    let done = read_state(metrics, &state_key)?;
    // Where this tier's totals begin; none is kept for a table without a `raw_per`,
    // whose readers step through a series the same way under either rule.
    let since_key = format!("{TOTALS_SINCE}{dst_table}");
    let since = match t.raw_per {
        Some(_) => read_mark(metrics, &since_key)?,
        None => Some(0),
    };
    let hour = TIERS[TIERS.len() - 1].step;
    // Only complete buckets, and never further back than the source keeps.
    let upto = ((now - ROLLUP_GRACE_SECS) / step) * step;
    let ahead = done > upto + step;
    let since_ahead = since.is_some_and(|since| since > upto + step);
    let since = since.filter(|_| !since_ahead);
    // Where it goes on from, and the source's first bucket it may roll up.
    let (start, oldest) = if ahead {
        let last: Option<Ts> = metrics.query_row(&format!("SELECT MAX(ts) FROM {dst_table} WHERE ts < ?1"), [upto], |r| r.get(0))?;
        let oldest = (now - src.keep + step - 1) / step * step;
        (last.map_or(0, |ts| ts + step).max(oldest), oldest)
    } else {
        let oldest = (now - src.keep) / step * step;
        (done.max(oldest), oldest)
    };
    let start = if since.is_none() && src.step == 0 { (start - start.rem_euclid(hour)).max(oldest) } else { start };
    if upto <= start {
        return Ok(false);
    }
    // Whether where the totals begin was noted in this run; where they begin above the 5m tier.
    let (tx, mut rolled, mut begun, mut totals_from) = (metrics.transaction()?, false, false, since);
    if since.is_none() && src.step != 0 {
        // This tier's rows are made of the source's totals from the first of its buckets that
        // begins with them (an hour's start, but where the source kept less of that hour),
        // and none before this run's first: those were rolled up already. A source's note
        // past the present waits for the source's next roll-up to note it again.
        if let Some(src_since) = read_mark(&tx, &format!("{TOTALS_SINCE}{src_table}"))? {
            let at = ((src_since + step - 1).div_euclid(step) * step).max(start);
            if at <= upto + step {
                write_state(&tx, &since_key, at)?;
                (begun, totals_from) = (true, Some(at));
            }
        }
    }
    {
        // The next bucket with rows: a time when nothing reported is passed in one step.
        let mut next = tx.prepare(&format!("SELECT MIN(ts) FROM {src_table} WHERE ts >= ?1 AND ts < ?2"))?;
        let mut roll = tx.prepare(&t.rollup_sql(&src_table, &dst_table, step))?;
        // Whether where the totals begin is noted (on the 5m tier, at its first bucket).
        let mut noted = since.is_some() || src.step != 0;
        let mut from = start;
        while let Some(first) = next.query_row([from, upto], |r| r.get::<_, Option<Ts>>(0))? {
            rolled = true;
            let bucket = first / step * step;
            roll.execute([bucket, bucket + step])?;
            // Raw counters start again (an AP restarts, a client reconnects); the totals
            // made of them do not, so the tier above takes its bucket's last as it is, but
            // for the AP of a client on more than one in it, from its totals' first bucket.
            if src.step == 0 {
                if !std::mem::replace(&mut noted, true) {
                    write_state(&tx, &since_key, (bucket - bucket.rem_euclid(hour)).max(start))?;
                    begun = true;
                }
                t.total_counters(&tx, &src_table, &dst_table, bucket, step)?;
            } else if t.raw_per.is_some() && totals_from.is_some_and(|since| bucket >= since) {
                t.credit_hour(&tx, &src_table, &dst_table, bucket, step)?;
            }
            from = bucket + step;
        }
    }
    write_state(&tx, &state_key, upto)?;
    tx.commit()?;
    Ok((ahead && rolled) || (since_ahead && begun))
}

/// A mark of the maintenance's: how far a roll-up has got, or when the log
/// index was last merged; 0 before its first run.
fn read_state(conn: &Connection, key: &str) -> Result<Ts> {
    Ok(read_mark(conn, key)?.unwrap_or(0))
}

/// A mark of the maintenance's, if it was made.
fn read_mark(conn: &Connection, key: &str) -> Result<Option<Ts>> {
    use rusqlite::OptionalExtension;
    Ok(conn.query_row("SELECT upto FROM rollup_state WHERE name = ?1", [key], |r| r.get(0)).optional()?)
}

/// What the marks of where a roll-up tier's running totals begin are named by, before the tier's table.
const TOTALS_SINCE: &str = "totals_since:";

/// Up to when a tier's rows of a series step only from its last row with the same
/// `raw_per`: on the raw tier, always (a raw counter is kept per association); on a
/// roll-up tier, before its counters were rolled up as running totals (`rollup`), as
/// such a row holds the bucket's last value of whichever `raw_per` reported last, and
/// for every row before the tier's first roll-up under that rule. From then on a step
/// is taken from the series' last row whatever its `raw_per`, the first one from a row
/// of the old rule included: a total builds on it, so that step is the bucket's own
/// rise. Never, for a table without a `raw_per`.
pub(crate) fn totals_since(conn: &Connection, table: &Table, tier: usize) -> Result<Ts> {
    let tier = TIERS[tier];
    Ok(match table.raw_per {
        None => Ts::MIN,
        Some(_) if tier.step == 0 => Ts::MAX,
        Some(_) => read_mark(conn, &format!("{TOTALS_SINCE}{}{}", table.name, tier.suffix))?.unwrap_or(Ts::MAX),
    })
}

fn write_state(conn: &Connection, key: &str, upto: Ts) -> Result<()> {
    conn.execute("INSERT OR REPLACE INTO rollup_state (name, upto) VALUES (?1, ?2)", rusqlite::params![key, upto])?;
    Ok(())
}

/// How `delete_before` removes a table's old rows.
#[derive(Clone, Copy, PartialEq)]
enum Rows {
    /// A WITHOUT ROWID table (the metrics, neighbours): small per run because
    /// this runs every 5 minutes, so one statement.
    WithoutRowid,
    /// A rowid table: in batches, so the writer never holds a long lock.
    Rowid,
}

/// Deletes the rows whose `time` is before `cutoff`.
fn delete_before(conn: &Connection, table: &str, time: &str, rows: Rows, cutoff: Ts) -> Result<()> {
    if rows == Rows::WithoutRowid {
        conn.execute(&format!("DELETE FROM {table} WHERE {time} < ?1"), [cutoff])?;
        return Ok(());
    }
    let sql = format!("DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {time} < ?1 LIMIT 5000)");
    while conn.execute(&sql, [cutoff])? == 5000 {}
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Series {
    /// Raw, 5m or 1h.
    pub tier: &'static str,
    pub ts: Vec<Ts>,
    /// Gauges as stored; counters converted to per-second rates.
    pub fields: BTreeMap<&'static str, Vec<Option<f64>>>,
    /// The times (of `ts`) whose step a TX retry rate has none over, its counters having started again: a client's
    /// new association on the raw tier ([`same_association`]), or one of the [`RETRY_COUNTERS`] asked for that went
    /// down. Counters' rates there are 0, as the official controller counts nothing over such a step; another counter
    /// that went down (a byte counter) marks nothing, as no share is taken of it.
    pub restarted: Vec<Ts>,
}

/// The counters a TX retry rate is made of (retries over retries, attempts and drops): the ones whose fall marks a
/// series' step [`Series::restarted`].
const RETRY_COUNTERS: [&str; 3] = ["tx_retries", "wifi_tx_attempts", "wifi_tx_dropped"];

/// Picks the finest tier that covers the range and keeps the point count sensible.
pub fn tier_for(from: Ts, to: Ts, now: Ts) -> usize {
    let span = to.saturating_sub(from);
    if span <= 6 * 3600 && from >= now - TIERS[0].keep {
        0
    } else if span <= 8 * 86400 && from >= now - TIERS[1].keep {
        1
    } else {
        2
    }
}

/// A series of `table`'s numbers, or of those at the places `only` lists (see
/// `Table::numbers_named`): its counters as rates, each over a step between rows
/// as `total_counters` takes them (of the same `raw_per` where [`totals_since`] says,
/// and on the raw tier of the same association: [`same_association`]).
pub fn series(conn: &Connection, table: &'static Table, keys: &[String], only: Option<&[usize]>, from: Ts, to: Ts, tier: usize) -> Result<Series> {
    use rusqlite::OptionalExtension;
    let name = TIERS[tier].name;
    let all: Vec<&'static str> = table.numbers().collect();
    // Each field's place among the statement's numbers.
    let places: Vec<usize> = only.map_or_else(|| (0..all.len()).collect(), <[usize]>::to_vec);
    let fields: Vec<&'static str> = places.iter().map(|&j| all[j]).collect();
    // The fields whose fall marks a step restarted.
    let marking: Vec<bool> = fields.iter().map(|f| RETRY_COUNTERS.contains(f)).collect();
    let params = [Value::Integer(from), Value::Integer(to)].into_iter().chain(keys.iter().map(|k| Value::Text(k.clone())));
    let mut stmt = conn.prepare_cached(table.series(tier))?;
    let mut rows = stmt.query(params_from_iter(params))?;

    // Settings and gauges are returned as stored, counters as rates.
    let n_gauges = table.settings.len() + table.gauges.len();
    let (mut ts_out, mut restarted_at) = (Vec::new(), Vec::new());
    // One column per field, in `fields` order; named at the end.
    let mut columns: Vec<Vec<Option<f64>>> = vec![Vec::new(); fields.len()];
    // This row's values, reused for every row.
    let mut vals: Vec<Option<f64>> = vec![None; fields.len()];
    // The rows the rates step from: per value of the table's `raw_per` (one entry
    // without), the time and values of its last row; and which of them is the latest.
    let mut last: Vec<(Option<String>, Ts, Vec<Option<f64>>)> = Vec::new();
    let mut latest = None;
    let mut before = None;
    let per_until = totals_since(conn, table, tier)?;
    while let Some(r) = rows.next()? {
        let (ts, per): (Ts, Option<String>) = (r.get(0)?, r.get(1)?);
        for (v, j) in vals.iter_mut().zip(&places) {
            *v = r.get(j + 2)?;
        }
        let mut own = last.iter().position(|(p, ..)| *p == per);
        let keyed = ts < per_until;
        // A row of a `raw_per` the rows read so far have not had (a client on another AP) steps from the series' last row of it before (`before_sql`).
        if own.is_none() && keyed && ts >= from && table.raw_per.is_some() {
            let stmt = match &mut before {
                Some(stmt) => stmt,
                None => before.insert(conn.prepare_cached(&table.before_sql(&format!("{}{}", table.name, TIERS[tier].suffix)))?),
            };
            let params = [Value::Integer(ts)].into_iter().chain(keys.iter().map(|k| Value::Text(k.clone()))).chain([per.clone().map_or(Value::Null, Value::Text)]);
            let counters = |r: &rusqlite::Row| (0..table.counters.len()).map(|i| r.get(1 + i)).collect::<rusqlite::Result<Vec<Option<f64>>>>();
            if let Some((pts, counters)) = stmt.query_row(params_from_iter(params), |r| Ok((r.get::<_, Ts>(0)?, counters(r)?))).optional()? {
                last.push((per.clone(), pts, places.iter().map(|&p| p.checked_sub(n_gauges).and_then(|c| counters[c])).collect()));
                own = Some(last.len() - 1);
            }
        }
        // The look-behind row only feeds the first rate.
        if ts >= from {
            ts_out.push(ts);
            let prev = if keyed { own } else { latest }.map(|i| &last[i]);
            // A raw row of a new association with the AP (the client was on another meanwhile) steps as from a counter that started again.
            let restarted = match prev {
                Some((_, pts, _)) if tier == 0 && table.raw_per.is_some() => !same_association(*pts, ts, || Ok(latest.is_some_and(|l| last[l].0 != per)))?,
                _ => false,
            };
            // A step with rates whose counters started again, or one of its retry counters did.
            let fell = |prev: &[Option<f64>]| marking.iter().zip(prev).zip(&vals).any(|((m, a), b)| *m && a.zip(*b).is_some_and(|(a, b)| b < a));
            if prev.is_some_and(|(_, pts, prev)| crate::series::interval(*pts, ts).is_some() && (restarted || fell(prev))) {
                restarted_at.push(ts);
            }
            for ((j, column), place) in columns.iter_mut().enumerate().zip(&places) {
                let v = if *place < n_gauges {
                    vals[j]
                } else {
                    // Rate from the previous row, by the views' rules: nothing for a
                    // counter that went down or of a new association, and no rate across a gap.
                    prev.and_then(|(_, pts, prev)| {
                        let risen = crate::series::increase(prev[j]?, vals[j]?);
                        Some(if restarted { 0.0 } else { risen } / crate::series::interval(*pts, ts)?)
                    })
                };
                column.push(v);
            }
        }
        latest = Some(match own {
            Some(i) => {
                last[i].1 = ts;
                last[i].2.clone_from(&vals);
                i
            }
            None => {
                last.push((per, ts, vals.clone()));
                last.len() - 1
            }
        });
    }
    let fields = fields.into_iter().zip(columns).collect();
    Ok(Series { tier: name, ts: ts_out, fields, restarted: restarted_at })
}

/// A writer whose writes are kept, and a function that stores them in new
/// databases in a directory and returns how many failed.
#[cfg(test)]
pub(crate) fn capture() -> (Writer, impl FnOnce(&Path) -> Result<usize>) {
    let (tx, rx) = channel();
    let writer = Writer { tx, health: Default::default() };
    let store = move |dir: &Path| {
        std::fs::create_dir_all(dir)?;
        migrate(dir)?;
        let mut conns = open_all(dir)?;
        let writes = rx.try_iter().filter_map(|m| match m { Msg::Write(w) => Some(w), Msg::Flush(_) => None });
        conns.iter_mut().zip(by_db(writes)).map(|(conn, writes)| apply(conn, writes)).sum()
    };
    (writer, store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::TestDir;

    fn temp_dir(name: &str) -> TestDir {
        TestDir::new(&format!("store-{name}"))
    }

    #[test]
    fn stored_pushes_are_read_for_every_ap_or_the_ones_asked_for() {
        let dir = temp_dir("pushes");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let conns = open_all(&dir).unwrap();
        let c = &conns[Db::Config as usize];
        c.execute_batch("INSERT INTO device_config (mac, ts, mgmt_cfg) VALUES ('02:00:00:00:00:01', 1, 'a=1'), ('02:00:00:00:00:02', 1, 'a=2'), ('nonsense', 1, 'a=3')").unwrap();
        let (a, b): (inform::Mac, inform::Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        let macs = |of| stored_pushes(c, of).unwrap().into_keys().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(macs(None), [a, b].into());
        assert_eq!(macs(Some(&[b])), [b].into());
        assert_eq!(stored_pushes(c, Some(&[b])).unwrap()[&b].mgmt_cfg, "a=2");
    }

    #[test]
    fn writes_rolls_up_and_queries_rates() {
        let dir = temp_dir("store");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        let now = 1_800_000_000 + 1800; // half past an hour
        // 10 minutes of uplink samples every 10 s: 1000 bytes/s, counter reset half-way.
        let mut writes = Vec::new();
        for i in 0..60 {
            let ts = now - 1200 + i * 10;
            let bytes = if i < 30 { 1_000_000 + i * 10_000 } else { (i - 30) * 10_000 };
            let mut values = vec![Value::Text("aa".into()), Value::Real(1000.0)];
            values.push(Value::Real(bytes as f64));
            values.extend(std::iter::repeat_n(Value::Null, UPLINK.counters.len() - 1));
            writes.push(Write::Metric { table: &UPLINK, ts, values });
        }
        assert_eq!(apply(&mut conns[Db::Metrics as usize], writes).unwrap(), 0);

        let m = &conns[Db::Metrics as usize];
        let s = series(m, &UPLINK, &["aa".into()], None, now - 1200, now, 0).unwrap();
        assert_eq!(s.ts.len(), 60);
        let rx = &s.fields["rx_bytes"];
        assert_eq!(rx[0], None, "no previous sample for the first point");
        assert_eq!(rx[1], Some(1000.0));
        assert_eq!((rx[30], rx[31]), (Some(0.0), Some(1000.0)), "nothing for the reset, then on from the new value");
        assert_eq!(s.restarted, [0; 0], "a byte counter's reset marks nothing");
        assert_eq!(s.fields["speed"][5], Some(1000.0));
        // Some of the numbers only: the same values, the others left out.
        let only = UPLINK.numbers_named("rx_bytes,speed,rx_bytes").unwrap();
        let some = series(m, &UPLINK, &["aa".into()], Some(&only), now - 1200, now, 0).unwrap();
        assert_eq!((some.ts, some.fields.keys().copied().collect::<Vec<_>>()), (s.ts.clone(), vec!["rx_bytes", "speed"]));
        assert_eq!((&some.fields["rx_bytes"], &some.fields["speed"]), (rx, &s.fields["speed"]));
        assert_eq!(UPLINK.numbers_named("speed,mac"), Err("mac"));

        // A second series without resets: 20 minutes at 1000 B/s, for the roll-up.
        let mut writes = Vec::new();
        for i in 0..120 {
            let mut values = vec![Value::Text("bb".into()), Value::Real(1000.0), Value::Real((i * 10_000) as f64)];
            values.extend(std::iter::repeat_n(Value::Null, UPLINK.counters.len() - 1));
            writes.push(Write::Metric { table: &UPLINK, ts: now - 1200 + i * 10, values });
        }
        assert_eq!(apply(&mut conns[Db::Metrics as usize], writes).unwrap(), 0);

        // The last bucket has just ended: rows for it may still be on their way.
        maintenance(&mut conns, now, false);
        let m = &conns[Db::Metrics as usize];
        assert_eq!(series(m, &UPLINK, &["bb".into()], None, now - 3600, now, 1).unwrap().ts.len(), 3);
        maintenance(&mut conns, now + ROLLUP_GRACE_SECS, false);
        let m = &conns[Db::Metrics as usize];
        let five = series(m, &UPLINK, &["bb".into()], None, now - 3600, now, 1).unwrap();
        assert_eq!(five.tier, "5m");
        assert_eq!(five.ts, vec![now - 1200, now - 900, now - 600, now - 300]);
        assert_eq!(five.fields["speed"], vec![Some(1000.0); 4]);
        // Rates from the counters' totals in consecutive buckets.
        assert_eq!(five.fields["rx_bytes"], vec![None, Some(1000.0), Some(1000.0), Some(1000.0)]);
        // Running maintenance again is idempotent and does not redo finished buckets.
        maintenance(&mut conns, now + ROLLUP_GRACE_SECS, false);
        let m = &conns[Db::Metrics as usize];
        assert_eq!(series(m, &UPLINK, &["bb".into()], None, now - 3600, now, 1).unwrap().ts.len(), 4);
    }

    #[test]
    fn no_rate_is_given_across_a_gap() {
        let dir = temp_dir("gap");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        let now = 1_800_000_000;
        // The sample before the window is three hours older than the first in it.
        let writes = [(now - 600 - 3 * 3600, 0.0), (now - 500, 1_000_000.0), (now - 490, 1_010_000.0)]
            .into_iter()
            .map(|(ts, bytes)| {
                let mut values = vec![Value::Text("aa".into()), Value::Real(1000.0), Value::Real(bytes)];
                values.extend(std::iter::repeat_n(Value::Null, UPLINK.counters.len() - 1));
                Write::Metric { table: &UPLINK, ts, values }
            })
            .collect();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], writes).unwrap(), 0);
        let s = series(&conns[Db::Metrics as usize], &UPLINK, &["aa".into()], None, now - 600, now, 0).unwrap();
        assert_eq!(s.ts, vec![now - 500, now - 490]);
        assert_eq!(s.fields["rx_bytes"], vec![None, Some(1000.0)]);
    }

    /// A client's sample: the AP it is on, its signal and its byte counters, and TX
    /// attempts and drops that count with the bytes ([`TX_COUNTS`]).
    fn client_row(mac: &str, ts: Ts, ap: &str, signal: f64, bytes: [f64; 2]) -> Write {
        let mut values = vec![Value::Null; CLIENT.width()];
        let at = |name: &str| CLIENT.columns().iter().position(|c| *c == name).unwrap() - usize::from(name != "mac");
        let counts = [(bytes[0] / 1000.0).floor(), (bytes[1] / 10_000.0).floor()];
        for (name, v) in [("mac", Value::Text(mac.into())), ("ap_mac", Value::Text(ap.into())), ("signal", Value::Real(signal)), ("tx_bytes", Value::Real(bytes[0])), ("rx_bytes", Value::Real(bytes[1]))]
            .into_iter()
            .chain(TX_COUNTS.into_iter().zip(counts.map(Value::Real)))
        {
            values[at(name)] = v;
        }
        Write::Metric { table: &CLIENT, ts, values }
    }

    /// The byte counters of the roll-up tests' clients, and the TX counters that go with them.
    const BYTES: [&str; 2] = ["tx_bytes", "rx_bytes"];
    const TX_COUNTS: [&str; 2] = ["wifi_tx_attempts", "wifi_tx_dropped"];

    /// When the roll-up tests' clients start reporting, and for how long.
    const RUN: (Ts, Ts) = (1_800_000_000, 8 * 3600);

    /// Eight hours of clients reporting every 30 s, their counters high from the start:
    /// - `steady` never starts again;
    /// - `restarts` does inside five-minute buckets (once twice in one), and once only
    ///   steps back a little, so that it is past its old value before the bucket ends,
    ///   once starts again with a bucket's first report and once with an hour's last;
    /// - `roamer` moves to another AP and back within the hour, starting again each time;
    /// - `away` is gone for over two hours and `back` too, the first counting on
    ///   meanwhile, the second starting again; `brief` is gone for an hour and a half;
    /// - `late` is first heard in the third hour;
    /// - `twice` is on one AP throughout, and another lists it too for ten minutes in
    ///   the second hour and for an hour from 2 h 30, its listing taken between each two
    ///   of the first AP's, with counters of its own far below the first's.
    fn clients() -> Vec<Write> {
        // (client, seconds its reports are off the half minute, the times it is gone for, when its counters are scaled and by what)
        type Client = (&'static str, Ts, std::ops::Range<Ts>, &'static [(Ts, f64)]);
        const CLIENTS: [Client; 7] = [
            ("steady", 3, 0..0, &[]),
            ("restarts", 7, 0..0, &[(4350, 0.0), (10_830, 0.99), (18_240, 0.0), (18_270, 0.0), (21_000, 0.0), (25_170, 0.0)]),
            ("roamer", 11, 0..0, &[(4830, 0.0), (7830, 0.0)]),
            ("away", 13, 6000..15_630, &[]),
            ("back", 17, 3000..12_630, &[(12_630, 0.0)]),
            ("brief", 19, 9000..14_400, &[]),
            ("late", 23, 0..9150, &[]),
        ];
        let mut out = Vec::new();
        for (n, (mac, off, gone, scaled)) in CLIENTS.into_iter().enumerate() {
            let (mut tx, mut rx) = (5_000_000 + 1000 * n as Ts, 900_000);
            for t in (0..RUN.1).step_by(30) {
                tx += 20_000 + (t * 7919 + n as Ts) % 30_000;
                rx += 3000 + (t * 104_729) % 9000;
                if let Some((_, by)) = scaled.iter().find(|(at, _)| *at == t) {
                    (tx, rx) = ((tx as f64 * by) as Ts, (rx as f64 * by) as Ts);
                }
                let ap = if mac == "roamer" && (4830..7830).contains(&t) { "ap2" } else { "ap1" };
                if !gone.contains(&t) {
                    out.push(client_row(mac, RUN.0 + t + off, ap, -40.0 - (t / 30 % 25) as f64, [tx as f64, rx as f64]));
                }
            }
        }
        out.extend(twice());
        out
    }

    /// When `twice`'s second AP lists it, and from what count each time.
    const TWICE_ON_AP2: [(std::ops::Range<Ts>, f64); 2] = [(3990..4620, 100_000.0), (9000..12_600, 200_000.0)];

    /// [`clients`]' `twice`: every 30 s on `ap1` from 5 GB, and on `ap2` 15 s before each
    /// of those while [`TWICE_ON_AP2`] says, its count going up by 500 each time.
    fn twice() -> Vec<Write> {
        let mut out = Vec::new();
        let (mut tx, mut rx) = (5_000_000_000.0, 900_000_000.0);
        for t in (0..RUN.1).step_by(30) {
            (tx, rx) = (tx + 20_000.0 + (t * 7919 % 30_000) as f64, rx + 3000.0);
            if let Some((on, from)) = TWICE_ON_AP2.iter().find(|(on, _)| on.contains(&t)) {
                let count = from + 500.0 * ((t - on.start) / 30) as f64;
                out.push(client_row("twice", RUN.0 + t + 14, "ap2", -80.0, [count, count / 2.0]));
            }
            out.push(client_row("twice", RUN.0 + t + 29, "ap1", -45.0, [tx, rx]));
        }
        out
    }

    /// New databases holding [`clients`]' raw rows.
    fn with_clients(name: &str) -> (TestDir, Conns) {
        with_rows(name, clients())
    }

    /// New databases holding these raw rows.
    fn with_rows(name: &str, rows: Vec<Write>) -> (TestDir, Conns) {
        let dir = temp_dir(name);
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], rows).unwrap(), 0);
        (dir, conns)
    }

    /// Maintenance every five minutes, from `from` seconds into the run until all of it is rolled up.
    fn maintain(conns: &mut Conns, from: Ts) {
        let end = RUN.0 + RUN.1 + ROLLUP_GRACE_SECS;
        for runs_left in (0..=(RUN.1 + ROLLUP_GRACE_SECS - from) / 300).rev() {
            maintenance(conns, end - runs_left * 300, false);
        }
    }

    /// The roll-up as it was before counters were kept as totals, up to `upto`
    /// seconds into the run: each bucket's last values and nothing more, each
    /// tier's whole buckets only.
    fn roll_up_last_values(conns: &Conns, upto: Ts) {
        let m = &conns[Db::Metrics as usize];
        for (src, dst, step) in [("client_stats", "client_stats_5m", 300), ("client_stats_5m", "client_stats_1h", 3600)] {
            let upto = RUN.0 + upto / step * step;
            m.execute(&CLIENT.rollup_sql(src, dst, step), [RUN.0, upto]).unwrap();
            write_state(m, &format!("rollup:{dst}"), upto).unwrap();
        }
    }

    /// The clients' samples in a tier: on the raw tier per client and AP (`mac ap_mac`),
    /// as a raw counter is kept (`raw_per`).
    fn client_samples(conns: &Conns, tier: usize) -> crate::series::Loaded {
        client_counters(conns, tier, &BYTES)
    }

    /// The same, of two other counters.
    fn client_counters(conns: &Conns, tier: usize, cols: &'static [&'static str; 2]) -> crate::series::Loaded {
        let key = if tier == 0 { "mac || ' ' || ap_mac" } else { "mac" };
        let spec = crate::series::Spec { table: "client_stats", key, extra: &[], cols, only: None };
        crate::series::load(&conns[Db::Metrics as usize], spec, tier, RUN.0, RUN.0 + RUN.1).unwrap()
    }

    /// What each client's byte counters rose by in each hour of the run, as the views
    /// add a tier's samples up (`deltas`); without the steps `but` names (client, time),
    /// nor on the raw tier those to a new association ([`new_associations`]).
    /// The fixtures' counters are never missing, so a step from or to a sample without one panics.
    fn risen(conns: &Conns, tier: usize, but: impl Fn(&str, Ts) -> bool) -> BTreeMap<(String, Ts), [f64; 2]> {
        risen_in(conns, tier, &BYTES, but)
    }

    /// The same, of two other counters.
    fn risen_in(conns: &Conns, tier: usize, cols: &'static [&'static str; 2], but: impl Fn(&str, Ts) -> bool) -> BTreeMap<(String, Ts), [f64; 2]> {
        let new = if tier == 0 { new_associations(conns) } else { Default::default() };
        per_client(risen_of(&client_counters(conns, tier, cols), false, |key, ts| but(client_of(key), ts) || new.contains(&(client_of(key).to_string(), ts))))
    }

    /// The same, of clients whose counters are missing at times: such a step counts nothing, as in the views.
    fn risen_with_gaps(conns: &Conns, tier: usize, but: impl Fn(&str, Ts) -> bool) -> BTreeMap<(String, Ts), [f64; 2]> {
        let new = if tier == 0 { new_associations(conns) } else { Default::default() };
        per_client(risen_of(&client_samples(conns, tier), true, |key, ts| but(client_of(key), ts) || new.contains(&(client_of(key).to_string(), ts))))
    }

    /// The raw rows (client, time) that are a client's first of a new association with
    /// its AP: over [`AWAY_SECS`] after its last row there, with a row on another AP between.
    fn new_associations(conns: &Conns) -> std::collections::BTreeSet<(String, Ts)> {
        let m = &conns[Db::Metrics as usize];
        let mut stmt = m.prepare("SELECT mac, ts, ap_mac FROM client_stats ORDER BY mac, ts").unwrap();
        let rows: Vec<(String, Ts, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let mut out = std::collections::BTreeSet::new();
        for client in rows.chunk_by(|a, b| a.0 == b.0) {
            for (k, (mac, ts, ap)) in client.iter().enumerate() {
                let on_ap = client[..k].iter().rev().find(|(_, _, a)| a == ap);
                if on_ap.is_some_and(|(_, pts, _)| ts - pts > AWAY_SECS && client[k - 1].2 != *ap) {
                    out.insert((mac.clone(), *ts));
                }
            }
        }
        out
    }

    /// The client of a key of [`client_samples`].
    fn client_of(key: &str) -> &str {
        key.split(' ').next().unwrap_or(key)
    }

    /// Sums per client and hour of sums per key of [`client_samples`] and hour.
    fn per_client(sums: BTreeMap<(String, Ts), [f64; 2]>) -> BTreeMap<(String, Ts), [f64; 2]> {
        let mut out: BTreeMap<(String, Ts), [f64; 2]> = BTreeMap::new();
        for ((key, hour), [tx, rx]) in sums {
            let sum = out.entry((client_of(&key).to_string(), hour)).or_default();
            *sum = [sum[0] + tx, sum[1] + rx];
        }
        out
    }

    /// The same of any series with two counters; a step from or to a sample without one counts
    /// nothing with `gaps`, else panics.
    fn risen_of(loaded: &crate::series::Loaded, gaps: bool, but: impl Fn(&str, Ts) -> bool) -> BTreeMap<(String, Ts), [f64; 2]> {
        let mut out: BTreeMap<(String, Ts), [f64; 2]> = BTreeMap::new();
        for (key, (_, samples)) in loaded {
            for d in crate::series::deltas(samples, RUN.0).filter(|d| !but(key, d.ts)) {
                let inc = |col| d.inc(col).or(gaps.then_some(0.0)).unwrap_or_else(|| panic!("{key} at {}: a counter is missing", d.ts - RUN.0));
                let sum = out.entry((key.clone(), (d.ts - RUN.0) / 3600)).or_default();
                *sum = [sum[0] + inc(0), sum[1] + inc(1)];
            }
        }
        out
    }

    /// The buckets of a roll-up tier that are a client's first for the views: with
    /// no bucket of its in the two hours before, so nothing to count a step from.
    fn first_buckets(conns: &Conns, tier: usize) -> std::collections::BTreeSet<(String, Ts)> {
        let mut out = std::collections::BTreeSet::new();
        for (mac, (_, samples)) in &client_samples(conns, tier) {
            let mut prev = None;
            for (ts, _) in samples.iter() {
                if prev.and_then(|p| crate::series::interval(p, ts)).is_none() {
                    out.insert((mac.clone(), ts));
                }
                prev = Some(ts);
            }
        }
        out
    }

    /// Every row of a table, by key and time.
    fn all_rows(conns: &Conns, table: &str, of: &str) -> Vec<Vec<Value>> {
        let m = &conns[Db::Metrics as usize];
        let mut stmt = m.prepare(&format!("SELECT {of} FROM {table} ORDER BY mac, ts")).unwrap();
        let n = stmt.column_count();
        stmt.query_map([], |r| (0..n).map(|i| r.get(i)).collect()).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }

    /// The roll-up tiers lose no more of a counter's rise than the raw tier does:
    /// per client and hour all three count the same, but for a bucket the views
    /// have nothing to count from (a client's first, or its first after two hours away).
    /// So for the bytes and for the TX attempts and drops.
    fn assert_tiers_agree(conns: &Conns, hours: std::ops::Range<Ts>) {
        assert_tiers_agree_on(conns, hours.clone(), &BYTES, 1_000_000.0);
        assert_tiers_agree_on(conns, hours, &TX_COUNTS, 1000.0);
    }

    /// [`assert_tiers_agree`] for two counters, of which the first rises by more than `least` an hour.
    fn assert_tiers_agree_on(conns: &Conns, hours: std::ops::Range<Ts>, cols: &'static [&'static str; 2], least: f64) {
        let raw = risen_in(conns, 0, cols, |_, _| false);
        for (tier, step) in [(1, 300), (2, 3600)] {
            let first = first_buckets(conns, tier);
            let mut expected = risen_in(conns, 0, cols, |mac, ts| first.contains(&(mac.to_string(), ts - ts % step)));
            let mut got = risen_in(conns, tier, cols, |_, _| false);
            for sums in [&mut expected, &mut got] {
                sums.retain(|(_, hour), _| hours.contains(hour));
            }
            for (at, sum) in &expected {
                assert_eq!(got.get(at), Some(sum), "{at:?} on {}", TIERS[tier].name);
            }
            assert_eq!(got.len(), expected.len(), "tier {}", TIERS[tier].name);
            // Where no bucket is a first one, that is the raw tier's count as it is.
            for hour in hours.clone().filter(|h| *h > 0) {
                for mac in ["steady", "restarts", "roamer", "twice"] {
                    let key = (mac.to_string(), hour);
                    assert!(got[&key] == raw[&key] && got[&key][0] > least, "{cols:?} of {mac} in hour {hour} on {}: {:?}, raw {:?}", TIERS[tier].name, got[&key], raw[&key]);
                }
            }
        }
    }

    #[test]
    fn the_tiers_agree_on_what_a_counter_rose_by() {
        let (_dir, mut conns) = with_clients("tiers");
        maintain(&mut conns, 300);
        assert_tiers_agree(&conns, 0..8);
        // The totals begin with the store's first bucket, on both tiers, and only for the table with a `raw_per`.
        let m = &conns[Db::Metrics as usize];
        for tier in [1, 2] {
            assert_eq!(totals_since(m, &CLIENT, tier).unwrap(), RUN.0, "{}", TIERS[tier].name);
            assert_eq!(totals_since(m, &UPLINK, tier).unwrap(), Ts::MIN);
        }
        assert_eq!(read_mark(m, "totals_since:uplink_stats_5m").unwrap(), None);
        // A client back after more than two hours is counted from its second bucket on,
        // whether its counter went on meanwhile or started again; one gone for less is
        // counted across the time it was gone, in the bucket it came back in.
        let (raw, hourly) = (risen(&conns, 0, |_, _| false), risen(&conns, 2, |_, _| false));
        let of = |sums: &BTreeMap<(String, Ts), [f64; 2]>, mac: &str, hour: Ts| sums.get(&(mac.to_string(), hour)).map(|s| s[0]);
        assert_eq!((of(&hourly, "away", 4), of(&hourly, "away", 5)), (None, of(&raw, "away", 5)));
        assert_eq!((of(&hourly, "back", 3), of(&hourly, "back", 4)), (None, of(&raw, "back", 4)));
        assert_eq!((of(&hourly, "late", 2), of(&hourly, "late", 3)), (None, of(&raw, "late", 3)));
        assert!(of(&hourly, "brief", 4) == of(&raw, "brief", 4) && of(&raw, "brief", 4) > of(&raw, "brief", 5).map(|v| 2.0 * v));
        // Catching up in one run makes the rows that a run every five minutes made.
        let (_dir, mut late) = with_clients("tiers-late");
        maintenance(&mut late, RUN.0 + RUN.1 + ROLLUP_GRACE_SECS, false);
        for table in ["client_stats_5m", "client_stats_1h"] {
            assert_eq!(all_rows(&late, table, "*"), all_rows(&conns, table, "*"), "{table}");
        }
    }

    #[test]
    fn a_client_two_aps_list_at_once_counts_on_each_what_that_ap_saw() {
        let (_dir, mut conns) = with_clients("totals-twice");
        maintain(&mut conns, 300);
        let m = &conns[Db::Metrics as usize];
        // From the second hour on, `ap1` saw its count rise from its last before to its last;
        // `ap2` 500 a report (20 in the first listing, 119 in the second), and nothing from the
        // first listing's last count to the second's first, 73 minutes later with `ap1`'s between:
        // a new association, whose count started again.
        let ap1: f64 = m
            .query_row(
                "SELECT MAX(tx_bytes) - (SELECT tx_bytes FROM client_stats WHERE mac = 'twice' AND ap_mac = 'ap1' AND ts < ?1 ORDER BY ts DESC LIMIT 1) FROM client_stats WHERE mac = 'twice' AND ap_mac = 'ap1'",
                [RUN.0 + 3600],
                |r| r.get(0),
            )
            .unwrap();
        let ap2 = 500.0 * (20 + 119) as f64;
        let (from, to) = (RUN.0 + 3600, RUN.0 + RUN.1);
        let on = |rises: &crate::insights::ClientRises, ap: &str| rises["twice"].iter().filter(|(a, _)| a == ap).map(|(_, sums)| sums[0]).sum::<f64>();
        let raw = crate::insights::client_rises(m, 0, from, to).unwrap();
        assert_eq!((on(&raw, "ap1"), on(&raw, "ap2")), (ap1, ap2));
        // The roll-ups count the same, all for `ap1`, which carried each bucket's rise.
        for tier in [1, 2] {
            let rises = crate::insights::client_rises(m, tier, from, to).unwrap();
            assert_eq!((on(&rises, "ap1"), on(&rises, "ap2")), (ap1 + ap2, 0.0), "{}", TIERS[tier].name);
        }
        // Hour by hour as the tier test counts it: no step from one AP's count to the other's.
        for (hour, sum) in risen(&conns, 0, |_, _| false).into_iter().filter(|((mac, _), _)| mac == "twice") {
            assert!(sum[0] < 7_000_000.0, "hour {hour:?}: {sum:?}");
        }
        // The client's chart: on each AP's row the rate since that AP's last, the first of `ap2`'s
        // in the window from before it.
        let tx = CLIENT.numbers_named("tx_bytes").unwrap();
        let chart = series(m, &CLIENT, &["twice".into()], Some(&tx), RUN.0 + 9030, RUN.0 + 9100, 0).unwrap();
        assert_eq!(chart.ts, [9044, 9059, 9074, 9089].map(|t| RUN.0 + t));
        let rates = &chart.fields["tx_bytes"];
        assert_eq!((rates[0], rates[2]), (Some(500.0 / 30.0), Some(500.0 / 30.0)));
        assert!([rates[1], rates[3]].iter().all(|r| r.is_some_and(|r| r > 20_000.0 / 30.0 && r < 50_000.0 / 30.0)), "{rates:?}");
        assert_eq!(chart.restarted, [0; 0], "no step of one association is marked");
    }

    /// A roll-up row of `mac` at `at` seconds into the run: its AP and signal.
    fn rolled_up(m: &Connection, table: &str, mac: &str, at: Ts) -> (String, f64) {
        m.query_row(&format!("SELECT ap_mac, signal FROM {table} WHERE mac = ?1 AND ts = ?2"), rusqlite::params![mac, RUN.0 + at], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    }

    #[test]
    fn an_ap_still_listing_a_client_after_the_one_it_is_on_gets_none_of_its_rolled_up_rise() {
        // An hour on `ap1` every 30 s, 20 kB a report; `ap2` lists it too 15 s after each of those
        // from 600 to 1500, from its own count, 500 a report: its listing is each bucket's last.
        let mut rows = Vec::new();
        for t in (0..3600).step_by(30) {
            rows.push(client_row("stale", RUN.0 + t, "ap1", -45.0, [5_000_000.0 + 20_000.0 * (t / 30) as f64, 900_000.0]));
            if (600..1500).contains(&t) {
                rows.push(client_row("stale", RUN.0 + t + 15, "ap2", -80.0, [100_000.0 + 500.0 * ((t - 600) / 30) as f64, 50_000.0]));
            }
        }
        let (_dir, mut conns) = with_rows("totals-stale-listing", rows);
        maintenance(&mut conns, RUN.0 + RUN.1 + ROLLUP_GRACE_SECS, false);
        let m = &conns[Db::Metrics as usize];
        // The five-minute rows are `ap1`'s, its signal averaged over its own rows only.
        for at in [600, 900, 1200] {
            assert_eq!(rolled_up(m, "client_stats_5m", "stale", at), ("ap1".to_string(), -45.0), "at {at}");
        }
        let on = |rises: &crate::insights::ClientRises, ap: &str| rises["stale"].iter().filter(|(a, _)| a == ap).map(|(_, sums)| sums[0]).sum::<f64>();
        let (from, to) = (RUN.0 + 300, RUN.0 + 3300);
        // Raw, `ap2` counts what it saw itself; rolled up, `ap1` all of the client's rise, `ap2`'s
        // count included, and `ap2`'s top clients show none of it.
        let raw = crate::insights::client_rises(m, 0, from, to).unwrap();
        assert_eq!(on(&raw, "ap2"), 500.0 * 29.0);
        let rolled = crate::insights::client_rises(m, 1, from, to).unwrap();
        assert_eq!((on(&rolled, "ap1"), on(&rolled, "ap2")), (20_000.0 * 110.0 + 500.0 * 29.0, 0.0));
    }

    #[test]
    fn a_client_that_roams_inside_a_bucket_is_rolled_up_on_the_ap_that_carried_most_of_its_rise() {
        // 20 kB a report every 30 s: on `ap1` until 1350, on `ap2` from 1380 (its count from 0) until
        // 2100, on `ap3` from 2130. The bucket of 1200 is six steps on `ap1` and three on `ap2`, its
        // last; that of 2100 one on `ap2` and eight on `ap3`. Each AP has a signal of its own.
        let mut rows = Vec::new();
        for t in (0..3600).step_by(30) {
            let (ap, signal, start) = if t < 1380 {
                ("ap1", -40.0, 0)
            } else if t < 2130 {
                ("ap2", -60.0, 1380)
            } else {
                ("ap3", -70.0, 2130)
            };
            rows.push(client_row("roams", RUN.0 + t, ap, signal, [1_000_000.0 * f64::from(start != 0) + 20_000.0 * ((t - start) / 30) as f64, 0.0]));
        }
        let (_dir, mut conns) = with_rows("totals-roam-in-bucket", rows);
        maintenance(&mut conns, RUN.0 + RUN.1 + ROLLUP_GRACE_SECS, false);
        let m = &conns[Db::Metrics as usize];
        assert_eq!(rolled_up(m, "client_stats_5m", "roams", 1200), ("ap1".to_string(), -40.0), "not its last row's AP");
        assert_eq!(rolled_up(m, "client_stats_5m", "roams", 2100), ("ap3".to_string(), -70.0));
        // Each AP's rolled-up share is the rise of the buckets credited to it; all of them the client's
        // whole rise over the raw rows they hold, as the raw tier counts it.
        let on = |rises: &crate::insights::ClientRises, ap: &str| rises["roams"].iter().filter(|(a, _)| a == ap).map(|(_, sums)| sums[0]).sum::<f64>();
        let raw = crate::insights::client_rises(m, 0, RUN.0 + 300, RUN.0 + 3599).unwrap();
        let rolled = crate::insights::client_rises(m, 1, RUN.0 + 300, RUN.0 + 3300).unwrap();
        let sum = |rises: &crate::insights::ClientRises| ["ap1", "ap2", "ap3"].map(|ap| on(rises, ap)).iter().sum::<f64>();
        assert_eq!(sum(&rolled), sum(&raw));
        assert_eq!(["ap1", "ap2", "ap3"].map(|ap| on(&rolled, ap)), [20_000.0 * 39.0, 20_000.0 * 20.0, 20_000.0 * 49.0]);
        // The hour's row is of the AP that carried most of it (49 of its 108 steps), here its last five-minute row's.
        assert_eq!(rolled_up(m, "client_stats_1h", "roams", 0).0, "ap3");
    }

    #[test]
    fn an_hour_mostly_on_one_ap_is_rolled_up_on_it_though_it_ends_on_another() {
        // An hour on `ap1`, 10 kB a report every 30 s; then 500 MB on it in the next 55 minutes, and the
        // last 5 on `ap2`, from its own count, 1 MB: the hour's last five-minute row is `ap2`'s.
        let mut rows = Vec::new();
        for t in (0..6900).step_by(30) {
            let tx = if t < 3600 { 10_000.0 * (t / 30) as f64 } else { 1_190_000.0 + 500_000_000.0 * ((t - 3570) / 30) as f64 / 110.0 };
            rows.push(client_row("mostly", RUN.0 + t, "ap1", -45.0, [tx, 0.0]));
        }
        for t in (6900..7200).step_by(30) {
            rows.push(client_row("mostly", RUN.0 + t, "ap2", -80.0, [1_000_000.0 * ((t - 6900) / 30) as f64 / 9.0, 0.0]));
        }
        let (_dir, mut conns) = with_rows("totals-hour-mostly", rows);
        maintenance(&mut conns, RUN.0 + 7200 + ROLLUP_GRACE_SECS, false);
        let m = &conns[Db::Metrics as usize];
        assert_eq!(rolled_up(m, "client_stats_5m", "mostly", 6900).0, "ap2");
        // The hour's row is `ap1`'s, its signal averaged over `ap1`'s five-minute rows only.
        assert_eq!(rolled_up(m, "client_stats_1h", "mostly", 3600), ("ap1".to_string(), -45.0));
        // A 30-day top read from the hourly rows: all of the hour's rise is `ap1`'s, `ap2`'s 1 MB included, none `ap2`'s.
        let (from, to) = (RUN.0 + 7200 - 30 * 86400, RUN.0 + 7200);
        let tier = tier_for(from, to, to);
        assert_eq!(TIERS[tier].name, "1h");
        let rises = crate::insights::client_rises(m, tier, from, to).unwrap();
        let on = |ap: &str| rises["mostly"].iter().filter(|(a, _)| a == ap).map(|(_, sums)| sums[0]).sum::<f64>();
        assert!((on("ap1") - 501_000_000.0).abs() < 1.0 && on("ap2") == 0.0, "{:?}", rises["mostly"]);
    }

    #[test]
    fn a_client_back_on_an_ap_after_another_takes_no_step_from_its_last_association_there() {
        // 1 MB on `ap1` by 600, then on `ap2` until 1500, then nowhere, then back on `ap1` at 1800 with 30 MB.
        let mut rows = Vec::new();
        for (ap, times, from, by) in [("ap1", 0..=600, 0.0, 50_000.0), ("ap2", 630..=1500, 10_000.0, 10_000.0), ("ap1", 1800..=2400, 30_000_000.0, 20_000.0)] {
            let start = *times.start();
            for t in times.step_by(30) {
                let tx = from + by * ((t - start) / 30) as f64;
                rows.push(client_row("back", RUN.0 + t, ap, -50.0, [tx, tx / 2.0]));
            }
        }
        let (_dir, mut conns) = with_rows("totals-new-association", rows);
        maintenance(&mut conns, RUN.0 + RUN.1 + ROLLUP_GRACE_SECS, false);
        let m = &conns[Db::Metrics as usize];
        let on = |rises: &crate::insights::ClientRises, ap: &str| rises["back"].iter().filter(|(a, _)| a == ap).map(|(_, sums)| sums[0]).sum::<f64>();
        // Raw: no 29 MB step from 600 to 1800, whether the sample before it was read (from 0) or looked up (from 1800).
        let raw = crate::insights::client_rises(m, 0, RUN.0, RUN.0 + 2700).unwrap();
        assert_eq!((on(&raw, "ap1"), on(&raw, "ap2")), (20.0 * 50_000.0 + 20.0 * 20_000.0, 29.0 * 10_000.0));
        let back = crate::insights::client_rises(m, 0, RUN.0 + 1800, RUN.0 + 2700).unwrap();
        assert_eq!(on(&back, "ap1"), 20.0 * 20_000.0);
        // The five-minute totals count what the raw tier does (the bucket of 1800 starting with the new association).
        let (from, to) = (RUN.0 + 300, RUN.0 + 2700);
        let sum = |tier| crate::insights::client_rises(m, tier, from, to).unwrap()["back"].iter().map(|(_, sums)| sums[0]).sum::<f64>();
        assert_eq!(sum(1), sum(0));
        assert_eq!(sum(0), 11.0 * 50_000.0 + 29.0 * 10_000.0 + 20.0 * 20_000.0);
        // The chart: the new association's first row has a rate of 0, as after a counter that started again.
        let chart = series(m, &CLIENT, &["back".into()], Some(&CLIENT.numbers_named("tx_bytes").unwrap()), RUN.0 + 1790, RUN.0 + 1890, 0).unwrap();
        assert_eq!(chart.ts, [1800, 1830, 1860, 1890].map(|t| RUN.0 + t));
        assert_eq!(chart.fields["tx_bytes"], [Some(0.0), Some(20_000.0 / 30.0), Some(20_000.0 / 30.0), Some(20_000.0 / 30.0)]);
        // And is marked, though the count is higher than the old association's last there.
        assert_eq!(chart.restarted, [RUN.0 + 1800]);
        assert_eq!(AWAY_SECS, 300);
    }

    #[test]
    fn a_step_is_marked_restarted_where_a_retry_counter_went_down_not_another() {
        // A client on one AP every 30 s: its RX bytes go down at 60, its TX retries at 120.
        let at = |name: &str| CLIENT.columns().iter().position(|c| *c == name).unwrap() - 1;
        let rows = (0..5)
            .map(|i| {
                let mut row = client_row("fell", RUN.0 + 30 * i, "ap1", -50.0, [1_000_000.0 + 30_000.0 * i as f64, 0.0]);
                let Write::Metric { values, .. } = &mut row else { unreachable!() };
                values[at("rx_bytes")] = Value::Real(if i < 2 { 500_000.0 + 1000.0 * i as f64 } else { 1000.0 * i as f64 });
                values[at("tx_retries")] = Value::Real(if i < 4 { 100.0 + 10.0 * i as f64 } else { 5.0 });
                row
            })
            .collect();
        let (_dir, conns) = with_rows("retry-counter-fell", rows);
        let m = &conns[Db::Metrics as usize];
        let chart = |fields| series(m, &CLIENT, &["fell".into()], Some(&CLIENT.numbers_named(fields).unwrap()), RUN.0, RUN.0 + 120, 0).unwrap();
        // The client page's fields: only the retries' fall is a gap in its retry rate.
        let page = chart("tx_bytes,rx_bytes,tx_retries,wifi_tx_attempts,wifi_tx_dropped");
        assert_eq!(page.restarted, [RUN.0 + 120]);
        assert_eq!((page.fields["rx_bytes"][2], page.fields["tx_retries"][4]), (Some(0.0), Some(0.0)), "each fall's rate is 0");
        // A retry counter not asked for marks nothing.
        assert_eq!(chart("rx_bytes,wifi_tx_attempts").restarted, [0; 0]);
    }

    /// A client on `ap1` from 5 GB, 1 MB a report, for the run's first hour; then a new association
    /// there, its counter from 2 MB at the hour's first report to 50 MB, 2 MB a report.
    fn reassociated() -> Vec<Write> {
        let old = (0..3600).step_by(30).map(|t| (t, 5e9 + 1e6 * (t / 30) as f64));
        let new = (3600..=4320).step_by(30).map(|t| (t, 2e6 + 2e6 * ((t - 3600) / 30) as f64));
        old.chain(new).map(|(t, tx)| client_row("again", RUN.0 + t, "ap1", -50.0, [tx, tx / 2.0])).collect()
    }

    #[test]
    fn a_reassociated_clients_first_report_counts_nothing_on_every_tier_as_in_the_official_controller() {
        let (_dir, mut conns) = with_rows("totals-reassociated", reassociated());
        maintenance(&mut conns, RUN.0 + RUN.1 + ROLLUP_GRACE_SECS, false);
        let (_dir, last) = with_rows("totals-reassociated-last", reassociated());
        roll_up_last_values(&last, RUN.1);
        let sum = |conns: &Conns, tier, from| crate::insights::client_rises(&conns[Db::Metrics as usize], tier, RUN.0 + from, RUN.0 + 7199).unwrap()["again"].iter().map(|(_, sums)| sums[0]).sum::<f64>();
        // The step down to the new association's first report counts nothing, which is the official's rule:
        // of its 50 MB, the 48 MB after that report on each tier; so the reassociation costs that first
        // report's interval, not a bucket. The raw tier also has the 119 MB before it.
        for (tier, of) in TIERS.iter().enumerate() {
            assert_eq!(sum(&conns, tier, 3600), 48e6, "{}", of.name);
        }
        assert_eq!(sum(&conns, 0, 0), 119e6 + 48e6);
        // Rows rolled up as each bucket's last values (before the running totals) lost the bucket
        // up to the last value after the step down: 18 MB of the 48 on the 5m tier, all of it on the 1h tier.
        assert_eq!((sum(&last, 1, 3600), sum(&last, 2, 3600)), (30e6, 0.0));
    }

    #[test]
    fn a_client_back_on_its_ap_in_the_window_counts_its_first_step_as_its_chart_and_the_roll_ups_do() {
        let (_dir, mut conns) = with_clients("totals-back-in-window");
        maintain(&mut conns, 300);
        let m = &conns[Db::Metrics as usize];
        // `brief` was last heard on `ap1` at 8989, ten minutes before the window; back at 14 419.
        let (from, to) = (RUN.0 + 9600, RUN.0 + 16_199);
        let tx = |sql: &str| -> f64 { m.query_row(sql, [from, to], |r| r.get(0)).unwrap() };
        let risen = tx("SELECT MAX(tx_bytes) - (SELECT tx_bytes FROM client_stats WHERE mac = 'brief' AND ts < ?1 ORDER BY ts DESC LIMIT 1) FROM client_stats WHERE mac = 'brief' AND ts >= ?1 AND ts <= ?2");
        let first = tx("SELECT MIN(tx_bytes) - (SELECT tx_bytes FROM client_stats WHERE mac = 'brief' AND ts < ?1 ORDER BY ts DESC LIMIT 1) FROM client_stats WHERE mac = 'brief' AND ts >= ?1 AND ts <= ?2");
        let rises = crate::insights::client_rises(m, 0, from, to).unwrap();
        assert_eq!(rises["brief"], [("ap1".to_string(), rises["brief"][0].1)]);
        assert_eq!(rises["brief"][0].1[0], risen, "the step from 8989 is counted ({first})");
        // The chart's rates over their steps, the first from 8989.
        let chart = series(m, &CLIENT, &["brief".into()], Some(&CLIENT.numbers_named("tx_bytes").unwrap()), from, to, 0).unwrap();
        let steps = chart.ts.iter().scan(RUN.0 + 8989, |prev, &t| Some(t - std::mem::replace(prev, t)));
        let charted: f64 = chart.fields["tx_bytes"].iter().zip(steps).map(|(rate, dt)| rate.unwrap() * dt as f64).sum();
        assert!((charted - risen).abs() < 1e-6 * risen, "{charted} {risen}");
        // The five-minute totals rose by as much from the bucket before the window to the window's last.
        let total = |at: Ts| -> f64 { m.query_row("SELECT tx_bytes FROM client_stats_5m WHERE mac = 'brief' AND ts = ?1", [RUN.0 + at], |r| r.get(0)).unwrap() };
        assert_eq!(total(15_900) - total(8700), risen);
    }

    #[test]
    fn a_counter_that_only_rose_is_rolled_up_as_its_last_value() {
        let (_dir, mut conns) = with_clients("totals-last");
        maintain(&mut conns, 300);
        let (_dir, last) = with_clients("totals-last-values");
        roll_up_last_values(&last, RUN.1);
        for (table, step) in [("client_stats_5m", 300), ("client_stats_1h", 3600)] {
            // Whole rows of the clients whose counters never went down while they reported often enough to be counted.
            let whole = |conns: &Conns| all_rows(conns, table, "*").into_iter().filter(|r| [Value::Text("steady".into()), Value::Text("brief".into()), Value::Text("late".into())].contains(&r[0])).collect::<Vec<_>>();
            assert!(whole(&conns).len() > 3 * 5 && whole(&conns) == whole(&last), "{table}");
            // Of every client, all that is not a counter; but a bucket of raw rows from more than one AP,
            // which is the AP's that carried its rise (`total_counters`), and an hour holding one.
            let mixed: Vec<Vec<Value>> = all_rows(&conns, &format!("(SELECT mac, ts / {step} * {step} AS ts FROM client_stats GROUP BY mac, ts / {step} HAVING COUNT(DISTINCT ap_mac) > 1)"), "*");
            assert!(mixed.len() >= 2, "{table}: `roamer` and `twice`");
            let rest = |conns: &Conns| {
                let of = "mac, ts, ap_mac, bssid, essid, radio, channel, signal, noise, tx_rate, rx_rate, satisfaction, latency_avg";
                all_rows(conns, table, of).into_iter().filter(|r| !mixed.contains(&r[..2].to_vec())).collect::<Vec<_>>()
            };
            assert_eq!(rest(&conns), rest(&last), "{table}");
            assert!(all_rows(&conns, table, "*") != all_rows(&last, table, "*"), "{table}: a counter that started again is kept as a total");
        }
    }

    #[test]
    fn totals_go_on_from_rows_rolled_up_as_last_values() {
        // The first two hours rolled up as they were before, the rest as totals.
        let (_dir, mut conns) = with_clients("totals-join");
        roll_up_last_values(&conns, 7200);
        maintain(&mut conns, 7200 + 300);
        assert_tiers_agree(&conns, 2..8);
        // A counter that only rose reads the same across the change as on the raw tier.
        let (raw, five) = (risen(&conns, 0, |_, _| false), risen(&conns, 1, |_, _| false));
        for hour in 1..8 {
            let key = ("steady".to_string(), hour);
            assert_eq!(five[&key], raw[&key], "hour {hour}");
        }
    }

    #[test]
    fn an_upgrade_in_the_middle_of_an_hour_rolls_that_hour_up_again_as_totals() {
        // An upgrade at 2 h 35: the 5m tier rolls up again from 2 h, so that no 1h row is made of 5m rows of both rules.
        let switch = 9300;
        let (_dir, mut conns) = with_clients("totals-mid-hour");
        roll_up_last_values(&conns, switch);
        maintain(&mut conns, switch + 300);
        let (_dir, old) = with_clients("totals-mid-hour-old");
        roll_up_last_values(&old, RUN.1);
        let m = &conns[Db::Metrics as usize];
        for tier in [1, 2] {
            assert_eq!(totals_since(m, &CLIENT, tier).unwrap(), RUN.0 + 7200, "{}", TIERS[tier].name);
        }
        // The rows before are the old rule's still; from that hour on every tier counts as the raw tier does.
        let before = |conns: &Conns, table: &str| all_rows(conns, table, "*").into_iter().filter(|r| matches!(r[1], Value::Integer(ts) if ts < RUN.0 + 7200)).collect::<Vec<_>>();
        for table in ["client_stats_5m", "client_stats_1h"] {
            assert!(before(&conns, table).len() > 10 && before(&conns, table) == before(&old, table), "{table}");
        }
        assert_tiers_agree(&conns, 2..8);
        let at = |sums: &BTreeMap<(String, Ts), [f64; 2]>, mac: &str| sums[&(mac.to_string(), 2)][0];
        let (raw, hourly, old_hourly) = (risen(&conns, 0, |_, _| false), risen(&conns, 2, |_, _| false), risen(&old, 2, |_, _| false));
        assert!(at(&hourly, "roamer") == at(&raw, "roamer") && at(&old_hourly, "roamer") < at(&raw, "roamer"), "the roamer's restart before the switch is counted");
    }

    #[test]
    fn rows_rolled_up_before_the_totals_began_step_only_from_the_same_ap() {
        // `stale` left ap1 for ap2 before the run; ap1 lists it still, with the 5 GB it had, and ap2 with its own count
        // from 100 MB, each every 30 s. Which AP's listing is a bucket's last alternates, and so does which is an hour's.
        let mut rows = Vec::new();
        for t in (0..RUN.1).step_by(30) {
            let count = 100_000_000.0 + 1000.0 * (t / 30) as f64;
            let (ap1, ap2) = if (t / 300 + t / 3600) % 2 == 0 { (20, 10) } else { (10, 20) };
            rows.push(client_row("stale", RUN.0 + t + ap1, "ap1", -80.0, [5_000_000_000.0, 900_000_000.0]));
            rows.push(client_row("stale", RUN.0 + t + ap2, "ap2", -50.0, [count, count / 2.0]));
        }
        // Rolled up as last values up to 4 h 25, then as totals.
        let switch = 4 * 3600 + 1500;
        let (_dir, mut conns) = with_rows("totals-stale", rows);
        roll_up_last_values(&conns, switch);
        maintain(&mut conns, switch + 300);
        let m = &conns[Db::Metrics as usize];
        for tier in [1, 2] {
            assert_eq!(totals_since(m, &CLIENT, tier).unwrap(), RUN.0 + 4 * 3600, "{}", TIERS[tier].name);
        }
        // Stepped through from row to row, the old rows would count about 5 GB at each change of AP.
        assert!(risen(&conns, 1, |_, ts| ts >= RUN.0 + 4 * 3600).values().any(|sum| sum[0] > 4e9));
        // As the views read them: what ap2 counted, less the steps of its first and last old rows (5m) or hours (1h).
        let (from, to) = (RUN.0, RUN.0 + RUN.1);
        let all = |tier| crate::insights::client_rises(m, tier, from, to).unwrap()["stale"].iter().map(|(_, sums)| sums[0]).sum::<f64>();
        let raw = all(0);
        assert_eq!(raw, 1000.0 * (RUN.1 / 30 - 1) as f64);
        for (tier, lost) in [(1, 29_000.0), (2, 239_000.0)] {
            assert_eq!(raw - all(tier), lost, "{}", TIERS[tier].name);
            // And the client's chart: ap2's 33 bytes a second throughout.
            let chart = series(m, &CLIENT, &["stale".into()], Some(&CLIENT.numbers_named("tx_bytes").unwrap()), from, to, tier).unwrap();
            let rates: Vec<f64> = chart.fields["tx_bytes"].iter().flatten().copied().collect();
            assert!(rates.len() > 5 && rates.iter().all(|r| *r < 40.0), "{}: {rates:?}", TIERS[tier].name);
        }
    }

    #[test]
    fn where_the_totals_begin_noted_while_the_clock_was_ahead_is_noted_again() {
        // A new store's first roll-ups ran with the clock a day ahead, on ten minutes of a client's reports.
        let ahead = RUN.0 + 86400;
        let rows = (0..20).map(|i| client_row("early", ahead - 600 + 30 * i, "ap1", -50.0, [1000.0 * i as f64, 0.0])).collect();
        let (_dir, mut conns) = with_rows("totals-ahead", rows);
        maintenance(&mut conns, ahead + ROLLUP_GRACE_SECS, false);
        let since = |conns: &Conns| [1, 2].map(|tier| totals_since(&conns[Db::Metrics as usize], &CLIENT, tier).unwrap());
        assert_eq!(since(&conns), [ahead - 3600; 2]);
        // Put right, with the clients reporting from the run's start: the next roll-ups note again where the totals begin, and say so.
        assert_eq!(apply(&mut conns[Db::Metrics as usize], clients()).unwrap(), 0);
        for w in TIERS.windows(2) {
            assert!(rollup(&mut conns[Db::Metrics as usize], &CLIENT, &w[0], &w[1], RUN.0 + 450).unwrap(), "{}", w[1].name);
        }
        assert_eq!(since(&conns), [RUN.0; 2]);
        maintain(&mut conns, 600);
        assert_eq!(since(&conns), [RUN.0; 2]);
        assert_tiers_agree(&conns, 0..8);
        // As the views read the tiers: each client's steps from row to row, whatever its AP, so the roamer's rise is counted once.
        let (from, to) = (RUN.0, RUN.0 + RUN.1);
        for tier in [1, 2] {
            let rises = crate::insights::client_rises(&conns[Db::Metrics as usize], tier, from, to).unwrap();
            let mut expected: BTreeMap<String, f64> = BTreeMap::new();
            for ((mac, _), sum) in risen(&conns, tier, |_, _| false) {
                *expected.entry(mac).or_default() += sum[0];
            }
            let got: BTreeMap<String, f64> = rises.iter().map(|(mac, on)| (mac.clone(), on.iter().map(|(_, sums)| sums[0]).sum())).collect();
            assert!(got["roamer"] > 1e7 && rises["roamer"].len() == 2, "{}: {:?}", TIERS[tier].name, rises["roamer"]);
            assert_eq!(got, expected, "{}", TIERS[tier].name);
        }
    }

    #[test]
    fn a_two_key_tables_totals_go_on_through_restarts() {
        // Two APs' two radios every 30 s for three hours, each radio's counters starting
        // again at its own time: inside a bucket, with a bucket's first report, with its last, never.
        const RADIOS: [(&str, &str, Ts); 4] = [("02:00:00:00:00:01", "ng", 4350), ("02:00:00:00:00:01", "na", 4500), ("02:00:00:00:00:02", "ng", 7470), ("02:00:00:00:00:02", "na", -1)];
        let mut rows = Vec::new();
        for (n, (mac, radio, at)) in RADIOS.into_iter().enumerate() {
            let (mut packets, mut retries) = (9_000_000.0 + n as f64, 400_000.0);
            for t in (0..3 * 3600).step_by(30) {
                (packets, retries) = if t == at { (0.0, 0.0) } else { (packets + 900.0 + (t * 7919 % 600) as f64, retries + 40.0) };
                let mut values = vec![Value::Text(mac.into()), Value::Text(radio.into())];
                values.extend(std::iter::repeat_n(Value::Null, RADIO.width() - values.len() - RADIO.counters.len()));
                values.extend([Value::Real(packets), Value::Real(retries)]);
                // The driver counters, unreported.
                values.extend(std::iter::repeat_n(Value::Null, RADIO.counters.len() - 2));
                rows.push(Write::Metric { table: &RADIO, ts: RUN.0 + t + 3 + n as Ts, values });
            }
        }
        let (_dir, mut conns) = with_rows("totals-radio", rows);
        maintain(&mut conns, 300);
        let risen = |tier| {
            let spec = crate::series::Spec { table: "radio_stats", key: "mac || ' ' || radio", extra: &[], cols: RADIO.counters, only: None };
            risen_of(&crate::series::load(&conns[Db::Metrics as usize], spec, tier, RUN.0, RUN.0 + RUN.1).unwrap(), false, |_, _| false)
        };
        // Each radio counts the same on every tier after the first hour (a series' first bucket counts nothing).
        let raw: BTreeMap<_, _> = risen(0).into_iter().filter(|((_, hour), _)| *hour > 0).collect();
        assert_eq!(raw.len(), 4 * 2);
        for tier in [1, 2] {
            let got: BTreeMap<_, _> = risen(tier).into_iter().filter(|((_, hour), _)| *hour > 0).collect();
            assert_eq!(got, raw, "{}", TIERS[tier].name);
        }
    }

    #[test]
    fn the_totals_read_and_write_a_series_through_its_key() {
        let dir = temp_dir("totals-plan");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let conns = open_all(&dir).unwrap();
        let m = &conns[Db::Metrics as usize];
        // How SQLite finds the rows: the steps of its plan, and the first.
        let steps = |sql: &str| -> Vec<String> {
            let mut stmt = m.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let unbound = vec![Value::Null; stmt.parameter_count()];
            stmt.query_map(params_from_iter(unbound), |r| r.get(3)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        let plan = |sql: &str| steps(sql).swap_remove(0);
        for t in TABLES.iter().filter(|t| !t.counters.is_empty()) {
            let (src, dst) = (t.name.to_string(), format!("{}_5m", t.name));
            let keys: Vec<String> = t.keys.iter().map(|k| format!("{k}=?")).collect();
            let keys = keys.join(" AND ");
            let [before_src, before_dst, update, rows, last_known, credit] = t.totals_sql(&src, &dst);
            assert_eq!(plan(&before_src), format!("SEARCH {src} USING PRIMARY KEY ({keys} AND ts>? AND ts<?)"));
            assert_eq!(plan(&t.last_of_sql(&src)), format!("SEARCH {src} USING PRIMARY KEY ({keys} AND ts>? AND ts<?)"));
            assert_eq!(plan(&before_dst), format!("SEARCH {dst} USING PRIMARY KEY ({keys} AND ts<?)"));
            assert_eq!(plan(&update), format!("SEARCH {dst} USING PRIMARY KEY ({keys} AND ts=?)"));
            assert_eq!(plan(&rows), format!("SEARCH {src} USING INDEX {src}_ts (ts>? AND ts<?)"));
            let searches: Vec<String> = steps(&last_known).into_iter().filter(|s| s.starts_with("SEARCH")).collect();
            assert_eq!(searches, vec![format!("SEARCH {dst} USING PRIMARY KEY ({keys} AND ts>? AND ts<?)"); t.counters.len()]);
            if t.raw_per.is_some() {
                let searches: Vec<String> = steps(&credit).into_iter().filter(|s| s.starts_with("SEARCH")).collect();
                assert_eq!(searches, [format!("SEARCH {dst} USING PRIMARY KEY ({keys} AND ts=?)"), format!("SEARCH {src} USING PRIMARY KEY ({keys} AND ts>? AND ts<?)")]);
                // An hour's (`credit_hour`), from the 5m rows to the 1h row.
                let (src, dst) = (dst, format!("{}_1h", t.name));
                let [.., rows, _, credit] = t.totals_sql(&src, &dst);
                assert_eq!(plan(&rows), format!("SEARCH {src} USING INDEX {src}_ts (ts>? AND ts<?)"));
                assert_eq!(plan(&t.any_before_sql(&src)), format!("SEARCH {src} USING PRIMARY KEY ({keys} AND ts>? AND ts<?)"));
                let searches: Vec<String> = steps(&credit).into_iter().filter(|s| s.starts_with("SEARCH")).collect();
                assert_eq!(searches, [format!("SEARCH {dst} USING PRIMARY KEY ({keys} AND ts=?)"), format!("SEARCH {src} USING PRIMARY KEY ({keys} AND ts>? AND ts<?)")]);
            }
        }
    }

    #[test]
    fn a_counter_missing_from_a_buckets_last_report_keeps_its_total() {
        // Five hours of a client every 30 s: its counters start again in the second hour,
        // and its last report in a bucket of the fourth has no tx_bytes.
        let tx_at = CLIENT.columns().iter().position(|c| *c == "tx_bytes").unwrap() - 1;
        let (mut tx, mut rx) = (5_000_000.0, 900_000.0);
        let mut rows = Vec::new();
        for t in (0..5 * 3600).step_by(30) {
            (tx, rx) = if t == 4350 { (0.0, 0.0) } else { (tx + 20_000.0 + (t * 7919 % 30_000) as f64, rx + 3000.0) };
            let mut row = client_row("gap", RUN.0 + t + 5, "ap1", -50.0, [tx, rx]);
            if let (12_270, Write::Metric { values, .. }) = (t, &mut row) {
                values[tx_at] = Value::Null;
            }
            rows.push(row);
        }
        let (_dir, mut conns) = with_rows("totals-missing", rows);
        maintain(&mut conns, 300);
        // After the first hour (a series' first bucket counts nothing), all three tiers count
        // the same: what the raw tier loses on each side of the missing value, and no more.
        let raw = risen_with_gaps(&conns, 0, |_, _| false);
        for tier in [1, 2] {
            let got = risen_with_gaps(&conns, tier, |_, _| false);
            for hour in 1..5 {
                let key = ("gap".to_string(), hour);
                assert!(got[&key] == raw[&key] && raw[&key][0] > 1_000_000.0, "hour {hour} on {}: {:?}, raw {:?}", TIERS[tier].name, got[&key], raw[&key]);
            }
        }
    }

    #[test]
    fn a_counter_missing_for_whole_buckets_is_rolled_up_as_missing() {
        // Five hours of two clients every 30 s. `gone` has no tx_bytes from the third hour on;
        // `returns` has none for three whole buckets in the second hour, starts again while
        // it is missing, and again later.
        let tx_at = CLIENT.columns().iter().position(|c| *c == "tx_bytes").unwrap() - 1;
        let (missing, back) = (4500..5400, 5400);
        let mut rows = Vec::new();
        for (mac, off, from) in [("gone", 5, 7200), ("returns", 11, 0)] {
            let (mut tx, mut rx) = (5_000_000.0, 900_000.0);
            for t in (0..5 * 3600).step_by(30) {
                (tx, rx) = if mac == "returns" && [4800, 9000].contains(&t) { (0.0, 0.0) } else { (tx + 20_000.0 + (t * 7919 % 30_000) as f64, rx + 3000.0) };
                let mut row = client_row(mac, RUN.0 + t + off, "ap1", -50.0, [tx, rx]);
                if let (true, Write::Metric { values, .. }) = (if mac == "gone" { t >= from } else { missing.contains(&t) }, &mut row) {
                    values[tx_at] = Value::Null;
                }
                rows.push(row);
            }
        }
        let (_dir, mut conns) = with_rows("totals-missing-buckets", rows);
        maintain(&mut conns, 300);
        // Missing where no raw row has it, on both tiers; the other counter goes on.
        let tx_of = |table: &str, mac: &str| -> Vec<(Ts, Option<f64>, Option<f64>)> {
            let m = &conns[Db::Metrics as usize];
            let mut stmt = m.prepare(&format!("SELECT ts - ?1, tx_bytes, rx_bytes FROM {table} WHERE mac = ?2 ORDER BY ts")).unwrap();
            stmt.query_map(rusqlite::params![RUN.0, mac], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        for (table, step) in [("client_stats_5m", 300), ("client_stats_1h", 3600)] {
            let gone = tx_of(table, "gone");
            assert_eq!(gone.len(), 5 * 3600 / step as usize, "{table}");
            for (ts, tx, rx) in gone {
                assert!(tx.is_some() == (ts < 7200) && rx.is_some(), "gone at {ts} on {table}: {tx:?}");
            }
            for (ts, tx, _) in tx_of(table, "returns") {
                assert_eq!(tx.is_none(), step == 300 && missing.contains(&ts), "returns at {ts} on {table}: {tx:?}");
            }
        }
        // After the first hour (a series' first bucket counts nothing), all three tiers count
        // the same; but 5m, which has no tx_bytes to count the bucket it is back in from.
        let raw = risen_with_gaps(&conns, 0, |_, _| false);
        for (tier, but) in [(1, RUN.0 + back..RUN.0 + back + 300), (2, 0..0)] {
            let (got, tx) = (risen_with_gaps(&conns, tier, |_, _| false), risen_with_gaps(&conns, 0, |mac, ts| mac == "returns" && but.contains(&ts)));
            for hour in 1..5 {
                for mac in ["gone", "returns"] {
                    let key = (mac.to_string(), hour);
                    assert!(got[&key] == [tx[&key][0], raw[&key][1]] && raw[&key][1] > 100_000.0, "{mac} in hour {hour} on {}: {:?}, raw {:?}", TIERS[tier].name, got[&key], raw[&key]);
                }
            }
        }
    }

    #[test]
    fn a_vap_missing_its_attempts_for_an_hour_has_no_retry_rate_for_it() {
        // Four hours of a VAP every 30 s sending with about 4 % retries; its attempts
        // counter is missing in the third hour.
        let mut rows = Vec::new();
        let (mut retries, mut attempts, mut dropped) = (400_000.0, 9_000_000.0, 20_000.0);
        for t in (0..4 * 3600).step_by(30) {
            (retries, attempts, dropped) = (retries + 40.0, attempts + 900.0 + (t * 7919 % 100) as f64, dropped + 2.0);
            let mut values = vec![Value::Text("02:00:00:00:00:11".into()), Value::Text("02:00:00:00:00:01".into()), Value::Text("lan".into()), Value::Text("ng".into())];
            values.extend(std::iter::repeat_n(Value::Null, VAP.width() - values.len()));
            let counter = |name: &str| VAP.width() - VAP.counters.len() + VAP.counters.iter().position(|c| *c == name).unwrap();
            for (name, v) in [("tx_retries", retries), ("wifi_tx_attempts", attempts), ("wifi_tx_dropped", dropped)] {
                values[counter(name)] = if name == "wifi_tx_attempts" && (7200..10_800).contains(&t) { Value::Null } else { Value::Real(v) };
            }
            rows.push(Write::Metric { table: &VAP, ts: RUN.0 + t + 7, values });
        }
        let (_dir, mut conns) = with_rows("totals-vap-attempts", rows);
        maintain(&mut conns, 300);
        use crate::insights::Retries;
        for (tier, Tier { name, .. }) in TIERS.iter().enumerate() {
            let spec = crate::series::Spec { table: "vap_stats", key: "bssid", extra: &[], cols: &Retries::COLS, only: None };
            let loaded = crate::series::load(&conns[Db::Metrics as usize], spec, tier, RUN.0, RUN.0 + 4 * 3600).unwrap();
            let (_, samples) = &loaded["02:00:00:00:00:11"];
            let mut rates = 0;
            for d in crate::series::deltas(samples, RUN.0) {
                let pct = Retries::of(&d, [0, 1, 2], crate::series::Delta::inc).map(Retries::pct);
                if (RUN.0 + 7200..RUN.0 + 10_800 + 30).contains(&d.ts) {
                    assert_eq!(pct, None, "at {} on {}", d.ts - RUN.0, name);
                } else {
                    assert!(pct.is_some_and(|p| (3.0..5.0).contains(&p)), "at {} on {}: {pct:?}", d.ts - RUN.0, name);
                    rates += 1;
                }
            }
            assert!(rates > 0, "{}", name);
        }
    }

    #[test]
    fn roll_ups_keep_the_latest_setting_and_average_the_measurements() {
        let dir = temp_dir("settings");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        let now = 1_800_000_000 + 1800;
        // One five-minute bucket: channel 36 at 40% busy, then a move to 149 at 20%.
        let writes = (0..30)
            .map(|i| {
                let (channel, busy) = if i < 15 { (36.0, 40.0) } else { (149.0, 20.0) };
                let mut values = vec![Value::Text("aa".into()), Value::Text("na".into()), Value::Real(channel), Value::Real(80.0), Value::Real(20.0), Value::Real(busy)];
                values.extend(std::iter::repeat_n(Value::Null, RADIO.columns().len() - 1 - values.len()));
                Write::Metric { table: &RADIO, ts: now - 600 + i * 10, values }
            })
            .collect();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], writes).unwrap(), 0);
        maintenance(&mut conns, now + ROLLUP_GRACE_SECS, false);
        let five = series(&conns[Db::Metrics as usize], &RADIO, &["aa".into(), "na".into()], None, now - 600, now, 1).unwrap();
        assert_eq!(five.ts, vec![now - 600]);
        assert_eq!((five.fields["channel"][0], five.fields["bw"][0], five.fields["cu_total"][0]), (Some(149.0), Some(80.0), Some(30.0)));
    }

    #[test]
    fn a_bucket_the_source_retention_cuts_through_is_rolled_up_whole() {
        let dir = temp_dir("cut");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        // Nothing rolled up for longer than raw rows are kept (an outage): the
        // oldest bucket still in the raw table starts before the raw tier's cutoff.
        let now = 1_800_000_000 + 150;
        let bucket = 1_800_000_000 - TIERS[0].keep;
        let writes = (0..30)
            .map(|i| {
                let speed = if i < 15 { 1000.0 } else { 2000.0 };
                let mut values = vec![Value::Text("aa".into()), Value::Real(speed), Value::Real(0.0)];
                values.extend(std::iter::repeat_n(Value::Null, UPLINK.counters.len() - 1));
                Write::Metric { table: &UPLINK, ts: bucket + i * 10, values }
            })
            .collect();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], writes).unwrap(), 0);
        maintenance(&mut conns, now, false);
        let five = series(&conns[Db::Metrics as usize], &UPLINK, &["aa".into()], None, bucket, bucket + 300, 1).unwrap();
        assert_eq!(five.ts, vec![bucket]);
        assert_eq!(five.fields["speed"], vec![Some(1500.0)], "the rows before the cutoff count too");
    }

    #[test]
    fn a_roll_up_marked_done_while_the_clock_was_ahead_starts_again() {
        let dir = temp_dir("ahead");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        // Half past an hour, and the first run that rolls up what came before it.
        let end = 1_800_000_000 + 1800;
        let now = end + ROLLUP_GRACE_SECS;
        let uplink = |ts: Ts| {
            let mut values = vec![Value::Text("aa".into()), Value::Real(1000.0)];
            values.extend(std::iter::repeat_n(Value::Null, UPLINK.counters.len()));
            Write::Metric { table: &UPLINK, ts, values }
        };
        let mark = |conns: &Conns| read_state(&conns[Db::Metrics as usize], "rollup:uplink_stats_5m").unwrap();
        let rolled_up = |conns: &Conns| series(&conns[Db::Metrics as usize], &UPLINK, &["aa".into()], None, end - 7200, end + 7200, 1).unwrap().ts;
        // The last run was with the clock a day ahead; ten minutes of samples since it was put right.
        assert_eq!(apply(&mut conns[Db::Metrics as usize], (0..60).map(|i| uplink(end - 600 + i * 10)).collect()).unwrap(), 0);
        for dst in ["uplink_stats_5m", "uplink_stats_1h"] {
            write_state(&conns[Db::Metrics as usize], &format!("rollup:{dst}"), end + 86400).unwrap();
        }
        // The tier's last row before the present is from before the raw tier's oldest, whose
        // first bucket the raw retention has cut through: only its second half is left.
        let (cut, m) = (now - TIERS[0].keep, &conns[Db::Metrics as usize]);
        m.execute("INSERT INTO uplink_stats_5m (mac, ts, speed) VALUES ('aa', ?1, 7)", [end - 3 * 86400]).unwrap();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], (0..15).map(|i| uplink(cut + i * 10)).collect()).unwrap(), 0);
        maintenance(&mut conns, now, false);
        assert_eq!((rolled_up(&conns), mark(&conns)), (vec![end - 600, end - 300], end));
        let at = |conns: &Conns, from: Ts| series(&conns[Db::Metrics as usize], &UPLINK, &["aa".into()], None, from, from + 299, 1).unwrap();
        assert!(at(&conns, cut - cut % 300).ts.is_empty(), "the bucket the source keeps only part of is not rolled up");
        // A mark one bucket ahead (the clock was set back a little) is waited for.
        write_state(&conns[Db::Metrics as usize], "rollup:uplink_stats_5m", end + 600).unwrap();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], (0..90).map(|i| uplink(end + i * 10)).collect()).unwrap(), 0);
        maintenance(&mut conns, now + 300, false);
        assert_eq!((rolled_up(&conns), mark(&conns)), (vec![end - 600, end - 300], end + 600));
        maintenance(&mut conns, now + 900, false);
        assert_eq!((rolled_up(&conns), mark(&conns)), (vec![end - 600, end - 300, end + 600], end + 900), "on from its mark");
        // Ahead again: on from the tier's own last row before the present, the rows before it left as they are.
        conns[Db::Metrics as usize].execute("UPDATE uplink_stats_5m SET speed = 7 WHERE ts = ?1", [end - 600]).unwrap();
        write_state(&conns[Db::Metrics as usize], "rollup:uplink_stats_5m", end + 86400).unwrap();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], (0..30).map(|i| uplink(end + 900 + i * 10)).collect()).unwrap(), 0);
        assert!(rollup(&mut conns[Db::Metrics as usize], &UPLINK, &TIERS[0], &TIERS[1], now + 1200).unwrap(), "it went on, and says so");
        assert_eq!((rolled_up(&conns), mark(&conns)), (vec![end - 600, end - 300, end + 600, end + 900], end + 1200));
        assert_eq!((at(&conns, end - 600).fields["speed"].clone(), at(&conns, end + 900).fields["speed"].clone()), (vec![Some(7.0)], vec![Some(1000.0)]));
        // Ahead, with the tier filled up to the present while it was: nothing to go on with, so
        // it waits for the present to reach the mark, and does not say it went on.
        write_state(&conns[Db::Metrics as usize], "rollup:uplink_stats_5m", end + 86400).unwrap();
        conns[Db::Metrics as usize].execute("INSERT INTO uplink_stats_5m (mac, ts, speed) VALUES ('aa', ?1, 7)", [end + 1200]).unwrap();
        assert_eq!(apply(&mut conns[Db::Metrics as usize], (0..30).map(|i| uplink(end + 1200 + i * 10)).collect()).unwrap(), 0);
        assert!(!rollup(&mut conns[Db::Metrics as usize], &UPLINK, &TIERS[0], &TIERS[1], now + 1500).unwrap());
        assert_eq!((mark(&conns), at(&conns, end + 1200).fields["speed"].clone()), (end + 86400, vec![Some(7.0)]));
    }

    #[test]
    fn a_failing_write_does_not_lose_the_rest_of_the_batch() {
        let dir = temp_dir("skip");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        let alias = |mac: &str| Write::Exec {
            db: Db::Config,
            sql: "INSERT INTO client_aliases (mac, alias, updated) VALUES (?1, 'x', 1)",
            params: vec![Value::Text(mac.into())],
        };
        // The second write breaks the primary key.
        assert_eq!(apply(&mut conns[Db::Config as usize], vec![alias("a"), alias("a"), alias("b")]).unwrap(), 1);
        let n: i64 = conns[Db::Config as usize].query_row("SELECT COUNT(*) FROM client_aliases", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
        // A metric row with a value too few or too many is refused, not stored in the wrong columns.
        let row = |n: usize| Write::Metric { table: &MCAST, ts: 1, values: [Value::Text("aa".into()), Value::Text("mdns".into())].into_iter().chain(std::iter::repeat_n(Value::Real(1.0), n)).collect() };
        assert_eq!(apply(&mut conns[Db::Metrics as usize], vec![row(1), row(2), row(3)]).unwrap(), 2);
        let n: i64 = conns[Db::Metrics as usize].query_row("SELECT COUNT(*) FROM mcast_stats", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn retention_keeps_named_clients_and_open_alerts() {
        let dir = temp_dir("retention");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        let now = 1_800_000_000;
        let (old, recent) = (now - CLIENT_RETENTION - 10, now - 10);
        conns[Db::Config as usize]
            .execute_batch(&format!(
                "INSERT INTO clients (mac, last_seen) VALUES ('gone', {old}), ('named', {old}), ('recent', {recent});
                 INSERT INTO events (ts, kind) VALUES ({old}, 'gone'), ({recent}, 'recent');
                 INSERT INTO neighbors (bssid, ap_mac, first_seen, last_seen) VALUES ('gone', 'a', {old}, {old}), ('recent', 'a', {old}, {recent});
                 INSERT INTO client_aliases (mac, alias, updated) VALUES ('named', 'n', 0);
                 INSERT INTO alerts (id, ts, key, category, severity, entity, title, message, tag, resolved_ts)
                   VALUES ('done', {old}, 'k', 'c', 's', 'e', 't', 'm', 't', {old}), ('open', {old}, 'k', 'c', 's', 'e', 't', 'm', 't', NULL),
                          ('new', {recent}, 'k', 'c', 's', 'e', 't', 'm', 't', {recent});"
            ))
            .unwrap();
        // A roll-up that fails (here: a missing table) must not stop the retention.
        conns[Db::Metrics as usize].execute_batch("DROP TABLE ap_stats_5m").unwrap();
        maintenance(&mut conns, now, false);
        let n: i64 = conns[Db::Config as usize].query_row("SELECT COUNT(*) FROM clients", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 3, "a year's retention only runs hourly");
        let ids = |conns: &Conns, sql: &str| -> Vec<String> {
            conns[Db::Config as usize].prepare(sql).unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        assert_eq!(ids(&conns, "SELECT kind FROM events"), ["recent"], "the history's runs every time");
        assert_eq!(ids(&conns, "SELECT bssid FROM neighbors"), ["recent"]);
        maintenance(&mut conns, now, true);
        assert_eq!(ids(&conns, "SELECT mac FROM clients ORDER BY mac"), ["named", "recent"]);
        assert_eq!(ids(&conns, "SELECT id FROM alerts ORDER BY id"), ["new", "open"]);
    }

    #[test]
    fn the_log_index_is_merged_once_a_day_and_still_finds_the_lines_left() {
        let dir = temp_dir("log-index");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let mut conns = open_all(&dir).unwrap();
        let now = 1_800_000_000;
        // Two lines a day, each stored on its own (a segment of the index each), from `since`.
        let lines = |conns: &Conns, since: Ts, n: i64| {
            for i in 0..n {
                let (ts, msg) = (since + i * 43_200, format!("at{} station associated", since + i * 43_200));
                conns[Db::Logs as usize].execute("INSERT INTO logs (ts, program, msg) VALUES (?1, 'hostapd', ?2)", rusqlite::params![ts, msg]).unwrap();
            }
        };
        let segments = |conns: &Conns| -> i64 { conns[Db::Logs as usize].query_row("SELECT COUNT(DISTINCT segid) FROM logs_fts_idx", [], |r| r.get(0)).unwrap() };
        let found = |conns: &Conns, words: &str| -> Vec<Ts> {
            let logs = &conns[Db::Logs as usize];
            logs.prepare("SELECT ts FROM logs WHERE id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?1) ORDER BY ts").unwrap().query_map([words], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        let merged = |conns: &Conns| read_state(&conns[Db::Metrics as usize], LOG_INDEX_MERGED).unwrap();
        // Twenty days of lines: the first six days' have expired.
        lines(&conns, now - 20 * 86400, 40);
        maintenance(&mut conns, now, false);
        let kept: Vec<Ts> = (12..40).map(|i| now - 20 * 86400 + i * 43_200).collect();
        assert!(segments(&conns) > 1 && merged(&conns) == 0, "left alone by a run that is not the hourly one");
        assert_eq!(found(&conns, "associated"), kept);
        maintenance(&mut conns, now, true);
        assert_eq!((segments(&conns), merged(&conns)), (1, now));
        // Every line left is found, none of the expired, and the index agrees with the table.
        assert_eq!((found(&conns, "station associated"), found(&conns, &format!("at{}", kept[0])), found(&conns, &format!("at{}", kept[0] - 43_200))), (kept.clone(), vec![kept[0]], vec![]));
        conns[Db::Logs as usize].execute("INSERT INTO logs_fts (logs_fts, rank) VALUES ('integrity-check', 1)", []).unwrap();
        // Not again within the day, whatever comes; then again, and once the mark is found past now.
        lines(&conns, now, 3);
        maintenance(&mut conns, now + 86400 - 300, true);
        assert!(segments(&conns) > 1 && merged(&conns) == now);
        maintenance(&mut conns, now + 86400, true);
        assert_eq!((segments(&conns), merged(&conns)), (1, now + 86400));
        lines(&conns, now + 2 * 86400, 3);
        write_state(&conns[Db::Metrics as usize], LOG_INDEX_MERGED, now + 30 * 86400).unwrap();
        maintenance(&mut conns, now + 86400 + 3600, true);
        assert_eq!((segments(&conns), merged(&conns)), (1, now + 86400 + 3600));
        assert_eq!(found(&conns, "associated").len(), 28 + 3 + 3 - 3, "three more have expired");
        conns[Db::Logs as usize].execute("INSERT INTO logs_fts (logs_fts, rank) VALUES ('integrity-check', 1)", []).unwrap();
    }

    #[test]
    fn a_large_log_index_is_merged_a_few_pages_a_run_over_runs() {
        let dir = temp_dir("log-index-steps");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let conns = open_all(&dir).unwrap();
        let (metrics, logs) = (&conns[Db::Metrics as usize], &conns[Db::Logs as usize]);
        let now = 1_800_000_000;
        // Three thousand lines, each stored on its own; the oldest hundred expire.
        for i in 0..3000 {
            logs.execute("INSERT INTO logs (ts, program, msg) VALUES (?1, 'hostapd', ?2)", rusqlite::params![now - 3000 + i, format!("line{i} station associated")]).unwrap();
        }
        logs.execute("DELETE FROM logs WHERE ts < ?1", [now - 2900]).unwrap();
        let segments = || -> i64 { logs.query_row("SELECT COUNT(DISTINCT segid) FROM logs_fts_idx", [], |r| r.get(0)).unwrap() };
        let found = |words: &str| -> i64 { logs.query_row("SELECT COUNT(*) FROM logs_fts WHERE logs_fts MATCH ?1", [words], |r| r.get(0)).unwrap() };
        let marks = || (read_state(metrics, LOG_INDEX_MERGING).unwrap(), read_state(metrics, LOG_INDEX_MERGED).unwrap());
        let check = || logs.execute("INSERT INTO logs_fts (logs_fts, rank) VALUES ('integrity-check', 1)", []).unwrap();
        assert!(segments() > 1);
        merge_log_index(logs, metrics, now, false, (1, 1)).unwrap();
        assert_eq!(marks(), (0, 0), "begun only by an hourly run");
        merge_log_index(logs, metrics, now, true, (1, 1)).unwrap();
        assert_eq!(marks(), (now, 0));
        // It goes on in the next runs, hourly or not, and the index answers right between them.
        let mut runs = 1;
        while marks().0 != 0 {
            assert!(runs < 1000);
            assert_eq!((found("station"), found("line2950"), found("line50")), (2900, 1, 0));
            check();
            merge_log_index(logs, metrics, now + runs * 300, false, (1, 1)).unwrap();
            runs += 1;
        }
        assert!(runs > 5, "{runs}");
        assert_eq!((segments(), marks()), (1, (0, now + (runs - 1) * 300)));
        assert_eq!((found("station"), found("line2950"), found("line50")), (2900, 1, 0));
        check();
        // Not begun again within the day.
        merge_log_index(logs, metrics, now + runs * 300, true, (1, 1)).unwrap();
        assert_eq!(marks().0, 0);
    }

    #[test]
    fn stored_upgrade_events_lose_their_firmware_link() {
        let dir = temp_dir("upgrade_url");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let conn = open_rw(&dir.join(Db::Config.file())).unwrap();
        conn.execute_batch(
            r#"INSERT INTO events (ts, kind, data) VALUES (1, 'ap_upgrade_sent', '{"target":"6.6.77","url":"https://u:p@example.net/fw.bin"}'),
                 (2, 'ap_upgrade_sent', 'not json'), (3, 'ap_upgrade_failed', '{"url":"kept"}');"#,
        )
        .unwrap();
        drop(conn);
        migrate(&dir).unwrap();
        migrate(&dir).unwrap();
        let conn = open_rw(&dir.join(Db::Config.file())).unwrap();
        let data: Vec<String> = conn.prepare("SELECT data FROM events ORDER BY ts").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(data, [r#"{"target":"6.6.77"}"#, "not json", r#"{"url":"kept"}"#]);
    }

    #[test]
    fn stored_crash_and_restart_events_are_read_as_live_ones_are_stored() {
        let dir = temp_dir("crash_rows");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let conn = open_rw(&dir.join(Db::Config.file())).unwrap();
        conn.execute_batch(
            r#"INSERT INTO events (ts, kind, data) VALUES
                 (1, 'ap_crash', '{"kind":"crash report","lines":["boot","Kernel panic - not syncing: x"]}'),
                 (2, 'ap_crash', '{"kind":"crash report","lines":["a"],"summary":"kept"}'),
                 (3, 'ap_crash', '{"kind":"crash report","lines":[]}'),
                 (4, 'ap_process_restarted', '{"proc":"mcad","exit_status":" 139 "}'),
                 (5, 'ap_process_restarted', '{"proc":"mcad","exit_status":"signal"}'),
                 (6, 'ap_process_restarted', '{"proc":"mcad","exit_status":9}'),
                 (7, 'ap_process_restarted', '{"proc":"mcad"}'),
                 (8, 'ap_process_restarted', 'not json');"#,
        )
        .unwrap();
        drop(conn);
        migrate(&dir).unwrap();
        migrate(&dir).unwrap();
        let conn = open_rw(&dir.join(Db::Config.file())).unwrap();
        let data: Vec<String> = conn.prepare("SELECT data FROM events ORDER BY ts").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let data: Vec<serde_json::Value> = data.iter().map(|d| serde_json::from_str(d).unwrap_or_else(|_| d.as_str().into())).collect();
        assert_eq!(data[0]["summary"], "Kernel panic - not syncing: x");
        assert_eq!((&data[1]["summary"], &data[2].get("summary")), (&serde_json::json!("kept"), &None));
        assert_eq!((&data[3]["exit_status"], data[4].get("exit_status"), &data[5]["exit_status"]), (&serde_json::json!(139), None, &serde_json::json!(9)));
        assert_eq!((data[6].get("exit_status"), &data[7]), (None, &serde_json::json!("not json")));
    }

    #[test]
    fn an_older_databases_index_of_client_roll_ups_by_ap_is_dropped() {
        let dir = temp_dir("ap-index");
        std::fs::create_dir_all(&dir).unwrap();
        migrate(&dir).unwrap();
        let metrics = open_rw(&dir.join(Db::Metrics.file())).unwrap();
        let indexes = |c: &Connection| -> i64 { c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name GLOB 'client_stats*_ap'", [], |r| r.get(0)).unwrap() };
        metrics.execute_batch("CREATE INDEX client_stats_5m_ap ON client_stats_5m (ap_mac, ts); CREATE INDEX client_stats_1h_ap ON client_stats_1h (ap_mac, ts);").unwrap();
        assert_eq!(indexes(&metrics), 2);
        drop(metrics);
        migrate(&dir).unwrap();
        assert_eq!(indexes(&open_rw(&dir.join(Db::Metrics.file())).unwrap()), 0);
    }

    #[test]
    fn flush_commits_before_answering() {
        let dir = temp_dir("flush");
        let (store, writer) = Store::open(&dir).unwrap();
        writer.exec(Db::Config, "INSERT INTO client_aliases (mac, alias, updated) VALUES ('a', 'x', 1)", vec![]);
        assert!(writer.flush(Duration::from_secs(5)));
        let n: i64 = store.read(Db::Config, |c| Ok(c.query_row("SELECT COUNT(*) FROM client_aliases", [], |r| r.get(0))?)).unwrap();
        assert_eq!(n, 1, "committed well before the usual one-second batch");
        assert!(!writer.stopped());
    }

    #[test]
    fn the_backlog_counts_the_writes_queued_and_not_yet_taken() {
        let dir = temp_dir("backlog");
        let (_store, writer) = Store::open(&dir).unwrap();
        for _ in 0..50 {
            writer.exec(Db::Config, "INSERT OR REPLACE INTO client_aliases (mac, alias, updated) VALUES ('a', 'x', 1)", vec![]);
        }
        assert!(writer.flush(Duration::from_secs(5)));
        assert_eq!(writer.backlog(), 0, "all taken, a Flush is not counted");
        // No thread takes these: each stays counted.
        let (writer, _kept) = capture();
        for _ in 0..3 {
            writer.exec(Db::Config, "SELECT 1", vec![]);
        }
        assert_eq!(writer.backlog(), 3);
        // A writer that has stopped takes nothing, and nothing is counted as waiting for it.
        let (writer, kept) = capture();
        drop(kept);
        writer.exec(Db::Config, "SELECT 1", vec![]);
        assert_eq!(writer.backlog(), 0);
    }

    #[test]
    fn a_writer_is_behind_once_its_backlog_has_stayed_over_the_limit() {
        let h = Health::default();
        let grace = BEHIND_AFTER.as_millis() as u64;
        for _ in 0..BACKLOG_LIMIT {
            h.queued(|| unreachable!("the time is asked only over the limit"));
        }
        assert!(!h.behind(u64::MAX), "at the limit is not over it");
        h.queued(|| 1000);
        h.queued(|| 5000);
        assert!(!h.behind(1000 + grace - 1) && h.behind(1000 + grace), "counted from the write that went over");
        // Back at the limit, if only for one write: the count starts again.
        h.taken();
        assert!(h.behind(1000 + grace), "still over");
        h.taken();
        h.queued(|| 9000);
        assert!(!h.behind(1000 + grace) && !h.behind(9000 + grace - 1) && h.behind(9000 + grace));
        h.taken();
        assert!(!h.behind(u64::MAX));
    }

    #[test]
    fn a_write_queued_over_the_limit_as_the_writer_takes_one_leaves_no_stale_time() {
        let grace = BEHIND_AFTER.as_millis() as u64;
        let state = |h: &Health| {
            let b = h.backlog();
            (b.queued, b.over_since)
        };
        // At the limit, a sender takes the backlog over it just as the writer takes a write off,
        // either way round; the count and the time change together, so no time is left at the limit.
        for sender_first in [true, false] {
            let h = Health::default();
            for _ in 0..BACKLOG_LIMIT {
                h.queued(|| unreachable!());
            }
            if sender_first {
                h.queued(|| 1000);
                assert_eq!(state(&h), (BACKLOG_LIMIT + 1, Some(1000)));
                h.taken();
            } else {
                h.taken();
                h.queued(|| unreachable!("back at the limit, not over it"));
            }
            assert_eq!(state(&h), (BACKLOG_LIMIT, None), "sender first: {sender_first}");
            assert!(!h.behind(u64::MAX));
            // A burst much later is behind only after its own minute.
            h.queued(|| 900_000);
            assert!(!h.behind(900_000 + grace - 1) && h.behind(900_000 + grace), "sender first: {sender_first}");
        }
    }

    #[test]
    fn a_batch_is_timed_from_its_first_write_and_commits_together() {
        let dir = temp_dir("batch");
        let (store, writer) = Store::open(&dir).unwrap();
        let count = || -> i64 { store.read(Db::Config, |c| Ok(c.query_row("SELECT COUNT(*) FROM client_aliases", [], |r| r.get(0))?)).unwrap() };
        // After an idle second, as between informs: the first write must not commit alone.
        std::thread::sleep(Duration::from_millis(1100));
        let first = Instant::now();
        writer.exec(Db::Config, "INSERT INTO client_aliases (mac, alias, updated) VALUES ('a', 'x', 1)", vec![]);
        std::thread::sleep(Duration::from_millis(300));
        writer.exec(Db::Config, "INSERT INTO client_aliases (mac, alias, updated) VALUES ('b', 'y', 1)", vec![]);
        let seen = loop {
            let n = count();
            assert!(n == 0 || n == 2, "both writes commit in one batch, not {n} alone");
            if n == 2 {
                break first.elapsed();
            }
            assert!(first.elapsed() < Duration::from_secs(10), "committed within about a second");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(seen >= BATCH, "committed {seen:?} after the first write, before the batch was {BATCH:?} old");
    }

    #[test]
    fn the_first_maintenance_is_a_minute_after_the_start_then_every_five_minutes() {
        // Instants a host up for only seconds can give: nothing is taken back from the start.
        let start = Instant::now();
        assert_eq!(maintenance_due(start, None), start + Duration::from_secs(60));
        let first = start + Duration::from_secs(61);
        assert_eq!(maintenance_due(start, Some(first)), first + Duration::from_secs(300));
        assert_eq!(maintenance_due(start, Some(first + MAINTENANCE)), first + 2 * MAINTENANCE);
    }

    #[test]
    fn tier_selection() {
        let now = 10_000_000;
        assert_eq!(tier_for(now - 3600, now, now), 0);
        assert_eq!(tier_for(now - 3 * 86400, now, now), 1);
        assert_eq!(tier_for(now - 90 * 86400, now, now), 2);
        assert_eq!(tier_for(now - 40 * 86400, now - 39 * 86400, now), 2, "old data is only kept hourly");
        assert_eq!(tier_for(i64::MIN, i64::MAX, now), 2, "no overflow");
    }
}
