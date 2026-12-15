//! The channel planner: a suggested channel per AP for one band, from the
//! networks each AP hears, our APs' signal to each other, and measured
//! interference. Channel AI applies its plans (see `channelai`).

use std::collections::{HashMap, HashSet};

use axum::extract::State;
use inform::Mac;
use serde::{Deserialize, Serialize};

use crate::api::{ApiError, AppState, Json, Query, read};
use crate::clock;
use crate::engine::Live;
use crate::model::{Ts, hardware_num, same_hardware};
use crate::series::own_bssid_map;
use crate::store::Db;

#[derive(Deserialize)]
pub struct PlanQuery {
    pub(crate) band: Option<String>,
    /// Consider DFS channels on 5 GHz (radar can force the AP off them).
    pub(crate) dfs: Option<bool>,
    /// 5 GHz widths (MHz) the plan may give an AP besides its own, comma-separated.
    pub(crate) widths: Option<String>,
    /// Weigh power too (else as the Channel AI setting says), with the setting's least power.
    pub(crate) power: Option<bool>,
}

/// What being narrower than the widest width an AP may have costs, per halving
/// (times the AP's demand): about what an AP of ours heard at -80 dBm on the same
/// channel costs, or a neighbouring network at -65 dBm. A busy AP keeps its width
/// unless that frees it from louder company; an idle one gives it up more readily.
const WIDTH_GAIN: f64 = 30.0;

/// Power (see [`power_for`]): another of our APs on an overlapping channel that hears an
/// AP at this (dBm) or louder defers to it, so the AP is lowered towards it.
const CONTEND: f64 = -82.0;
/// An AP is lowered at most this far (dB) under the most chosen for it (see [`power_for`]).
const MOST_BELOW: i64 = 6;
/// ... nor further under it than its weakest regular client, as the AP hears it, is over
/// this (dB) above the floor.
const KEEP_ABOVE: f64 = 9.0;
/// The floor when the radio has no minimum signal set (dBm).
const DEFAULT_FLOOR: f64 = -80.0;
/// The most a run changes an AP's power (dB).
const POWER_STEP: i64 = 3;
/// Two of our APs hearing each other contend only when both are busy: each in use (its
/// own transmitting and receiving) this share (%) of the time this week or more.
const BUSY: f64 = 5.0;
/// An AP is raised only as far as it stays this far (dB) under [`CONTEND`] to any of our
/// APs busy half [`BUSY`] or more: a gap between lowering and raising, so a scan's noise
/// or a busy share about the line does not turn it down and up night after night.
const RAISE_MARGIN: f64 = 3.0;
/// Hours a client must have been on an AP this week to count as one of its regular clients.
const REGULAR_HOURS: usize = 6;

/// A candidate channel block: its primary channel and frequency span (MHz).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Block {
    primary: i64,
    width: i64,
    lo: f64,
    hi: f64,
}

fn block(radio: &str, primary: i64, width: i64) -> Block {
    if radio == "ng" {
        let c = 2407.0 + 5.0 * primary as f64;
        return Block { primary, width, lo: c - 10.0, hi: c + 10.0 };
    }
    // 5 GHz: channels are grouped by width from these group starts.
    let starts: &[i64] = match width {
        w if w >= 160 => &[36, 100, 149],
        80 => &[36, 52, 100, 116, 132, 149],
        40 => &[36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157],
        _ => &[],
    };
    let span = (width / 20).max(1);
    let first = starts.iter().copied().rfind(|s| primary >= *s && primary < s + span * 4).unwrap_or(primary);
    let lo = 5000.0 + 5.0 * first as f64 - 10.0;
    Block { primary, width, lo, hi: lo + width as f64 }
}

/// The same air: the same span, whatever primary channel.
fn same_block(a: &Block, b: &Block) -> bool {
    (a.lo - b.lo).abs() < 1.0 && (a.hi - b.hi).abs() < 1.0
}

/// `a` lies within `b` (or is it).
fn inside(a: &Block, b: &Block) -> bool {
    b.lo <= a.lo + 1.0 && a.hi <= b.hi + 1.0
}

fn overlap(a: &Block, lo: f64, hi: f64) -> bool {
    a.lo < hi && lo < a.hi
}

/// What an AP measured of a block's air, from its survey (`(block, load)` per
/// entry). Each entry measures the air around its own centre, overlapping
/// neighbours' included, so a sum over every entry that overlaps the block
/// would count the same air several times, and more often in the middle of a
/// band (on 2.4 GHz, seven entries overlap channel 6, four channel 1). The
/// entries within the block (at 20 MHz, its own) are averaged; when none is
/// (an entry wider than the block), those that overlap it.
fn measured_load(b: &Block, measured: &[(Block, f64)]) -> f64 {
    let mean = |pick: &dyn Fn(&Block) -> bool| {
        let (sum, n) = measured.iter().filter(|(sb, _)| pick(sb)).fold((0.0, 0), |(s, n), (_, l)| (s + l, n + 1));
        (n > 0).then(|| sum / f64::from(n))
    };
    mean(&|sb| b.lo <= sb.lo && sb.hi <= b.hi).or_else(|| mean(&|sb| overlap(b, sb.lo, sb.hi))).unwrap_or(0.0)
}

/// Weight of a signal: dB above the noise floor, so loud networks dominate.
fn weight(signal: f64) -> f64 {
    (signal + 95.0).max(0.0)
}

/// Candidate blocks. `available` is the AP's own list of channel blocks for its
/// country and width (from its `spectrum_table`); without it a generic list is used,
/// which at 160 MHz has 149-177 only where `legal` (the primary channels the country
/// allows the AP, if known) has its UNII-4 part, 165-177, as Europe has not. That can
/// leave none (no DFS, no spectrum table): the plan then leaves the AP where it is.
fn candidates(radio: &str, width: i64, dfs: bool, available: Option<&[i64]>, legal: Option<&[i64]>) -> Vec<Block> {
    if radio == "ng" {
        return [1, 6, 11]
            .into_iter()
            .filter(|c| available.is_none_or(|a| a.contains(c)))
            .map(|c| block("ng", c, 20))
            .collect();
    }
    // Without DFS, a block none of whose 20 MHz parts is DFS.
    let dfs_ok = |b: &Block| dfs || !parts(b).any(apcfg::is_dfs_channel);
    if let Some(a) = available.filter(|a| !a.is_empty()) {
        return a.iter().map(|c| block(radio, *c, width)).filter(dfs_ok).collect();
    }
    let chans: Vec<i64> = if width >= 160 {
        let unii4 = legal.is_some_and(|l| [165, 169, 173, 177].iter().all(|c| l.contains(c)));
        [36, 100].into_iter().chain(unii4.then_some(149)).collect()
    } else {
        let mut chans = vec![36, 40, 44, 48, 149, 153, 157, 161];
        if dfs {
            chans.extend([52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140]);
        }
        chans
    };
    // One candidate per aligned block (its first channel as primary).
    let mut out: Vec<Block> = Vec::new();
    for c in chans {
        let b = block(radio, c, width);
        if dfs_ok(&b) && !out.iter().any(|o| (o.lo - b.lo).abs() < 1.0) {
            out.push(b);
        }
    }
    out
}

/// The 20 MHz channels a 5 GHz block is made of, lowest first.
/// The 20 MHz channels of the block of `width` (MHz) on `radio` holding `primary`.
pub(crate) fn block_channels(radio: &str, primary: i64, width: i64) -> Vec<i64> {
    if radio == "ng" {
        return vec![primary];
    }
    parts(&block(radio, primary, width)).collect()
}

fn parts(b: &Block) -> impl Iterator<Item = i64> {
    let first = ((b.lo + 10.0 - 5000.0) / 5.0).round() as i64;
    (0..(b.width / 20).max(1)).map(move |i| first + 4 * i)
}

/// Candidate blocks made only of `allowed` channels (every 20 MHz part of a
/// wide block must be allowed), one per block.
fn allowed_blocks(radio: &str, width: i64, allowed: &[i64]) -> Vec<Block> {
    if radio == "ng" {
        return allowed.iter().map(|c| block("ng", *c, 20)).collect();
    }
    let mut out: Vec<Block> = Vec::new();
    for c in allowed {
        let b = block(radio, *c, width);
        if parts(&b).all(|p| allowed.contains(&p)) && !out.iter().any(|o| (o.lo - b.lo).abs() < 1.0) {
            out.push(Block { primary: parts(&b).next().unwrap_or(*c), ..b });
        }
    }
    out
}

/// GET /api/rf/channel-plan: a suggested channel per AP for one band, from
/// the networks each AP hears, our APs' signal to each other, and measured
/// interference. Suggestions only: nothing is applied.
pub async fn channel_plan(State(s): State<AppState>, Query(q): Query<PlanQuery>) -> Result<Json<Plan>, ApiError> {
    let radio = q.band.clone().unwrap_or_else(|| "na".into());
    let dfs = q.dfs.unwrap_or(false);
    let (allowed, pinned, setting_widths, setting_power) = {
        let live = s.live.read().unwrap();
        let cfg = crate::channelai::settings(live.state.as_deref());
        (crate::channelai::allowed(live.state.as_deref(), &radio, dfs), crate::channelai::pinned(&live, &radio), crate::channelai::plan_widths(&cfg, &radio), (cfg.suggest_power, cfg.power_min))
    };
    // The widths asked for, else the setting's (as Channel AI's runs plan).
    let widths: Option<Vec<i64>> = q.widths.as_deref().map(|w| w.split(',').filter_map(|x| x.trim().parse().ok()).collect()).or(setting_widths);
    let (suggest_power, least) = setting_power;
    Ok(Json(compute_plan(&s, radio, dfs, allowed, pinned, widths, q.power.unwrap_or(suggest_power).then_some(least)).await?))
}

/// A channel plan for one band.
#[derive(Debug, Serialize)]
pub struct Plan {
    /// The channels the plan could use; `None`: any.
    pub allowed: Option<Vec<i64>>,
    /// One entry per AP. The plan is worth applying (clearly better, or an AP
    /// must move) when one of them changes.
    pub plan: Vec<PlanEntry>,
    /// The site's score now and with the plan, for Channel AI's run event.
    #[serde(skip_serializing)]
    pub current_total: f64,
    #[serde(skip_serializing)]
    pub suggested_total: f64,
}

/// One AP in a channel plan.
#[derive(Debug, Serialize)]
pub struct PlanEntry {
    pub mac: String,
    pub name: Option<String>,
    pub width: i64,
    pub clients: i64,
    pub current_channel: i64,
    pub current_score: f64,
    pub current_reasons: Vec<String>,
    pub suggested_channel: i64,
    /// The width (MHz) with the suggested channel: its own unless the plan was given others.
    pub suggested_width: i64,
    /// This plan may change its width: a 5 GHz radio set so in its radio settings, with
    /// widths suggested (and another it may have).
    pub width_auto: bool,
    /// The width (MHz) its settings run it at, which can differ from the one it reports
    /// (`width`): a plan changes the width only where `suggested_width` differs from this.
    pub set_width: i64,
    /// For an AP whose width is not auto: the width the plan would give it if it were,
    /// when another than its own (a suggestion only; the plan keeps its width).
    pub width_hint: Option<i64>,
    pub suggested_score: f64,
    /// Only for an AP that moves.
    pub suggested_reasons: Vec<String>,
    /// Its transmit power now (dBm), when known and the plan weighs power.
    pub tx_power: Option<i64>,
    /// Channel AI may set its power (its power mode is Channel AI).
    pub power_auto: bool,
    /// For an AP whose power Channel AI sets: the power the plan sets, when another than now.
    pub suggested_power: Option<i64>,
    /// For any other AP: the power that would be better, when another than now (a suggestion only).
    pub power_hint: Option<i64>,
    /// Why the power should change.
    pub power_reason: Option<String>,
    pub change: bool,
    pub pinned: bool,
    /// It moves because its channel is no longer allowed.
    pub not_allowed: bool,
}

/// Another width an AP may have: the width (MHz), the primary channels the country
/// allows it at it, the channel blocks it lists at it (see [`PlanAp::alt`]).
type AltWidth = (i64, Option<Vec<i64>>, Option<Vec<i64>>);

/// An AP radio as the plan sees it.
#[derive(Clone)]
struct PlanAp {
    mac: String,
    name: Option<String>,
    /// The block it is on now.
    current: Block,
    width: i64,
    clients: i64,
    /// Channel blocks the AP lists as available (its country and width).
    available: Option<Vec<i64>>,
    /// The primary channels the site's country allows this AP at the width in
    /// its settings, indoors or outdoors as it is set (what `set_channels`
    /// checks a plan against); `None`: no rules known, or no settings.
    legal: Option<Vec<i64>>,
    /// Other widths the plan may give it (up to the widest its radio can do), each
    /// with the primary channels the country allows it at that width (as `legal`) and
    /// the channel blocks it lists at that width (as `available`).
    alt: Vec<AltWidth>,
    /// How much its clients need the air, 0.25 to 1: by the clients it served this
    /// week, against the AP that served most (see [`WIDTH_GAIN`]).
    demand: f64,
    /// Channel AI may change its width (see [`PlanEntry::width_auto`]).
    width_auto: bool,
    /// Its power, when the plan weighs power and it is known.
    power: Option<Power>,
    /// The share of time (%) it was in use this week, transmitting or receiving, when the
    /// plan weighs power (see [`BUSY`]); 0 when not known.
    busy: f64,
    /// The width (MHz) its settings run it at, where known ([`PlanEntry::set_width`]).
    set_width: Option<i64>,
    /// It is on a wireless uplink on this band (a mesh link), so on its uplink AP's
    /// channel, which it hears loudly (see the power in [`plan_channels`]).
    mesh: bool,
    /// On a wireless uplink: the AP of ours it is on, by the BSSID it reports being
    /// connected to (`uplink_bssid`, as the official controller finds it), when found.
    uplink: Option<String>,
    /// It may be moved at the width it runs at: one Channel AI may give it (the one set,
    /// a width weighed or the one chosen, no wider than that), or its width is not
    /// Channel AI's. Else, narrowed for radar, say, it stays on its block at that width
    /// or moves at a width it may have: an apply refuses any other.
    width_ok: bool,
}

/// An AP radio's transmit power as a plan weighs it (see [`power_for`]).
#[derive(Clone, Debug)]
struct Power {
    /// Channel AI may set it ([`PlanEntry::power_auto`]).
    auto: bool,
    /// dBm now, as set (a custom power, Channel AI's included), else as the AP reports
    /// it: what a plan changes; and the range a plan may set: up from the radio's least
    /// (but not under the least the setting allows) to its most.
    now: i64,
    /// dBm as the AP reports it, which how loud other APs hear it goes with (it may
    /// differ from the power set: the AP may cap it).
    reported: i64,
    low: i64,
    high: i64,
    /// The most a plan raises it to: for Channel AI's power mode, the most chosen for it
    /// (the radio's own most at the widest); for any other, the power it has (a plan
    /// suggests only lower ones).
    ceiling: i64,
    /// The weakest a client may be (dBm): the radio's minimum signal, else [`DEFAULT_FLOOR`].
    floor: f64,
    /// Its weakest regular client this week, as the AP hears it (see [`client_edges`]).
    edge: Option<f64>,
}

/// A network an AP hears (not one of ours): its name, span and signal.
struct Heard {
    essid: Option<String>,
    lo: f64,
    hi: f64,
    signal: f64,
}

/// The channel plan for one band (`ng` or `na`). `allowed` limits the
/// channels (the Channel AI settings; `None`: every channel the AP or the band
/// offers), `pinned` APs keep their channel. An AP on a channel no longer
/// allowed moves; any other moves only when clearly better off there, and
/// those moves are made only when the plan is better overall by more than 10%
/// than making just the ones that must be made.
pub async fn compute_plan(s: &AppState, radio: String, dfs: bool, allowed: Option<Vec<i64>>, pinned: HashSet<Mac>, widths: Option<Vec<i64>>, power: Option<i64>) -> Result<Plan, ApiError> {
    // The channel blocks are worked out for 2.4 and 5 GHz only.
    if !matches!(radio.as_str(), "ng" | "na") {
        return Err(ApiError::bad("band must be ng or na"));
    }
    let now = clock::now_ts();
    let since = now - 7 * 86400;
    let r2 = radio.clone();
    let (neigh, spectrum) = read(&s.store, Db::Config, move |c| {
        let mut stmt = c.prepare("SELECT ap_mac, bssid, essid, center_freq, bw, signal, last_seen FROM neighbors WHERE radio = ?1 AND last_seen >= ?2")?;
        let n = stmt
            .query_map(rusqlite::params![r2, since], |r| {
                let row: NeighborRow = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
                Ok((row, r.get::<_, i64>(6)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // Scans as recent as the networks heard.
        let mut stmt = c.prepare("SELECT ap_mac, ts, channel, width, interference, utilization FROM spectrum WHERE radio = ?1 AND ts >= ?2")?;
        let sp = stmt
            .query_map(rusqlite::params![r2, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
            .collect::<rusqlite::Result<Vec<ScanRow>>>()?;
        Ok((n, sp))
    })
    .await?;
    // The BSSIDs our APs used in the last 30 days, as the threat checks know them.
    let used = {
        let (threats, store) = (s.threats.clone(), s.store.clone());
        tokio::task::spawn_blocking(move || threats.used_bssids(&store, now)).await??
    };
    // What the plan needs from `live`, copied so the lock is not held while it is worked out.
    let (mut aps, own_bssids, clients) = plan_inputs(&s.live.read().unwrap(), &radio, &used, since, widths.as_deref(), power);
    let (mut neigh, seen): (Vec<NeighborRow>, Vec<i64>) = neigh.into_iter().unzip();
    // Each client's signal by the hour this week, and how busy each AP was.
    if aps.iter().any(|a| a.power.is_some()) {
        let (r4, macs4): (String, Vec<String>) = (radio.clone(), aps.iter().map(|a| a.mac.clone()).collect());
        // Each of our APs heard by another, with when: the power it had then.
        let heard_at: Vec<(String, Ts)> = neigh.iter().zip(&seen).filter_map(|(n, ts)| Some((own_bssids.get(&n.1)?.clone(), *ts))).collect();
        let (samples, busy, powers) = read(&s.store, Db::Metrics, move |c| {
            let mut stmt = c.prepare("SELECT ap_mac, mac, signal FROM client_stats_1h WHERE radio = ?1 AND ts >= ?2 AND signal IS NOT NULL AND ap_mac IS NOT NULL")?;
            let rows = stmt.query_map(rusqlite::params![r4, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let samples = rows.collect::<rusqlite::Result<Vec<ClientSample>>>()?;
            // AP by AP, a seek on the primary key to its week (by band and time alone, the
            // grouping by AP would read the whole table).
            let mut stmt = c.prepare("SELECT AVG(COALESCE(cu_self_rx, 0) + COALESCE(cu_self_tx, 0)) FROM radio_stats_1h WHERE mac = ?1 AND radio = ?2 AND ts >= ?3")?;
            let mut busy = HashMap::new();
            for mac in &macs4 {
                if let Some(b) = stmt.query_row(rusqlite::params![mac, r4, since], |r| r.get::<_, Option<f64>>(0))? {
                    busy.insert(mac.clone(), b);
                }
            }
            Ok((samples, busy, powers_at(c, &r4, heard_at)?))
        })
        .await?;
        heard_at_power_now(&mut neigh, &seen, &own_bssids, &aps, &powers);
        let edges = client_edges(&samples, &aps);
        for ap in &mut aps {
            ap.busy = busy.get(&ap.mac).copied().unwrap_or(0.0);
            if let Some(p) = &mut ap.power {
                p.edge = edges.get(&ap.mac).copied();
            }
        }
    }
    // What each AP measured of other networks' use of its air while it served
    // (`cu_interf`), per channel, over the week the neighbours are read for. AP by
    // AP: a seek on the primary key to its week, where the band and a time alone
    // would read the whole table (30 days of it).
    let (r3, macs): (String, Vec<String>) = (radio.clone(), aps.iter().map(|a| a.mac.clone()).collect());
    let radio_rows = read(&s.store, Db::Metrics, move |c| {
        let mut stmt = c.prepare("SELECT mac, ts, channel, bw, cu_interf FROM radio_stats_5m WHERE mac = ?1 AND radio = ?2 AND ts >= ?3 AND cu_interf IS NOT NULL ORDER BY ts")?;
        let mut rows: Vec<RadioRow> = Vec::new();
        for mac in &macs {
            let ap = stmt.query_map(rusqlite::params![mac, r3, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
            rows.extend(ap.collect::<rusqlite::Result<Vec<RadioRow>>>()?);
        }
        Ok(rows)
    })
    .await?;
    let work = move || {
        let realized = realized(&radio, &radio_rows, now);
        let neigh = not_our_clients(neigh, &own_bssids, &clients, &aps, &served_blocks(&radio, &radio_rows));
        let scans = not_own_air(&radio, spectrum, &radio_rows, &aps, &realized);
        let measured = Measured { scans, realized };
        plans_with_hints(radio, dfs, allowed, pinned, aps, own_bssids, neigh, measured)
    };
    Ok(tokio::task::spawn_blocking(work).await?)
}

/// The networks heard that a plan counts: not one that a client of the band
/// (connected on it this week, as last seen) runs (a BSSID next to the client's MAC, see [`same_hardware`], as an
/// alarm hub's network or a TV's Wi-Fi Direct is), as its own AP hears it on
/// the AP's primary channel, or one it served on this week (`served`: a row keeps the
/// channel it was heard on until the AP scans again). It shares the client's radio, so it is on whatever channel
/// that AP is, and no move of that AP gets away from it. Others hear it as any
/// network (it is on that AP's channel); one a client on the other band runs, or
/// on a second radio of the band (a mesh node's), is on a channel of its own.
fn not_our_clients(rows: Vec<NeighborRow>, own: &HashMap<String, String>, clients: &[Connected], aps: &[PlanAp], served: &HashMap<String, Vec<Block>>) -> Vec<NeighborRow> {
    let clients: Vec<(u64, Mac)> = clients.iter().map(|(c, ap)| (hardware_num(c), *ap)).collect();
    let on: HashMap<Mac, Vec<Block>> = aps
        .iter()
        .filter_map(|a| Some((a.mac.parse::<Mac>().ok()?, std::iter::once(a.current).chain(served.get(&a.mac).into_iter().flatten().copied()).collect())))
        .collect();
    let followed = |(by, bssid, _, freq, bw, _): &NeighborRow| {
        let (Ok(by), Ok(b)) = (by.parse::<Mac>(), bssid.parse::<Mac>()) else { return false };
        // A client's, heard on its AP's primary channel (or not known to be elsewhere): its
        // radio is tuned there, so at 20 MHz the network is centred on it, wider it holds it.
        // (A mere overlap is not enough: on 2.4 GHz, channels 5-9 all overlap 6.)
        let on_primary = |blk: &Block, f: f64, width: f64| {
            let p = if blk.lo < 3000.0 { 2407.0 } else { 5000.0 } + 5.0 * blk.primary as f64;
            if width <= 20.0 { (f - p).abs() < 1.0 } else { f - width / 2.0 < p && p < f + width / 2.0 }
        };
        clients.iter().any(|(c, ap)| *ap == by && same_hardware(hardware_num(&b), *c))
            && on.get(&by).is_none_or(|blocks| freq.is_none_or(|f| blocks.iter().any(|blk| on_primary(blk, f, bw.unwrap_or(20.0)))))
    };
    rows.into_iter().filter(|r| own.contains_key(&r.1) || !followed(r)).collect()
}

/// A radio's spectrum scan rows: AP, when it scanned, channel, width, interference (dBm) and utilization (%).
type ScanRow = (String, Ts, i64, Option<i64>, Option<f64>, Option<f64>);

/// The scan rows as a plan counts them: within the block an AP was serving on when
/// it scanned, which hear its own network and clients too, without their utilization
/// where what it measured serving there (`realized`, an hour or more) stands for it.
/// Their interference stays: it is the only measure there is, and a block the AP
/// is not on now costs a share for it (see `air`; on the block it is on, what it
/// measured serving stands for both). The blocks it may have been on are
/// found from its 5-minute figures (in AP and time order, stamped with the start of
/// their 5 minutes, each with the channel at their end): the one for the scan's time,
/// and the one before it, the channel at its start (Channel AI moves an AP within a
/// minute of its scan); else the nearest within a quarter of an hour (a gap in them);
/// or, for a scan newer than its figures (one just run, before the next roll-up), the
/// block it is on now and its last figure's.
fn not_own_air(radio: &str, scans: Vec<ScanRow>, rows: &[RadioRow], aps: &[PlanAp], realized: &HashMap<String, Vec<Realized>>) -> Vec<SpectrumRow> {
    let by_ap: HashMap<&str, &[RadioRow]> = rows.chunk_by(|a, b| a.0 == b.0).map(|c| (c[0].0.as_str(), c)).collect();
    let on = |r: &RadioRow| row_block(radio, r);
    let served = |ap: &str, ts: Ts| -> Vec<Block> {
        let rows = by_ap.get(ap).copied().unwrap_or_default();
        let i = rows.partition_point(|r| r.1 <= ts);
        if i == rows.len() && rows.last().is_none_or(|r| ts >= r.1 + 300) {
            let last = rows.last().filter(|r| ts < r.1 + 300 + 900).and_then(on);
            return aps.iter().find(|a| a.mac == ap).map(|a| a.current).into_iter().chain(last).collect();
        }
        if let Some(k) = i.checked_sub(1).filter(|&k| ts < rows[k].1 + 300) {
            let before = k.checked_sub(1).map(|j| &rows[j]).filter(|r| r.1 == rows[k].1 - 300);
            return on(&rows[k]).into_iter().chain(before.and_then(on)).collect();
        }
        let apart = |r: &RadioRow| if ts < r.1 { r.1 - ts } else { ts - (r.1 + 300) };
        [i.checked_sub(1), Some(i)].into_iter().flatten().filter_map(|k| rows.get(k)).filter(|r| apart(r) <= 900).min_by_key(|r| apart(r)).and_then(on).into_iter().collect()
    };
    let measured = |ap: &str, b: &Block| realized.get(ap).is_some_and(|v| v.iter().any(|r| same_block(&r.block, b)));
    scans
        .into_iter()
        .map(|(ap, ts, ch, width, interference, util)| {
            let scanned = block(radio, ch, width.unwrap_or(20));
            // Within it: a wider scan (an 80 MHz one of an AP on 20) measures others' air as well.
            let own = served(&ap, ts).iter().any(|b| inside(&scanned, b) && measured(&ap, b));
            (ap, ch, width, interference, util.filter(|_| !own))
        })
        .collect()
}

/// A radio's 5-minute figures: AP, time, channel, width and `cu_interf`.
type RadioRow = (String, Ts, Option<f64>, Option<f64>, f64);

/// The channel block of a 5-minute figure (at 2.4 GHz always 20 MHz; 80 if its width is not known).
fn row_block(radio: &str, (_, _, ch, bw, _): &RadioRow) -> Option<Block> {
    Some(block(radio, ch.map(|c| c as i64)?, if radio == "ng" { 20 } else { bw.map_or(80, |w| w as i64) }))
}

/// Each AP's blocks of the week, from its 5-minute figures however few: those it served
/// on, each primary channel it had in them.
fn served_blocks(radio: &str, rows: &[RadioRow]) -> HashMap<String, Vec<Block>> {
    let mut out: HashMap<String, Vec<Block>> = HashMap::new();
    for r in rows {
        let Some(b) = row_block(radio, r) else { continue };
        let v = out.entry(r.0.clone()).or_default();
        if !v.iter().any(|x| x.primary == b.primary && same_block(x, &b)) {
            v.push(b);
        }
    }
    out
}

/// The least an AP must have spent on a channel (5-minute figures) for what it measured there to count.
const REALIZED_MIN_SAMPLES: usize = 12;

/// What an AP measured of other networks' use of a channel block's air while
/// it served there: the upper quartile of `cu_interf` (percent of airtime), as
/// the official Radio AI reads it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Realized {
    block: Block,
    load: f64,
    /// Measured on the block it is on now, since it moved there (within a day).
    now: bool,
}

/// Each AP's [`Realized`] blocks from its radio's figures (in AP and time order).
fn realized(radio: &str, rows: &[RadioRow], now: Ts) -> HashMap<String, Vec<Realized>> {
    let p75 = |mut v: Vec<f64>| -> Option<f64> {
        if v.len() < REALIZED_MIN_SAMPLES {
            return None;
        }
        v.sort_by(f64::total_cmp);
        Some(v[(v.len() * 3).div_ceil(4) - 1])
    };
    let mut out: HashMap<String, Vec<Realized>> = HashMap::new();
    for chunk in rows.chunk_by(|a, b| a.0 == b.0) {
        let at = |r: &RadioRow| row_block(radio, r);
        let on = |r: &RadioRow, b: &Block| at(r).is_some_and(|a| same_block(&a, b));
        let mut found = Vec::new();
        // The run on its latest block (whatever primary channel in it), if that is now (it still reports) and within a day.
        if let Some(last) = chunk.last().filter(|r| r.1 >= now - 1800)
            && let Some(here) = at(last)
        {
            // Back to where it left the block, or to a gap of more than a quarter of an hour
            // in its figures (it was down): what came before is not now.
            let mut run: Vec<f64> = Vec::new();
            let mut after: Option<Ts> = None;
            for r in chunk.iter().rev() {
                if !on(r, &here) || r.1 < now - 86400 || after.is_some_and(|a| a - r.1 > 900) {
                    break;
                }
                run.push(r.4);
                after = Some(r.1);
            }
            if let Some(load) = p75(run) {
                found.push(Realized { block: here, load, now: true });
            }
        }
        // Every block it was on this week, one entry each (the latest primary channel in it named).
        let mut by: Vec<(Block, Vec<f64>)> = Vec::new();
        for r in chunk {
            let Some(b) = at(r) else { continue };
            match by.iter_mut().find(|(k, _)| same_block(k, &b)) {
                Some((k, v)) => {
                    *k = b;
                    v.push(r.4);
                }
                None => by.push((b, vec![r.4])),
            }
        }
        for (b, v) in by {
            if let Some(load) = p75(v) {
                found.push(Realized { block: b, load, now: false });
            }
        }
        out.insert(chunk[0].0.clone(), found);
    }
    out
}

/// What the APs measured of the air: their scans, and their figures while serving.
#[derive(Default, Clone)]
struct Measured {
    /// AP, channel, width, interference (dBm) and utilization (%), per channel scanned.
    scans: Vec<SpectrumRow>,
    realized: HashMap<String, Vec<Realized>>,
}

/// What a plan for `radio` takes from `live`: the APs online now with the band,
/// our BSSIDs (BSSID → AP): the live VAPs', then those `used` names, and the
/// clients last seen on the band since `since` (the week the neighbours are read
/// for: one reconnecting as the plan runs, say after the scan, is one), each with
/// the AP it was last on. An AP that is offline (down since before a restart too),
/// or a BSSID of ours no longer broadcast (a removed SSID's), is neither moved
/// nor counted as a neighbour: what the others hear of it belongs to no AP in
/// the plan, so it steers nothing.
/// `widths`: other 5 GHz widths the plan may give an AP (see [`PlanAp::alt`]);
/// `power`: the least power a plan may set, when it weighs power (see [`PlanAp::power`];
/// its `edge`, and `busy`, are filled in after).
fn plan_inputs(live: &Live, radio: &str, used: &[crate::threats::UsedBss], since: Ts, widths: Option<&[i64]>, power: Option<i64>) -> (Vec<PlanAp>, HashMap<String, String>, Vec<Connected>) {
    let state = live.state.as_deref();
    let country = state.map_or(apcfg::DEFAULT_COUNTRY, crate::settings::country);
    // The APs' records in the settings, found once (the first of a MAC listed twice, as `device_doc` finds it).
    let mut docs: HashMap<Mac, &serde_json::Value> = HashMap::new();
    for d in state.into_iter().flat_map(|st| crate::settings::docs(st, "devices")) {
        if let Some(m) = crate::settings::doc_mac(&d["mac"]) {
            docs.entry(m).or_insert(d);
        }
    }
    let aps: Vec<PlanAp> = live
        .devices
        .iter()
        .filter(|(_, d)| d.online)
        .filter_map(|(m, d)| {
            let r = d.snapshot.radios.iter().find(|r| r.radio == radio)?;
            let ch = r.channel?;
            let width = if radio == "ng" { 20 } else { r.bw.unwrap_or(80) };
            let available_at = |w: i64| {
                live.raw_informs.get(m).and_then(|p| {
                    let rt = crate::settings::inform_radio(p, radio)?;
                    let list: Vec<i64> = rt["spectrum_table"]
                        .as_array()?
                        .iter()
                        .filter(|c| radio == "ng" || c["width"].as_i64() == Some(w))
                        .filter_map(|c| c["channel"].as_i64())
                        .collect();
                    (!list.is_empty()).then_some(list)
                })
            };
            let available = available_at(width);
            // As `set_channels` judges a channel: at the width its settings run the radio at, not the one reported.
            let doc = docs.get(m).copied();
            let legal_at = |w: i64| state.zip(doc).and_then(|(st, doc)| crate::settings::legal_channels(country, radio, w, crate::settings::outdoor(st, doc)));
            let at = state.zip(doc).and_then(|(st, doc)| crate::settings::inform_radio(doc, radio).map(|r| crate::settings::radio_width(st, r)));
            let legal = legal_at(at.unwrap_or(width));
            // Other widths, on 5 GHz, up to the widest its radio can do (by its record, as the render caps it).
            let widest = doc.and_then(|doc| crate::settings::inform_radio(doc, radio)).map_or(width, |r| {
                let reported = live.raw_informs.get(m).map_or(&serde_json::Value::Null, |p| &p["radio_table"]);
                crate::settings::RadioCaps::of(r, reported).max_width
            });
            // With the widths weighed, the one its settings run it at too: a move does not
            // narrow it to the one it reports (narrowed for radar, say) for want of another.
            // And, for one whose width Channel AI may change, the width chosen for it, which a
            // plan's narrowing does not overwrite: it may go back to it.
            let auto = doc.and_then(|doc| crate::settings::inform_radio(doc, radio)).filter(|r| r["apctl_width_auto"].as_bool() == Some(true));
            let chosen = auto.and_then(|r| crate::settings::num(&r["apctl_width_max"]));
            // Never wider than the width chosen (else the one set) for one Channel AI changes.
            let most = if auto.is_some() { chosen.or(at).unwrap_or(widest) } else { widest };
            let widest = widest.min(most);
            let width_ok = auto.is_none() || at.is_none_or(|a| a == width) || (width <= most && (chosen == Some(width) || widths.is_some_and(|w| w.contains(&width))));
            // The width chosen even with widths not weighed: a radio a plan narrowed while
            // they were may go back to it.
            let mut alt: Vec<i64> = widths.into_iter().flatten().copied().chain(at.into_iter().filter(|_| widths.is_some())).chain(chosen).collect();
            alt.sort_unstable();
            alt.dedup();
            let alt = alt
                .into_iter()
                .filter(|w| radio == "na" && *w != width && (20..=widest).contains(w))
                .map(|w| (w, legal_at(w), available_at(w)))
                .collect();
            let doc_radio = doc.and_then(|doc| crate::settings::inform_radio(doc, radio));
            // On a wireless uplink on this band (or one whose band is not known).
            let mesh = live.raw_informs.get(m).is_some_and(|p| matches!(crate::settings::uplink(p), crate::settings::Uplink::Wireless(b) if b.is_none_or(|b| b == radio)));
            // Only 5 GHz widths are planned.
            let width_auto = radio == "na" && doc_radio.is_some_and(|r| r["apctl_width_auto"].as_bool() == Some(true));
            let power = doc_radio.zip(power).and_then(|(dr, least)| {
                let mode = dr["tx_power_mode"].as_str().unwrap_or("auto");
                if mode.eq_ignore_ascii_case("disabled") {
                    return None;
                }
                let reported = live.raw_informs.get(m).map_or(&serde_json::Value::Null, |p| &p["radio_table"]);
                let caps = crate::settings::RadioCaps::of(dr, reported);
                let floor = if apcfg::flag(dr, "min_rssi_enabled", false) { crate::settings::num(&dr["min_rssi"]).map_or(DEFAULT_FLOOR, |v| v as f64) } else { DEFAULT_FLOOR };
                // Channel AI's power mode: a custom power it may change (firmware Auto is the AP's own).
                let auto = mode.eq_ignore_ascii_case("custom") && dr["apctl_power_auto"].as_bool() == Some(true);
                let reported = r.tx_power?;
                let set = if mode.eq_ignore_ascii_case("custom") { crate::settings::num(&dr["tx_power"]) } else { None };
                let now = set.unwrap_or(reported);
                // Not under the radio's least (which a firmware or country can raise): what
                // a plan sets is one the radio takes.
                let ceiling = if auto { crate::settings::num(&dr["apctl_power_max"]).unwrap_or(now).max(caps.min_txpower) } else { now };
                Some(Power { auto, now, reported, low: caps.min_txpower.max(least), high: caps.max_txpower, ceiling, floor, edge: None })
            });
            Some(PlanAp { mac: m.to_string(), name: d.snapshot.ap.hostname.clone(), current: block(radio, ch, width), width, clients: r.num_sta, available, legal, alt, demand: 1.0, width_auto, power, busy: 0.0, set_width: at, mesh, uplink: None, width_ok })
        })
        .collect();
    // Our APs' BSSIDs, to separate own signal from neighbours. The rows read are this
    // band's, so a BSSID of ours heard there is its AP's radio on the band.
    let clients: Vec<Connected> = live.clients.values().filter(|v| v.last_seen >= since && v.sample.radio.as_deref() == Some(radio)).map(|v| (v.sample.mac, v.sample.ap_mac)).collect();
    let own = own_bssid_map(live, used);
    let mut aps = aps;
    for ap in aps.iter_mut().filter(|a| a.mesh) {
        let bssid = ap.mac.parse::<Mac>().ok().and_then(|m| live.raw_informs.get(&m)).and_then(|p| p["uplink_bssid"].as_str()).map(str::to_ascii_lowercase);
        ap.uplink = bssid.and_then(|b| own.iter().find(|(o, _)| o.eq_ignore_ascii_case(&b)).map(|(_, m)| m.clone())).filter(|m| *m != ap.mac);
    }
    (with_demand(aps, &clients), own, clients)
}

/// A client's signal on an AP in one hour, as the AP hears it: (AP, client, signal dBm).
type ClientSample = (String, String, f64);

/// Each AP's power at each time (dBm), where known: the last it reported by then. Not a
/// roll-up's hour, which keeps its last (a plan's change just after the night's scans
/// would be): from the raw rows (two days of them), else the last 5-minute bucket ended
/// by then.
fn powers_at(c: &rusqlite::Connection, radio: &str, at: Vec<(String, Ts)>) -> rusqlite::Result<HashMap<(String, Ts), f64>> {
    use rusqlite::OptionalExtension;
    let mut raw = c.prepare("SELECT tx_power FROM radio_stats WHERE mac = ?1 AND radio = ?2 AND ts <= ?3 AND ts >= ?3 - 900 AND tx_power IS NOT NULL ORDER BY ts DESC LIMIT 1")?;
    let mut five = c.prepare("SELECT tx_power FROM radio_stats_5m WHERE mac = ?1 AND radio = ?2 AND ts + 300 <= ?3 AND ts >= ?3 - 3600 AND tx_power IS NOT NULL ORDER BY ts DESC LIMIT 1")?;
    let mut powers = HashMap::new();
    for (mac, ts) in at {
        let params = rusqlite::params![mac, radio, ts];
        let p = match raw.query_row(params, |r| r.get::<_, f64>(0)).optional()? {
            Some(p) => Some(p),
            None => five.query_row(params, |r| r.get::<_, f64>(0)).optional()?,
        };
        if let Some(p) = p {
            powers.insert((mac, ts), p);
        }
    }
    Ok(powers)
}

/// Corrects how loud another of our APs heard each of ours (`neigh`, seen at `seen`) to the
/// power ours has now: a reading kept from before its power changed (the AP hearing it has
/// not scanned since) is as loud as it was. `powers`: each AP's power at each reading.
fn heard_at_power_now(neigh: &mut [NeighborRow], seen: &[Ts], own_bssids: &HashMap<String, String>, aps: &[PlanAp], powers: &HashMap<(String, Ts), f64>) {
    let now: HashMap<&str, f64> = aps.iter().filter_map(|a| Some((a.mac.as_str(), a.power.as_ref()?.reported as f64))).collect();
    for (n, ts) in neigh.iter_mut().zip(seen) {
        let Some(owner) = own_bssids.get(&n.1) else { continue };
        let (Some(&p), Some(&then)) = (now.get(owner.as_str()), powers.get(&(owner.clone(), *ts))) else { continue };
        n.5 = n.5.map(|s| s + p - then);
    }
}

/// Each AP's weakest regular client (on it [`REGULAR_HOURS`] or more this week): its mean
/// signal as the AP hears it, which the AP's own power does not change (what the client
/// hears of it is not known: no measure of it steadies enough). By AP, for those with
/// power known.
fn client_edges(samples: &[ClientSample], aps: &[PlanAp]) -> HashMap<String, f64> {
    let known: HashSet<&str> = aps.iter().filter(|a| a.power.is_some()).map(|a| a.mac.as_str()).collect();
    let mut per: HashMap<(&str, &str), (f64, usize)> = HashMap::new();
    for (ap, client, signal) in samples {
        if !known.contains(ap.as_str()) {
            continue;
        }
        let e = per.entry((ap.as_str(), client.as_str())).or_insert((0.0, 0));
        e.0 += signal;
        e.1 += 1;
    }
    let mut out: HashMap<String, f64> = HashMap::new();
    for ((ap, _), (sum, n)) in per {
        if n >= REGULAR_HOURS {
            let mean = sum / n as f64;
            out.entry(ap.to_string()).and_modify(|e| *e = e.min(mean)).or_insert(mean);
        }
    }
    out
}

/// The power an AP should have, with why, when another than it has: `loudest` is the
/// loudest another of our APs on an overlapping channel hears it (dBm), and who.
/// Lowered (by up to [`POWER_STEP`], not under its `low`) while that AP hears it at
/// [`CONTEND`] or louder, at most [`MOST_BELOW`] under its `ceiling` in all, and no
/// further under it than its weakest regular client is over [`KEEP_ABOVE`] above the
/// floor: every dB lowered is one less its clients hear of it, and how much they heard at
/// the most chosen is taken to be about what the AP hears of them (which can only stop
/// it sooner than the fixed bound); else raised back towards its `ceiling` (by up to the step) as far as
/// the loudest of our APs on an overlapping channel busy half as much (`near`, dBm)
/// would still hear it [`RAISE_MARGIN`] under `CONTEND`. Whole dB, from the power it
/// sends (which the AP may cap under the one set; then not raised: more would not
/// reach the air). Clients never raise it: what they hear of the AP is not known (see
/// [`client_edges`]).
fn power_for(p: &Power, loudest: Option<(f64, &str)>, near: Option<f64>) -> Option<(i64, String)> {
    let whole = |x: f64| x.floor() as i64;
    // A power set over the radio's most (imported, say) counts as its most, so what a
    // plan sets is always one the radio takes.
    let ceiling = p.ceiling.min(p.high);
    let now = p.now.min(p.high);
    if now > ceiling {
        return Some((ceiling, format!("the most chosen for it is {ceiling} dBm")));
    }
    let sent = now.min(p.reported);
    if let Some((heard, by)) = loudest.filter(|(h, _)| *h >= CONTEND) {
        // How far under the most chosen it sends already, counted from that most each night
        // alike: an AP that sends less than set (a cap, which a lower power set hides
        // again) is lowered that much less, erring on its clients' side.
        let below = ceiling - sent;
        let margin = p.edge.map_or(i64::MAX, |e| whole(e - (p.floor + KEEP_ABOVE)));
        let needed = whole(heard - CONTEND) + 1;
        let d = POWER_STEP.min(needed).min(sent - p.low).min(MOST_BELOW - below).min(margin - below);
        return (d >= 1).then(|| (sent - d, format!("{by} hears it at {heard:.0} dBm on its channel")));
    }
    if sent < now {
        return None;
    }
    let room = near.map_or(i64::MAX, |heard| whole(CONTEND - RAISE_MARGIN - heard));
    let d = POWER_STEP.min(ceiling - now).min(room);
    (d >= 1).then(|| (now + d, format!("back towards the {ceiling} dBm chosen: no busy AP of yours would hear it at {:.0} dBm or louder", CONTEND - RAISE_MARGIN)))
}

/// Each AP's demand (see [`PlanAp::demand`]): the clients it served this week (as
/// last seen), against the AP that served most; with none anywhere, 1.
fn with_demand(mut aps: Vec<PlanAp>, clients: &[Connected]) -> Vec<PlanAp> {
    let served: Vec<usize> = aps.iter().map(|ap| clients.iter().filter(|(_, on)| on.to_string() == ap.mac).count()).collect();
    let most = served.iter().copied().max().unwrap_or(0);
    for (ap, n) in aps.iter_mut().zip(served) {
        ap.demand = if most == 0 { 1.0 } else { 0.25 + 0.75 * n as f64 / most as f64 };
    }
    aps
}

type NeighborRow = (String, String, Option<String>, Option<f64>, Option<f64>, Option<f64>);
/// A client of the band, and the AP it was last on.
type Connected = (Mac, Mac);
/// Per AP, a figure per channel block measured.
type PerBlock = Vec<Vec<(Block, f64)>>;
/// Per AP, its scans' utilization per channel block scanned: none where the scan has none
/// or it is left out (see `not_own_air`).
type Scanned = Vec<Vec<(Block, Option<f64>)>>;

/// The utilization an AP's scans found in block `b` (see [`measured_load`]). A scan
/// within it that has none (or has it left out) counts as what the AP measured
/// serving on a block holding it (`realized`), if it did; where nothing within it
/// has a figure then, the overlapping channels' (on 2.4 GHz; on 5 GHz blocks only
/// touch, so nothing, which counts as 0 as it always has).
fn scanned_util(b: &Block, rows: &[(Block, Option<f64>)], realized: &[Realized]) -> f64 {
    let figure = |sb: &Block, u: Option<f64>| u.or_else(|| realized.iter().filter(|r| inside(sb, &r.block)).map(|r| r.load).reduce(f64::max));
    let is_within = |sb: &Block| b.lo <= sb.lo && sb.hi <= b.hi;
    let within: Vec<f64> = rows.iter().filter(|(sb, _)| is_within(sb)).filter_map(|(sb, u)| figure(sb, *u)).collect();
    if !within.is_empty() {
        return within.iter().sum::<f64>() / within.len() as f64;
    }
    let some: Vec<(Block, f64)> = rows.iter().filter_map(|(sb, u)| Some((*sb, (*u)?))).collect();
    measured_load(b, &some)
}
type SpectrumRow = (String, i64, Option<i64>, Option<f64>, Option<f64>);

/// The plan Channel AI applies, in which only APs whose width is auto may change
/// width; with, for each other AP that would be better at another width, that
/// width as a hint (from the plan in which every AP may change width).
#[allow(clippy::too_many_arguments)] // as plan_channels
fn plans_with_hints(
    radio: String,
    dfs: bool,
    allowed: Option<Vec<i64>>,
    pinned: HashSet<Mac>,
    aps: Vec<PlanAp>,
    own_bssids: HashMap<String, String>,
    neigh: Vec<NeighborRow>,
    measured: Measured,
) -> Plan {
    let hinted = aps.iter().any(|a| !a.width_auto && !a.alt.is_empty());
    let all = hinted.then(|| (aps.clone(), own_bssids.clone(), neigh.clone(), measured.clone()));
    let applicable: Vec<PlanAp> = aps.into_iter().map(|a| if a.width_auto { a } else { PlanAp { alt: vec![], ..a } }).collect();
    let mut plan = plan_channels(radio.clone(), dfs, allowed.clone(), pinned.clone(), applicable, own_bssids, neigh, measured);
    if let Some((aps, own_bssids, neigh, measured)) = all {
        let what_if = plan_channels(radio, dfs, allowed, pinned, aps, own_bssids, neigh, measured);
        for (e, w) in plan.plan.iter_mut().zip(what_if.plan) {
            // Only where the what-if changes its width (an AP it leaves alone has the one it
            // reports), to another than the one set (the one reported may differ from it).
            if !e.width_auto && !e.pinned && w.suggested_width != e.width && w.suggested_width != e.set_width {
                e.width_hint = Some(w.suggested_width);
            }
        }
    }
    plan
}

/// The greedy search behind [`compute_plan`], on data copied out of `live`.
/// APs are known by their place in `aps`.
#[allow(clippy::too_many_arguments)] // the inputs of one computation, passed once
fn plan_channels(
    radio: String,
    dfs: bool,
    allowed: Option<Vec<i64>>,
    pinned: HashSet<Mac>,
    aps: Vec<PlanAp>,
    own_bssids: HashMap<String, String>,
    neigh: Vec<NeighborRow>,
    measured: Measured,
) -> Plan {
    let n = aps.len();
    let index: HashMap<&str, usize> = aps.iter().enumerate().map(|(i, a)| (a.mac.as_str(), i)).collect();
    // AP-to-AP signal (strongest seen either way), and what each AP hears of the neighbours.
    let mut ap_signal: Vec<Vec<Option<f64>>> = vec![vec![None; n]; n];
    // And as heard: `hears[a][b]`, how loud AP `a` hears AP `b` (for power).
    let mut hears: Vec<Vec<Option<f64>>> = vec![vec![None; n]; n];
    let mut heard: Vec<Vec<Heard>> = (0..n).map(|_| Vec::new()).collect();
    for (heard_by, bssid, essid, cf, bw, sig) in neigh {
        let Some(&by) = index.get(heard_by.as_str()) else { continue };
        match own_bssids.get(&bssid) {
            Some(owner) => {
                if let (Some(sig), Some(&of)) = (sig, index.get(owner.as_str())) {
                    let e = &mut hears[by][of];
                    *e = Some(e.map_or(sig, |s| s.max(sig)));
                    for (a, b) in [(by, of), (of, by)] {
                        let e = &mut ap_signal[a][b];
                        *e = Some(e.map_or(sig, |s| s.max(sig)));
                    }
                }
            }
            None => {
                let (Some(cf), Some(signal)) = (cf, sig) else { continue };
                let half = bw.unwrap_or(20.0) / 2.0;
                heard[by].push(Heard { essid, lo: cf - half, hi: cf + half, signal });
            }
        }
    }
    // What each AP's scans measured: a scanned channel costs half its utilization (%)
    // and half its interference's weight.
    let (mut busy, mut interf): (Scanned, PerBlock) = ((0..n).map(|_| Vec::new()).collect(), (0..n).map(|_| Vec::new()).collect());
    for (m, ch, width, interference, util) in measured.scans {
        let Some(&i) = index.get(m.as_str()) else { continue };
        let b = block(&radio, ch, width.unwrap_or(20));
        // A figure the scan has not (or that is left out, see `not_own_air`) is no 0.
        busy[i].push((b, util));
        interf[i].extend(interference.map(|x| (b, weight(x))));
    }
    let realized: Vec<&[Realized]> = aps.iter().map(|a| measured.realized.get(&a.mac).map_or(&[][..], Vec::as_slice)).collect();
    // What AP `i` would find of others' use of block `b`. What it measured serving
    // there (`cu_interf`, a share of airtime as utilization is) stands for the
    // utilization half. A scan of the block it is on hears its own network and
    // clients as well, so there only what it measured serving counts (now, else this
    // week): with no interference half, which leans to staying. Elsewhere the scan,
    // its utilization raised to what it measured there this week, if more: a scan
    // is a minute at night. What it measured serving a block counts for the blocks
    // within it too (at a width it no longer has).
    // As (the airtime in use, %; the interference's weight), each counting half.
    let air = |i: usize, b: &Block| -> (f64, f64) {
        let served = |now: bool| realized[i].iter().filter(|r| r.now == now && inside(b, &r.block)).map(|r| r.load).reduce(f64::max);
        if same_block(b, &aps[i].current)
            && let Some(load) = served(true).or_else(|| served(false))
        {
            return (load, 0.0);
        }
        let util = scanned_util(b, &busy[i], realized[i]);
        (served(false).map_or(util, |s| s.max(util)), measured_load(b, &interf[i]))
    };
    // Each AP's candidate blocks, worked out once: among the allowed ones, only
    // those the AP lists and the country allows it, so that the plan can be applied.
    // At its own width, and at each other width it may have (where its own list of
    // blocks, which is for its own width, says nothing).
    let cands: Vec<Vec<Block>> = aps
        .iter()
        .map(|ap| {
            let at = |w: i64, available: Option<&[i64]>, legal: Option<&[i64]>| {
                let mut c = match &allowed {
                    Some(a) => allowed_blocks(&radio, w, a),
                    None => candidates(&radio, w, dfs, available, legal),
                };
                c.retain(|b| available.is_none_or(|a| a.contains(&b.primary)) && legal.is_none_or(|l| l.contains(&b.primary)));
                c
            };
            let mut c = at(ap.width, ap.available.as_deref(), ap.legal.as_deref());
            if ap.width_auto && !ap.alt.is_empty() && !ap.width_ok {
                c.retain(|b| same_block(b, &ap.current));
            }
            for (w, legal, available) in &ap.alt {
                c.extend(at(*w, available.as_deref(), legal.as_deref()));
            }
            c
        })
        .collect();
    let is_pinned: Vec<bool> = aps.iter().map(|ap| ap.mac.parse().is_ok_and(|m: Mac| pinned.contains(&m))).collect();
    // What AP `i` would put up with on block `b`, the others placed as in `placed`
    // (its own entry there is ignored), with (weight, reason) per contribution when `why`.
    // The widest width each AP may have (that it has a channel block at), and what being
    // narrower costs it: none for an AP with no other width to have, nor for one the
    // plan leaves where it is.
    let widest: Vec<i64> = (0..n).map(|i| if is_pinned[i] { aps[i].width } else { cands[i].iter().map(|b| b.width).chain([aps[i].width]).max().unwrap_or(aps[i].width) }).collect();
    let narrower = |i: usize, w: i64| WIDTH_GAIN * aps[i].demand * (widest[i] as f64 / w.max(20) as f64).log2().max(0.0);
    let contributions = |i: usize, b: &Block, placed: &[Block], mut why: Option<&mut Vec<(f64, String)>>| -> f64 {
        let mut total = narrower(i, b.width);
        if total > 0.0
            && let Some(why) = why.as_deref_mut()
        {
            why.push((total, format!("only {} of {} MHz", b.width, widest[i])));
        }
        for h in &heard[i] {
            if overlap(b, h.lo, h.hi) {
                let w = weight(h.signal);
                total += w;
                if let Some(why) = why.as_deref_mut() {
                    why.push((w, format!("{} ({:.0} dBm)", h.essid.as_deref().unwrap_or("hidden network"), h.signal)));
                }
            }
        }
        for (o, ob) in placed.iter().enumerate() {
            if o == i || !overlap(b, ob.lo, ob.hi) {
                continue;
            }
            let sig = ap_signal[i][o].unwrap_or(-75.0);
            let w = 2.0 * weight(sig);
            total += w;
            if let Some(why) = why.as_deref_mut() {
                why.push((w, format!("your AP {} ({sig:.0} dBm)", aps[o].name.as_deref().unwrap_or(&aps[o].mac))));
            }
        }
        let (busy, interference) = air(i, b);
        if let Some(why) = why {
            // Shown after "hears", as the networks are; only what weighs a point or more.
            why.extend([(busy * 0.5, format!("the air busy {busy:.0}% of the time")), (interference * 0.5, format!("interference at {:.0} dBm", interference - 95.0))].into_iter().filter(|r| r.0 >= 1.0));
        }
        total + busy * 0.5 + interference * 0.5
    };
    let cost = |i: usize, b: &Block, placed: &[Block]| contributions(i, b, placed, None);
    // The cost with the four biggest reasons, for the plan shown.
    let explain = |i: usize, b: &Block, placed: &[Block]| -> (f64, Vec<String>) {
        let mut reasons = Vec::new();
        let total = contributions(i, b, placed, Some(&mut reasons));
        reasons.sort_by(|a, b| b.0.total_cmp(&a.0));
        (total, reasons.into_iter().take(4).map(|r| r.1).collect())
    };
    // Greedy: busiest AP first, then a second pass with everyone placed.
    let greedy = |movers: &[usize], mut placed: Vec<Block>| -> Vec<Block> {
        for _ in 0..2 {
            for &i in movers {
                if let Some((_, b)) = cands[i].iter().map(|b| (cost(i, b, &placed), *b)).min_by(|a, b| a.0.total_cmp(&b.0)) {
                    placed[i] = b;
                }
            }
        }
        placed
    };
    let mut order: Vec<usize> = (0..n).filter(|i| !is_pinned[*i]).collect();
    order.sort_by_key(|i| -aps[*i].clients);
    let current: Vec<Block> = aps.iter().map(|a| a.current).collect();
    // APs that must move: their channel is not one the settings allow (the
    // whole block at a wider width) or the country allows, and there is one
    // that is. A channel the planner would not pick itself (13, 165) may stay.
    let must: Vec<bool> = aps
        .iter()
        .enumerate()
        .map(|(i, ap)| {
            let allowed_here = allowed.as_ref().is_none_or(|a| allowed_blocks(&radio, ap.width, a).iter().any(|b| same_block(b, &ap.current)));
            let legal_here = ap.legal.as_ref().is_none_or(|l| l.contains(&ap.current.primary));
            !is_pinned[i] && !cands[i].is_empty() && !(allowed_here && legal_here)
        })
        .collect();
    let moved = |plan: &[Block], i: usize| plan[i].primary != current[i].primary || plan[i].width != current[i].width;
    // An AP left at the width already set (which the one it reports may differ from:
    // narrowed for radar, say) in a block holding its channel stays as it is, in the plan
    // and its totals: it goes back to that block by itself (on its own channel, which
    // the block's first, as a plan names it, need not be).
    let at_set = |b: &Block, i: usize| b.width == aps[i].set_width.unwrap_or(aps[i].width) && (b.primary == current[i].primary || (radio == "na" && parts(b).any(|c| c == current[i].primary)));
    let settle = |mut plan: Vec<Block>| -> Vec<Block> {
        for i in 0..n {
            if (plan[i].width != current[i].width || plan[i].primary != current[i].primary) && at_set(&plan[i], i) {
                plan[i] = current[i];
            }
        }
        plan
    };
    // Every other AP moves only when clearly better off (by more than 20%,
    // and 5) with the others where the plan leaves them. A move given up can
    // spoil another (an AP taking a channel that one was to leave), so they
    // are judged again, the worst given up first, until every move left pays.
    let total = |m: &[Block]| -> f64 { m.iter().enumerate().map(|(i, b)| cost(i, b, m)).sum() };
    // Moving one AP at a time, no AP narrows alone where narrowing pays only when
    // all do (two sharing one block, each half of it): so the search also starts
    // from every AP at each width it may have (in the block of its channel now), and
    // the best of those plans is kept.
    let mut levels: Vec<i64> = aps.iter().flat_map(|a| a.alt.iter().map(|(w, _, _)| *w)).collect();
    levels.sort_unstable();
    levels.dedup();
    let starts = levels.into_iter().map(|w| {
        (0..n)
            .map(|i| {
                let narrower = block(&radio, current[i].primary, w.min(widest[i]));
                let ok = !is_pinned[i] && cands[i].iter().any(|c| same_block(c, &narrower) && c.width == narrower.width);
                if ok { cands[i].iter().copied().find(|c| same_block(c, &narrower) && c.width == narrower.width).unwrap_or(current[i]) } else { current[i] }
            })
            .collect::<Vec<Block>>()
    });
    let mut fin = settle(greedy(&order, current.clone()));
    for start in starts {
        let plan = settle(greedy(&order, start));
        if total(&plan) < total(&fin) {
            fin = plan;
        }
    }
    loop {
        let worst = (0..n)
            .filter(|&i| !must[i] && moved(&fin, i))
            .map(|i| (cost(i, &fin[i], &fin) + 5.0 - cost(i, &current[i], &fin) * 0.8, i))
            .filter(|(short, _)| *short >= 0.0)
            .max_by(|a, b| a.0.total_cmp(&b.0));
        let Some((_, i)) = worst else { break };
        fin[i] = current[i];
    }
    // The other moves are made only when the plan is better overall by more
    // than 10% than making just the ones that must be made.
    let must_order: Vec<usize> = order.iter().copied().filter(|i| must[*i]).collect();
    let forced = if must_order.is_empty() { current.clone() } else { settle(greedy(&must_order, current.clone())) };
    let current_total = total(&current);
    let optional = (0..n).any(|i| !must[i] && moved(&fin, i));
    if !(optional && total(&fin) * 1.1 < total(&forced)) {
        fin = forced;
    }
    // A plan that moves nothing suggests leaving every AP where it is, and is scored as that.
    let accepted = (0..n).any(|i| moved(&fin, i));
    let suggested_total = if accepted { total(&fin) } else { current_total };
    let evict: Vec<Option<bool>> = (0..n).map(|i| moved(&fin, i).then_some(must[i])).collect();
    // Power, with the APs where the plan puts them: how loud each other AP on an
    // overlapping channel hears this one, where both are busy (two that are not lose
    // little air to each other, while a lower power costs their clients signal). Where
    // only the other way round was heard, that signal, less the other's power and plus
    // this one's (the path is the same).
    let power_of = |i: usize| aps[i].power.as_ref().map(|p| p.reported as f64);
    let names: Vec<String> = aps.iter().map(|a| format!("{} (busy {:.0}% of the time)", a.name.as_deref().unwrap_or(&a.mac), a.busy)).collect();
    let power: Vec<Option<(i64, String)>> = (0..n)
        .map(|i| {
            let p = aps[i].power.as_ref().filter(|_| !is_pinned[i])?;
            // The uplink of an AP on a wireless one is never lowered (a mesh link weakened
            // would cost every client behind it), nor is any AP lowered for one on a wireless
            // uplink, as the official controller leaves both ends of a mesh link alone.
            // Raised it may be: more power costs the link nothing. Where the uplink is not
            // found, any AP that one hears, or that hears it, may be it.
            let uplink_of_mesh = (0..n).any(|o| {
                o != i
                    && aps[o].mesh
                    && match &aps[o].uplink {
                        Some(up) => *up == aps[i].mac,
                        None => hears[o][i].is_some() || hears[i][o].is_some(),
                    }
            });
            let loudest_busy = |busy: f64| {
                (0..n)
                    .filter(|&o| o != i && !aps[o].mesh && overlap(&fin[i], fin[o].lo, fin[o].hi) && aps[i].busy >= busy && aps[o].busy >= busy)
                    .filter_map(|o| {
                        let sig = hears[o][i].or_else(|| hears[i][o].map(|s| s - power_of(o).unwrap_or(p.reported as f64) + p.reported as f64))?;
                        Some((sig, names[o].as_str()))
                    })
                    .max_by(|a, b| a.0.total_cmp(&b.0))
            };
            power_for(p, loudest_busy(BUSY).filter(|_| !uplink_of_mesh), loudest_busy(BUSY / 2.0).map(|(s, _)| s))
        })
        .collect();
    let plan: Vec<PlanEntry> = aps
        .iter()
        .enumerate()
        .map(|(i, ap)| {
            let (cur_score, cur_reasons) = explain(i, &ap.current, &current);
            // Staying on its channel at the width already set (which the one reported may
            // differ from) is nothing to change.
            let set_width = ap.set_width.unwrap_or(ap.width);
            let change = evict[i].is_some() && !at_set(&fin[i], i);
            // The reasons for a suggestion are only shown for an AP that moves.
            let (sug_score, sug_reasons) = if change { explain(i, &fin[i], &fin) } else { (cost(i, &fin[i], &fin), Vec::new()) };
            let auto = ap.power.as_ref().is_some_and(|p| p.auto);
            let new_power = power[i].as_ref().map(|(p, _)| *p);
            PlanEntry {
                mac: ap.mac.clone(),
                name: ap.name.clone(),
                width: ap.width,
                clients: ap.clients,
                current_channel: ap.current.primary,
                current_score: cur_score.round(),
                current_reasons: cur_reasons,
                suggested_channel: fin[i].primary,
                suggested_width: fin[i].width,
                width_auto: ap.width_auto && !ap.alt.is_empty(),
                set_width,
                width_hint: None,
                suggested_score: sug_score.round(),
                suggested_reasons: sug_reasons,
                tx_power: ap.power.as_ref().map(|p| p.now),
                power_auto: auto,
                suggested_power: new_power.filter(|_| auto),
                power_hint: new_power.filter(|_| !auto),
                power_reason: power[i].as_ref().map(|(_, why)| why.clone()),
                change,
                pinned: is_pinned[i],
                not_allowed: evict[i].unwrap_or(false),
            }
        })
        .collect();
    Plan { allowed, plan, current_total: current_total.round(), suggested_total: suggested_total.round() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plan moves an AP: it is worth applying.
    fn accepted(plan: &Plan) -> bool {
        plan.plan.iter().any(|p| p.change)
    }

    #[test]
    fn channel_blocks_and_overlap() {
        let b = block("na", 44, 80); // 36-48 block
        assert_eq!((b.lo, b.hi), (5170.0, 5250.0));
        assert_eq!(block("na", 36, 80).lo, b.lo, "same 80 MHz block");
        assert!(overlap(&b, 5210.0 - 10.0, 5210.0 + 10.0));
        assert!(!overlap(&b, 5290.0 - 40.0, 5290.0 + 40.0), "52-64 block is next door");
        let one = block("ng", 1, 20);
        assert!(overlap(&one, 2427.0 - 10.0, 2427.0 + 10.0), "channel 4 overlaps 1");
        assert!(!overlap(&one, 2437.0 - 10.0, 2437.0 + 10.0), "channel 6 does not");
        assert_eq!(candidates("na", 80, false, None, None).len(), 2, "generic: 36-48 and 149-161 without DFS");
        assert_eq!(candidates("na", 80, true, None, None).len(), 6);
        assert_eq!(candidates("ng", 20, false, None, None).iter().map(|b| b.primary).collect::<Vec<_>>(), vec![1, 6, 11]);
        // What a U6-Mesh in Germany lists at 80 MHz: 36, 52, 100, 116.
        let eu = [36, 52, 100, 116];
        assert_eq!(candidates("na", 80, false, Some(&eu), None).iter().map(|b| b.primary).collect::<Vec<_>>(), vec![36]);
        assert_eq!(candidates("na", 80, true, Some(&eu), None).len(), 4);
        // At 160 MHz without DFS, no block with a DFS part: 36-64 holds 52-64, and the generic 36 too.
        assert!(candidates("na", 160, false, Some(&[36, 100]), None).is_empty());
        assert_eq!(candidates("na", 160, true, Some(&[36, 100]), None).len(), 2);
        // The generic 160 MHz blocks are 36-64 and 100-128, and 149-177 only where 165-177 (UNII-4) are known legal.
        let primaries = |dfs: bool, legal: Option<&[i64]>| candidates("na", 160, dfs, None, legal).iter().map(|b| b.primary).collect::<Vec<_>>();
        let (eu160, unii4) = (crate::settings::legal_channels(276, "na", 160, false).unwrap(), (36..=144).step_by(4).chain((149..=177).step_by(4)).collect::<Vec<i64>>());
        assert_eq!((primaries(false, None), primaries(false, Some(&eu160)), primaries(true, None), primaries(true, Some(&eu160))), (vec![], vec![], vec![36, 100], vec![36, 100]));
        assert_eq!((primaries(false, Some(&unii4)), primaries(true, Some(&unii4))), (vec![149], vec![36, 100, 149]));
        // Allowed lists (Channel AI): a wide block needs every 20 MHz part allowed.
        let low = [36, 40, 44, 48];
        assert_eq!(allowed_blocks("na", 40, &low).iter().map(|b| b.primary).collect::<Vec<_>>(), vec![36, 44]);
        assert_eq!(allowed_blocks("na", 80, &low).iter().map(|b| b.primary).collect::<Vec<_>>(), vec![36]);
        assert!(allowed_blocks("na", 160, &low).is_empty(), "36-64 needs 52-64 too");
        assert_eq!(allowed_blocks("na", 80, &[36, 40, 44]).len(), 0);
        assert_eq!(allowed_blocks("ng", 20, &[1, 6, 11]).len(), 3);
    }

    #[test]
    fn only_the_aps_online_are_planned() {
        let mut live = Live::default();
        for (n, online) in [(1, true), (2, false)] {
            let mac: Mac = format!("02:00:00:00:00:0{n}").parse().unwrap();
            let p = serde_json::json!({ "mac": mac.to_string(), "hostname": format!("AP{n}"), "radio_table": [{ "name": "wifi0", "radio": "ng" }],
                "vap_table": [{ "name": "ath0", "radio": "ng", "channel": 6, "bssid": format!("02:00:00:00:01:0{n}"), "essid": "Home" }] });
            let snapshot = crate::model::parse(1000, &p).unwrap();
            live.devices.insert(mac, crate::engine::DeviceView { snapshot, online, last_seen: 1000, interval: 10, last_full_inform: 1000, last_config_push: None });
        }
        // Used lately but not live: an AP down since before a restart, and a removed SSID of AP1's;
        // the live VAP's AP wins over a stale record of its BSSID.
        let used: Vec<crate::threats::UsedBss> = [("02:00:00:00:01:03", "02:00:00:00:00:03"), ("02:00:00:00:01:04", "02:00:00:00:00:01"), ("02:00:00:00:01:02", "02:00:00:00:00:09"), ("02:00:00:00:01:05", "")]
            .map(|(b, a)| (b.to_string(), a.to_string(), Some("Home".to_string())))
            .into();
        // Clients: one on the band connected now, one gone since the week began (as a hub
        // reconnecting is), one last seen before, and one on the other band.
        for (n, radio, connected, last_seen) in [(1, "ng", true, 1000), (2, "ng", false, 900), (3, "ng", false, 100), (4, "na", true, 1000)] {
            let sample = crate::model::ClientSample { mac: format!("00:11:22:33:44:0{n}").parse().unwrap(), ap_mac: "02:00:00:00:00:01".parse().unwrap(), radio: Some(radio.into()), ..Default::default() };
            live.put_client(crate::engine::ClientView { sample: std::sync::Arc::new(sample), connected, first_seen: 0, last_seen, assoc_start: None, tx_retry_pct: None });
        }
        let (_, _, clients) = plan_inputs(&live, "ng", &used, 500, None, None);
        assert_eq!(clients.iter().map(|c| c.0.to_string()).collect::<Vec<_>>(), ["00:11:22:33:44:01", "00:11:22:33:44:02"]);
        let (aps, own, _) = plan_inputs(&live, "ng", &used, 0, None, None);
        assert_eq!(aps.iter().map(|a| (a.mac.as_str(), a.current.primary)).collect::<Vec<_>>(), [("02:00:00:00:00:01", 6)], "the offline AP is not moved");
        // Its BSSID is still ours, so what the others hear of it is no neighbour; with no AP to
        // place in the plan, it steers nothing either. So do the used ones.
        assert_eq!(own.get("02:00:00:00:01:02").map(String::as_str), Some("02:00:00:00:00:02"));
        assert_eq!((own.get("02:00:00:00:01:03").map(String::as_str), own.get("02:00:00:00:01:04").map(String::as_str)), (Some("02:00:00:00:00:03"), Some("02:00:00:00:00:01")));
        assert!(!own.contains_key("02:00:00:00:01:05"), "a BSSID with no AP is no AP's");
        let heard = |bssid: &str| ("02:00:00:00:00:01".to_string(), bssid.to_string(), Some("Home".to_string()), Some(2437.0), Some(20.0), Some(-40.0));
        let neigh = vec![heard("02:00:00:00:01:02"), heard("02:00:00:00:01:03")];
        let plan = plan_channels("ng".into(), false, None, HashSet::new(), aps, own, neigh, Measured::default());
        assert!(plan.plan.iter().all(|p| p.current_reasons.is_empty()), "{plan:?}");
    }

    #[test]
    fn two_aps_that_hear_each_other_are_split() {
        let ap = |mac: &str, ch: i64, clients: i64| PlanAp { mac: mac.into(), name: Some(format!("AP {mac}")), current: block("ng", ch, 20), width: 20, clients, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
        let aps = vec![ap("a", 6, 5), ap("b", 6, 1)];
        let own = HashMap::from([("bss-a".to_string(), "a".to_string()), ("bss-b".to_string(), "b".to_string())]);
        // Each hears the other loudly, and "a" hears a neighbour on channel 1.
        let neigh = vec![
            ("a".to_string(), "bss-b".to_string(), None, None, None, Some(-50.0)),
            ("b".to_string(), "bss-a".to_string(), None, None, None, Some(-50.0)),
            ("a".to_string(), "x".to_string(), Some("Next door".to_string()), Some(2412.0), Some(20.0), Some(-60.0)),
        ];
        let plan = plan_channels("ng".into(), false, None, HashSet::new(), aps, own, neigh, Measured::default());
        assert!(accepted(&plan), "{plan:?}");
        let ch: HashMap<&str, i64> = plan.plan.iter().map(|p| (p.mac.as_str(), p.suggested_channel)).collect();
        assert_ne!(ch["a"], ch["b"]);
        assert_ne!(ch["a"], 1, "a keeps off its neighbour");
        let a = plan.plan.iter().find(|p| p.mac == "a").unwrap();
        assert_eq!(a.current_reasons, ["your AP AP b (-50 dBm)"]);
    }

    #[test]
    fn plans_use_only_channels_the_ap_lists_and_may_use_where_it_stands() {
        // Channel AI allows every channel Germany has at 80 MHz, DFS included.
        let allowed = crate::settings::legal_channels(276, "na", 80, false);
        let ap = |mac: &str, clients: i64, available: Option<Vec<i64>>, outdoor: bool| PlanAp {
            mac: mac.into(), name: None, current: block("na", 36, 80), width: 80, clients, available,
            legal: crate::settings::legal_channels(276, "na", 80, outdoor), alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true,
        };
        // "in" hears a loud neighbour on 36-48 and lists only 36 and 116; without its list it would take 52.
        // "out" is outdoors, where 36-64 are not allowed, so it must leave 36.
        let aps = vec![ap("in", 5, Some(vec![36, 116]), false), ap("out", 1, None, true)];
        let neigh = vec![("in".to_string(), "x".to_string(), Some("Next door".to_string()), Some(5210.0), Some(80.0), Some(-40.0))];
        let plan = plan_channels("na".into(), true, allowed, HashSet::new(), aps, HashMap::new(), neigh, Measured::default());
        assert!(accepted(&plan), "{plan:?}");
        let to: HashMap<&str, (i64, bool)> = plan.plan.iter().map(|p| (p.mac.as_str(), (p.suggested_channel, p.not_allowed))).collect();
        assert_eq!((to["in"], to["out"]), ((116, false), (100, true)));
    }

    /// A 2.4 GHz AP for a plan: hearing no AP of ours, so taken to be 75 dBm from each.
/// Two 5 GHz APs, "a" on 36 and "b" on 44, both at 80 MHz in the one 80 MHz block
    /// the settings allow (36-48), that may also have 20 or 40 MHz, hearing each other
    /// at `signal`; with these demands. Their plan.
    /// Two APs at 80 MHz in the only block allowed, hearing each other at `signal`;
    /// `auto`: whether each one's width is auto.
    fn sharing_one_block_as(signal: f64, demand: [f64; 2], auto: [bool; 2]) -> Plan {
        let ap = |mac: &str, ch: i64, demand: f64, width_auto: bool| PlanAp {
            mac: mac.into(), name: None, current: block("na", ch, 80), width: 80, clients: 3, available: None, legal: None,
            alt: vec![(20, None, None), (40, None, None)], demand, width_auto, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true,
        };
        let own: HashMap<String, String> = [("bssid-a", "a"), ("bssid-b", "b")].map(|(b, m)| (b.to_string(), m.to_string())).into();
        // Each hears the other's network on its 80 MHz block (centre 5210).
        let heard = |by: &str, of: &str| (by.to_string(), format!("bssid-{of}"), Some("Home".to_string()), Some(5210.0), Some(80.0), Some(signal));
        let allowed = Some(vec![36, 40, 44, 48]);
        let aps = vec![ap("a", 36, demand[0], auto[0]), ap("b", 44, demand[1], auto[1])];
        plans_with_hints("na".into(), false, allowed, HashSet::new(), aps, own, vec![heard("a", "b"), heard("b", "a")], Measured::default())
    }

    fn sharing_one_block(signal: f64, demand: [f64; 2]) -> Plan {
        sharing_one_block_as(signal, demand, [true, true])
    }

    #[test]
    fn one_of_our_aps_as_heard_is_taken_at_its_power_now() {
        // B heard A at -74 when A had 23 dBm; A has 20 now: -77. A reading of an hour with no
        // power known, and one of a network not ours, are as they were.
        let ap = |mac: &str| PlanAp { power: Some(Power { reported: 20, ..pw(20, None) }), ..ng_ap(mac, 1, 1) };
        let row = |bssid: &str, sig: f64| ("b".to_string(), bssid.to_string(), None, None, None, Some(sig));
        let mut neigh = vec![row("a1", -74.0), row("a1", -74.0), row("n1", -60.0)];
        let own = HashMap::from([("a1".to_string(), "a".to_string())]);
        let powers = HashMap::from([(("a".to_string(), 7300), 23.0)]);
        heard_at_power_now(&mut neigh, &[7200 + 100, 3600, 7200], &own, &[ap("a"), ap("b")], &powers);
        assert_eq!(neigh.iter().map(|n| n.5).collect::<Vec<_>>(), [Some(-77.0), Some(-74.0), Some(-60.0)]);
    }

    #[test]
    fn the_power_at_a_reading_is_the_last_reported_by_then_not_its_hours_last() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE radio_stats (mac TEXT, radio TEXT, ts INTEGER, tx_power REAL);
             CREATE TABLE radio_stats_5m (mac TEXT, radio TEXT, ts INTEGER, tx_power REAL);
             -- Raw: 23 dBm until 03:18, when a plan set 20; the 5-minute buckets as rolled up.
             INSERT INTO radio_stats VALUES ('a', 'na', 11400, 23), ('a', 'na', 11880, 20);
             INSERT INTO radio_stats_5m VALUES ('a', 'na', 11400, 23), ('a', 'na', 11700, 20), ('b', 'na', 10800, 17), ('b', 'na', 11100, 14);",
        )
        .unwrap();
        // Read at 03:15: 23, not the 20 the hour ends on. Past the raw rows: the bucket ended
        // by then (03:05-03:10 for a reading at 03:12).
        let powers = powers_at(&c, "na", vec![("a".into(), 11700), ("b".into(), 11520), ("b".into(), 4000)]).unwrap();
        assert_eq!(powers, HashMap::from([(("a".to_string(), 11700), 23.0), (("b".to_string(), 11520), 14.0)]));
    }

    /// [`power_for`] with the same AP heard loudest busy or half busy.
    fn pf(p: &Power, loudest: Option<(f64, &str)>) -> Option<(i64, String)> {
        power_for(p, loudest, loudest.map(|(h, _)| h))
    }

    fn pw(now: i64, edge: Option<f64>) -> Power {
        Power { auto: true, now, reported: now, low: 12, high: 23, ceiling: now, floor: DEFAULT_FLOOR, edge }
    }

    #[test]
    fn power_is_lowered_while_another_ap_on_its_channel_hears_it_loudly_and_its_clients_allow() {
        let new = |p: Power, heard: f64| pf(&p, Some((heard, "Hall"))).map(|(p, _)| p);
        assert_eq!(pf(&pw(20, None), Some((-75.0, "Hall"))), Some((17, "Hall hears it at -75 dBm on its channel".into())), "3 dB at most");
        assert_eq!(new(pw(20, None), -81.5), Some(19), "only as far as below -82");
        assert_eq!(new(pw(20, None), -83.0), None, "not heard loudly enough");
        assert_eq!(new(pw(13, None), -70.0), Some(12), "not under 12 dBm");
        assert_eq!(new(pw(9, None), -70.0), None, "already under it (set by hand): kept");
        // At most 6 dB under the most chosen in all.
        let upto = |now: i64, ceiling: i64| Power { ceiling, ..pw(now, None) };
        assert_eq!(new(upto(20, 23), -70.0), Some(17));
        assert_eq!(new(upto(18, 23), -70.0), Some(17), "a dB left");
        assert_eq!(new(upto(17, 23), -70.0), None);
        // No further under it than its weakest client is over 9 dB above the -80 floor: at
        // -68, 3 dB; at -70, one; at -71 or under, none.
        assert_eq!(new(pw(20, Some(-68.0)), -70.0), Some(17));
        assert_eq!(new(pw(20, Some(-70.0)), -70.0), Some(19));
        assert_eq!(new(Power { ceiling: 20, ..pw(19, Some(-70.0)) }, -70.0), None, "its dB taken");
        assert_eq!(new(pw(20, Some(-71.0)), -70.0), None);
        // Sending less than set (capped at 20 under a most of 23): counted from the most, the
        // same each night, so 3 dB in all: 17, then no further once set and sent agree.
        assert_eq!(new(Power { reported: 20, ..upto(23, 23) }, -70.0), Some(17));
        assert_eq!(new(upto(17, 23), -70.0), None);
        assert_eq!(new(Power { reported: 17, ..upto(23, 23) }, -70.0), None, "sending 6 dB under the most already");
        // A minimum signal set on the radio is the floor.
        assert_eq!(new(Power { floor: -70.0, ..pw(20, Some(-65.0)) }, -70.0), None);
    }

    #[test]
    fn power_is_raised_back_towards_the_most_chosen_while_no_busy_ap_on_its_channel_would_hear_it_loudly() {
        let new = |p: Power, heard: Option<f64>| pf(&p, heard.map(|h| (h, "Hall"))).map(|(p, _)| p);
        let upto = |now: i64, ceiling: i64| Power { ceiling, ..pw(now, None) };
        assert_eq!(pf(&upto(14, 20), None), Some((17, "back towards the 20 dBm chosen: no busy AP of yours would hear it at -85 dBm or louder".into())), "3 dB at most");
        assert_eq!(new(upto(19, 20), None), Some(20), "not over the most chosen");
        assert_eq!(new(upto(22, 30), None), Some(23), "nor the radio's most");
        // Only as far as Hall would still hear it 3 dB under -82: a gap below the line it
        // was lowered to, so a scan's noise does not turn it up and down by turns.
        assert_eq!(new(upto(14, 20), Some(-86.5)), Some(15), "Hall would hear it at -85.5");
        assert_eq!(new(upto(14, 20), Some(-84.0)), None, "just under -82, as lowering left it");
        // Half as busy (not enough to lower it for) still holds it back.
        assert_eq!(power_for(&upto(14, 20), None, Some(-84.0)), None);
        // The AP sends less than set (it caps it): more would not reach the air.
        assert_eq!(new(Power { reported: 20, ..upto(23, 26) }, None), None);
        assert_eq!(new(upto(20, 20), None), None, "at the most chosen");
        assert_eq!(new(upto(22, 18), None), Some(18), "over it (chosen lower since): down to it");
        // A weak client raises nothing: the AP's power does not change how it hears it.
        assert_eq!(new(pw(14, Some(-79.0)), None), None);
    }

    #[test]
    fn power_is_planned_from_the_power_set_where_the_ap_reports_another() {
        // Set to 23 dBm, reported at 20 (capped): at the most chosen already.
        let capped = Power { now: 23, reported: 20, ..pw(23, Some(-77.0)) };
        assert_eq!(pf(&capped, None), None);
        // Lowered from what it sends, so the first step changes the air.
        assert_eq!(pf(&Power { edge: Some(-55.0), ..capped }, Some((-75.0, "Hall"))).map(|p| p.0), Some(17), "3 dB down from the power sent");
        // The power set is read for a custom power, Channel AI's included; else the one reported.
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let with = |radio: serde_json::Value| {
            let mut live = Live::default();
            let p = serde_json::json!({ "mac": mac.to_string(), "hostname": "AP1", "radio_table": [{ "name": "wifi0", "radio": "ng" }],
                "vap_table": [{ "name": "ath0", "radio": "ng", "channel": 6, "tx_power": 20, "bssid": "02:00:00:00:01:01", "essid": "Home" }] });
            let snapshot = crate::model::parse(1000, &p).unwrap();
            live.devices.insert(mac, crate::engine::DeviceView { snapshot, online: true, last_seen: 1000, interval: 10, last_full_inform: 1000, last_config_push: None });
            live.state = Some(std::sync::Arc::new(serde_json::json!({ "devices": [{ "mac": mac.to_string(), "radio_table": [radio] }], "setting": [] })));
            let (aps, _, _) = plan_inputs(&live, "ng", &[], 0, None, Some(12));
            aps[0].power.as_ref().map(|p| (p.auto, p.now, p.reported, p.ceiling))
        };
        assert_eq!(with(serde_json::json!({ "radio": "ng", "tx_power_mode": "custom", "tx_power": 17, "apctl_power_auto": true, "apctl_power_max": 23 })), Some((true, 17, 20, 23)));
        assert_eq!(with(serde_json::json!({ "radio": "ng", "tx_power_mode": "custom", "tx_power": 23, "apctl_power_auto": true })), Some((true, 23, 20, 23)));
        // A most chosen under the radio's least since raised: its least.
        assert_eq!(with(serde_json::json!({ "radio": "ng", "tx_power_mode": "custom", "tx_power": 8, "apctl_power_auto": true, "apctl_power_max": 8, "min_txpower": 10, "max_txpower": 23 })).map(|p| p.3), Some(10));
        // Any other: no higher than it has.
        assert_eq!(with(serde_json::json!({ "radio": "ng", "tx_power_mode": "custom", "tx_power": "23", "apctl_power_max": 26 })), Some((false, 23, 20, 23)));
        assert_eq!(with(serde_json::json!({ "radio": "ng", "tx_power_mode": "auto", "tx_power": 23 })), Some((false, 20, 20, 20)));
    }

    #[test]
    fn a_power_set_over_the_radios_most_is_planned_from_its_most() {
        // 27 dBm stored on a radio that does 23 at most: a step down is from 23, and nothing above.
        let over = Power { now: 27, reported: 23, ..pw(27, Some(-55.0)) };
        assert_eq!(pf(&over, Some((-75.0, "Hall"))).map(|p| p.0), Some(20));
        assert_eq!(pf(&Power { edge: Some(-77.0), ..over }, None), None);
    }

    #[test]
    fn a_clients_signal_is_taken_as_the_ap_hears_it_and_only_a_regular_ones() {
        let ap = |mac: &str, now: i64| PlanAp {
            mac: mac.into(), name: None, current: block("na", 36, 80), width: 80, clients: 1, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: false,
            power: Some(pw(now, None)), busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true,
        };
        let aps = [ap("a", 17), ap("b", 20)];
        let hours = |ap: &str, client: &str, n: usize, signal: f64| -> Vec<ClientSample> { (0..n).map(|_| (ap.into(), client.into(), signal)).collect() };
        // On "a": one client at -70 (whatever the power then), one at -60, one only 5 hours.
        let samples = [hours("a", "c1", 6, -70.0), hours("a", "c2", 8, -60.0), hours("a", "c3", 5, -90.0), hours("x", "c4", 9, -90.0)].concat();
        let edges = client_edges(&samples, &aps);
        assert_eq!(edges.get("a"), Some(&-70.0));
        assert_eq!((edges.get("b"), edges.len()), (None, 1));
    }

    #[test]
    fn power_is_set_for_an_ap_in_channel_ais_power_mode_and_suggested_for_the_others() {
        const A: &str = "02:00:00:00:00:0a";
        const B: &str = "02:00:00:00:00:0b";
        let ap = |mac: &str, ch: i64, auto: bool, busy: f64| PlanAp {
            mac: mac.into(), name: Some(if mac == A { "A" } else { "B" }.into()), current: block("na", ch, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: false,
            power: Some(Power { auto, ..pw(20, Some(-60.0)) }), busy, set_width: None, mesh: false, uplink: None, width_ok: true,
        };
        let own: HashMap<String, String> = [("bssid-a", A), ("bssid-b", B)].map(|(b, m)| (b.to_string(), m.to_string())).into();
        // B hears A at -70; only one block is allowed, so they share it.
        let heard = vec![(B.to_string(), "bssid-a".to_string(), Some("Home".to_string()), Some(5210.0), Some(80.0), Some(-70.0))];
        let plan_busy = |pinned: HashSet<Mac>, busy: [f64; 2]| {
            plans_with_hints("na".into(), false, Some(vec![36, 40, 44, 48]), pinned, vec![ap(A, 36, true, busy[0]), ap(B, 44, false, busy[1])], own.clone(), heard.clone(), Measured::default())
        };
        let plan = |pinned: HashSet<Mac>| plan_busy(pinned, [10.0, 6.0]);
        let power = |p: &Plan| p.plan.iter().map(|e| (e.tx_power, e.suggested_power, e.power_hint)).collect::<Vec<_>>();
        // A as B hears it; B as A would, the path being the same: -70 less A's 20 dBm plus B's 20.
        let both = plan(HashSet::new());
        assert_eq!(power(&both), [(Some(20), Some(17), None), (Some(20), None, Some(17))]);
        assert_eq!(both.plan[0].power_reason.as_deref(), Some("B (busy 6% of the time) hears it at -70 dBm on its channel"));
        assert!(both.plan.iter().all(|e| !e.change), "power alone moves no channel");
        // Two that are not both busy lose little air to each other: their power stays.
        assert_eq!(power(&plan_busy(HashSet::new(), [10.0, 4.0])), [(Some(20), None, None), (Some(20), None, None)]);
        // An AP whose channel a plan keeps (excluded, on a wireless uplink) keeps its power too.
        assert_eq!(power(&plan(HashSet::from([A.parse().unwrap()]))), [(Some(20), None, None), (Some(20), None, Some(17))]);
        // B on a wireless uplink: A, its uplink by the BSSID it reports, is not lowered; on
        // another's, A is lowered as before; its uplink not found, an AP it hears, or one
        // that hears it, may be it.
        // With C, busy and wired, hearing A at -70 too (B on a wireless uplink counts for none).
        const C: &str = "02:00:00:00:00:0c";
        let row = |by: &str, of: &str| (by.to_string(), of.to_string(), Some("Home".to_string()), Some(5210.0), Some(80.0), Some(-70.0));
        let own3: HashMap<String, String> = [("bssid-a", A), ("bssid-b", B), ("bssid-c", C)].map(|(b, m)| (b.to_string(), m.to_string())).into();
        let mesh = |uplink: Option<&str>, heard: Vec<NeighborRow>| {
            let b = PlanAp { mesh: true, uplink: uplink.map(str::to_string), ..ap(B, 44, false, 6.0) };
            plans_with_hints("na".into(), false, Some(vec![36, 40, 44, 48]), HashSet::new(), vec![ap(A, 36, true, 10.0), b, ap(C, 40, false, 6.0)], own3.clone(), heard, Measured::default())
        };
        assert_eq!(power(&mesh(Some(A), vec![row(C, "bssid-a")]))[0], (Some(20), None, None), "A is B's uplink");
        assert_eq!(power(&mesh(Some(C), vec![row(C, "bssid-a"), row(B, "bssid-a")]))[0], (Some(20), Some(17), None), "C is: B hearing A protects it not");
        assert_eq!(power(&mesh(None, vec![row(C, "bssid-a"), row(B, "bssid-a")]))[0], (Some(20), None, None), "not found: B hears A");
        assert_eq!(power(&mesh(None, vec![row(C, "bssid-a"), row(A, "bssid-b")]))[0], (Some(20), None, None), "not found: A hears B");
        assert_eq!(power(&mesh(None, vec![row(C, "bssid-a")]))[0], (Some(20), Some(17), None), "not found, and neither hears the other");
    }

    #[test]
    fn an_ap_whose_width_is_not_auto_keeps_it_and_is_told_the_better_one() {
        let plan = sharing_one_block_as(-55.0, [1.0, 1.0], [true, false]);
        // Only the auto one may narrow, which gains nothing while the other spans the whole
        // block: both keep 80 MHz, and the other is told 40 would be better.
        assert_eq!(plan.plan.iter().map(|p| (p.suggested_width, p.width_auto, p.width_hint)).collect::<Vec<_>>(), [(80, true, None), (80, false, Some(40))]);
        let neither = sharing_one_block_as(-55.0, [1.0, 1.0], [false, false]);
        assert!(neither.plan.iter().all(|p| p.suggested_width == 80 && p.width_hint == Some(40)));
        // A hint only where the width would change.
        assert!(sharing_one_block_as(-80.0, [1.0, 1.0], [false, false]).plan.iter().all(|p| p.width_hint.is_none()));
        // Widths not suggested: an AP whose width is auto has none other to have, so this plan
        // may not change it.
        let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: Some(160), mesh: false, uplink: None, width_ok: true };
        let plan = plans_with_hints("na".into(), false, None, HashSet::new(), vec![ap], HashMap::new(), vec![], Measured::default());
        assert_eq!((plan.plan[0].width_auto, plan.plan[0].set_width), (false, 160));
    }

    #[test]
    fn widening_to_the_width_already_set_is_no_change_nor_a_hint() {
        // Set to 160, running at 80 on 36 (narrowed for radar, say): 160 on 36 is where it is.
        let plan = |width_auto: bool, set_width: i64| {
            let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(160, None, None)], demand: 1.0, width_auto, power: None, busy: 0.0, set_width: Some(set_width), mesh: false, uplink: None, width_ok: true };
            plans_with_hints("na".into(), true, Some(vec![36, 40, 44, 48, 52, 56, 60, 64]), HashSet::new(), vec![ap], HashMap::new(), vec![], Measured::default())
        };
        // It stays as it is, and the plan is scored as that: no saving for a width it has set.
        let as_set = plan(true, 160);
        assert_eq!((as_set.plan[0].suggested_channel, as_set.plan[0].suggested_width, as_set.plan[0].change), (36, 80, false), "{as_set:?}");
        assert_eq!(as_set.suggested_total, as_set.current_total);
        // Set to 80, running at 40 on 44, with 36-48 allowed: the 80 MHz block a plan names
        // by 36 holds 44, so it stays as it is too.
        let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 44, 40), width: 40, clients: 3, available: None, legal: None, alt: vec![(80, None, None)], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: Some(80), mesh: false, uplink: None, width_ok: true };
        let narrowed = plans_with_hints("na".into(), false, Some(vec![36, 40, 44, 48]), HashSet::new(), vec![ap], HashMap::new(), vec![], Measured::default());
        assert_eq!((narrowed.plan[0].suggested_channel, narrowed.plan[0].change, narrowed.suggested_total), (44, false, narrowed.current_total), "{narrowed:?}");
        assert!(plan(true, 80).plan[0].change, "set to 80, 160 is a change");
        assert_eq!(plan(false, 160).plan[0].width_hint, None);
        assert_eq!(plan(false, 80).plan[0].width_hint, Some(160));
        // No 160 MHz block to be had: the what-if leaves it at the 80 it reports, no hint.
        let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(160, None, None)], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: Some(160), mesh: false, uplink: None, width_ok: true };
        let kept = plans_with_hints("na".into(), true, Some(vec![36, 40, 44, 48]), HashSet::new(), vec![ap], HashMap::new(), vec![], Measured::default());
        assert_eq!(kept.plan[0].width_hint, None, "{kept:?}");
    }

    /// Each AP's suggested (channel, width).
    fn placed(plan: &Plan) -> Vec<(i64, i64)> {
        plan.plan.iter().map(|p| (p.suggested_channel, p.suggested_width)).collect()
    }

    #[test]
    fn an_ap_alone_keeps_its_width() {
        let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(20, None, None), (40, None, None)], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
        let plan = plan_channels("na".into(), false, Some(vec![36, 40, 44, 48]), HashSet::new(), vec![ap], HashMap::new(), vec![], Measured::default());
        assert!(!accepted(&plan));
        assert_eq!(placed(&plan), [(36, 80)]);
    }

    #[test]
    fn an_ap_at_a_width_channel_ai_may_not_give_it_moves_only_at_one_it_may() {
        // Set to 160, narrowed to 80 by radar, 80 not weighed: away from a loud neighbour
        // it moves at 20 MHz (or stays), never to another 80 MHz block, which an apply refuses.
        let neigh = vec![("a".to_string(), "n1".to_string(), Some("Next door".to_string()), Some(5210.0), Some(80.0), Some(-45.0))];
        let plan = |width_ok: bool| {
            let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(20, None, None)], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: Some(160), mesh: false, uplink: None, width_ok };
            placed(&plan_channels("na".into(), false, Some(vec![36, 40, 44, 48, 149, 153, 157, 161]), HashSet::new(), vec![ap], HashMap::new(), neigh.clone(), Measured::default()))[0]
        };
        assert!(matches!(plan(true), (149..=161, 80)), "{:?}", plan(true));
        let (ch, w) = plan(false);
        assert!(w != 80 || ch == 36, "{:?}", (ch, w));
    }

    #[test]
    fn another_width_offers_only_the_channels_the_ap_lists_at_it() {
        // As below, but the AP lists 44 alone at 40 MHz: 36-40 is not to be had, so it stays.
        let neigh = vec![("a".to_string(), "n1".to_string(), Some("Next door".to_string()), Some(5230.0), Some(40.0), Some(-45.0))];
        let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(40, None, Some(vec![44]))], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
        let plan = plan_channels("na".into(), false, Some(vec![36, 40, 44, 48]), HashSet::new(), vec![ap], HashMap::new(), neigh, Measured::default());
        assert_eq!(placed(&plan), [(36, 80)]);
        // The AP's list is read width by width.
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let mut live = Live::default();
        let p = serde_json::json!({ "mac": mac.to_string(), "hostname": "AP1", "radio_table": [{ "name": "wifi1", "radio": "na" }],
            "vap_table": [{ "name": "ath1", "radio": "na", "channel": 36, "bw": 80, "bssid": "02:00:00:00:01:01", "essid": "Home" }] });
        live.devices.insert(mac, crate::engine::DeviceView { snapshot: crate::model::parse(1000, &p).unwrap(), online: true, last_seen: 1000, interval: 10, last_full_inform: 1000, last_config_push: None });
        let table = serde_json::json!([{ "channel": 36, "width": 80 }, { "channel": 36, "width": 40 }, { "channel": 44, "width": 40 }, { "channel": 100, "width": 20 }]);
        live.raw_informs.insert(mac, std::sync::Arc::new(serde_json::json!({ "radio_table": [{ "radio": "na", "spectrum_table": table }], "uplink": "ath1", "vap_table": [{ "name": "ath1", "radio": "na" }] })));
        live.state = Some(std::sync::Arc::new(serde_json::json!({ "devices": [{ "mac": mac.to_string(), "radio_table": [{ "radio": "na", "is_11ac": true }] }], "setting": [] })));
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, Some(&[20, 40, 80]), None);
        assert_eq!(aps[0].available, Some(vec![36]));
        assert!(aps[0].mesh, "on a wireless uplink on 5 GHz");
        assert_eq!(aps[0].alt.iter().map(|(w, _, a)| (*w, a.clone())).collect::<Vec<_>>(), [(20, Some(vec![100])), (40, Some(vec![36, 44]))]);
        // The width set, which the one reported (80 here) may differ from; auto only on 5 GHz.
        live.state = Some(std::sync::Arc::new(serde_json::json!({ "devices": [{ "mac": mac.to_string(), "radio_table": [
            { "radio": "na", "has_ht160": true, "ht": 160, "apctl_width_auto": true }] }], "setting": [] })));
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, None, None);
        assert_eq!((aps[0].width, aps[0].set_width, aps[0].width_auto), (80, Some(160), true));
        // With widths weighed, the one set is among them though not ticked.
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, Some(&[20, 40, 80]), None);
        assert_eq!(aps[0].alt.iter().map(|(w, _, _)| *w).collect::<Vec<_>>(), [20, 40, 160]);
        // A plan narrowed it to 40 since: the 160 chosen is still weighed.
        live.state = Some(std::sync::Arc::new(serde_json::json!({ "devices": [{ "mac": mac.to_string(), "radio_table": [
            { "radio": "na", "has_ht160": true, "ht": 40, "apctl_width_auto": true, "apctl_width_max": 160 }] }], "setting": [] })));
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, Some(&[20, 40, 80]), None);
        assert_eq!((aps[0].set_width, aps[0].alt.iter().map(|(w, _, _)| *w).collect::<Vec<_>>()), (Some(40), vec![20, 40, 160]));
        // With widths not weighed, the 160 chosen still is: it may go back to it.
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, None, None);
        assert_eq!(aps[0].alt.iter().map(|(w, _, _)| *w).collect::<Vec<_>>(), [160]);
        // Never wider than the width chosen: 40 chosen, so 80 and 160 are not weighed, though
        // ticked or within the radio.
        live.state = Some(std::sync::Arc::new(serde_json::json!({ "devices": [{ "mac": mac.to_string(), "radio_table": [
            { "radio": "na", "has_ht160": true, "ht": 40, "apctl_width_auto": true, "apctl_width_max": 40 }] }], "setting": [] })));
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, Some(&[20, 40, 80, 160]), None);
        assert_eq!(aps[0].alt.iter().map(|(w, _, _)| *w).collect::<Vec<_>>(), [20, 40]);
        // Whether it may be moved at the width it runs at (80, the inform says): not wider
        // than the 40 chosen; under a 160 chosen, with 80 weighed, not with only 20 and 40.
        assert!(!aps[0].width_ok);
        live.state = Some(std::sync::Arc::new(serde_json::json!({ "devices": [{ "mac": mac.to_string(), "radio_table": [
            { "radio": "na", "has_ht160": true, "ht": 160, "apctl_width_auto": true, "apctl_width_max": 160 }] }], "setting": [] })));
        let ok = |widths: &[i64]| plan_inputs(&live, "na", &[], 0, Some(widths), None).0[0].width_ok;
        assert_eq!((ok(&[20, 40, 80]), ok(&[20, 40])), (true, false));
        // Its uplink, by the BSSID it is connected to: another AP of ours.
        let up: Mac = "02:00:00:00:00:02".parse().unwrap();
        let p2 = serde_json::json!({ "mac": up.to_string(), "hostname": "AP2", "radio_table": [{ "name": "wifi1", "radio": "na" }],
            "vap_table": [{ "name": "ath1", "radio": "na", "channel": 36, "bw": 80, "bssid": "02:00:00:00:02:01", "essid": "Home" }] });
        live.devices.insert(up, crate::engine::DeviceView { snapshot: crate::model::parse(1000, &p2).unwrap(), online: true, last_seen: 1000, interval: 10, last_full_inform: 1000, last_config_push: None });
        let mut inform = (*live.raw_informs[&mac]).clone();
        inform["uplink_bssid"] = serde_json::json!("02:00:00:00:02:01");
        live.raw_informs.insert(mac, std::sync::Arc::new(inform));
        let (aps, _, _) = plan_inputs(&live, "na", &[], 0, None, None);
        assert_eq!(aps.iter().find(|a| a.mac == mac.to_string()).and_then(|a| a.uplink.clone()), Some(up.to_string()));
    }

    #[test]
    fn a_width_with_no_channel_to_have_costs_nothing_nor_does_one_for_an_ap_kept_where_it_is() {
        // 160 MHz, but no 160 MHz block allowed: no cost, no reason.
        let plan = |alt: Vec<AltWidth>, pinned: HashSet<Mac>| {
            let ap = PlanAp { mac: "02:00:00:00:00:01".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt, demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
            plan_channels("na".into(), false, Some(vec![36, 40, 44, 48]), pinned, vec![ap], HashMap::new(), vec![], Measured::default())
        };
        let alone = plan(vec![], HashSet::new());
        let wider = plan(vec![(160, None, None)], HashSet::new());
        assert_eq!((wider.plan[0].current_score, &wider.plan[0].current_reasons), (alone.plan[0].current_score, &alone.plan[0].current_reasons));
        // Kept where it is: narrower widths it may not take cost it nothing either.
        let kept = plan(vec![(20, None, None), (40, None, None)], HashSet::from(["02:00:00:00:00:01".parse().unwrap()]));
        let narrow = PlanAp { current: block("na", 36, 40), width: 40, ..PlanAp { mac: "02:00:00:00:00:01".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(80, None, None)], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true } };
        let kept_narrow = plan_channels("na".into(), false, Some(vec![36, 40, 44, 48]), HashSet::from(["02:00:00:00:00:01".parse().unwrap()]), vec![narrow], HashMap::new(), vec![], Measured::default());
        assert_eq!(kept.plan[0].current_score, alone.plan[0].current_score);
        assert!(kept_narrow.plan[0].current_reasons.iter().all(|r| !r.starts_with("only")), "{:?}", kept_narrow.plan[0].current_reasons);
    }

    #[test]
    fn an_ap_narrows_off_a_loud_neighbour_in_half_its_block_but_not_a_moderate_one() {
        // A neighbouring network on 44-48 (40 MHz, centre 5230): the AP on 36-48 at 80 MHz
        // may take 36-40 at 40 MHz instead, clear of it, for half its width.
        let plan = |signal: f64| {
            let ap = PlanAp { mac: "a".into(), name: None, current: block("na", 36, 80), width: 80, clients: 3, available: None, legal: None, alt: vec![(20, None, None), (40, None, None)], demand: 1.0, width_auto: true, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
            let neigh = vec![("a".to_string(), "n1".to_string(), Some("Next door".to_string()), Some(5230.0), Some(40.0), Some(signal))];
            plan_channels("na".into(), false, Some(vec![36, 40, 44, 48]), HashSet::new(), vec![ap], HashMap::new(), neigh, Measured::default())
        };
        assert_eq!(placed(&plan(-45.0)), [(36, 40)], "loud: half the width, all of it its own");
        assert_eq!(placed(&plan(-70.0)), [(36, 80)], "moderate: the whole block is worth more");
    }

    #[test]
    fn two_busy_aps_loud_to_each_other_in_one_block_split_it() {
        let plan = sharing_one_block(-55.0, [1.0, 1.0]);
        assert!(accepted(&plan));
        let mut got = placed(&plan);
        got.sort();
        assert_eq!(got, [(36, 40), (44, 40)], "each its own 40 MHz half");
        assert!(plan.plan.iter().all(|p| p.suggested_reasons.iter().any(|r| r == "only 40 of 80 MHz")), "{:?}", plan.plan);
    }

    #[test]
    fn aps_that_barely_hear_each_other_keep_the_block_whole() {
        // As at a two-floor home: each hears the other at -80 dBm.
        let plan = sharing_one_block(-80.0, [1.0, 0.4]);
        assert!(!accepted(&plan), "{:?}", placed(&plan));
        assert_eq!(placed(&plan), [(36, 80), (44, 80)]);
    }

    #[test]
    fn a_busy_ap_beside_an_idle_loud_one_still_splits_the_block() {
        // The idle one costs the busy one its air when it does talk; halves are fairer than sharing.
        let plan = sharing_one_block(-55.0, [1.0, 0.25]);
        let mut got = placed(&plan);
        got.sort();
        assert_eq!(got, [(36, 40), (44, 40)]);
    }

    fn ng_ap(mac: &str, ch: i64, clients: i64) -> PlanAp {
        PlanAp { mac: mac.into(), name: None, current: block("ng", ch, 20), width: 20, clients, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true }
    }

    /// A network `by` hears on a 2.4 GHz channel.
    fn ng_neighbour(by: &str, ch: i64, signal: f64) -> NeighborRow {
        (by.into(), format!("{by}-{ch}"), Some(format!("Net {ch}")), Some(2407.0 + 5.0 * ch as f64), Some(20.0), Some(signal))
    }

    #[test]
    fn an_ap_moves_onto_a_channel_only_when_the_one_there_leaves() {
        // "i" is crowded on 1 and 11 and would take 6 were "j" to leave it; "j"
        // would do a little better on 1, not enough to move. "k" sits on 13,
        // which the settings no longer allow, so the plan is applied.
        let aps = vec![ng_ap("i", 1, 5), ng_ap("j", 6, 2), ng_ap("k", 13, 1)];
        let neigh = vec![ng_neighbour("i", 1, -45.0), ng_neighbour("i", 11, -45.0), ng_neighbour("j", 1, -60.0), ng_neighbour("j", 11, -50.0), ng_neighbour("k", 1, -40.0), ng_neighbour("k", 6, -40.0)];
        let plan = plan_channels("ng".into(), false, Some(vec![1, 6, 11]), HashSet::new(), aps, HashMap::new(), neigh, Measured::default());
        assert!(accepted(&plan), "{plan:?}");
        let to: HashMap<&str, (i64, bool)> = plan.plan.iter().map(|p| (p.mac.as_str(), (p.suggested_channel, p.change))).collect();
        assert_eq!(to["k"], (11, true), "{plan:?}");
        assert_eq!((to["i"], to["j"]), ((1, false), (6, false)), "j stays, so i stays off its channel: {plan:?}");
    }

    #[test]
    fn a_survey_counts_each_blocks_air_once() {
        // The same air everywhere, as a 2.4 GHz scan reports it (13 channels at 20 MHz).
        let survey: Vec<(Block, f64)> = (1..=13).map(|c| (block("ng", c, 20), 12.5)).collect();
        for ch in [1, 6, 11, 13] {
            assert_eq!(measured_load(&block("ng", ch, 20), &survey), 12.5, "channel {ch}");
        }
        // A busy channel 6 shows on 6, not on 1 or 11.
        let mut busy = survey.clone();
        busy[5].1 = 40.0;
        assert_eq!((measured_load(&block("ng", 6, 20), &busy), measured_load(&block("ng", 1, 20), &busy)), (40.0, 12.5));
        // 20 MHz entries in an 80 MHz block are averaged; an 80 MHz entry stands for its 20 MHz parts.
        let na: Vec<(Block, f64)> = [(36, 10.0), (40, 20.0), (44, 30.0), (48, 40.0)].map(|(c, l)| (block("na", c, 20), l)).into();
        assert_eq!(measured_load(&block("na", 36, 80), &na), 25.0);
        assert_eq!(measured_load(&block("na", 40, 20), &[(block("na", 36, 80), 30.0)]), 30.0);
        assert_eq!(measured_load(&block("na", 149, 80), &na), 0.0, "nothing measured there");
        // So an AP on 6 alone in an even environment stays there.
        let spectrum: Vec<SpectrumRow> = (1..=13).map(|c| ("a".to_string(), c, Some(20), Some(-80.0), Some(10.0))).collect();
        let plan = plan_channels("ng".into(), false, None, HashSet::new(), vec![ng_ap("a", 6, 3)], HashMap::new(), vec![], Measured { scans: spectrum, ..Default::default() });
        assert!(!accepted(&plan) && !plan.plan[0].change, "{plan:?}");
    }

    #[test]
    fn at_160_mhz_without_dfs_nor_a_spectrum_table_an_ap_is_left_where_it_is() {
        // Two APs on 36-64 hear each other there. Europe's channels known, or no rules known: there is no 160 MHz
        // block without DFS that Europe has, so neither is moved (149-177 holds 165-177, which it has not).
        for legal in [crate::settings::legal_channels(276, "na", 160, false), None] {
            let ap = |mac: &str| PlanAp { mac: mac.into(), name: None, current: block("na", 36, 160), width: 160, clients: 1, available: None, legal: legal.clone(), alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
            let plan = plan_channels("na".into(), false, None, HashSet::new(), vec![ap("a"), ap("b")], HashMap::new(), vec![], Measured::default());
            assert!(!accepted(&plan) && plan.plan.iter().all(|p| p.suggested_channel == 36 && !p.not_allowed), "{legal:?}: {plan:?}");
        }
    }

    #[test]
    fn a_channel_the_planner_would_not_pick_is_left_unless_not_allowed() {
        // Channel 13 is not among the planner's own 1, 6 and 11, nor 165 among
        // its 5 GHz blocks; nothing is better elsewhere, so neither moves.
        let plan = plan_channels("ng".into(), false, None, HashSet::new(), vec![ng_ap("a", 13, 1)], HashMap::new(), vec![], Measured::default());
        assert!(!accepted(&plan) && !plan.plan[0].change && !plan.plan[0].not_allowed, "{plan:?}");
        let ap = PlanAp { mac: "b".into(), name: None, current: block("na", 165, 20), width: 20, clients: 1, available: None, legal: crate::settings::legal_channels(840, "na", 20, false), alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
        let plan = plan_channels("na".into(), false, None, HashSet::new(), vec![ap], HashMap::new(), vec![], Measured::default());
        assert!(!accepted(&plan) && !plan.plan[0].change, "{plan:?}");
        // Settings that leave 13 out move it.
        let plan = plan_channels("ng".into(), false, Some(vec![1, 6, 11]), HashSet::new(), vec![ng_ap("a", 13, 1)], HashMap::new(), vec![], Measured::default());
        assert!(accepted(&plan) && plan.plan[0].change && plan.plan[0].not_allowed, "{plan:?}");
        // The reply is what the pages read; the totals are kept for Channel AI's run event.
        let v = serde_json::to_value(&plan).unwrap();
        assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), ["allowed", "plan"]);
    }

    #[test]
    fn an_ap_is_not_moved_off_the_channel_it_measured_quietest() {
        // An AP alone on 2.4 GHz, on 11. A hub connected to it on 2.4 GHz runs a network of
        // its own (and a Wi-Fi Direct) next to the hub's MAC, so on the AP's channel; the
        // night's scan hears the AP's own network and clients on 11. While serving, it
        // measured 11 far quieter than 1 or 6.
        let t: Ts = 1_000_000;
        let (ap_mac, hub): (Mac, Mac) = ("02:00:00:00:00:0b".parse().unwrap(), "00:11:22:33:44:f9".parse().unwrap());
        let net = |by: &str, bssid: &str, essid: &str, ch: i64, signal: f64| -> NeighborRow {
            (by.into(), bssid.into(), Some(essid.into()), Some(2407.0 + 5.0 * ch as f64), Some(20.0), Some(signal))
        };
        let b = "02:00:00:00:00:0b";
        let rows = vec![
            net(b, "00:11:22:33:44:fa", "Hub", 11, -65.0),
            net(b, "02:11:22:33:44:f9", "DIRECT-hub", 11, -70.0),
            net(b, "02:aa:00:00:00:0b", "Net 11", 11, -85.0),
            net(b, "02:aa:00:00:00:06", "Net 6", 6, -85.0),
            net(b, "02:aa:00:00:00:01", "Net 1", 1, -85.0),
        ];
        let scans: Vec<SpectrumRow> = [(1, -86.0, 8.0), (6, -83.0, 4.0), (11, -68.0, 2.0)].map(|(c, i, u)| (b.to_string(), c, Some(20), Some(i), Some(u))).into();
        let allowed = || Some(vec![1, 6, 11]);
        // Every network of the week, and the scan of its own channel taken as it is: it moves.
        let old = plan_channels("ng".into(), false, allowed(), HashSet::new(), vec![ng_ap(b, 11, 8)], HashMap::new(), rows.clone(), Measured { scans: scans.clone(), ..Default::default() });
        assert!(old.plan[0].change, "{old:?}");
        // The hub's two networks are left out, as this AP hears them; one of our APs'
        // next to it would not be, nor what another AP hears of them.
        let own = HashMap::from([("00:11:22:33:44:fa".to_string(), "x".to_string())]);
        let on = |ch: i64| vec![ng_ap(b, ch, 8)];
        let none = HashMap::new();
        assert_eq!(not_our_clients(rows.clone(), &own, &[(hub, ap_mac)], &on(11), &none).len(), 4);
        let elsewhere: Mac = "02:00:00:00:00:0c".parse().unwrap();
        assert_eq!(not_our_clients(rows.clone(), &HashMap::new(), &[(hub, elsewhere)], &on(11), &none).len(), 5);
        // Heard off the AP's channel, it is on a radio of its own (a mesh node's second one);
        // unless the AP served there this week (moved since, not scanned again).
        assert_eq!(not_our_clients(rows.clone(), &HashMap::new(), &[(hub, ap_mac)], &on(1), &none).len(), 5);
        // (40 minutes on 11 is enough: any figure there.)
        let short: Vec<RadioRow> = (0..8).map(|k| (b.to_string(), k * 300, Some(11.0), Some(20.0), 8.0)).collect();
        let was_on_11 = served_blocks("ng", &short);
        assert_eq!(not_our_clients(rows.clone(), &HashMap::new(), &[(hub, ap_mac)], &on(1), &was_on_11).len(), 3);
        // Only on the AP's primary channel: networks of the hub's on 5, 6, 7 and 9, the AP on 6
        // (and on 11 earlier): the one on 6 is the hub's own; the others only overlap 6.
        let near: Vec<NeighborRow> = [5, 6, 7, 9].iter().map(|&ch| net(b, &format!("00:11:22:33:44:f{ch}"), "Hub", ch, -60.0)).collect();
        let kept: Vec<f64> = not_our_clients(near, &HashMap::new(), &[(hub, ap_mac)], &on(6), &was_on_11).iter().map(|r| r.3.unwrap()).collect();
        assert_eq!(kept, [2432.0, 2442.0, 2452.0]);
        let neigh = not_our_clients(rows, &HashMap::new(), &[(hub, ap_mac)], &on(11), &none);
        assert_eq!(neigh.iter().map(|n| n.2.as_deref().unwrap()).collect::<Vec<_>>(), ["Net 11", "Net 6", "Net 1"]);
        // A day each on 1 and 6 earlier in the week, and the last day on 11 (5-minute figures).
        let mut radio: Vec<RadioRow> = Vec::new();
        for (ch, from, busy) in [(1.0, t - 6 * 86400, 24.0), (6.0, t - 4 * 86400, 28.0), (11.0, t - 86400 + 300, 8.0)] {
            radio.extend((0..288).map(|k| (b.to_string(), from + k * 300, Some(ch), Some(20.0), busy + (k % 4) as f64)));
        }
        let r = realized("ng", &radio, t);
        let mut got: Vec<(i64, f64, bool)> = r[b].iter().map(|x| (x.block.primary, x.load, x.now)).collect();
        got.sort_by(|a, b| a.partial_cmp(b).unwrap());
        assert_eq!(got, [(1, 26.0, false), (6, 30.0, false), (11, 10.0, false), (11, 10.0, true)], "the upper quartile");
        let plan = plan_channels("ng".into(), false, allowed(), HashSet::new(), vec![ng_ap(b, 11, 8)], HashMap::new(), neigh, Measured { scans, realized: r });
        assert!(!accepted(&plan) && !plan.plan[0].change, "{plan:?}");
    }

    #[test]
    fn a_scan_of_the_block_an_ap_served_on_is_left_out() {
        // 5-minute figures: on 6 from 0 to 18 000, a gap, then on 11 from 20 100 to 30 000 (the
        // last one, stamped with its start). It is on 1 now: moved since.
        let mut rows: Vec<RadioRow> = (0..60).map(|k| ("a".to_string(), k * 300, Some(6.0), Some(20.0), 5.0)).collect();
        rows.extend((0..34).map(|k| ("a".to_string(), 20_100 + k * 300, Some(11.0), Some(20.0), 5.0)));
        let scan = |ts: Ts, ch: i64| -> ScanRow { ("a".to_string(), ts, ch, Some(20), Some(-70.0), Some(40.0)) };
        let scans = vec![
            scan(10_000, 6),
            scan(10_000, 1),
            scan(18_800, 6),  // in the gap, 800 s after the last 6 figure's 5 minutes
            scan(19_500, 11), // in the gap, nearest 11 (within a quarter of an hour)
            scan(25_000, 11),
            scan(25_000, 6),
            scan(30_200, 11), // within the last figure's 5 minutes
            scan(30_400, 1),  // newer than the figures: it is on 1 now
            scan(30_400, 11),
        ];
        // Another AP: on 6 through the 5 minutes from 300 and from 600, moved to 11 some time in
        // those from 900. Scanned at 850, on 6 (nearer the 11 figure's start), and at 950, on 6 or 11.
        rows.extend([("b".to_string(), 300, Some(6.0), Some(20.0), 5.0), ("b".to_string(), 600, Some(6.0), Some(20.0), 5.0), ("b".to_string(), 900, Some(11.0), Some(20.0), 5.0)]);
        let mut scans = scans;
        let b_scan = |ts: Ts, ch: i64| -> ScanRow { ("b".to_string(), ts, ch, Some(20), Some(-70.0), Some(40.0)) };
        scans.extend([b_scan(850, 6), b_scan(850, 11), b_scan(950, 6), b_scan(950, 11), b_scan(950, 1)]);
        let aps = [ng_ap("a", 1, 3)];
        // Each scan's channel, and whether its utilization counts (its interference always does).
        let kept = |realized: &HashMap<String, Vec<Realized>>| -> Vec<(i64, bool)> {
            let out = not_own_air("ng", scans.clone(), &rows, &aps, realized);
            assert!(out.iter().all(|r| r.3 == Some(-70.0)));
            out.into_iter().map(|r| (r.1, r.4.is_some())).collect()
        };
        let mut measured = realized("ng", &rows, 30_400);
        let b_on = |ch: i64| Realized { block: block("ng", ch, 20), load: 5.0, now: false };
        measured.insert("b".into(), vec![b_on(6), b_on(11)]);
        // Without an hour served on 1, its scan is the only measure there, so it counts whole.
        let (on, off) = (true, false);
        // At 30 400 it is on 1 now, and may still have been on 11 (its last figure's).
        assert_eq!(kept(&measured), [(6, off), (1, on), (6, off), (11, off), (11, off), (6, on), (11, off), (1, on), (11, off), (6, off), (11, on), (6, off), (11, off), (1, on)]);
        // With one (served there earlier in the week), the fresh scan of 1 is left out too.
        measured.get_mut("a").unwrap().push(b_on(1));
        assert_eq!(kept(&measured)[7], (1, off));
        assert!(kept(&HashMap::new()).iter().all(|k| k.1), "nothing measured serving: every scan counts");
        // On 5 GHz at 20 MHz, scanned at 80: the scan of 36-48 measures 40-48 too, so it counts whole.
        let rows: Vec<RadioRow> = (0..24).map(|k| ("c".to_string(), k * 300, Some(36.0), Some(20.0), 5.0)).collect();
        let measured = realized("na", &rows, 23 * 300 + 60);
        let scan = |width: i64| -> ScanRow { ("c".to_string(), 3000, 36, Some(width), Some(-70.0), Some(40.0)) };
        let got: Vec<bool> = not_own_air("na", vec![scan(80), scan(20)], &rows, &[], &measured).iter().map(|r| r.4.is_some()).collect();
        assert_eq!(got, [true, false]);
    }

    #[test]
    fn the_unii4_160_mhz_block_is_149_to_177_whatever_its_primary() {
        let (a, b) = (block("na", 149, 160), block("na", 165, 160));
        assert!(same_block(&a, &b) && a.lo == 5735.0 && a.hi == 5895.0, "{a:?} {b:?}");
        assert!(same_block(&block("na", 64, 160), &block("na", 36, 160)) && !same_block(&block("na", 100, 160), &a));
    }

    #[test]
    fn one_block_is_one_measure_whatever_its_primary_channel() {
        // A day each on 44 and on 36, the same 80 MHz block; now on 100.
        let mut rows: Vec<RadioRow> = (0..288).map(|k| ("a".to_string(), k * 300, Some(44.0), Some(80.0), 30.0)).collect();
        rows.extend((0..288).map(|k| ("a".to_string(), 86_400 + k * 300, Some(36.0), Some(80.0), 10.0)));
        rows.extend((0..24).map(|k| ("a".to_string(), 172_800 + k * 300, Some(100.0), Some(80.0), 2.0)));
        let r = realized("na", &rows, 172_800 + 23 * 300 + 60);
        let mut got: Vec<(i64, f64, bool)> = r["a"].iter().map(|x| (x.block.primary, x.load, x.now)).collect();
        got.sort_by(|a, b| a.partial_cmp(b).unwrap());
        assert_eq!(got, [(36, 30.0, false), (100, 2.0, false), (100, 2.0, true)]);
    }

    #[test]
    fn a_block_whose_scan_is_left_out_costs_what_was_measured_serving_there() {
        let score = |radio: &str, ap: PlanAp, to: Vec<i64>, scans: Vec<SpectrumRow>, realized: Vec<Realized>| {
            let measured = Measured { scans, realized: HashMap::from([(ap.mac.clone(), realized)]) };
            let plan = plan_channels(radio.into(), true, Some(to), HashSet::new(), vec![ap], HashMap::new(), vec![], measured);
            assert!(plan.plan[0].change, "{plan:?}");
            plan.plan[0].suggested_score
        };
        let was = |radio: &str, ch: i64, width: i64, load: f64| Realized { block: block(radio, ch, width), load, now: false };
        // On 6 now, on 1 earlier (6% measured); the scan of 1 left out, 2-4 busy (30%): 1 costs
        // half of 6, not of 2-4's 30 (scores are rounded).
        let scans: Vec<SpectrumRow> = [(1, None), (2, Some(30.0)), (3, Some(30.0)), (4, Some(30.0))].map(|(c, u)| ("a".to_string(), c, Some(20), None, u)).into();
        assert_eq!(score("ng", ng_ap("a", 6, 3), vec![1], scans, vec![was("ng", 1, 20, 6.0)]), 3.0);
        // Not served there: a scan of 1 without its utilization is no 0%; 2-4's figure stands for it.
        let scans: Vec<SpectrumRow> = [(1, None), (2, Some(30.0)), (3, Some(30.0)), (4, Some(30.0))].map(|(c, u)| ("a".to_string(), c, Some(20), None, u)).into();
        assert_eq!(score("ng", ng_ap("a", 6, 3), vec![1], scans, vec![]), 15.0);
        // At 40 MHz now, 36-48 served at 80 earlier (20% measured): its 20 MHz scans of 36 and 40
        // left out, 36-40 costs half of 20, not nothing.
        let ap = PlanAp { mac: "b".into(), name: None, current: block("na", 100, 40), width: 40, clients: 1, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
        let scans: Vec<SpectrumRow> = [(36, None), (40, None), (44, Some(50.0)), (48, Some(50.0))].map(|(c, u)| ("b".to_string(), c, Some(20), None, u)).into();
        assert_eq!(score("na", ap, vec![36, 40], scans, vec![was("na", 36, 80, 20.0)]), 10.0);
        // The other way: on 100 at 80 now, 36 served at 20 earlier (40%), its scan left out, 40-48
        // at 5%: 36-48 costs half the mean of 40, 5, 5 and 5 (6.9), not of the three 5s alone.
        let ap = PlanAp { mac: "c".into(), name: None, current: block("na", 100, 80), width: 80, clients: 1, available: None, legal: None, alt: vec![], demand: 1.0, width_auto: false, power: None, busy: 0.0, set_width: None, mesh: false, uplink: None, width_ok: true };
        let scans: Vec<SpectrumRow> = [(36, None), (40, Some(5.0)), (44, Some(5.0)), (48, Some(5.0))].map(|(c, u)| ("c".to_string(), c, Some(20), None, u)).into();
        assert_eq!(score("na", ap, vec![36, 40, 44, 48], scans, vec![was("na", 36, 20, 40.0)]), 7.0);
    }

    #[test]
    fn what_an_ap_measured_serving_weighs_as_a_scans_utilization() {
        // An AP on 6 measured 30% of airtime taken by others; a scan finds 1 as busy (30%),
        // with a little interference on top. Like for like, 1 is no better: it stays.
        let r: Vec<RadioRow> = (0..24).map(|k| ("a".to_string(), 10_000 + k * 300, Some(6.0), Some(20.0), 30.0)).collect();
        let realized = realized("ng", &r, 10_000 + 23 * 300 + 60);
        let scans: Vec<SpectrumRow> = vec![("a".to_string(), 1, Some(20), Some(-80.0), Some(30.0))];
        let plan = plan_channels("ng".into(), false, Some(vec![1, 6]), HashSet::new(), vec![ng_ap("a", 6, 3)], HashMap::new(), vec![], Measured { scans: scans.clone(), realized: realized.clone() });
        assert!(!plan.plan[0].change, "{plan:?}");
        assert_eq!((plan.plan[0].current_score, plan.plan[0].suggested_score), (15.0, 15.0));
        assert_eq!(plan.plan[0].current_reasons, ["the air busy 30% of the time"], "the reasons name what was measured");
        // Twice as busy on 6: it moves, and the reasons say what 1 has.
        let busier: Vec<RadioRow> = r.iter().map(|(m, ts, ch, w, _)| (m.clone(), *ts, *ch, *w, 60.0)).collect();
        let quiet: Vec<SpectrumRow> = vec![("a".to_string(), 1, Some(20), Some(-80.0), Some(10.0))];
        let moved = plan_channels("ng".into(), false, Some(vec![1, 6]), HashSet::new(), vec![ng_ap("a", 6, 3)], HashMap::new(), vec![], Measured { scans: quiet, realized: super::realized("ng", &busier, 10_000 + 23 * 300 + 60) });
        assert!(moved.plan[0].change, "{moved:?}");
        assert_eq!(moved.plan[0].suggested_reasons, ["interference at -80 dBm", "the air busy 10% of the time"]);
        // Just after a move (no hour on 6 yet), what it measured on 6 earlier in the week counts there, not its scan.
        let week: HashMap<String, Vec<Realized>> = realized.into_iter().map(|(k, v)| (k, v.into_iter().map(|x| Realized { now: false, ..x }).collect())).collect();
        let mut loud = scans;
        loud.push(("a".to_string(), 6, Some(20), Some(-40.0), Some(80.0)));
        let plan = plan_channels("ng".into(), false, Some(vec![1, 6]), HashSet::new(), vec![ng_ap("a", 6, 3)], HashMap::new(), vec![], Measured { scans: loud, realized: week });
        assert_eq!((plan.plan[0].current_score, plan.plan[0].change), (15.0, false), "{plan:?}");
    }

    #[test]
    fn what_an_ap_measured_serving_needs_an_hour_and_its_latest_channel_now() {
        let row = |ts: Ts, ch: f64, busy: f64| -> RadioRow { ("a".to_string(), ts, Some(ch), Some(80.0), busy) };
        // Half an hour on 36, then an hour on 52 that ended two hours ago.
        let mut rows: Vec<RadioRow> = (0..6).map(|k| row(10_000 + k * 300, 36.0, 5.0)).collect();
        rows.extend((0..12).map(|k| row(11_800 + k * 300, 52.0, 9.0)));
        let r = realized("na", &rows, 11_800 + 11 * 300 + 7200);
        assert_eq!(r["a"].iter().map(|x| (x.block.primary, x.now)).collect::<Vec<_>>(), [(52, false)], "36 too short; 52 not now");
        let r = realized("na", &rows, 11_800 + 11 * 300 + 60);
        let mut got: Vec<_> = r["a"].iter().map(|x| (x.block.primary, x.now, x.block.width)).collect();
        got.sort();
        assert_eq!(got, [(52, false, 80), (52, true, 80)]);
        // An hour on 52, down for 20 hours, back on 52 for ten minutes: what came before the gap is not now.
        let mut rows: Vec<RadioRow> = (0..12).map(|k| row(k * 300, 52.0, 9.0)).collect();
        let back = 11 * 300 + 20 * 3600;
        rows.extend((0..2).map(|k| row(back + k * 300, 52.0, 9.0)));
        let r = realized("na", &rows, back + 600);
        assert_eq!(r["a"].iter().map(|x| (x.block.primary, x.now)).collect::<Vec<_>>(), [(52, false)]);
    }
}
