//! Channel AI: scans the RF environment and moves APs to better channels,
//! nightly at the hour set in the site's `radio_ai` setting, or on request.
//!
//! As the official controller does it: every AP with the band first runs a
//! "quick scan" (`{"_type":"cmd","cmd":"quick-scan","scan-band","scan-bw"}`, its
//! utilisation and interference per channel come back in `spectrum_table`),
//! then a plan is made at each radio's current width from the channels the
//! setting allows. It is applied only when clearly better (by more than 10%)
//! or when an AP sits on a channel no longer allowed, by writing fixed
//! channels into the APs' radio settings, which go out as a normal config.
//! APs on a wireless uplink keep their channel, as do excluded ones (the
//! official controller keeps the exclusion list but no longer reads it;
//! apctl honours it). The plan itself is apctl's own (see `channelplan`).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::State;
use inform::Mac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, Json, Query};
use crate::clock;
use crate::engine::{Event, EventKind, Live};
use crate::model::Ts;
use crate::adopt::{device_doc, device_doc_mut};
use crate::settings::{allowed_channels, band_channels, channel_locked_macs, country, dedup_in_order, device_macs, fixed_channel_ok, inform_radio, legal_channels, mac_list_value, num, radio_width, setting, setting_mut, uplink};

/// A band Channel AI handles, and how its quick scan is asked for.
pub struct Band {
    pub radio: &'static str,
    /// `scan-band` in the quick-scan command.
    scan_band: i64,
    /// `scan-bw`: the width scanned (MHz).
    pub scan_width: i64,
}

/// Bands Channel AI handles (6 GHz needs hardware apctl has not seen).
const BANDS: &[Band] = &[Band { radio: "ng", scan_band: 0, scan_width: 20 }, Band { radio: "na", scan_band: 1, scan_width: 80 }];

impl Band {
    /// The band with this radio name, if Channel AI handles it.
    pub fn named(radio: &str) -> Option<&'static Band> {
        BANDS.iter().find(|b| b.radio == radio)
    }
}

/// `wifi_caps2` bit: the AP can run a quick scan.
const CAP_QUICK_SCAN: u64 = 128;
/// The schedule when the setting has none: 03:00, the official default.
const DEFAULT_CRON: &str = "0 3 * * *";

/// Longest wait for one AP's quick scan.
const SCAN_TIMEOUT: Ts = 120;

/// A quick scan in progress on one AP.
#[derive(Clone, Debug)]
pub struct Scan {
    /// The band's radio name, as in [`BANDS`].
    pub band: &'static str,
    pub started: Ts,
    /// The AP has reported `quickscan_scanning: true` since.
    pub seen_scanning: bool,
}

/// The `radio_ai` setting, as Channel AI uses it.
#[derive(Debug, Serialize, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub hour: i64,
    pub minute: i64,
    pub radios: Vec<String>,
    pub dfs: bool,
    /// The APs whose channels plans keep, `aa:bb:..` however the setting writes them
    /// (unreadable entries left out).
    pub exclude_devices: Vec<Mac>,
    /// Plans weigh other 5 GHz widths (`apctl_suggest_width`): applied to APs whose
    /// width is auto, a hint for the others.
    pub suggest_width: bool,
    /// The 5 GHz widths plans may give an AP (`apctl_widths_na`): 20, 40 and 80 when it
    /// has none. Both fields are apctl's own: the official controller writes 20 and 40 to
    /// its `ht_modes_na` on every site, which its Radio AI does not use for widths.
    pub widths: Vec<i64>,
    /// Plans weigh power (`apctl_suggest_power`): set on radios whose power mode is
    /// Channel AI, a hint for the others.
    pub suggest_power: bool,
    /// The least power (dBm) a plan sets or suggests (`apctl_power_min`; not under a radio's own least).
    pub power_min: i64,
}

/// The least power a plan sets when the setting has none: the official controller's.
pub const DEFAULT_POWER_MIN: i64 = 12;

/// The 5 GHz widths a plan may give an AP when the setting lists none.
const DEFAULT_WIDTHS: [i64; 3] = [20, 40, 80];

fn radio_ai(state: &Value) -> Option<&Value> {
    Some(setting(state, "radio_ai")).filter(|r| !r.is_null())
}

/// `M H * * *` (the only form the official UI writes); 03:00 otherwise, its default.
fn parse_cron(expr: &str) -> (i64, i64) {
    let f: Vec<&str> = expr.split_whitespace().collect();
    match f.as_slice() {
        [m, h, "*", "*", "*"] => match (m.parse::<i64>(), h.parse::<i64>()) {
            (Ok(m), Ok(h)) if (0..60).contains(&m) && (0..24).contains(&h) => (h, m),
            _ => (3, 0),
        },
        _ => (3, 0),
    }
}

pub fn settings(state: Option<&Value>) -> Settings {
    let r = state.and_then(radio_ai);
    let (hour, minute) = parse_cron(r.and_then(|r| r["cron_expr"].as_str()).unwrap_or(DEFAULT_CRON));
    let list = |k: &str| -> Vec<String> { r.and_then(|r| r[k].as_array()).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_ascii_lowercase)).collect() };
    let radios = r.map_or_else(|| BANDS.iter().map(|b| b.radio.to_string()).collect(), |_| list("radios"));
    // Both read as the render reads flags: a "true" stored as text is on.
    let (enabled, dfs) = r.map_or((false, false), |r| (apcfg::flag(r, "enabled", false), apcfg::radio_ai_na_dfs(r)));
    let suggest_width = r.is_some_and(|r| apcfg::flag(r, "apctl_suggest_width", false));
    let suggest_power = r.is_some_and(|r| apcfg::flag(r, "apctl_suggest_power", false));
    let power_min = r.and_then(|r| num(&r["apctl_power_min"])).filter(|p| (1..=30).contains(p)).unwrap_or(DEFAULT_POWER_MIN);
    let mut widths: Vec<i64> = r.and_then(|r| r["apctl_widths_na"].as_array()).into_iter().flatten().filter_map(crate::settings::num).filter(|w| crate::settings::band_widths("na").contains(w)).collect();
    widths.sort_unstable();
    widths.dedup();
    if widths.is_empty() {
        widths = DEFAULT_WIDTHS.to_vec();
    }
    Settings { enabled, hour, minute, radios, dfs, exclude_devices: r.map(excluded).unwrap_or_default(), suggest_width, widths, suggest_power, power_min }
}

/// The least power a plan may set, when the setting asks for power.
pub fn plan_power(cfg: &Settings) -> Option<i64> {
    cfg.suggest_power.then_some(cfg.power_min)
}

/// The widths a 5 GHz plan may give an AP besides its own, when the setting asks for widths.
pub fn plan_widths(cfg: &Settings, band: &str) -> Option<Vec<i64>> {
    (band == "na" && cfg.suggest_width).then(|| cfg.widths.clone())
}

/// The `radio_ai` setting's `exclude_devices`, in whatever form a MAC is written there, each once.
fn excluded(r: &Value) -> Vec<Mac> {
    let mut out: Vec<Mac> = r["exclude_devices"].as_array().into_iter().flatten().filter_map(crate::settings::doc_mac).collect();
    dedup_in_order(&mut out);
    out
}

/// The channels a plan may use on a band: the setting's list (kept by the
/// official controller as the country's channels minus the blacklist, and
/// minus DFS unless allowed), within what is legal here, never a blacklisted
/// one. On 5 GHz, `dfs` says whether the DFS channels are in: with it, the
/// legal DFS channels the list lacks are added; without it, the list's are
/// left out (a list made with DFS allowed holds them). The nightly run and
/// the panel pass the setting's own DFS switch, so they get the list the
/// setting means. `None` without a setting. In a country apctl has no rules
/// for, the list is taken as it is (less the blacklist).
pub fn allowed(state: Option<&Value>, band: &str, dfs: bool) -> Option<Vec<i64>> {
    let state = state?;
    let r = radio_ai(state)?;
    let legal = legal_channels(country(state), band, 20, false);
    let mut list: Vec<i64> = r[format!("channels_{band}")].as_array()?.iter().filter_map(num).filter(|c| legal.as_ref().is_none_or(|l| l.contains(c))).collect();
    if band == "na" {
        if dfs {
            let all = legal.unwrap_or_else(|| band_channels(band, 20));
            let extra: Vec<i64> = all.into_iter().filter(|c| apcfg::is_dfs_channel(*c) && !list.contains(c)).collect();
            list.extend(extra);
        } else {
            list.retain(|c| !apcfg::is_dfs_channel(*c));
        }
    }
    let blocked = apcfg::blacklisted_channels(r, band);
    list.retain(|c| !blocked.contains(&c.to_string()));
    list.sort();
    Some(list)
}

/// APs whose channel on `band` a plan must not change: excluded in the
/// setting, on a wireless uplink (moving them would cut them off), being
/// upgraded, running a full scan (it applies no config meanwhile, see `fullscan`),
/// capturing packets (see `packetcap`), or (2.4 GHz) held on channel 6 by an SSID's IoT
/// channel lock.
pub fn pinned(live: &Live, band: &str) -> HashSet<Mac> {
    let mut out: HashSet<Mac> = settings(live.state.as_deref()).exclude_devices.into_iter().collect();
    if band == "ng" {
        out.extend(live.state.as_deref().map(channel_locked_macs).unwrap_or_default());
    }
    out.extend(live.raw_informs.iter().filter(|(_, p)| uplink(p).is_wireless()).map(|(mac, _)| *mac));
    if let Some(j) = &live.firmware.current {
        out.insert(j.mac);
    }
    out.extend(live.devices.keys().filter(|m| crate::fullscan::scanning(live, m)).copied());
    // A packet capture records the channel it is on.
    out.extend(live.devices.keys().filter(|m| live.captures.capturing(m)).copied());
    out
}

/// [`pinned`], and for a plan made now the APs the spectrum analyser reads: not scanned
/// (see `start_scans`), and the block it shows kept. Not when a plan made before is
/// applied: the analyser opened since doesn't undo it.
pub fn pinned_for_plan(live: &Live, band: &str) -> HashSet<Mac> {
    let mut out = pinned(live, band);
    out.extend(live.devices.keys().filter(|m| crate::spectral::in_use(live, m)).copied());
    out
}

/// A run's scans of a band: the APs asked to scan, and those the spectrum analyser kept
/// from it. Those are pinned for the run's plan, the analyser closed by then or not: they
/// have no new scan to plan from.
fn run_scans(live: &mut Live, band: &Band, now: Ts) -> (Vec<Mac>, HashSet<Mac>) {
    let analysed = live.devices.keys().filter(|m| crate::spectral::in_use(live, m)).copied().collect();
    (start_scans(live, band, now), analysed)
}

/// How old (seconds) the AP's spectrum table for a band is: `spectrum_table_time`
/// counts up from the last scan with every report.
fn spectrum_age(inform: &Value, band: &str) -> Option<i64> {
    inform_radio(inform, band)?["spectrum_table_time"].as_i64()
}

/// Asks every AP that can to scan a band; returns the APs asked. Scans go out
/// with each AP's next inform (see `actions`). An AP already scanning (either
/// band, or a full scan) is left to finish: an AP keeps one scan's bookkeeping. Finished scans
/// are cleared first, as nothing else clears them unless the status is polled.
pub fn start_scans(live: &mut Live, band: &Band, now: Ts) -> Vec<Mac> {
    check_scans(live, now);
    let eligible: Vec<Mac> = live
        .devices
        .iter()
        // Nor one the spectrum analyser is open on.
        .filter(|(mac, d)| d.online && !live.scans.contains_key(mac) && !crate::fullscan::scanning(live, mac) && !live.captures.capturing(mac) && !crate::spectral::in_use(live, mac))
        .filter_map(|(mac, _)| {
            let p = live.raw_informs.get(mac)?;
            let caps = p["wifi_caps2"].as_u64().unwrap_or(0);
            (caps & CAP_QUICK_SCAN != 0 && !uplink(p).is_wireless() && inform_radio(p, band.radio).is_some()).then_some(*mac)
        })
        .collect();
    for mac in &eligible {
        crate::actions::queue(live, *mac, json!({ "_type": "cmd", "cmd": "quick-scan", "scan-band": band.scan_band, "scan-bw": band.scan_width }));
        live.scans.insert(*mac, Scan { band: band.radio, started: now, seen_scanning: false });
    }
    eligible
}

/// Marks finished scans: the AP reported scanning and then stopped, its
/// spectrum table for the band was made after the request, it went offline,
/// or it timed out.
pub fn check_scans(live: &mut Live, now: Ts) {
    let Live { scans, raw_informs, devices, .. } = live;
    scans.retain(|mac, s| {
        let Some(p) = raw_informs.get(mac) else { return false };
        match p["quickscan_scanning"].as_bool() {
            Some(true) => s.seen_scanning = true,
            Some(false) if s.seen_scanning => return false,
            _ => {}
        }
        // The table's age is as of the full inform that holds it, not now.
        let d = devices.get(mac);
        let renewed = d.zip(spectrum_age(p, s.band)).is_some_and(|(d, age)| d.last_full_inform - age > s.started);
        let offline = d.is_some_and(|d| !d.online);
        !renewed && !offline && now - s.started < SCAN_TIMEOUT
    });
}

/// Whether a scan is running whose results a plan must not weigh half made: a quick scan,
/// or a full scan asked for or running (see `fullscan::under_way`).
fn scans_running(live: &Live) -> bool {
    !live.scans.is_empty() || live.full_scans.keys().any(|m| crate::fullscan::under_way(live, m))
}

/// Waits (up to the timeout) until no scan is running.
async fn wait_for_scans(s: &AppState) {
    for _ in 0..(SCAN_TIMEOUT / 2 + 5) {
        {
            let mut live = s.live.write().unwrap();
            check_scans(&mut live, clock::now_ts());
            if !scans_running(&live) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// What a plan changes of one AP's radio (see [`set_channels`]).
#[derive(Debug, Clone, Copy)]
pub struct Move {
    pub mac: Mac,
    pub channel: i64,
    /// The channel it is on, as the plan saw it: the same as `channel`, at the same
    /// width, leaves the channel setting as it is (a change of power only).
    pub from: Option<i64>,
    /// The width (MHz) it runs at after; `None`: its own.
    pub width: Option<i64>,
    /// The power (dBm) Channel AI sets; `None`: as it is.
    pub power: Option<i64>,
}

#[cfg(test)]
impl Move {
    /// A move to `channel`, nothing else changed.
    pub fn to(mac: Mac, channel: i64) -> Move {
        Move { mac, channel, from: None, width: None, power: None }
    }
}

/// Writes a plan into the APs' radio settings on `band`: fixed channels,
/// checking each is legal at the width it runs at after and allowed, and that
/// the AP is not one whose channel a plan must keep (`held`: see [`pinned`]).
/// A width other than the radio's own is written only for a radio whose width
/// is auto (`apctl_width_auto`), and one it can do. Channels and widths are all
/// written or none (a plan's moves assume each other): one refused refuses them all.
/// A power, the plan's least weighed part, is written where it still may be, and
/// left out where not (power not suggested, the radio's power not Channel AI's, the AP
/// held), within the least set and the most chosen. Returns the moves as written,
/// those writing nothing left out.
pub fn set_channels(state: &mut Value, band: &str, changes: &[Move], held: &HashSet<Mac>) -> Result<Vec<Move>, String> {
    if !state["devices"].is_array() {
        return Err("the settings have no APs".into());
    }
    let c = country(state);
    let locked = if band == "ng" { channel_locked_macs(state) } else { vec![] };
    let allowed_here = allowed(Some(state), band, true);
    let cfg = settings(Some(state));
    let mut written = Vec::new();
    for &Move { mac, channel: ch, from, width: to_width, power } in changes {
        let d = device_doc(state, &mac).ok_or_else(|| format!("{mac} is not in the settings"))?;
        let outdoor = crate::settings::outdoor(state, d);
        let r = inform_radio(d, band).ok_or_else(|| format!("{mac} has no {band} radio"))?;
        let own = radio_width(state, r);
        // Judged at the width it runs at after the change.
        let width = to_width.unwrap_or(own);
        let new_width = width != own;
        let new_channel = from != Some(ch) || new_width;
        // Held, or its 2.4 GHz channel locked (told apart): a plan made earlier, or sent as
        // it is, and the AP excluded, gone on a wireless uplink or being upgraded since. Its
        // move is refused; a change of its power alone is left out.
        let locked = locked.contains(&mac);
        if (locked || held.contains(&mac)) && !new_channel {
            continue;
        }
        if locked {
            return Err(format!("{mac}: the 2.4 GHz channel is locked by an SSID's IoT setting"));
        }
        if held.contains(&mac) {
            return Err(format!("{mac}: Channel AI keeps this AP's channel (excluded, on a wireless uplink, being upgraded, scanning or capturing packets)"));
        }
        if new_width {
            if r["apctl_width_auto"].as_bool() != Some(true) {
                return Err(format!("{mac}: Channel AI may not change its width, so it keeps it at {own} MHz"));
            }
            if !crate::settings::band_widths(band).contains(&width) || width > crate::settings::RadioCaps::of(r, &Value::Null).max_width {
                return Err(format!("{mac}: {width} MHz is not available on this radio"));
            }
            // As a plan gives it (one sent as it is, or from a page loaded before, may not):
            // a width the setting suggests, or the one chosen for it, never wider than that.
            // None stored (turned on with no width given, where the radio had none set): the
            // one it runs at now, kept as chosen when written below.
            let chosen = crate::settings::num(&r["apctl_width_max"]).or(Some(own));
            if let Some(most) = chosen.filter(|most| width > *most) {
                return Err(format!("{mac}: {width} MHz is wider than the {most} MHz chosen for it"));
            }
            if !cfg.suggest_width {
                return Err(format!("{mac}: Channel AI's widths are off, so it keeps it at {own} MHz"));
            }
            if chosen != Some(width) && !cfg.widths.contains(&width) {
                return Err(format!("{mac}: {width} MHz is not a width Channel AI may give it"));
            }
            // Every channel of the block, not just its first, among those Channel AI may use.
            if let Some(a) = &allowed_here
                && let Some(out) = crate::channelplan::block_channels(band, ch, width).into_iter().find(|c| !a.contains(c))
            {
                return Err(format!("{mac}: channel {out} of its {width} MHz block is not one Channel AI may use"));
            }
        }
        if new_channel && !fixed_channel_ok(c, band, width, outdoor, ch) {
            return Err(format!("channel {ch} is not allowed at {width} MHz here"));
        }
        if new_channel && allowed_here.as_ref().is_some_and(|a| !a.contains(&ch)) {
            return Err(format!("channel {ch} is not one of the channels Channel AI may use"));
        }
        // Left out where power is no longer suggested or the radio's no longer Channel AI's.
        let power = power.filter(|_| cfg.suggest_power && r["apctl_power_auto"].as_bool() == Some(true));
        if let Some(p) = power {
            let caps = crate::settings::RadioCaps::of(r, &Value::Null);
            if !(caps.min_txpower..=caps.max_txpower).contains(&p) {
                return Err(format!("{mac}: {p} dBm is outside this radio's {} to {} dBm", caps.min_txpower, caps.max_txpower));
            }
        }
        if !new_channel && power.is_none() {
            continue;
        }
        let d = device_doc_mut(state, &mac).expect("found above");
        let r = crate::settings::inform_radio_mut(d, band).expect("found above");
        if new_channel {
            r["channel"] = json!(ch);
        }
        if new_width {
            if r.get("apctl_width_max").is_none() {
                r["apctl_width_max"] = json!(own);
            }
            r["ht"] = json!(width);
        }
        // Not under the least set nor over the most chosen for it, either of which may have
        // changed since the plan was made (one applied by hand from a page loaded before);
        // nor under the radio's least.
        let power = power.map(|p| {
            let least = crate::settings::RadioCaps::of(r, &Value::Null).min_txpower;
            let p = crate::settings::num(&r["apctl_power_max"]).map_or(p.max(cfg.power_min), |most| p.max(cfg.power_min).min(most)).max(least);
            r["tx_power_mode"] = json!("custom");
            r["tx_power"] = json!(p);
            p
        });
        written.push(Move { mac, channel: ch, from, width: to_width, power });
    }
    Ok(written)
}

/// One Channel AI run already going (nightly or asked for).
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Holds [`RUNNING`] for one run and lets it go however the run ends (a
/// panic included), so Channel AI is never left "already running".
struct RunGuard;

impl RunGuard {
    fn take() -> Option<RunGuard> {
        (!RUNNING.swap(true, Ordering::SeqCst)).then_some(RunGuard)
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// A channel move of one AP, as a plan lists it and the API takes it back
/// (its MAC in any form; recorded `aa:bb:..`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub mac: Mac,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(alias = "channel")]
    pub to: i64,
    /// The width (MHz) it runs at after the change, only for an AP whose width is auto
    /// (see [`set_channels`]) and where it is not the width set: the width an AP reports
    /// can differ from that one (a 2.4 GHz radio always reports 20 MHz).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<i64>,
    /// The power (dBm) Channel AI sets: only for an AP whose power is auto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<i64>,
}

/// Scans, plans and (when worth it) applies, band by band, holding the run
/// flag (`_running`) until done.
async fn run(s: AppState, bands: Vec<String>, trigger: &'static str, _running: RunGuard) {
    // A scan asked for before the run (by hand) keeps its APs busy: wait for it,
    // then every band scans. None starts meanwhile (`scan` is refused while this runs),
    // and each band's own wait below lasts until its scans are done.
    wait_for_scans(&s).await;
    for (band, b) in bands.iter().filter_map(|n| Some((n, Band::named(n)?))) {
        let (scanned, analysed) = run_scans(&mut s.live.write().unwrap(), b, clock::now_ts());
        tracing::info!("channel AI ({trigger}): {} APs scanning {band}", scanned.len());
        wait_for_scans(&s).await;
        // The engine queues an AP's scan results before it shows the scan as
        // done: once they are committed, the plan reads them.
        let w = s.writer.clone();
        if !tokio::task::spawn_blocking(move || w.flush(Duration::from_secs(10))).await.unwrap_or(false) {
            tracing::warn!("channel AI: the scan results were not stored in time; planning {band} with what is there");
        }
        let (dfs, allowed, pinned, widths) = {
            let live = s.live.read().unwrap();
            let cfg = settings(live.state.as_deref());
            let mut held = pinned_for_plan(&live, band);
            held.extend(analysed);
            (cfg.dfs, allowed(live.state.as_deref(), band, cfg.dfs), held, (plan_widths(&cfg, band), plan_power(&cfg)))
        };
        let (widths, power) = widths;
        let plan = match crate::channelplan::compute_plan(&s, band.clone(), dfs, allowed, pinned, widths, power).await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("channel AI: no plan for {band}: {}", e.1);
                continue;
            }
        };
        let changes = plan_changes(&plan);
        let mut data = json!({
            "band": band, "trigger": trigger, "scanned": scanned.len(), "changes": changes,
            "current_total": plan.current_total, "suggested_total": plan.suggested_total, "applied": false,
        });
        if !changes.is_empty() {
            match apply(&s, band, &changes, trigger).await {
                Ok(()) => data["applied"] = json!(true),
                Err(e) => data["error"] = json!(e.1),
            }
        }
        s.note(Event::site(clock::now_ts(), EventKind::ChannelPlan, data)).await;
    }
}

/// What a plan changes, AP by AP: a channel (or width) it moves, a power it sets.
fn plan_changes(plan: &crate::channelplan::Plan) -> Vec<Change> {
    plan.plan
        .iter()
        .filter(|p| p.change || p.suggested_power.is_some())
        .filter_map(|p| {
            // Only for an AP the plan moves and whose width it may change, against the width
            // set (which the one reported may differ from): no width is a width as set. A
            // change of power alone changes no width.
            let width = (p.change && p.width_auto && p.suggested_width != p.set_width).then_some(p.suggested_width);
            // Nothing to write: the same channel, at the width set, at the power it has.
            if p.suggested_channel == p.current_channel && width.is_none() && p.suggested_power.is_none() {
                return None;
            }
            // An AP the plan does not move keeps its channel, whichever a plan names its block by.
            let to = if p.change { p.suggested_channel } else { p.current_channel };
            Some(Change { mac: p.mac.parse().ok()?, name: p.name.clone(), from: Some(p.current_channel), to, width, power: p.suggested_power })
        })
        .collect()
}

async fn apply(s: &AppState, band: &str, changes: &[Change], trigger: &str) -> Result<(), ApiError> {
    let list: Vec<Move> = changes.iter().map(|c| Move { mac: c.mac, channel: c.to, from: c.from, width: c.width, power: c.power }).collect();
    let show = |c: &Change| {
        let at = c.width.map_or_else(String::new, |w| format!(" ({w} MHz)"));
        let power = c.power.map_or_else(String::new, |p| format!(", {p} dBm"));
        format!("{} {} → {}{at}{power}", c.name.clone().unwrap_or_else(|| c.mac.to_string()), c.from.map_or_else(|| "auto".to_string(), |f| f.to_string()), c.to)
    };
    let held = pinned(&s.live.read().unwrap(), band);
    let band = band.to_string();
    let changes = changes.to_vec();
    let trigger = trigger.to_string();
    // Told as written: a power left out is not named, one brought within the least and the most is as set.
    crate::actions::apply_edit(
        s,
        Box::new(move |state| {
            let written = set_channels(state, &band, &list, &held)?;
            let told: Vec<String> = written
                .iter()
                .filter_map(|m| changes.iter().find(|c| c.mac == m.mac).map(|c| show(&Change { width: m.width, power: m.power, ..c.clone() })))
                .collect();
            Ok(format!("channel AI ({trigger}): {}", if told.is_empty() { "nothing left to change".to_string() } else { told.join(", ") }))
        }),
    )
    .await
    .map(|_| ())
}

/// Runs Channel AI nightly at the setting's hour, in the site's time zone
/// (active mode only: in shadow mode the other controller does this).
pub fn schedule(s: AppState) {
    if !s.active {
        return;
    }
    tokio::spawn(async move {
        let mut nightly = Nightly::default();
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let (cfg, tz) = {
                let live = s.live.read().unwrap();
                let st = live.state.as_deref();
                let tz = st.and_then(crate::settings::timezone).map(str::to_string);
                (settings(st), tz)
            };
            let (day, minute) = crate::clock::local(tz.as_deref(), clock::now_ts());
            if !nightly.due(&cfg, day, minute) {
                continue;
            }
            match RunGuard::take() {
                Some(guard) => {
                    nightly.started(day);
                    run(s.clone(), cfg.radios.clone(), "nightly", guard).await;
                }
                None if minute == cfg.hour * 60 + cfg.minute => tracing::info!("channel AI: a run is already going; the nightly run follows it"),
                None => {}
            }
        }
    });
}

/// When the nightly run is due: from the setting's minute until it has
/// started that day, so that a run going at that minute only delays it.
#[derive(Debug, Default)]
struct Nightly {
    /// The day the nightly run last started.
    done: Option<i64>,
    /// The day whose run is due and has not started yet.
    waiting: Option<i64>,
}

impl Nightly {
    /// Whether the nightly run should start now (`day`, `minute`: the local
    /// day and minute of the day). A wait does not carry over into the next day.
    fn due(&mut self, cfg: &Settings, day: i64, minute: i64) -> bool {
        if cfg.enabled && minute == cfg.hour * 60 + cfg.minute && self.done != Some(day) {
            self.waiting = Some(day);
        }
        cfg.enabled && self.waiting == Some(day)
    }

    fn started(&mut self, day: i64) {
        self.done = Some(day);
        self.waiting = None;
    }
}

/// The next nightly run (UTC), if enabled: the first minute after now at the
/// setting's local time, today or on one of the next days. As the scheduler
/// runs it: a time skipped by a summer-time change is skipped that day, and a
/// time repeated by one runs at its first occurrence only.
fn next_run(cfg: &Settings, tz: Option<&str>, now: Ts) -> Option<Ts> {
    if !cfg.enabled {
        return None;
    }
    let target = cfg.hour * 60 + cfg.minute;
    // The zone's rule, looked up once; unknown zones are UTC (as in `clock::local`).
    let rule = tz.and_then(apcfg::tz::posix);
    let offset = |t: Ts| rule.and_then(|r| crate::clock::utc_offset(r, t)).unwrap_or(0);
    let local = |t: Ts| (t + offset(t)).rem_euclid(86400) / 60;
    let first = now - now % 60 + 60;
    let today = (first + offset(first)).div_euclid(86400);
    (0..3).find_map(|day| {
        let wall = (today + day) * 86400 + target * 60;
        // The UTC time of that wall-clock time, under the offset before or after a change that day:
        // `wall` is a local time read as UTC, so only probes a day either side are sure to fall
        // before and after the change in every zone (offsets reach +14 h; no zone changes twice a day).
        let t = [wall - offset(wall - 86400), wall - offset(wall + 86400)].into_iter().filter(|t| local(*t) == target).min()?;
        (t >= first).then_some(t)
    })
}

// ---- API ------------------------------------------------------------------

/// GET /api/rf/channel-ai
pub async fn status(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    // Finished scans are cleared under the write lock; the rest needs only a copy.
    let (state, scans) = {
        let mut live = s.live.write().unwrap();
        check_scans(&mut live, clock::now_ts());
        let scans: Vec<Value> = live.scans.values().map(|sc| json!({ "band": sc.band })).collect();
        (live.state.clone(), scans)
    };
    let st = state.as_deref();
    let tz = st.and_then(crate::settings::timezone);
    let cfg = settings(st);
    Ok(Json(json!({
        "timezone": tz, "next_run": next_run(&cfg, tz, clock::now_ts()), "running": RUNNING.load(Ordering::SeqCst), "scans": scans,
        "allowed": { "ng": allowed(st, "ng", cfg.dfs), "na": allowed(st, "na", cfg.dfs) }, "settings": cfg,
    })))
}

#[derive(Deserialize)]
pub struct BandBody {
    band: String,
}

/// POST /api/rf/scan {band}
pub async fn scan(State(s): State<AppState>, Json(b): Json<BandBody>) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "this needs")?;
    let band = Band::named(&b.band).ok_or_else(|| ApiError::bad("band must be ng or na"))?;
    // A run waits for its own scans: one asked meanwhile would take their place.
    // Told under the lock a run starts its scans with, so that a run starting
    // now finds these scans and waits for them.
    let asked = {
        let mut live = s.live.write().unwrap();
        if RUNNING.load(Ordering::SeqCst) {
            return Err(ApiError::conflict("Channel AI is running"));
        }
        start_scans(&mut live, band, clock::now_ts())
    };
    if asked.is_empty() {
        return Err(ApiError::conflict("no online AP can scan this band, or each is scanning already"));
    }
    Ok(Json(json!({ "scanning": asked })))
}

/// POST /api/rf/full-scan: every AP that can measures both bands at every width
/// (see `fullscan`); those that cannot are listed with why. Refused while Channel AI
/// runs (its plan would weigh half-made results), as a quick scan is. Each AP's config
/// is rendered for the command off the lock, as the dry run renders it.
pub async fn full_scan(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "this needs")?;
    if RUNNING.load(Ordering::SeqCst) {
        return Err(ApiError::conflict("Channel AI is running"));
    }
    let state = crate::api::current_state(&s)?;
    let (candidates, mut refused) = {
        let live = s.live.read().unwrap();
        let (ok, refused) = crate::fullscan::candidates(&live);
        // The installation ID the AP's config names comes from its last push, if apctl has it.
        let ok: Vec<(Mac, Arc<Value>, Option<String>)> = ok
            .into_iter()
            .map(|(mac, p)| {
                let previous = live.last_config.get(&mac).map(|c| c.system_cfg.clone()).filter(|c| !c.is_empty());
                (mac, p, previous)
            })
            .collect();
        (ok, refused)
    };
    let renderer = s.renderer.clone();
    let rendered = tokio::task::spawn_blocking(move || {
        candidates
            .into_iter()
            .map(|(mac, inform, previous)| {
                let req = crate::dryrun::RenderRequest {
                    state: &state,
                    device_mac: &mac.to_string(),
                    inform: Some(&inform),
                    cfgversion: inform["cfgversion"].as_str().unwrap_or(""),
                    previous_system_cfg: previous.as_deref(),
                };
                (mac, renderer(&req).map(|(_, system_cfg)| system_cfg))
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| anyhow::anyhow!("rendering for a full scan: {e}"))?;
    let now = clock::now_ts();
    let (asked, refused) = {
        let mut live = s.live.write().unwrap();
        if RUNNING.load(Ordering::SeqCst) {
            return Err(ApiError::conflict("Channel AI is running"));
        }
        let mut asked = Vec::new();
        for (mac, cfg) in rendered {
            match cfg {
                Ok(cfg) => match crate::fullscan::ask(&mut live, mac, cfg, now) {
                    Ok(()) => asked.push(mac),
                    Err(why) => refused.push((mac, why)),
                },
                Err(e) => {
                    tracing::warn!("{mac}: no config for a full scan: {e:#}");
                    refused.push((mac, "its config could not be made"));
                }
            }
        }
        let refused: Vec<Value> = refused
            .into_iter()
            .map(|(mac, why)| json!({ "mac": mac, "name": crate::series::ap_name_of(&live, &mac), "why": why }))
            .collect();
        (asked, refused)
    };
    if asked.is_empty() {
        let why: Vec<String> = refused.iter().map(|r| format!("{} ({})", r["name"].as_str().or(r["mac"].as_str()).unwrap_or(""), r["why"].as_str().unwrap_or(""))).collect();
        return Err(ApiError::conflict(if why.is_empty() { "no AP to scan".to_string() } else { format!("no AP can run a full scan now: {}", why.join(", ")) }));
    }
    for mac in &asked {
        s.note(Event::device(now, EventKind::ApFullScanRequested, *mac, json!({}))).await;
    }
    Ok(Json(json!({ "scanning": asked, "refused": refused })))
}

#[derive(Deserialize)]
pub struct RunBody {
    bands: Option<Vec<String>>,
}

/// POST /api/rf/channel-ai/run {bands?}: scan, plan and apply now.
pub async fn run_now(State(s): State<AppState>, Json(b): Json<RunBody>) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "this needs")?;
    // Named bands must all be ones a run handles; without, the setting's that are.
    let bands = match b.bands {
        Some(mut list) => {
            if list.iter().any(|n| Band::named(n).is_none()) {
                return Err(ApiError::bad("bands can be ng and na"));
            }
            dedup_in_order(&mut list);
            list
        }
        None => settings(s.live.read().unwrap().state.as_deref()).radios.into_iter().filter(|n| Band::named(n).is_some()).collect(),
    };
    if bands.is_empty() {
        return Err(ApiError::bad("no band to run Channel AI on"));
    }
    // Taken here, so that of two requests at once only one is told it started.
    let guard = RunGuard::take().ok_or_else(|| ApiError::conflict("Channel AI is already running"))?;
    tokio::spawn(run(s.clone(), bands, "manual", guard));
    Ok(Json(json!({ "started": true })))
}

#[derive(Deserialize)]
pub struct ApplyBody {
    band: String,
    /// `{mac, name, from, to}` as the plan listed them.
    changes: Vec<Change>,
}

/// POST /api/rf/channel-plan/apply {band, changes}: apply a plan as shown.
/// Every change must be complete (a malformed one refuses the whole plan).
pub async fn apply_plan(State(s): State<AppState>, Json(b): Json<Value>) -> Result<Json<Value>, ApiError> {
    crate::api::require_active(&s, "this needs")?;
    let b: ApplyBody = serde_json::from_value(b).map_err(|e| ApiError::bad(format!("not a plan: {e}")))?;
    if Band::named(&b.band).is_none() {
        return Err(ApiError::bad("band must be ng or na"));
    }
    if b.changes.is_empty() {
        return Err(ApiError::bad("the plan changes nothing"));
    }
    apply(&s, &b.band, &b.changes, "manual").await?;
    let data = json!({ "band": b.band, "trigger": "manual", "changes": b.changes, "applied": true });
    s.note(Event::site(clock::now_ts(), EventKind::ChannelPlan, data)).await;
    Ok(Json(json!({ "applied": b.changes.len() })))
}

/// Edits the `radio_ai` setting (`patch`: enabled, hour, radios, dfs,
/// exclude_devices), creating it with the official defaults when missing. The
/// channel lists are recomputed as the official controller does: the
/// country's channels minus the blacklist, minus DFS unless allowed (every
/// channel of the band in a country apctl has no rules for).
pub fn apply_settings(state: &mut Value, p: &Value) -> Result<String, String> {
    let c = country(state);
    let known = device_macs(state);
    let missing = radio_ai(state).is_none();
    let r = setting_mut(state, "radio_ai");
    if missing {
        let blacklist: Vec<Value> = [2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 14].iter().map(|c| json!({ "radio": "ng", "channel": c.to_string(), "channel_width": "20" })).collect();
        let defaults = json!({
            "enabled": false, "cron_expr": DEFAULT_CRON, "radios": ["ng", "na"], "channels_blacklist": blacklist,
            "radios_configuration": [{ "radio": "ng", "channel_width": 20, "dfs": false }, { "radio": "na", "channel_width": 40, "dfs": false }],
            "exclude_devices": [],
        });
        if let (Some(r), Value::Object(d)) = (r.as_object_mut(), defaults) {
            r.extend(d);
        }
    }
    let before = r.clone();
    if let Some(b) = p["enabled"].as_bool() {
        r["enabled"] = json!(b);
    }
    if !p["hour"].is_null() {
        let h = p["hour"].as_i64().filter(|h| (0..24).contains(h)).ok_or("the hour must be 0 to 23")?;
        // The minute stays (an imported setting may have one).
        let (_, m) = parse_cron(r["cron_expr"].as_str().unwrap_or(DEFAULT_CRON));
        r["cron_expr"] = json!(format!("{m} {h} * * *"));
    }
    if !p["radios"].is_null() {
        let list = p["radios"].as_array().ok_or("radios must be a list")?;
        let mut radios: Vec<&str> = list.iter().map(|v| Some(Band::named(v.as_str()?)?.radio)).collect::<Option<_>>().ok_or("radios can be ng and na")?;
        dedup_in_order(&mut radios);
        r["radios"] = json!(radios);
    }
    if let Some(dfs) = p["dfs"].as_bool() {
        let mut confs = r["radios_configuration"].as_array().cloned().unwrap_or_default();
        match confs.iter_mut().find(|c| c["radio"].as_str() == Some("na")) {
            Some(c) => c["dfs"] = json!(dfs),
            None => confs.push(json!({ "radio": "na", "channel_width": 40, "dfs": dfs })),
        }
        r["radios_configuration"] = json!(confs);
    }
    if let Some(on) = p["suggest_width"].as_bool() {
        r["apctl_suggest_width"] = json!(on);
    }
    if let Some(on) = p["suggest_power"].as_bool() {
        r["apctl_suggest_power"] = json!(on);
    }
    if !p["power_min"].is_null() {
        r["apctl_power_min"] = json!(num(&p["power_min"]).filter(|p| (1..=30).contains(p)).ok_or("the least power must be 1 to 30 dBm")?);
    }
    if !p["widths"].is_null() {
        let list = p["widths"].as_array().ok_or("widths must be a list")?;
        let mut widths: Vec<i64> = list.iter().map(|v| crate::settings::num(v).filter(|w| crate::settings::band_widths("na").contains(w))).collect::<Option<_>>().ok_or("widths can be 20, 40, 80 and 160")?;
        widths.sort_unstable();
        widths.dedup();
        if widths.is_empty() {
            return Err("at least one width".into());
        }
        r["apctl_widths_na"] = json!(widths);
    }
    if !p["exclude_devices"].is_null() {
        let macs = mac_list_value(&p["exclude_devices"], "exclude_devices")?.unwrap_or_default();
        // One excluded already may stay, for an AP that is gone since too.
        let stored = excluded(r);
        if let Some(m) = macs.iter().find(|m| !known.contains(m) && !stored.contains(m)) {
            return Err(format!("{m} is not one of the APs"));
        }
        r["exclude_devices"] = json!(macs);
    }
    // The allowed channels follow the country, blacklist and DFS choice. The
    // blacklist is read as the official recomputation and the AP's own channel
    // selection (`blklst`) read it.
    let dfs = apcfg::radio_ai_na_dfs(r);
    for band in BANDS.iter().map(|b| b.radio) {
        let blocked = apcfg::blacklisted_channels(r, band);
        let chans: Vec<String> = allowed_channels(c, band, 20, false).into_iter().filter(|ch| dfs || !apcfg::is_dfs_channel(*ch)).map(|ch| ch.to_string()).filter(|ch| !blocked.contains(ch)).collect();
        r[format!("channels_{band}")] = json!(chans);
    }
    let changed: Vec<&str> = ["enabled", "cron_expr", "radios", "radios_configuration", "apctl_suggest_width", "apctl_widths_na", "apctl_suggest_power", "apctl_power_min", "exclude_devices", "channels_ng", "channels_na"]
        .into_iter()
        .filter(|k| before[*k] != r[*k])
        .collect();
    Ok(if changed.is_empty() { "Channel AI: nothing changed".into() } else { format!("Channel AI settings: {}", changed.join(", ")) })
}

/// PUT /api/rf/channel-ai {patch} (`?preview=true` to see the effect)
pub async fn put_settings(State(s): State<AppState>, Query(q): Query<crate::settings::PreviewQuery>, Json(b): Json<Value>) -> Result<Json<Value>, ApiError> {
    crate::settings::change(&s, &q, apply_settings, b["patch"].clone()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Value {
        json!({
            "devices": [{ "mac": "02:00:00:00:00:01", "site_id": "s1", "radio_table": [{ "radio": "na", "channel": 44, "ht": 80 }, { "radio": "ng", "channel": "auto", "ht": 20 }] }],
            "setting": [
                { "key": "country", "code": "276", "site_id": "s1" },
                { "key": "locale", "timezone": "Europe/Berlin", "site_id": "s1" },
                { "key": "radio_ai", "site_id": "s1", "enabled": true, "cron_expr": "0 5 * * *", "radios": ["ng", "na"], "channels_ng": ["1", "6", "11"],
                  "channels_na": ["36", "40", "44", "48"], "radios_configuration": [{ "radio": "na", "dfs": false, "channel_width": 40 }], "exclude_devices": [],
                  "channels_blacklist": [{ "radio": "ng", "channel": "2", "channel_width": "20" }, { "radio": "ng", "channel": "13", "channel_width": "20" }] },
            ],
        })
    }

    #[test]
    fn settings_come_from_the_radio_ai_setting() {
        let s = state();
        let cfg = settings(Some(&s));
        assert_eq!((cfg.enabled, cfg.hour, cfg.minute, cfg.dfs), (true, 5, 0, false));
        assert_eq!(allowed(Some(&s), "na", false), Some(vec![36, 40, 44, 48]));
        assert_eq!(allowed(Some(&s), "na", true).unwrap().len(), 4 + 15, "plus the legal DFS channels");
        assert_eq!(allowed(Some(&s), "ng", false), Some(vec![1, 6, 11]));
        assert_eq!(parse_cron("*/5 * * * *"), (3, 0));
        assert!(allowed(None, "na", false).is_none());
        // DFS is read as the render reads it for the AP's ACS: a "true" stored as text is on; so is the switch.
        let mut s = s;
        s["setting"][2]["radios_configuration"][0]["dfs"] = json!("true");
        s["setting"][2]["enabled"] = json!("true");
        assert!(settings(Some(&s)).dfs && settings(Some(&s)).enabled);
        s["setting"][2]["enabled"] = json!("false");
        assert!(!settings(Some(&s)).enabled);
        apply_settings(&mut s, &json!({ "hour": 4 })).unwrap();
        assert!(radio_ai(&s).unwrap()["channels_na"].as_array().unwrap().iter().any(|c| c == "100"), "the DFS channels stay in the list");
        // Without DFS, a plan leaves out the DFS channels such a list holds; with it, they are in.
        let without = allowed(Some(&s), "na", false).unwrap();
        assert!(!without.is_empty() && !without.iter().any(|c| apcfg::is_dfs_channel(*c)), "{without:?}");
        assert_eq!(allowed(Some(&s), "na", true), allowed(Some(&s), "na", settings(Some(&s)).dfs), "the run and the panel take the setting's list");
        assert!(allowed(Some(&s), "na", true).unwrap().contains(&100));
        // A blacklisted DFS channel is never added back, and a plan onto it is refused.
        s["setting"][2]["channels_blacklist"].as_array_mut().unwrap().push(json!({ "radio": "na", "channel": "100", "channel_width": "20" }));
        apply_settings(&mut s, &json!({ "hour": 4 })).unwrap();
        assert!(!radio_ai(&s).unwrap()["channels_na"].as_array().unwrap().iter().any(|c| c == "100"));
        for dfs in [true, false] {
            assert!(!allowed(Some(&s), "na", dfs).unwrap().contains(&100), "dfs {dfs}");
        }
        assert!(allowed(Some(&s), "na", true).unwrap().contains(&104));
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        assert_eq!(set_channels(&mut s, "na", &[Move::to(ap, 100)], &HashSet::new()).unwrap_err(), "channel 100 is not one of the channels Channel AI may use");
        set_channels(&mut s, "na", &[Move::to(ap, 104)], &HashSet::new()).unwrap();
    }

    #[test]
    fn editing_settings_recomputes_the_channels() {
        let mut s = state();
        apply_settings(&mut s, &json!({ "dfs": true, "hour": 4 })).unwrap();
        let r = radio_ai(&s).unwrap();
        assert_eq!(r["cron_expr"], "0 4 * * *");
        assert!(r["channels_na"].as_array().unwrap().iter().any(|c| c == "100"));
        // ng: Germany's 1-13 minus the blacklist (2 and 13 here).
        assert_eq!(r["channels_ng"].as_array().unwrap().len(), 11);
        // An entry for any width (the channel stored as a number or as text) leaves its channel out.
        let mut t = state();
        t["setting"][2]["channels_blacklist"] = json!([{ "radio": "ng", "channel": "2", "channel_width": 40 }, { "radio": "ng", "channel": 3, "channel_width": "20" }, { "radio": "na", "channel": "44", "channel_width": "80" }]);
        apply_settings(&mut t, &json!({ "hour": 4 })).unwrap();
        let list = |t: &Value, band: &str| radio_ai(t).unwrap()[format!("channels_{band}")].as_array().unwrap().iter().filter_map(|c| c.as_str().map(str::to_string)).collect::<Vec<_>>();
        assert!(!list(&t, "ng").iter().any(|c| c == "2" || c == "3") && list(&t, "ng").len() == 11, "{:?}", list(&t, "ng"));
        assert!(!list(&t, "na").contains(&"44".to_string()) && list(&t, "na").contains(&"48".to_string()), "{:?}", list(&t, "na"));
        // As the official and the AP's `blklst` read an entry: its channel as text, so `44.0` or "048" is not 44 or 48.
        t["setting"][2]["channels_blacklist"] = json!([{ "radio": "na", "channel": 44.0 }, { "radio": "na", "channel": "048" }, { "radio": "na", "channel": 52 }]);
        apply_settings(&mut t, &json!({ "hour": 4 })).unwrap();
        assert!(list(&t, "na").contains(&"44".to_string()) && list(&t, "na").contains(&"48".to_string()), "{:?}", list(&t, "na"));
        assert!(!allowed(Some(&t), "na", true).unwrap().contains(&52));
        assert_eq!(apcfg::blacklisted_channels(radio_ai(&t).unwrap(), "na"), ["44.0", "048", "52"]);
        assert!(apply_settings(&mut s, &json!({ "hour": 24 })).is_err());
        // Each band once; anything but a band's name is refused.
        apply_settings(&mut s, &json!({ "radios": ["na", "na"] })).unwrap();
        assert_eq!(settings(Some(&s)).radios, ["na"]);
        assert!(apply_settings(&mut s, &json!({ "radios": ["ng", 5] })).is_err());
        assert!(apply_settings(&mut s, &json!({ "radios": ["6e"] })).is_err());
        // An imported minute is kept when only the hour changes.
        setting_mut(&mut s, "radio_ai")["cron_expr"] = json!("30 2 * * *");
        apply_settings(&mut s, &json!({ "hour": 6 })).unwrap();
        assert_eq!((settings(Some(&s)).hour, settings(Some(&s)).minute), (6, 30));
        assert!(apply_settings(&mut s, &json!({ "exclude_devices": ["02:00:00:00:00:99"] })).is_err());
        assert!(apply_settings(&mut s, &json!({ "exclude_devices": [1] })).is_err());
        // Any form of the MAC, saved as aa:bb:.. and once.
        apply_settings(&mut s, &json!({ "exclude_devices": ["02-00-00-00-00-01", "020000000001"] })).unwrap();
        assert_eq!(json!(settings(Some(&s)).exclude_devices), json!(["02:00:00:00:00:01"]));
        // An AP excluded before it was forgotten can stay excluded, or go.
        setting_mut(&mut s, "radio_ai")["exclude_devices"] = json!(["02:00:00:00:00:01", "02-00-00-00-00-99", "?"]);
        assert_eq!(json!(settings(Some(&s)).exclude_devices), json!(["02:00:00:00:00:01", "02:00:00:00:00:99"]));
        apply_settings(&mut s, &json!({ "exclude_devices": ["02:00:00:00:00:01", "02:00:00:00:00:99"] })).unwrap();
        apply_settings(&mut s, &json!({ "exclude_devices": ["02:00:00:00:00:01"] })).unwrap();
        assert!(apply_settings(&mut s, &json!({ "exclude_devices": ["02:00:00:00:00:99"] })).is_err(), "gone from the list: no longer an AP to exclude");
    }

    #[test]
    fn plans_are_written_as_fixed_channels_when_legal() {
        let mut s = state();
        set_channels(&mut s, "ng", &[Move::to("02:00:00:00:00:01".parse().unwrap(), 6)], &HashSet::new()).unwrap();
        assert_eq!(s["devices"][0]["radio_table"][1]["channel"], 6, "an auto radio is pinned");
        assert!(set_channels(&mut s, "na", &[Move::to("02:00:00:00:00:01".parse().unwrap(), 140)], &HashSet::new()).is_err(), "not at 80 MHz");
        assert!(set_channels(&mut s, "ng", &[Move::to("02:00:00:00:00:01".parse().unwrap(), 3)], &HashSet::new()).is_err(), "not in the allowed list");
        set_channels(&mut s, "na", &[Move::to("02:00:00:00:00:01".parse().unwrap(), 36)], &HashSet::new()).unwrap();
        assert!(set_channels(&mut s, "na", &[Move::to("02:00:00:00:00:02".parse().unwrap(), 36)], &HashSet::new()).is_err(), "not one of the APs");
        // A radio without `ht` runs at Channel AI's width for the band (40 here): judged at it, and left without one.
        s["devices"][0]["radio_table"][0].as_object_mut().unwrap().remove("ht");
        assert_eq!(set_channels(&mut s, "na", &[Move::to("02:00:00:00:00:01".parse().unwrap(), 140)], &HashSet::new()).unwrap_err(), "channel 140 is not allowed at 40 MHz here");
        set_channels(&mut s, "na", &[Move::to("02:00:00:00:00:01".parse().unwrap(), 40)], &HashSet::new()).unwrap();
        assert_eq!((&s["devices"][0]["radio_table"][0]["channel"], &s["devices"][0]["radio_table"][0]["ht"]), (&json!(40), &Value::Null));
        // Nor an AP a plan must leave where it is, however the plan came.
        let held = HashSet::from(["02:00:00:00:00:01".parse().unwrap()]);
        assert!(set_channels(&mut s, "na", &[Move::to("02-00-00-00-00-01".parse().unwrap(), 36)], &held).unwrap_err().contains("keeps this AP's channel"));
    }

    #[test]
    fn a_width_is_written_only_for_a_radio_whose_width_is_auto() {
        let mut s = state();
        // An 802.11ac radio: up to 80 MHz.
        s["devices"][0]["radio_table"][0]["is_11ac"] = json!(true);
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let na = |s: &Value| (s["devices"][0]["radio_table"][0]["channel"].clone(), s["devices"][0]["radio_table"][0]["ht"].clone());
        let before = na(&s);
        assert!(set_channels(&mut s, "na", &[Move { width: Some(40), ..Move::to(ap, 44) }], &HashSet::new()).unwrap_err().contains("may not change its width"));
        assert_eq!(na(&s), before, "nothing written");
        s["devices"][0]["radio_table"][0]["apctl_width_auto"] = json!(true);
        // Only with widths on, and a width ticked (or the one chosen for it).
        assert!(set_channels(&mut s, "na", &[Move { width: Some(40), ..Move::to(ap, 44) }], &HashSet::new()).unwrap_err().contains("widths are off"));
        setting_mut(&mut s, "radio_ai")["apctl_suggest_width"] = json!(true);
        setting_mut(&mut s, "radio_ai")["apctl_widths_na"] = json!([20, 80]);
        assert!(set_channels(&mut s, "na", &[Move { width: Some(40), ..Move::to(ap, 44) }], &HashSet::new()).unwrap_err().contains("may give it"));
        setting_mut(&mut s, "radio_ai")["apctl_widths_na"] = json!([20, 40, 80]);
        set_channels(&mut s, "na", &[Move { width: Some(40), ..Move::to(ap, 44) }], &HashSet::new()).unwrap();
        assert_eq!(na(&s), (json!(44), json!(40)));
        // Judged at the new width: 140 is legal at 20 MHz, and the radio can do no 160.
        set_channels(&mut s, "na", &[Move { width: Some(20), ..Move::to(ap, 140) }], &HashSet::new()).unwrap();
        assert_eq!(na(&s), (json!(140), json!(20)));
        assert!(set_channels(&mut s, "na", &[Move { width: Some(160), ..Move::to(ap, 36) }], &HashSet::new()).unwrap_err().contains("not available"));
        // Never wider than the width chosen for it; that one even if not ticked, but not
        // with widths off: Channel AI changes no width then.
        s["devices"][0]["radio_table"][0]["apctl_width_max"] = json!(40);
        assert!(set_channels(&mut s, "na", &[Move { width: Some(80), ..Move::to(ap, 36) }], &HashSet::new()).unwrap_err().contains("wider than the 40"));
        setting_mut(&mut s, "radio_ai")["apctl_widths_na"] = json!([20, 80]);
        set_channels(&mut s, "na", &[Move { width: Some(40), ..Move::to(ap, 36) }], &HashSet::new()).unwrap();
        setting_mut(&mut s, "radio_ai")["apctl_widths_na"] = json!([20, 40, 80]);
        setting_mut(&mut s, "radio_ai")["apctl_suggest_width"] = json!(false);
        assert!(set_channels(&mut s, "na", &[Move { width: Some(20), ..Move::to(ap, 36) }], &HashSet::new()).unwrap_err().contains("widths are off"));
        setting_mut(&mut s, "radio_ai")["apctl_suggest_width"] = json!(true);
        // Every channel of the block among those allowed: 36-48 at 80 MHz, with 48 not.
        s["devices"][0]["radio_table"][0]["apctl_width_max"] = json!(80);
        setting_mut(&mut s, "radio_ai")["channels_na"] = json!(["36", "40", "44"]);
        assert!(set_channels(&mut s, "na", &[Move { width: Some(80), ..Move::to(ap, 36) }], &HashSet::new()).unwrap_err().contains("channel 48"));
        // None chosen stored (turned on where no width was set): the one it runs at, kept
        // as chosen when a plan first writes another, and no wider given.
        setting_mut(&mut s, "radio_ai")["channels_na"] = json!(["36", "40", "44", "48"]);
        setting_mut(&mut s, "radio_ai")["apctl_suggest_width"] = json!(true);
        let r = s["devices"][0]["radio_table"][0].as_object_mut().unwrap();
        r.remove("ht");
        r.remove("apctl_width_max");
        let own = crate::settings::radio_width(&s, &s["devices"][0]["radio_table"][0]);
        assert!(set_channels(&mut s, "na", &[Move { width: Some(own * 2), ..Move::to(ap, 36) }], &HashSet::new()).is_err());
        set_channels(&mut s, "na", &[Move { width: Some(20), ..Move::to(ap, 36) }], &HashSet::new()).unwrap();
        assert_eq!((&s["devices"][0]["radio_table"][0]["ht"], &s["devices"][0]["radio_table"][0]["apctl_width_max"]), (&json!(20), &json!(own)));
    }

    #[test]
    fn a_power_is_set_only_on_a_radio_whose_power_channel_ai_sets() {
        let mut s = state();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let na = |s: &Value| s["devices"][0]["radio_table"][0].clone();
        // A change of power alone leaves the channel setting as it is.
        let power = |p: i64| Move { from: Some(44), power: Some(p), ..Move::to(ap, 44) };
        s["devices"][0]["radio_table"][0]["channel"] = json!("auto");
        let none = HashSet::new();
        setting_mut(&mut s, "radio_ai")["apctl_suggest_power"] = json!(true);
        // A power for a radio whose power is not Channel AI's: left out, nothing written.
        for mode in ["auto", "custom"] {
            s["devices"][0]["radio_table"][0]["tx_power_mode"] = json!(mode);
            let before = na(&s);
            assert!(set_channels(&mut s, "na", &[power(17)], &none).unwrap().is_empty(), "{mode}");
            assert_eq!(na(&s), before, "{mode}");
        }
        s["devices"][0]["radio_table"][0]["tx_power"] = json!(9);
        s["devices"][0]["radio_table"][0]["apctl_power_auto"] = json!(true);
        assert!(set_channels(&mut s, "na", &[power(31)], &none).unwrap_err().contains("outside"));
        assert_eq!(set_channels(&mut s, "na", &[power(12)], &none).unwrap()[0].power, Some(12));
        let r = na(&s);
        assert_eq!((&r["channel"], &r["tx_power_mode"], &r["tx_power"], &r["apctl_power_auto"]), (&json!("auto"), &json!("custom"), &json!(12), &json!(true)));
        // Over the most chosen since (a plan applied by hand from a page loaded before): the
        // most; under the least set since: the least; and told so.
        s["devices"][0]["radio_table"][0]["apctl_power_max"] = json!(10);
        assert_eq!(set_channels(&mut s, "na", &[power(15)], &none).unwrap()[0].power, Some(10));
        assert_eq!(na(&s)["tx_power"], json!(10));
        s["devices"][0]["radio_table"][0]["apctl_power_max"] = json!(23);
        setting_mut(&mut s, "radio_ai")["apctl_power_min"] = json!(13);
        assert_eq!(set_channels(&mut s, "na", &[power(11)], &none).unwrap()[0].power, Some(13));
        setting_mut(&mut s, "radio_ai")["apctl_power_min"] = json!(6);
        // A move with a power writes both.
        set_channels(&mut s, "na", &[Move { power: Some(14), from: Some(44), ..Move::to(ap, 40) }], &none).unwrap();
        assert_eq!((&na(&s)["channel"], &na(&s)["tx_power"]), (&json!(40), &json!(14)));
        // Power no longer suggested: a move goes on, its power left out.
        setting_mut(&mut s, "radio_ai")["apctl_suggest_power"] = json!(false);
        let w = set_channels(&mut s, "na", &[Move { power: Some(17), from: Some(40), ..Move::to(ap, 44) }], &none).unwrap();
        assert_eq!((w[0].power, &na(&s)["channel"], &na(&s)["tx_power"]), (None, &json!(44), &json!(14)));
        setting_mut(&mut s, "radio_ai")["apctl_suggest_power"] = json!(true);
        // Held since the plan (being upgraded, say): a change of its power alone is left
        // out, the rest written; a move of it refuses the lot.
        let other: Mac = "02:00:00:00:00:02".parse().unwrap();
        let mut b = s["devices"][0].clone();
        b["mac"] = json!(other.to_string());
        b["radio_table"][0]["channel"] = json!(36);
        s["devices"].as_array_mut().unwrap().push(b);
        let held = HashSet::from([ap]);
        let w = set_channels(&mut s, "na", &[power(11), Move::to(other, 40)], &held).unwrap();
        assert_eq!((w.len(), w[0].mac, &na(&s)["tx_power"], &s["devices"][1]["radio_table"][0]["channel"]), (1, other, &json!(14), &json!(40)));
        assert!(set_channels(&mut s, "na", &[Move { power: Some(11), ..Move::to(ap, 36) }, Move::to(other, 44)], &held).unwrap_err().contains("keeps this AP's channel"));
        assert_eq!(s["devices"][1]["radio_table"][0]["channel"], json!(40));
    }

    #[test]
    fn a_plan_sends_a_width_only_where_it_changes_it() {
        let mut s = state();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        // A 2.4 GHz radio set to 40 MHz: the plan sees the 20 it reports.
        s["devices"][0]["radio_table"][1]["ht"] = json!(40);
        let entry = |ch: i64, width: i64, to: i64, to_width: i64, power: Option<i64>| crate::channelplan::PlanEntry {
            mac: ap.to_string(), name: None, width, clients: 0, current_channel: ch, current_score: 0.0, current_reasons: vec![], suggested_channel: to,
            suggested_width: to_width, width_auto: false, set_width: width, width_hint: None, suggested_score: 0.0, suggested_reasons: vec![], tx_power: None, power_auto: true,
            suggested_power: power, power_hint: None, power_reason: None, change: ch != to || width != to_width, pinned: false, not_allowed: false,
        };
        let plan = |e| crate::channelplan::Plan { allowed: None, plan: vec![e], current_total: 0.0, suggested_total: 0.0 };
        let moves = |changes: Vec<Change>| -> Vec<Move> { changes.iter().map(|c| Move { mac: c.mac, channel: c.to, from: c.from, width: c.width, power: c.power }).collect() };
        let changes = plan_changes(&plan(entry(1, 20, 6, 20, None)));
        assert_eq!(changes.iter().map(|c| c.width).collect::<Vec<_>>(), [None]);
        set_channels(&mut s, "ng", &moves(changes), &HashSet::new()).unwrap();
        assert_eq!((&s["devices"][0]["radio_table"][1]["channel"], &s["devices"][0]["radio_table"][1]["ht"]), (&json!(6), &json!(40)));
        // A power alone: no change of channel or width either.
        assert!(plan_changes(&plan(entry(6, 20, 6, 20, None))).is_empty());
        let changes = plan_changes(&plan(entry(6, 20, 6, 20, Some(12))));
        assert_eq!(changes.iter().map(|c| (c.width, c.power)).collect::<Vec<_>>(), [(None, Some(12))]);
        // A width the plan changes is sent, for an AP whose width is auto, against the width
        // set: one set to 80 and running at 40 that the plan keeps at 40 gets 40.
        let auto = |e: crate::channelplan::PlanEntry, set_width: i64| crate::channelplan::PlanEntry { width_auto: true, set_width, ..e };
        assert!(plan_changes(&plan(entry(36, 80, 36, 40, None))).is_empty(), "not auto: no width, so nothing to send");
        assert_eq!(plan_changes(&plan(auto(entry(36, 80, 36, 40, None), 80)))[0].width, Some(40));
        assert_eq!(plan_changes(&plan(auto(entry(36, 40, 44, 40, None), 80)))[0].width, Some(40));
        assert_eq!(plan_changes(&plan(auto(entry(36, 40, 44, 80, None), 80)))[0].width, None, "as set");
        // A move to where it is, at the width set, is nothing to send.
        assert!(plan_changes(&plan(auto(crate::channelplan::PlanEntry { change: true, ..entry(36, 80, 36, 160, None) }, 160))).is_empty());
        // A plan that leaves it where it is but names its block by another channel: a change
        // of power keeps its channel.
        let named = crate::channelplan::PlanEntry { change: false, ..entry(44, 80, 36, 80, Some(15)) };
        assert_eq!(plan_changes(&plan(named)).iter().map(|c| (c.from, c.to, c.power)).collect::<Vec<_>>(), [(Some(44), 44, Some(15))]);
        // Set to 160, running at 80: a change of power alone leaves the width as it is.
        assert_eq!(plan_changes(&plan(auto(entry(36, 80, 36, 80, Some(12)), 160)))[0].width, None);
    }

    #[test]
    fn power_is_suggested_when_the_setting_asks_not_under_its_least() {
        let mut s = state();
        let cfg = settings(Some(&s));
        assert_eq!((cfg.suggest_power, cfg.power_min, plan_power(&cfg)), (false, DEFAULT_POWER_MIN, None));
        apply_settings(&mut s, &json!({ "suggest_power": true, "power_min": 8 })).unwrap();
        assert_eq!(plan_power(&settings(Some(&s))), Some(8));
        assert!(apply_settings(&mut s, &json!({ "power_min": 0 })).is_err());
        assert!(apply_settings(&mut s, &json!({ "power_min": 31 })).is_err());
        // Off leaves the radios as they are: their power stays what Channel AI last set.
        s["devices"][0]["radio_table"][0]["apctl_power_auto"] = json!(true);
        apply_settings(&mut s, &json!({ "suggest_power": false })).unwrap();
        assert_eq!(s["devices"][0]["radio_table"][0]["apctl_power_auto"], json!(true));
        assert_eq!(plan_power(&settings(Some(&s))), None);
    }

    #[test]
    fn widths_are_suggested_when_the_setting_asks() {
        let mut s = state();
        let cfg = settings(Some(&s));
        assert_eq!((cfg.suggest_width, cfg.widths.as_slice(), plan_widths(&cfg, "na")), (false, &[20, 40, 80][..], None));
        apply_settings(&mut s, &json!({ "suggest_width": true, "widths": [80, 40, 40] })).unwrap();
        let cfg = settings(Some(&s));
        assert_eq!((cfg.suggest_width, plan_widths(&cfg, "na"), plan_widths(&cfg, "ng")), (true, Some(vec![40, 80]), None));
        assert_eq!(setting(&s, "radio_ai")["apctl_widths_na"], json!([40, 80]));
        // Not the official's own list, which it fills with 20 and 40 everywhere.
        setting_mut(&mut s, "radio_ai")["ht_modes_na"] = json!(["20", "40"]);
        assert_eq!(settings(Some(&s)).widths, [40, 80]);
        assert!(apply_settings(&mut s, &json!({ "widths": [] })).is_err());
        assert!(apply_settings(&mut s, &json!({ "widths": [60] })).is_err());
        apply_settings(&mut s, &json!({ "suggest_width": false })).unwrap();
        assert!(!settings(Some(&s)).suggest_width);
    }

    #[test]
    fn an_ap_the_spectrum_analyser_kept_from_a_runs_scan_is_pinned_for_its_plan() {
        let (ap, other): (Mac, Mac) = ("02:00:00:00:00:01".parse().unwrap(), "02:00:00:00:00:02".parse().unwrap());
        let mut live = Live::default();
        for mac in [ap, other] {
            crate::packetcap::tests::heard(&mut live, mac, json!({ "model": "U6M", "wifi_caps2": CAP_QUICK_SCAN, "radio_table": [{ "name": "wifi1", "radio": "na" }], "vap_table": [] }));
        }
        live.spectral.insert(ap, None);
        assert!(pinned_for_plan(&live, "na").contains(&ap), "while it reads");
        let (scanned, analysed) = run_scans(&mut live, Band::named("na").unwrap(), 1000);
        assert_eq!((scanned, analysed), (vec![other], HashSet::from([ap])));
        // Closed before the plan: no longer pinned as such, but this run's plan keeps it.
        live.spectral.insert(ap, Some(std::time::Instant::now() - std::time::Duration::from_secs(60)));
        assert!(!pinned_for_plan(&live, "na").contains(&ap));
    }

    #[test]
    fn a_plan_made_before_the_spectrum_analyser_opened_is_applied() {
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let mut live = Live { state: Some(std::sync::Arc::new(state())), ..Default::default() };
        crate::packetcap::tests::heard(&mut live, ap, json!({ "model": "U6M", "radio_table": [{ "name": "wifi1", "radio": "na" }], "vap_table": [] }));
        live.spectral.insert(ap, None);
        // A plan made now keeps it; one made before moves it, as applying checks.
        assert!(pinned_for_plan(&live, "na").contains(&ap));
        let held = pinned(&live, "na");
        assert!(!held.contains(&ap));
        let mut s = state();
        assert_eq!(set_channels(&mut s, "na", &[Move::to(ap, 36)], &held).unwrap().len(), 1);
        // A reason applying does check is named.
        let refused = set_channels(&mut s, "na", &[Move::to(ap, 40)], &HashSet::from([ap])).unwrap_err();
        assert!(refused.contains("scanning or capturing packets"), "{refused}");
    }

    #[test]
    fn an_excluded_ap_is_pinned_however_its_mac_is_written() {
        let mut s = state();
        s["setting"][2]["exclude_devices"] = json!(["020000000001", "not a mac"]);
        let live = Live { state: Some(std::sync::Arc::new(s)), ..Default::default() };
        assert_eq!(pinned(&live, "na"), HashSet::from(["02:00:00:00:00:01".parse().unwrap()]));
    }

    #[test]
    fn a_plans_changes_take_any_form_of_mac_and_record_one() {
        let c: Change = serde_json::from_value(json!({ "mac": "02-00-00-00-00-01", "channel": 6 })).unwrap();
        assert_eq!(json!(c)["mac"], "02:00:00:00:00:01");
        assert!(serde_json::from_value::<Change>(json!({ "mac": "Hall", "to": 6 })).is_err());
    }

    #[test]
    fn a_channel_locked_ap_is_refused_however_its_mac_is_written() {
        let mut s = state();
        s["apgroup"] = json!([{ "_id": "g1", "attr_hidden_id": "default", "device_macs": ["02:00:00:00:00:01"], "site_id": "s1" }]);
        s["wlanconf"] = json!([{ "_id": "w1", "name": "Things", "iot_channel_lock": true, "ap_group_ids": ["g1"], "site_id": "s1" }]);
        for mac in ["02:00:00:00:00:01", "02-00-00-00-00-01", "02:00:00:00:00:01".to_uppercase().as_str()] {
            assert!(set_channels(&mut s, "ng", &[Move::to(mac.parse().unwrap(), 11)], &HashSet::new()).unwrap_err().contains("IoT"), "{mac}");
        }
        set_channels(&mut s, "na", &[Move::to("02-00-00-00-00-01".parse().unwrap(), 36)], &HashSet::new()).unwrap();
    }

    #[test]
    fn a_run_waits_for_a_full_scan_under_way_but_not_a_stuck_one() {
        let mut live = Live::default();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        assert!(!scans_running(&live));
        let scan = |state| crate::fullscan::FullScan { asked: Some(1), sent: Some(1), started: None, results: None, ended: None, state };
        for (state, waits) in [
            (crate::fullscan::State::Asked, true),
            (crate::fullscan::State::Scanning, true),
            (crate::fullscan::State::Stuck, false),
            (crate::fullscan::State::Done, false),
        ] {
            live.full_scans.insert(ap, scan(state));
            assert_eq!(scans_running(&live), waits, "{state:?}");
        }
        live.scans.insert(ap, Scan { band: "na", started: 1, seen_scanning: false });
        assert!(scans_running(&live), "a quick scan");
    }

    #[test]
    fn scans_finish_when_the_spectrum_table_is_newer_than_the_request() {
        let mut live = Live::default();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let inform = |age: i64, scanning: Option<bool>| {
            let mut p = json!({ "mac": ap.to_string(), "wifi_caps2": 128, "uplink": "eth0", "vap_table": [], "radio_table": [{ "radio": "na", "spectrum_table_time": age }] });
            if let Some(b) = scanning {
                p["quickscan_scanning"] = json!(b);
            }
            std::sync::Arc::new(p)
        };
        // The AP's last full inform arrived at `at`.
        let heard = |live: &mut Live, at: Ts| {
            let snapshot = crate::model::parse(at, &inform(0, None)).unwrap();
            let d = crate::engine::DeviceView { snapshot, online: true, last_seen: at, interval: 10, last_full_inform: at, last_config_push: None };
            live.devices.insert(ap, d);
        };
        heard(&mut live, 995);
        live.raw_informs.insert(ap, inform(56_000, None));
        // (Asked for directly: start_scans only asks APs that are online.)
        crate::actions::queue(&mut live, ap, json!({ "_type": "cmd", "cmd": "quick-scan" }));
        live.scans.insert(ap, Scan { band: "na", started: 1000, seen_scanning: false });
        assert_eq!(crate::actions::next(&mut live, &ap).unwrap()["cmd"], "quick-scan");
        check_scans(&mut live, 1010);
        assert_eq!(live.scans.len(), 1, "the old table does not count");
        heard(&mut live, 1011);
        live.raw_informs.insert(ap, inform(56_011, Some(true)));
        check_scans(&mut live, 1020);
        assert_eq!(live.scans.len(), 1);
        heard(&mut live, 1040);
        live.raw_informs.insert(ap, inform(3, None));
        check_scans(&mut live, 1040);
        assert!(live.scans.is_empty(), "a table 3 s old is from this scan");
        // A table from just before the request, reported before it, is not this
        // scan's however long ago that report came.
        live.scans.insert(ap, Scan { band: "na", started: 1100, seen_scanning: false });
        heard(&mut live, 1098);
        live.raw_informs.insert(ap, inform(5, None));
        check_scans(&mut live, 1130);
        assert_eq!(live.scans.len(), 1, "made at 1093, before the request at 1100");
        heard(&mut live, 1130);
        live.raw_informs.insert(ap, inform(10, None));
        check_scans(&mut live, 1130);
        assert!(live.scans.is_empty(), "made at 1120");
        // Without an answer, a scan gives up after two minutes.
        live.scans.insert(ap, Scan { band: "na", started: 2000, seen_scanning: false });
        live.raw_informs.insert(ap, inform(56_000, None));
        check_scans(&mut live, 2000 + SCAN_TIMEOUT);
        assert!(live.scans.is_empty());
        // An AP scanning one band is not asked to scan another meanwhile.
        heard(&mut live, 3000);
        live.scans.insert(ap, Scan { band: "ng", started: 3000, seen_scanning: false });
        assert!(start_scans(&mut live, Band::named("na").unwrap(), 3001).is_empty());
        assert_eq!(live.scans[&ap].band, "ng");
        live.scans.clear();
        // Nor one the spectrum analyser is open on.
        live.spectral.insert(ap, Some(std::time::Instant::now()));
        assert!(start_scans(&mut live, Band::named("na").unwrap(), 3002).is_empty());
        live.spectral.insert(ap, Some(std::time::Instant::now() - std::time::Duration::from_secs(6)));
        assert_eq!(start_scans(&mut live, Band::named("na").unwrap(), 3002), [ap]);
        // A scan that has finished, though nothing polled the status since, holds the AP no longer.
        assert_eq!(start_scans(&mut live, Band::named("na").unwrap(), 3002 + SCAN_TIMEOUT), [ap]);
        assert_eq!(live.scans[&ap].started, 3002 + SCAN_TIMEOUT);
    }

    #[test]
    fn the_next_run_is_at_the_local_hour() {
        let s = state();
        let cfg = settings(Some(&s));
        // 2026-07-01 00:00 UTC: 05:00 in Berlin (summer) is 03:00 UTC.
        let now = 1_782_864_000;
        assert_eq!(next_run(&cfg, Some("Europe/Berlin"), now), Some(now + 3 * 3600));
        // Just past it: tomorrow; in winter 05:00 in Berlin is 04:00 UTC; no zone is UTC.
        assert_eq!(next_run(&cfg, Some("Europe/Berlin"), now + 3 * 3600), Some(now + 27 * 3600));
        let winter = 1_796_083_200; // 2026-12-01 00:00 UTC
        assert_eq!(next_run(&cfg, Some("Europe/Berlin"), winter), Some(winter + 4 * 3600));
        assert_eq!(next_run(&cfg, None, winter), Some(winter + 5 * 3600));
        // 02:30 does not exist on 2026-03-29 in Berlin: the next run is the day after.
        let cfg = Settings { hour: 2, minute: 30, ..settings(Some(&s)) };
        let before = 1_774_742_400; // 2026-03-29 00:00 UTC
        assert_eq!(next_run(&cfg, Some("Europe/Berlin"), before), Some(before + 86400 + 30 * 60));
        // 02:30 comes twice on 2026-10-25 in Berlin: at 00:30 UTC (summer time), when it runs,
        // and at 01:30 UTC, when it does not; then the next day's, in winter time.
        let autumn = 1_792_886_400; // 2026-10-25 00:00 UTC
        assert_eq!(next_run(&cfg, Some("Europe/Berlin"), autumn), Some(autumn + 30 * 60));
        assert_eq!(next_run(&cfg, Some("Europe/Berlin"), autumn + 30 * 60), Some(autumn + 86400 + 90 * 60));
        // East of +12 h too: 02:30 comes twice on 2026-04-05 in Auckland, first at 13:30 UTC the day before (NZDT).
        let april = 1_775_260_800; // 2026-04-04 00:00 UTC, 13:00 in Auckland
        assert_eq!(next_run(&cfg, Some("Pacific/Auckland"), april), Some(april + 13 * 3600 + 30 * 60));
        // In Chatham 02:00 comes once on 2026-04-05 (the repeated hour is 02:45-03:45), at 12:15 UTC
        // the day before (+13:45), and once on 2026-09-27 (the skipped hour is 02:45-03:45), at 13:15 UTC
        // the day before (+12:45): each is that day's run, not the next day's.
        let cfg = Settings { hour: 2, minute: 0, ..settings(Some(&s)) };
        assert_eq!(next_run(&cfg, Some("Pacific/Chatham"), april), Some(april + 12 * 3600 + 15 * 60));
        let september = 1_790_380_800; // 2026-09-26 00:00 UTC
        assert_eq!(next_run(&cfg, Some("Pacific/Chatham"), september), Some(september + 13 * 3600 + 15 * 60));
    }

    #[test]
    fn a_run_that_panics_lets_go_of_the_flag() {
        let r = std::panic::catch_unwind(|| {
            let _g = RunGuard::take().unwrap();
            assert!(RunGuard::take().is_none(), "one run at a time");
            panic!("plan failed");
        });
        assert!(r.is_err());
        assert!(!RUNNING.load(Ordering::SeqCst));
    }

    #[test]
    fn a_nightly_run_held_up_by_another_starts_after_it() {
        let cfg = Settings { enabled: true, hour: 3, minute: 15, radios: vec![], dfs: false, exclude_devices: vec![], suggest_width: false, widths: DEFAULT_WIDTHS.to_vec(), suggest_power: false, power_min: DEFAULT_POWER_MIN };
        let mut n = Nightly::default();
        assert!(!n.due(&cfg, 1, 3 * 60 + 14));
        // Due at its minute; another run is going, so it waits, and is still due after.
        assert!(n.due(&cfg, 1, 3 * 60 + 15));
        assert!(n.due(&cfg, 1, 3 * 60 + 17));
        n.started(1);
        assert!(!n.due(&cfg, 1, 3 * 60 + 15), "once a day");
        assert!(!n.due(&cfg, 2, 3 * 60 + 16), "not before its minute");
        assert!(n.due(&cfg, 2, 3 * 60 + 15));
        // A run that never got to start is not carried into the next day.
        assert!(!n.due(&cfg, 3, 3 * 60 + 14));
        assert!(!n.due(&Settings { enabled: false, ..cfg }, 2, 3 * 60 + 15));
    }

    #[test]
    fn plan_changes_must_be_complete() {
        let ok: ApplyBody = serde_json::from_value(json!({ "band": "na", "changes": [{ "mac": "02:00:00:00:00:01", "name": null, "from": 44, "to": 36 }] })).unwrap();
        assert_eq!((ok.changes[0].to, ok.changes[0].from), (36, Some(44)));
        assert!(serde_json::from_value::<ApplyBody>(json!({ "band": "na", "changes": [{ "mac": "02:00:00:00:00:01", "to": null }] })).is_err());
        assert!(serde_json::from_value::<ApplyBody>(json!({ "band": "na", "changes": [{ "to": 36 }] })).is_err());
    }

    #[tokio::test]
    async fn a_run_of_no_band_it_handles_is_refused() {
        let (mut app, _engine, _dir) = crate::api::tests::state();
        app.get_mut().active = true;
        for bands in [json!(["6e"]), json!(["ng", "x"]), json!([])] {
            let body = serde_json::from_value(json!({ "bands": bands })).unwrap();
            let Err(e) = run_now(State(app.clone()), Json(body)).await else { panic!("{bands} started") };
            assert_eq!(e.0, axum::http::StatusCode::BAD_REQUEST, "{bands}");
            assert!(!RUNNING.load(Ordering::SeqCst), "{bands}: the run flag is not held");
        }
    }
}
