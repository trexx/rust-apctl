//! A live spectrum analyser for an AP's radio, read over SSH with the firmware's
//! `spectraltool`: the radio's FFT of what it hears across its channel block (64 bins
//! over 20 MHz on 2.4 GHz, over 80 MHz on 5 GHz), and on 5 GHz of another 80 MHz block
//! too (its "agile" mode), with clients staying connected.
//!
//! The tool writes its samples to `outFile` in the current folder: apctl runs it in
//! `/tmp/apctl` (in RAM; the AP's home folder is saved to flash) and deletes the file
//! after reading it. Each read is [`SAMPLES`] FFTs, summed up per bin as the average
//! power and the strongest.
//!
//! The bins are linear magnitudes; each sample's in-band power (its noise floor plus its
//! RSSI) is shared across them by their squares, as open-source Atheros spectral tools
//! do. A quiet band reads near the bottom of the tool's range: bins of 0 to 2.

use std::time::{Duration, Instant};

use axum::extract::State;
use inform::Mac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, Json, MacPath, Query};

/// FFTs per read: about 0.1 s on the AP, and about 24 KB of output (64 KiB at most).
const SAMPLES: u32 = 50;
/// How long one read answers for (several pages share it).
const FRESH: Duration = Duration::from_millis(800);
/// The command's own limits on the AP, seconds: to set the block, to read (the tool gives
/// up on the driver after 2 s itself, and stops the scan), and to stop a read it killed.
const SET_SECS: u32 = 1;
const READ_SECS: u32 = 3;
const STOP_SECS: u32 = 2;
/// How long apctl gives a read: those limits and the round trip, so they always end first
/// and a read apctl gave up on never runs beside the next.
const LIMIT: Duration = Duration::from_secs((SET_SECS + READ_SECS + STOP_SECS + 2) as u64);
/// How long after a read ends the analyser counts as open on the AP: its page reads every second.
const IN_USE: Duration = Duration::from_secs(5);
/// The models it was checked on.
const CHECKED_MODELS: &[&str] = &["U6M"];

/// Another block a 5 GHz radio may read: its centre (MHz) and first and last channels.
#[derive(Debug, Serialize, PartialEq)]
pub struct Block {
    centre_mhz: u32,
    first: i64,
    last: i64,
}

/// The other blocks a 5 GHz radio at `width` on `channel` may read, as checked on an AP
/// (a U6-Mesh, 8.9.6): blocks of its own width (single channels at 20 MHz), all of whose
/// channels the AP may use there (the country's, indoor or outdoor), other than its own.
/// None at 160 MHz, where it reads nothing (see [`radio`]).
fn blocks(state: Option<&Value>, mac: &Mac, width: i64, channel: i64) -> Vec<Block> {
    let n = match width {
        20 => 1,
        40 => 2,
        80 => 4,
        _ => return Vec::new(),
    };
    let allowed = match state {
        Some(st) => {
            let d = crate::settings::docs(st, "devices").find(|d| crate::settings::doc_mac(&d["mac"]) == Some(*mac)).unwrap_or(&Value::Null);
            crate::settings::allowed_channels(crate::settings::country(st), "na", width, crate::settings::outdoor(st, d))
        }
        None => crate::settings::band_channels("na", width),
    };
    // Blocks start at 36, 100 and 149 (36-64, 100-144, 149-165 each in steps of 4).
    let first_of = |c: i64| {
        let base = if c <= 64 { 36 } else if c <= 144 { 100 } else { 149 };
        base + (c - base) / (4 * n) * (4 * n)
    };
    let mut out: Vec<Block> = Vec::new();
    for &c in &allowed {
        let first = first_of(c);
        let last = first + 4 * (n - 1);
        if first != c || first == first_of(channel) || !(0..n).all(|i| allowed.contains(&(first + 4 * i))) {
            continue;
        }
        out.push(Block { centre_mhz: (5000 + 5 * (first + last) / 2) as u32, first, last });
    }
    out
}

/// One read: the block measured, and each bin's power.
#[derive(Debug, PartialEq, Serialize)]
pub struct Sweep {
    /// The radio's own channel's primary 20 MHz, MHz.
    pub primary_mhz: u32,
    /// The block measured: its centre and edges, MHz.
    pub centre_mhz: u32,
    pub start_mhz: u32,
    pub end_mhz: u32,
    pub samples: u32,
    /// The noise floor the radio reported, dBm (the samples' average).
    pub noise_floor: Option<f64>,
    pub bins: Vec<Bin>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Bin {
    /// The bin's centre, MHz.
    pub mhz: f64,
    /// The samples' average power, dBm; none when the bin read 0 in all.
    pub avg_dbm: Option<f64>,
    /// The strongest sample's, dBm.
    pub max_dbm: Option<f64>,
}

/// A bin's running sums over the samples.
#[derive(Default)]
struct Acc {
    mw: f64,
    max: Option<f64>,
}

/// What `spectraltool get_samples` wrote to `outFile`, summed up; an error saying why it
/// can't be.
pub fn parse(out: &str) -> Result<Sweep, String> {
    let header = |key: &str| -> Option<i64> {
        out.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':')?.trim().parse().ok())
    };
    if !out.contains("MACHINE GENERATED FILE") {
        let first = out.lines().find(|l| !l.trim().is_empty()).unwrap_or_default();
        return Err(format!("the AP's spectraltool wrote something apctl doesn't know: {}", first.chars().take(160).collect::<String>()));
    }
    if header("pwr_format") != Some(0) {
        return Err("the AP's spectral power format isn't the linear one apctl reads".into());
    }
    let khz = |k: &str| header(k).and_then(|v| u32::try_from(v).ok());
    let (Some(primary_mhz), Some(centre_mhz)) = (khz("primary_frequency"), khz("sscan_cfreq1")) else {
        return Err("the AP's spectral output names no frequency".into());
    };
    // Each sample: `S.No bins reset spans`, then per span `id detectors`, then a line per detector.
    let mut rows = out.lines().map(str::split_whitespace).map(|w| w.map(str::parse::<i64>).collect::<Result<Vec<_>, _>>()).filter_map(Result::ok).filter(|r| !r.is_empty());
    // Each detector's, by start: one, or two for 160 MHz.
    let mut detectors: Vec<Detector> = Vec::new();
    let (mut floor, mut floors) = (0.0, 0u32);
    while let Some(head) = rows.next() {
        let [_, _, _, spans] = head[..] else { continue };
        for _ in 0..spans {
            let Some(span) = rows.next() else { break };
            let [_, count] = span[..] else { return Err("the AP's spectral output has a span apctl can't read".into()) };
            for _ in 0..count {
                let d = rows.next().ok_or("the AP's spectral output ends inside a sample")?;
                let line = detector(&d)?;
                // A sample whose figures are out of range (a value the tool marks as unknown) is left out.
                let Some(Line { start, end, bins, rssi, nf }) = line else { continue };
                let at = match detectors.iter().position(|x| x.start == start) {
                    Some(at) => at,
                    None => {
                        detectors.push(Detector { start, end, acc: (0..bins.len()).map(|_| Acc::default()).collect(), used: 0 });
                        detectors.len() - 1
                    }
                };
                let det = &mut detectors[at];
                if det.acc.len() != bins.len() {
                    return Err("the AP's spectral samples differ in size".into());
                }
                det.used += 1;
                let acc = &mut det.acc;
                // The in-band power, shared across the bins by their squares.
                let total = (nf + rssi) as f64;
                let squares: f64 = bins.iter().map(|&b| (b * b) as f64).sum();
                for (a, &b) in acc.iter_mut().zip(&bins) {
                    if b > 0 {
                        let dbm = total + 20.0 * (b as f64).log10() - 10.0 * squares.log10();
                        a.mw += 10f64.powf(dbm / 10.0);
                        a.max = Some(a.max.map_or(dbm, |m| m.max(dbm)));
                    }
                }
                floor += nf as f64;
                floors += 1;
            }
        }
    }
    if detectors.is_empty() {
        return Err("the AP's spectral output has no samples apctl can use".into());
    }
    detectors.sort_by_key(|d| d.start);
    let samples = detectors.iter().map(|d| d.used).max().unwrap_or(0);
    let tenth = |v: f64| (v * 10.0).round() / 10.0;
    let bins = detectors
        .iter()
        .flat_map(|d| {
            let step = (d.end - d.start) as f64 / d.acc.len() as f64;
            d.acc.iter().enumerate().map(move |(i, a)| Bin {
                mhz: d.start as f64 + (i as f64 + 0.5) * step,
                avg_dbm: (a.mw > 0.0).then(|| tenth(10.0 * (a.mw / d.used as f64).log10())),
                max_dbm: a.max.map(tenth),
            })
        })
        .collect();
    let (start_mhz, end_mhz) = (detectors[0].start, detectors.iter().map(|d| d.end).max().unwrap_or(detectors[0].end));
    Ok(Sweep {
        primary_mhz,
        centre_mhz,
        start_mhz: start_mhz as u32,
        end_mhz: end_mhz as u32,
        samples,
        noise_floor: (floors > 0).then(|| tenth(floor / floors as f64)),
        bins,
    })
}

/// A detector's sums over the samples: its start and end (MHz), each bin's, and the samples summed.
struct Detector {
    start: i64,
    end: i64,
    acc: Vec<Acc>,
    used: u32,
}

/// One sample of a detector: its start and end (MHz), bins, RSSI and noise floor.
struct Line {
    start: i64,
    end: i64,
    bins: Vec<i64>,
    rssi: i64,
    nf: i64,
}

/// A detector's line: `id start end P [LEB_start] A B Q [REB_start] [P edge bins] bins(A..=B)
/// [Q edge bins] timestamp RSSI NF ...`; none when its figures are out of range, an error
/// when apctl can't read it.
fn detector(f: &[i64]) -> Result<Option<Line>, &'static str> {
    let line = read_line(f).ok_or("the AP's spectral output has a detector apctl can't read")?;
    // Where edge bins lie in the block no capture has shown yet: not drawn off by them.
    if line.0 {
        return Err("the AP's spectral output has edge bins, which apctl doesn't read yet");
    }
    Ok(line.1)
}

/// [`detector`]'s line read: whether it has edge bins, and the line if its figures are in range.
fn read_line(f: &[i64]) -> Option<(bool, Option<Line>)> {
    let (start, end, left) = (*f.get(1)?, *f.get(2)?, *f.get(3)?);
    let mut i = 4 + usize::from(left > 0);
    let (a, b, right) = (*f.get(i)?, *f.get(i + 1)?, *f.get(i + 2)?);
    i += 3 + usize::from(right > 0) + usize::try_from(left).ok()?;
    let n = usize::try_from(b - a + 1).ok().filter(|n| (1..=1024).contains(n))?;
    let bins = f.get(i..i + n)?.to_vec();
    i += n + usize::try_from(right).ok()?;
    // After the bins: timestamp, RSSI, noise floor.
    let (rssi, nf) = (*f.get(i + 1)?, *f.get(i + 2)?);
    let sane = end > start && bins.iter().all(|&b| (0..=255).contains(&b)) && (-130..=-40).contains(&nf) && (-20..=100).contains(&rssi);
    Some((left > 0 || right > 0, sane.then_some(Line { start, end, bins, rssi, nf })))
}

/// `cmd` run with its output to `log`, killed if still running after `secs`, its exit
/// status in `rc`. The killing is a watcher's, which doesn't depend on apctl's session (one
/// apctl gave up on doesn't stay behind) and then runs `stop`: a killed `get_samples` leaves
/// the radio's spectral scan running (checked on a U6-Mesh, 8.9.6). A tool ended by another
/// signal is stopped by the shell. A stop still running after [`STOP_SECS`] is killed and
/// left: one stuck in the driver outlives even that, and waiting for it would keep the shell
/// past apctl's limit (the next read sees it, and is refused).
fn limited(cmd: &str, secs: u32, stop: &str) -> String {
    // Whole seconds: the AP's `sleep` takes no fraction. The first `sleep` also reaps a stop
    // that has ended.
    let stop = if stop.is_empty() {
        ":".to_string()
    } else {
        format!(
            "{{ {stop} </dev/null >/dev/null 2>&1 & q=$!; i=0; while kill -0 $q 2>/dev/null; do \
             if [ $i -ge {STOP_SECS} ]; then kill -9 $q 2>/dev/null; break; fi; sleep 1; i=$((i+1)); done; }}"
        )
    };
    // `cmd` alone in the background: a list before it on the line would go with it. Once
    // the watcher killed the tool (143, SIGTERM), it is waited for, having stopped the scan:
    // the next command doesn't start while its stop runs.
    // Left open: a tool that ends on its own just as the watcher's time is up (not yet
    // reaped, so its `kill` succeeds) has the watcher stopping a scan already stopped, and
    // the shell kills the watcher, not that stop, which then has no limit. Only a stop stuck
    // in the driver lasts, and then the next read is refused, not run beside it.
    format!(
        "{cmd} </dev/null >log 2>&1 & p=$!; ( sleep {secs}; kill $p 2>/dev/null && {stop} ) </dev/null >/dev/null 2>&1 & w=$!; wait $p 2>/dev/null; rc=$?; \
         if [ $rc -eq 143 ]; then wait $w; echo \"spectraltool didn't finish within {secs} s\" >>log; else kill $w 2>/dev/null; [ $rc -gt 128 ] && {stop}; fi; "
    )
}

/// The shell command that reads `samples` FFTs on radio `ifname` (of block `centre` when
/// given): in `/tmp/apctl`, printing the tool's file (deleted after), or its messages and
/// a failure, within [`SET_SECS`] and [`READ_SECS`] (50 FFTs take well under one). Not
/// beside another run of the tool (an earlier read's, stuck in the driver, or the AP's own).
fn command(ifname: &str, centre: Option<u32>, samples: u32) -> String {
    let agile = match centre {
        // Setting the block starts no scan: nothing to stop.
        // A block the radio doesn't take is refused with a message, the tool exiting 0.
        Some(c) => {
            limited(&format!("spectraltool -i {ifname} -a frequency {c}"), SET_SECS, "")
                + "if grep -q 'Invalid parameter value' log; then echo \"the AP refused that block\"; rm -f log; exit 1; fi; \
                   if [ $rc -ne 0 ]; then cat log; rm -f log; exit 1; fi; "
        }
        None => String::new(),
    };
    // The agile scan is stopped only by an agile stopscan.
    let a = if centre.is_some() { "-a " } else { "" };
    let read = limited(&format!("spectraltool -i {ifname} {a}get_samples {samples}"), READ_SECS, &format!("spectraltool -i {ifname} {a}stopscan"));
    format!(
        "mkdir -p /tmp/apctl && cd /tmp/apctl && rm -f outFile log || exit 1; \
         if pidof spectraltool >/dev/null; then echo \"an earlier spectraltool is still running on the AP\"; exit 1; fi; {agile}{read}\
         if [ $rc -ne 0 ] || [ ! -s outFile ]; then cat log; rm -f outFile log; exit 1; fi; cat outFile; rm -f outFile log"
    )
}

#[derive(Deserialize)]
pub struct SpectralQuery {
    /// `ng` or `na`.
    band: String,
    /// On 5 GHz: another block's centre (one of [`blocks`]).
    centre: Option<u32>,
}

/// The shared reads, by AP, band and block.
pub type Reads = crate::sshrun::Shared<(Mac, String, Option<u32>)>;

/// Whether the analyser is reading the AP, or read it lately, so a scan isn't started there:
/// the AP's own scan and the radio's spectral scan would overlap, and a read's stop could
/// end the other.
pub fn in_use(live: &crate::engine::Live, mac: &Mac) -> bool {
    match live.spectral.get(mac) {
        Some(None) => true,
        Some(Some(ended)) => ended.elapsed() < IN_USE,
        None => false,
    }
}

/// A read of the AP, from its check: noted as under way at once (a scan asked from then on
/// waits), kept so if sent to the AP, noted as ended when it ends; else as before it.
struct Read {
    s: AppState,
    mac: Mac,
    before: Option<Option<Instant>>,
    sent: bool,
}

impl Read {
    /// Noted, if the AP may be read; else why not. Noted first, then checked: a scan the
    /// check didn't see is one asked after the note, which it saw.
    fn checked(s: &AppState, mac: Mac, band: &str, centre: Option<u32>) -> Result<Read, String> {
        let before = s.live.write().unwrap().spectral.insert(mac, None);
        let read = Read { s: s.clone(), mac, before, sent: false };
        let (_, width, channel) = radio(s, &mac, band)?;
        other_block(s, &mac, width, channel, centre)?;
        Ok(read)
    }
}

impl crate::sshrun::Running for Read {
    fn sent(&mut self, yes: bool) {
        self.sent = yes;
    }
}

impl Drop for Read {
    fn drop(&mut self) {
        let mut live = self.s.live.write().unwrap();
        match (self.sent, self.before) {
            (true, _) => live.spectral.insert(self.mac, Some(Instant::now())),
            (false, Some(before)) => live.spectral.insert(self.mac, before),
            (false, None) => live.spectral.remove(&self.mac),
        };
    }
}

/// Whether the radio (`width` MHz on `channel`) may read another block (`centre`): one of
/// its [`blocks`]. Its own block it reads at any width it reads at.
fn other_block(s: &AppState, mac: &Mac, width: i64, channel: i64, centre: Option<u32>) -> Result<(), String> {
    let Some(c) = centre else { return Ok(()) };
    let live = s.live.read().unwrap();
    if blocks(live.state.as_deref(), mac, width, channel).iter().any(|b| b.centre_mhz == c) {
        return Ok(());
    }
    Err(format!("the radio can't read the block at {c} MHz: at {width} MHz it reads others of its own width, on channels allowed here"))
}

/// The radio's interface on the AP (`wifi0`), width (MHz) and channel, if it may be read
/// now; else why not.
fn radio(s: &AppState, mac: &Mac, band: &str) -> Result<(String, i64, i64), String> {
    let live = s.live.read().unwrap();
    let d = live.devices.get(mac).ok_or("unknown AP")?;
    if !d.online {
        return Err("the AP is offline".into());
    }
    let p = live.raw_informs.get(mac).ok_or("no report from the AP yet")?;
    // Each takes the radios off their channels, or reads them too.
    if live.scans.contains_key(mac) || crate::fullscan::scanning(&live, mac) || crate::fullscan::under_way(&live, mac) || crate::fullscan::stuck(&live, mac) {
        return Err("the AP is scanning".into());
    }
    if live.captures.capturing(mac) {
        return Err("the AP is capturing packets".into());
    }
    if live.firmware.has(mac) {
        return Err("the AP is updating its firmware".into());
    }
    if !CHECKED_MODELS.contains(&p["model"].as_str().unwrap_or("")) {
        return Err("the spectrum analyser isn't checked on this model".into());
    }
    // Its channel as the AP's networks report it (the inform's radio_table has none).
    let r = d.snapshot.radios.iter().find(|r| r.radio == band).ok_or("the AP has no radio on that band")?;
    if r.channel.unwrap_or(0) == 0 {
        return Err("the AP's radio on that band is off, or has no network on it".into());
    }
    let name = r.name.as_deref().filter(|n| n.len() <= 8 && n.starts_with("wifi") && n[4..].chars().all(|c| c.is_ascii_digit()));
    let name = name.map(str::to_string).ok_or("the AP doesn't name its radio")?;
    let width = r.bw.unwrap_or(20);
    // The driver refuses every spectral scan then (checked on a U6-Mesh, 8.9.6).
    if width >= 160 {
        return Err(format!("the AP's firmware doesn't read the spectrum with the radio at {width} MHz"));
    }
    Ok((name, width, r.channel.unwrap_or(0)))
}

/// GET /api/devices/{mac}/spectral/blocks?band=na: the radio's width and channel, and the
/// other [`blocks`] it may read (none on 2.4 GHz, or with the radio off).
pub async fn other_blocks(State(s): State<AppState>, MacPath(mac): MacPath, Query(q): Query<SpectralQuery>) -> Result<Json<Value>, ApiError> {
    let live = s.live.read().unwrap();
    let r = live.devices.get(&mac).ok_or_else(|| ApiError::not_found("unknown AP"))?.snapshot.radios.iter().find(|r| r.radio == q.band);
    let (width, channel) = r.map_or((None, None), |r| (r.bw, r.channel));
    let list = match (q.band.as_str(), width, channel) {
        ("na", Some(w), Some(c)) if c > 0 => blocks(live.state.as_deref(), &mac, w, c),
        _ => Vec::new(),
    };
    Ok(Json(json!({ "width": width, "channel": channel, "blocks": list })))
}

/// GET /api/devices/{mac}/spectral?band=na[&centre=5290]: one read of the radio's spectrum,
/// as `{ ap_mac, band, at, sweep }` (`at` in seconds since the epoch); 409 with why when it
/// can't be read (SSH off on the site, the AP scanning or capturing, its radio off).
pub async fn get(State(s): State<AppState>, MacPath(mac): MacPath, Query(q): Query<SpectralQuery>) -> Result<Json<Value>, ApiError> {
    if !matches!(q.band.as_str(), "ng" | "na") {
        return Err(ApiError::bad("band is ng or na"));
    }
    if q.centre.is_some() && q.band != "na" {
        return Err(ApiError::bad("another block is on 5 GHz only"));
    }
    let (ifname, ..) = radio(&s, &mac, &q.band).and_then(|(i, w, c)| other_block(&s, &mac, w, c, q.centre).map(|()| (i, w))).map_err(ApiError::conflict)?;
    let (band, centre) = (q.band.clone(), q.centre);
    s.spectral_reads
        .get((mac, q.band, q.centre), FRESH, || async {
            // Checked again once the AP is ours: it may have started a scan, a capture or an
            // upgrade while this waited behind another command.
            let again = band.clone();
            let check = move |s: &AppState| Read::checked(s, mac, &again, centre);
            // Once: a read left running on the AP by a session that ended would refuse a second.
            let out = s.ssh_runner.once().run_if(&s, mac, "the spectrum analyser needs", &command(&ifname, centre, SAMPLES), LIMIT, check).await?;
            let sweep = parse(&out)?;
            Ok(json!({ "ap_mac": mac, "band": band, "at": crate::clock::now_ts(), "sweep": sweep }))
        })
        .await
        .map(Json)
        .map_err(ApiError::conflict)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `outFile` as a U6-Mesh (8.9.6) writes it, cut down: the header's lines apctl reads
    /// and some it doesn't, the column legend, and two samples of a made-up 8-bin detector.
    const SAMPLE: &str = "***** THIS IS A MACHINE GENERATED FILE, DO NOT EDIT *****

version: 314161
mode: 0
primary_frequency: 2462
operating_channel_cfreq1: 2462
sscan_cfreq1: 2462
operating_channel_width: 0
mac_address: 02:00:00:00:00:06
pwr_format: 0
bin_scale: 1

S.No   Num-FFT-Bins  target_reset_count  num_freq_spans(M)
   Span_id0 Span_id0_num_det(X)
      Detector_id0   start_freq   end_freq   LEB_num(P)   [LEB_start]   start_bin_idx(A)   end_bin_idx(B)   bin(A) ...   Timestamp   RSSI   NF
       ...
0   8   0   1
   0   1
      0  2452   2472  0  0   7  0  0   0   1   2   4   2   0   1   1509354967   9  -102   47  0   1  1509354967   0  1509354743   0  0
1   8   0   1
   0   1
      0  2452   2472  0  0   7  0  0   0   1   2   2   0   0   0   1509355000   9  -102   47  0   1  1509355000   0  1509354967   0  0
";

    #[test]
    fn spectral_samples_are_summed_up_per_bin() {
        let sweep = parse(SAMPLE).unwrap();
        assert_eq!((sweep.primary_mhz, sweep.centre_mhz, sweep.start_mhz, sweep.end_mhz, sweep.samples, sweep.noise_floor), (2462, 2462, 2452, 2472, 2, Some(-102.0)));
        assert_eq!(sweep.bins.len(), 8);
        // 2.5 MHz a bin, by their centres.
        assert_eq!(sweep.bins.iter().map(|b| b.mhz).collect::<Vec<_>>(), [2453.25, 2455.75, 2458.25, 2460.75, 2463.25, 2465.75, 2468.25, 2470.75]);
        // -93 dBm in all in each. Sample 0's bins 0 0 1 2 4 2 0 1 (squares 26), sample 1's
        // 0 0 1 2 2 0 0 0 (squares 9). A bin's dBm: -93 + 20 log(bin) - 10 log(squares).
        let dbm = |bin: f64, squares: f64| -93.0 + 20.0 * bin.log10() - 10.0 * squares.log10();
        let tenth = |v: f64| (v * 10.0).round() / 10.0;
        // The strongest: sample 0's 4.
        assert_eq!(sweep.bins[4].max_dbm, Some(tenth(dbm(4.0, 26.0))));
        // The average of the two, in mW.
        let avg = 10.0 * ((10f64.powf(dbm(4.0, 26.0) / 10.0) + 10f64.powf(dbm(2.0, 9.0) / 10.0)) / 2.0).log10();
        assert_eq!(sweep.bins[4].avg_dbm, Some(tenth(avg)));
        // Nothing in either sample: none.
        assert_eq!((sweep.bins[0].avg_dbm, sweep.bins[0].max_dbm), (None, None));
        // In one sample of two: 3 dB under it on average.
        assert_eq!(sweep.bins[7].max_dbm, Some(tenth(dbm(1.0, 26.0))));
        assert_eq!(sweep.bins[7].avg_dbm, Some(tenth(dbm(1.0, 26.0) - 10.0 * 2f64.log10())));
    }

    #[test]
    fn spectral_output_apctl_cant_read_is_an_error() {
        assert!(parse("Spectral scan feature is disabled for wifi0\n").unwrap_err().contains("Spectral scan feature is disabled"));
        assert!(parse(&SAMPLE.replace("pwr_format: 0", "pwr_format: 1")).unwrap_err().contains("power format"));
        let header_only = SAMPLE.split("0   8   0   1").next().unwrap();
        assert!(parse(header_only).unwrap_err().contains("no samples"));
        // A detector line cut short.
        assert!(parse(&SAMPLE.replace("2   0   1   1509354967   9  -102   47  0   1  1509354967   0  1509354743   0  0", "2   0   1")).unwrap_err().contains("detector"));
    }

    #[test]
    fn the_command_runs_in_tmp_with_time_limits_and_leaves_nothing() {
        let own = command("wifi0", None, 50);
        // The folder first, on its own: what goes in the background is the tool alone.
        // Then not beside another run of the tool.
        assert!(
            own.starts_with(
                "mkdir -p /tmp/apctl && cd /tmp/apctl && rm -f outFile log || exit 1; \
                 if pidof spectraltool >/dev/null; then echo \"an earlier spectraltool is still running on the AP\"; exit 1; fi; \
                 spectraltool -i wifi0 get_samples 50 </dev/null >log 2>&1 & "
            ),
            "{own}"
        );
        // A stop given 2 s, then killed and left, never waited for.
        let stop = "{ spectraltool -i wifi0 stopscan </dev/null >/dev/null 2>&1 & q=$!; i=0; while kill -0 $q 2>/dev/null; do \
                    if [ $i -ge 2 ]; then kill -9 $q 2>/dev/null; break; fi; sleep 1; i=$((i+1)); done; }";
        assert!(!stop.contains("wait"));
        assert!(own.contains(&format!("( sleep 3; kill $p 2>/dev/null && {stop} ) </dev/null >/dev/null 2>&1 &")), "a watcher that holds no output of the session, and stops the scan: {own}");
        assert!(own.contains("if [ $rc -eq 143 ]; then wait $w; echo"), "the watcher's stop, once: {own}");
        assert!(own.contains(&format!("[ $rc -gt 128 ] && {stop}; fi;")), "a tool ended by another signal: {own}");
        assert!(own.contains("didn't finish within 3 s") && own.ends_with("cat outFile; rm -f outFile log"), "{own}");
        let agile = command("wifi1", Some(5290), 50);
        let (set, read) = agile.split_once("spectraltool -i wifi1 -a get_samples 50").unwrap();
        assert!(set.contains("exit 1; fi; spectraltool -i wifi1 -a frequency 5290 </dev/null >log 2>&1 & ") && set.contains("( sleep 1; kill $p 2>/dev/null && : )"), "{agile}");
        assert!(
            set.ends_with("if grep -q 'Invalid parameter value' log; then echo \"the AP refused that block\"; rm -f log; exit 1; fi; if [ $rc -ne 0 ]; then cat log; rm -f log; exit 1; fi; "),
            "a block not set (refused with a message, or failed) reads nothing: {agile}"
        );
        assert!(read.contains("( sleep 3; kill $p 2>/dev/null && { spectraltool -i wifi1 -a stopscan </dev/null"), "an agile read's stop is agile: {agile}");
    }

    #[test]
    fn a_sample_with_figures_out_of_range_is_left_out() {
        // Sample 0's RSSI as the tool marks an unknown one.
        let odd = SAMPLE.replacen("1509354967   9  -102", "1509354967   -128  -102", 1);
        let sweep = parse(&odd).unwrap();
        assert_eq!(sweep.samples, 1, "sample 1 alone");
        // Sample 1's bins 0 0 1 2 2 0 0 0 (squares 9) at -93 dBm in all: its bin of 2.
        assert_eq!(sweep.bins[4].avg_dbm, Some(((-93.0 + 20.0 * 2f64.log10() - 10.0 * 9f64.log10()) * 10.0).round() / 10.0));
        assert_eq!(sweep.bins[7].avg_dbm, None, "sample 0's alone");
        // Sample 0's span as one the tool can't have measured (none): it alone left out.
        let spanless = SAMPLE.replacen("0  2452   2472  0  0   7  0  0", "0  0   0  0  0   7  0  0", 1);
        assert_ne!(spanless, SAMPLE);
        let sweep = parse(&spanless).unwrap();
        assert_eq!((sweep.samples, sweep.start_mhz, sweep.end_mhz), (1, 2452, 2472));
        // Edge bins (P = 2 at their start, Q = 0): where they lie isn't known, so not read.
        let edges = SAMPLE.replacen("0  2452   2472  0  0   7  0  0", "0  2452   2472  2  0  0   7  0  5  6  0", 1);
        assert!(parse(&edges).unwrap_err().contains("edge bins"), "{:?}", parse(&edges));
        // None left: an error.
        let none = odd.replacen("1509355000   9  -102", "1509355000   9  -200", 1);
        assert!(parse(&none).unwrap_err().contains("no samples apctl can use"));
    }

    /// The captures kept outside the repository (APCTL_TESTDATA), when there.
    #[test]
    fn real_spectral_output_is_read() {
        let Some(dir) = crate::model::tests::fixtures().map(|d| d.parent().unwrap().join("spectral-2026-12-20-u6m-8.9.6")).filter(|d| d.exists()) else { return };
        let read = |name: &str| parse(&std::fs::read_to_string(dir.join(format!("{name}.outFile"))).unwrap()).unwrap();
        let ng = read("wifi0");
        assert_eq!((ng.primary_mhz, ng.start_mhz, ng.end_mhz, ng.samples, ng.bins.len()), (2462, 2452, 2472, 10, 64));
        // A Wi-Fi signal on the channel: stronger in the middle than at the edges.
        let middle = ng.bins[24..40].iter().filter_map(|b| b.avg_dbm).fold(f64::MIN, f64::max);
        let edge = ng.bins[..8].iter().filter_map(|b| b.avg_dbm).fold(f64::MIN, f64::max);
        assert!(middle > edge + 3.0, "{middle} {edge}");
        let na = read("wifi1");
        assert_eq!((na.primary_mhz, na.centre_mhz, na.start_mhz, na.end_mhz, na.bins.len(), na.noise_floor), (5240, 5210, 5170, 5250, 64, Some(-108.0)));
        let agile = read("wifi1-agile-5290");
        assert_eq!((agile.primary_mhz, agile.centre_mhz, agile.start_mhz, agile.end_mhz), (5240, 5290, 5250, 5330));
        assert_eq!(read("wifi1-after").samples, 3);
    }

    #[tokio::test]
    async fn only_a_known_ap_with_the_radio_on_is_read_and_only_another_5ghz_block() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let why = |q: &str| {
            let s = s.clone();
            let q: SpectralQuery = serde_json::from_value(serde_json::from_str(q).unwrap()).unwrap();
            async move { get(State(s), MacPath(mac), Query(q)).await.err().map(|ApiError(status, why)| (status.as_u16(), why)) }
        };
        assert_eq!(why(r#"{"band":"na","centre":5290}"#).await.unwrap().1, "unknown AP", "checked after the query");
        assert_eq!(why(r#"{"band":"ax"}"#).await.unwrap().0, 400);
        assert_eq!(why(r#"{"band":"ng","centre":5290}"#).await.unwrap().0, 400, "2.4 GHz has no other block");
        // A block the AP doesn't have: checked against its own (see `blocks`).
        assert_eq!(why(r#"{"band":"na","centre":5300}"#).await, Some((409, "unknown AP".into())));
        assert_eq!(why(r#"{"band":"na"}"#).await, Some((409, "unknown AP".into())));
    }

    #[tokio::test]
    async fn the_page_is_told_the_blocks_a_radio_may_read() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let list = |band: &str| {
            let s = s.clone();
            let q: SpectralQuery = serde_json::from_value(json!({ "band": band })).unwrap();
            async move { other_blocks(State(s), MacPath(mac), Query(q)).await.map(|Json(v)| v).map_err(|ApiError(status, _)| status.as_u16()) }
        };
        assert_eq!(list("na").await, Err(404));
        let inform = json!({
            "model": "U6M", "radio_table": [{ "name": "wifi0", "radio": "ng" }, { "name": "wifi1", "radio": "na" }],
            "vap_table": [{ "name": "wifi1ap1", "radio": "na", "channel": 44, "bw": 80, "bssid": "02:00:00:00:00:11", "essid": "Home", "usage": "user" }],
        });
        crate::packetcap::tests::heard(&mut s.live.write().unwrap(), mac, inform);
        let na = list("na").await.unwrap();
        assert_eq!((na["width"].clone(), na["channel"].clone()), (json!(80), json!(44)));
        assert_eq!(na["blocks"][0], json!({ "centre_mhz": 5290, "first": 52, "last": 64 }));
        assert!(na["blocks"].as_array().unwrap().iter().all(|b| b["centre_mhz"] != 5210), "not its own");
        assert_eq!(list("ng").await.unwrap()["blocks"], json!([]));
    }

    #[test]
    fn the_radio_is_named_and_its_channel_read_as_the_ap_reports_them() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        // As a U6-Mesh reports it: the radios' names in radio_table, their channels only in
        // vap_table; no network on 2.4 GHz here.
        let inform = json!({
            "mac": "02:00:00:00:00:01", "model": "U6M",
            "radio_table": [{ "name": "wifi0", "radio": "ng" }, { "name": "wifi1", "radio": "na" }],
            "vap_table": [{ "name": "wifi1ap1", "radio": "na", "channel": 48, "bw": 80, "bssid": "02:00:00:00:00:11", "essid": "Home", "usage": "user" }],
        });
        crate::packetcap::tests::heard(&mut s.live.write().unwrap(), mac, inform);
        assert_eq!(radio(&s, &mac, "na"), Ok(("wifi1".to_string(), 80, 48)));
        // Another block: one of its blocks, not its own.
        assert!(Read::checked(&s, mac, "na", Some(5290)).is_ok());
        let own = Read::checked(&s, mac, "na", Some(5210)).err().unwrap();
        assert!(own.contains("can't read the block at 5210 MHz"), "{own}");
        assert!(radio(&s, &mac, "ng").unwrap_err().contains("off, or has no network"));
        // Not beside a full scan, stuck ones too (still running on the AP).
        let stuck = crate::fullscan::FullScan { asked: Some(1), sent: Some(1), started: Some(2), results: None, ended: Some(3), state: crate::fullscan::State::Stuck };
        s.live.write().unwrap().full_scans.insert(mac, stuck);
        assert_eq!(radio(&s, &mac, "na"), Err("the AP is scanning".to_string()));
        s.live.write().unwrap().full_scans.clear();
        s.live.write().unwrap().devices.get_mut(&mac).unwrap().online = false;
        assert_eq!(radio(&s, &mac, "na"), Err("the AP is offline".to_string()));
    }

    #[test]
    fn a_read_holds_scans_off_while_under_way_and_for_a_while_after_only_if_sent() {
        use crate::sshrun::Running;
        let (s, _rx, _dir) = crate::api::tests::state();
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let inform = json!({
            "mac": "02:00:00:00:00:01", "model": "U6M",
            "radio_table": [{ "name": "wifi0", "radio": "ng" }, { "name": "wifi1", "radio": "na" }],
            "vap_table": [{ "name": "wifi1ap1", "radio": "na", "channel": 48, "bw": 80, "bssid": "02:00:00:00:00:11", "essid": "Home", "usage": "user" }],
        });
        crate::packetcap::tests::heard(&mut s.live.write().unwrap(), mac, inform);
        let in_use = || in_use(&s.live.read().unwrap(), &mac);
        // Refused by its check: as before.
        assert!(Read::checked(&s, mac, "ng", None).is_err());
        assert!(!s.live.read().unwrap().spectral.contains_key(&mac));
        // Checked, never sent (no session): as before, an earlier read's end kept.
        let long_ago = Instant::now() - Duration::from_secs(60);
        s.live.write().unwrap().spectral.insert(mac, Some(long_ago));
        let read = Read::checked(&s, mac, "na", None).unwrap();
        assert!(in_use(), "a scan asked from the check on waits");
        drop(read);
        assert_eq!(s.live.read().unwrap().spectral[&mac], Some(long_ago));
        assert!(!in_use());
        // Sent: under way however long it runs, then for IN_USE after.
        let mut read = Read::checked(&s, mac, "na", None).unwrap();
        read.sent(true);
        assert_eq!(s.live.read().unwrap().spectral[&mac], None, "under way");
        drop(read);
        assert!(in_use(), "just ended");
        let ended = s.live.read().unwrap().spectral[&mac].unwrap();
        assert!(ended.elapsed() < Duration::from_secs(1));
        s.live.write().unwrap().spectral.insert(mac, Some(Instant::now() - IN_USE));
        assert!(!in_use());
    }

    #[test]
    fn a_radio_at_160_mhz_isnt_read() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let inform = json!({
            "model": "U6M", "radio_table": [{ "name": "wifi1", "radio": "na" }],
            "vap_table": [{ "name": "wifi1ap1", "radio": "na", "channel": 44, "bw": 160, "bssid": "02:00:00:00:00:11", "essid": "Home", "usage": "user" }],
        });
        crate::packetcap::tests::heard(&mut s.live.write().unwrap(), mac, inform);
        assert_eq!(radio(&s, &mac, "na"), Err("the AP's firmware doesn't read the spectrum with the radio at 160 MHz".to_string()));
    }

    #[test]
    fn the_other_blocks_are_of_the_radios_width_on_channels_allowed_there_not_its_own() {
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let europe = json!({ "setting": [{ "key": "country", "code": "276", "site_id": "s1" }] });
        let centres = |state: Option<&Value>, width, channel| blocks(state, &mac, width, channel).iter().map(|b| b.centre_mhz).collect::<Vec<_>>();
        // As on the AP checked (Europe, channel 44): 80 MHz blocks but its own (36-48);
        // 132-144 and 149-161 make none there.
        assert_eq!(centres(Some(&europe), 80, 44), [5290, 5530, 5610]);
        assert_eq!(blocks(Some(&europe), &mac, 80, 44)[0], Block { centre_mhz: 5290, first: 52, last: 64 });
        // At 40 MHz pairs, at 20 single channels.
        assert_eq!(centres(Some(&europe), 40, 44), [5190, 5270, 5310, 5510, 5550, 5590, 5630, 5670]);
        let single = centres(Some(&europe), 20, 44);
        assert_eq!((single.len(), single[0], single.contains(&5220), single.contains(&5260)), (18, 5180, false, true));
        // US rules (no country setting read): 132-144 and 149-161 too.
        assert_eq!(centres(None, 80, 44), [5290, 5530, 5610, 5690, 5775]);
        assert_eq!(centres(None, 80, 149), [5210, 5290, 5530, 5610, 5690]);
        // None at 160 MHz, which isn't read.
        assert!(centres(None, 160, 44).is_empty());
    }

    /// The real informs kept outside the repository (APCTL_TESTDATA), when there: their
    /// radios' channels come from their networks.
    #[test]
    fn a_real_aps_radios_are_read() {
        let Some(dir) = crate::model::tests::fixtures().map(|d| d.parent().unwrap().join("2026-10-12-u6m-8.8.11")).filter(|d| d.exists()) else { return };
        let file = std::fs::read_dir(&dir).unwrap().filter_map(Result::ok).map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with("_inform.json")).min().unwrap();
        let inform: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let snapshot = crate::model::parse(1000, &inform).unwrap();
        let on = |band: &str| snapshot.radios.iter().find(|r| r.radio == band).map(|r| (r.name.clone(), r.channel));
        assert_eq!(on("ng"), Some((Some("wifi0".into()), Some(11))));
        assert_eq!(on("na"), Some((Some("wifi1".into()), Some(48))));
    }
}
