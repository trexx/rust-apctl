//! Shadow mode: learn everything from a packet capture of the traffic between
//! APs and another controller, without the APs knowing we exist.
//!
//! The capture arrives as a pcap stream: stdin, a file or FIFO (reopened when
//! it ends, for a tcpdump sidecar), or a command whose stdout is pcap
//! (restarted with backoff, e.g. `kubectl exec ... tcpdump -w -`).

use std::collections::VecDeque;
use std::io::Read;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use wire::capture;
use wire::exchange::{InformEvent, Pairer};
use wire::keys::KeyStore;

use crate::clock::Boot;
use crate::engine::Input;
use crate::model::Ts;

#[derive(Debug, Clone)]
pub enum Source {
    Stdin,
    Path(PathBuf),
    Command(String),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Stdin => write!(f, "stdin"),
            Source::Path(p) => write!(f, "{}", p.display()),
            Source::Command(c) => write!(f, "command `{c}`"),
        }
    }
}

/// A replay that has sent no inform for this long has stalled (see [`Clock`]), an
/// event this far behind the engine's time (the wall clock's before a capture's pace is
/// measured) is history (`Clock::is_news`), and a capture this far behind the wall clock
/// gives the engine no time before its pace is measured (`Clock::now`).
const REPLAY_LAG_SECS: i64 = 120;
/// A capture whose time ran more than `PACE_FACTOR` times as fast as the boot clock over
/// the last `PACE_WINDOW` (or more) is a replay (see [`Pace`]); one is live once it has run
/// no faster over a full `PACE_WINDOW`.
const PACE_FACTOR: i64 = 2;
const PACE_WINDOW: Duration = Duration::from_secs(10);
/// The informs a pace is measured from are kept at most one per this much of the boot clock,
/// and a capture is told no replay before its informs span this much of it.
const PACE_STEP: Duration = Duration::from_secs(1);
/// How often a replay ticks the engine, in capture time.
const REPLAY_TICK_SECS: i64 = 5;

/// The engine's clock in shadow mode, which follows the capture's: the capture
/// time of its latest inform, run on since by the clock that counts a suspend
/// ([`crate::clock::Boot`]). A step of the host's clock is so the engine's only
/// once the capture's times show it: from its next inform if it is on the
/// host's clock, never if it is on another's (`ssh router tcpdump ...`; see
/// [`crate::clock::Jumps`]).
///
/// So a capture taken on another machine needs that machine's clock on UTC and
/// steady (NTP-synced; not a system clock kept in local time, which steps at the
/// daylight-saving changes): a step of that clock is taken as time passing (ahead,
/// the APs not heard from since look silent until their next inform; back, nothing
/// times out for the length of the step).
///
/// A live capture can lag (tcpdump buffering, a slow pipe): the ticks are in
/// its time, or an AP would look gone between two of its informs. A capture
/// whose time runs faster than the boot clock (see [`Pace`]) is a replay (a
/// saved file, or a backlog; a step of a live one's time is not, so a step of
/// the host's clock that a capture on it shows is acted on as one, by
/// [`crate::clock::Jumps`]): it sends the ticks itself, in capture time, and
/// the clock's ticks pause until it ends, runs no faster, or has gone
/// `REPLAY_LAG_SECS` without an inform (a live feed that stalled behind): time
/// then runs on from where the capture got to, so the APs it no longer shows
/// informing time out. A replay is told by its pace, not by how far it is
/// behind the wall clock: a capture on another host's clock can be any way off
/// it, and a step of the host's clock moves the wall clock alone.
///
/// Until its pace is measured over a full `PACE_WINDOW` (a file is told a replay
/// within about a `PACE_STEP`, a live feed is told live after `PACE_WINDOW`), a
/// capture's events are history, as a replay's, unless they are within
/// `REPLAY_LAG_SECS` of the wall clock (`Clock::is_news`): a capture far behind the
/// wall clock could be either. Its time is the engine's meanwhile only if it is
/// within `REPLAY_LAG_SECS` of the wall clock (a capture on the host's clock); one
/// further behind gives the engine no time, as a replay does, so no tick and no
/// status or health check is run on a time that may be a month old, until the pace
/// is measured, the capture ends, or it has gone `REPLAY_LAG_SECS` without an inform.
///
/// When a capture ends, time runs on from its latest inform by the boot clock,
/// no longer a replay, until the next capture's first inform: the wall clock's
/// only before the first inform ever. So a live capture that is restarted keeps
/// the engine's time, however far its clock is from the host's; after a replay
/// (a FIFO's file, a command that replays before it goes live) time runs on from
/// where the replay got to, as after a stalled one, and the next capture's first
/// inform takes it on to that capture's time.
#[derive(Debug, Default)]
pub struct Clock {
    /// The latest inform noted; none before the first.
    seen: Mutex<Option<Seen>>,
}

/// An inform the clock noted.
#[derive(Debug, Clone, Copy)]
struct Seen {
    /// Its capture time.
    ts: Ts,
    /// When it was noted.
    at: Boot,
    /// What the capture's pace said of it then.
    paced: Paced,
    /// Whether the capture has ended since (see [`Clock::reset`]).
    ended: bool,
    /// When the latest inform of a replay was noted, of this capture or one before.
    replayed: Option<Boot>,
}

impl Seen {
    /// Whether the capture is still being read at `now`: it has not ended, nor gone
    /// `REPLAY_LAG_SECS` without an inform.
    fn current(&self, now: Boot) -> bool {
        !self.ended && now.since(self.at).as_secs() <= REPLAY_LAG_SECS as u64
    }

    /// Whether a replay ticks in its own time at `now`.
    fn replaying(&self, now: Boot) -> bool {
        self.paced == Paced::Replay && self.current(now)
    }

    /// Whether the engine is given no time at `now`, the capture's time then being `t`: while a
    /// replay ticks in its own, and while a capture whose pace is not yet measured is more than
    /// `REPLAY_LAG_SECS` behind the wall clock, as a file of long ago is for its first informs
    /// (a live feed on another host's clock that far behind is so for `PACE_WINDOW`).
    fn holds(&self, now: Boot, t: Ts) -> bool {
        self.replaying(now) || (self.paced == Paced::Unmeasured && self.current(now) && t < crate::clock::now_ts() - REPLAY_LAG_SECS)
    }
}

impl Clock {
    fn seen(&self) -> std::sync::MutexGuard<'_, Option<Seen>> {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The engine's time now (the wall clock's until a capture is seen), or `None`
    /// while a replay ticks in its own time, and while a capture far behind the wall
    /// clock has its pace still to be measured (see [`Clock`]).
    pub fn now(&self) -> Option<Ts> {
        let Some(s) = *self.seen() else { return Some(crate::clock::now_ts()) };
        let now = Boot::now();
        let t = s.ts.saturating_add(Ts::try_from(now.since(s.at).as_secs()).unwrap_or(Ts::MAX));
        (!s.holds(now, t)).then_some(t)
    }

    /// Whether an event made at `ts` is news, not history: no more than
    /// `REPLAY_LAG_SECS` older than the engine's time (the wall clock's while a
    /// replay ticks in its own, once one has ended, and while the pace of the
    /// latest inform's capture is not yet measured: see [`Clock`]). Decided
    /// by the event's own time, as it reaches a reader after the capture's
    /// reader has moved on (up to the engine's queue ahead): a replay's tail is
    /// history after the capture has ended too.
    pub fn is_news(&self, ts: Ts) -> bool {
        let by_wall = self.seen().is_some_and(|s| s.paced == Paced::Unmeasured || (s.paced == Paced::Replay && s.ended));
        let now = if by_wall { None } else { self.now() };
        ts >= now.unwrap_or_else(crate::clock::now_ts) - REPLAY_LAG_SECS
    }

    /// How long ago a capture was last replayed: none if none was, 0 while one ticks
    /// in its own time, else since its latest inform was noted. A replay queues the
    /// engine's writes as fast as it makes them, so /healthz counts the writer as
    /// behind only once this too is over `store::BEHIND_AFTER`.
    pub fn since_replay(&self) -> Option<Duration> {
        let s = (*self.seen())?;
        let now = Boot::now();
        if s.replaying(now) {
            return Some(Duration::ZERO);
        }
        s.replayed.map(|at| now.since(at))
    }

    /// Notes an inform's capture time, read at `at`, and what the capture's pace says of it.
    pub(crate) fn observe(&self, ts: Ts, at: Boot, paced: Paced) {
        let mut seen = self.seen();
        let replayed = if paced == Paced::Replay { Some(at) } else { seen.and_then(|s| s.replayed) };
        *seen = Some(Seen { ts, at, paced, ended: false, replayed });
    }

    /// The capture has ended: the engine's time runs on from its latest inform, a
    /// replay no more (see [`Clock`]).
    pub(crate) fn reset(&self) {
        if let Some(s) = self.seen().as_mut() {
            s.ended = true;
        }
    }

    /// Makes what the clock noted `by` older, as if that much time had passed since.
    #[cfg(test)]
    pub(crate) fn age(&self, by: Duration) {
        if let Some(s) = self.seen().as_mut() {
            s.at = s.at - by;
            s.replayed = s.replayed.map(|at| at - by);
        }
    }
}

/// How fast a capture's time runs, told from its informs: faster than `PACE_FACTOR` times
/// the boot clock's, measured from the latest inform read at least `PACE_WINDOW` before (if
/// none is that old, from the latest of its first `PACE_STEP`, once that is over: then over
/// `PACE_WINDOW` all the same), is a replay. A file is so a moment after its first
/// `PACE_STEP`, as it is read as fast as the engine takes it. A live feed is not, also when
/// it delivers at once what it buffered: at its start (tcpdump writing to a pipe without
/// `-U`), as the informs read in one `PACE_STEP` count as the latest of them, and over a
/// stall, as that is measured from its last inform before the stall. One that is no replay
/// is live once its first inform was read `PACE_WINDOW` (and at most a `PACE_STEP`) before.
///
/// A step of a live capture's time (its clock set ahead: the host's, for a capture on it, or
/// the capture host's) is no replay either: an inform that first makes a capture fast after
/// it was told live over a full `PACE_WINDOW` is taken for one, and the pace is measured
/// afresh from it, live meanwhile. Within `PACE_WINDOW` of a step a capture still running
/// fast (a file after a live feed) is a replay a `PACE_STEP` after it.
#[derive(Debug, Default)]
struct Pace {
    /// The informs measured from, oldest first: the latest read in each `PACE_STEP` from the
    /// first noted on, or the latest step (from the read it opened with), down to the latest
    /// read `PACE_WINDOW` ago.
    marks: VecDeque<Mark>,
    /// Whether the capture was measured over a full `PACE_WINDOW`: so for good, across a step.
    measured: bool,
    /// Whether the latest inform was told live from marks a full `PACE_WINDOW` old: the next
    /// inform that is fast is a step.
    steady: bool,
}

/// What a capture's pace says of it at an inform (see [`Pace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Paced {
    /// Not yet measured over a full `PACE_WINDOW`, and no faster than a live feed so far.
    Unmeasured,
    Live,
    Replay,
}

#[derive(Debug, Clone, Copy)]
struct Mark {
    ts: Ts,
    read: Boot,
    opened: Boot,
}

impl Pace {
    /// Notes an inform of capture time `ts` read at `at`: a replay if the capture runs too fast for a live one.
    fn note(&mut self, ts: Ts, at: Boot) -> Paced {
        while self.marks.get(1).is_some_and(|m| at.since(m.read) >= PACE_WINDOW) {
            self.marks.pop_front();
        }
        let fast = self.marks.front().is_some_and(|m| at.since(m.opened) >= PACE_STEP && {
            let span = Ts::try_from(at.since(m.read).max(PACE_WINDOW).as_secs()).unwrap_or(Ts::MAX);
            ts.saturating_sub(m.ts) > span.saturating_mul(PACE_FACTOR)
        });
        // Once true, so until a step: the front is dropped only for a mark read at least `PACE_WINDOW` before.
        let full = self.marks.front().is_some_and(|m| at.since(m.read) >= PACE_WINDOW);
        let step = fast && self.steady;
        if step {
            self.marks.clear();
        }
        match self.marks.back_mut() {
            Some(m) if at.since(m.opened) < PACE_STEP => (m.ts, m.read) = (ts, at),
            _ => self.marks.push_back(Mark { ts, read: at, opened: at }),
        }
        self.measured |= full;
        self.steady = full && !fast;
        match (fast && !step, self.measured) {
            (true, _) => Paced::Replay,
            (false, true) => Paced::Live,
            (false, false) => Paced::Unmeasured,
        }
    }
}

/// What the capture reader keeps of one capture's informs: its pace, and the capture time
/// a replay last ticked the engine at.
#[derive(Debug, Default)]
pub(crate) struct Feed {
    pace: Pace,
    last_tick: Ts,
}

impl Feed {
    /// Notes on `clock` an inform of capture time `ts` read at `at`, with what the capture's
    /// pace says of it (see [`Pace`]): the time to tick the engine at then, while it is a
    /// replay (it ticks in its own time, every `REPLAY_TICK_SECS` of it), else none.
    pub(crate) fn inform(&mut self, clock: &Clock, ts: Ts, at: Boot) -> Option<Ts> {
        let paced = self.pace.note(ts, at);
        clock.observe(ts, at, paced);
        (paced == Paced::Replay && ts >= self.last_tick + REPLAY_TICK_SECS).then(|| {
            self.last_tick = ts;
            ts
        })
    }
}

/// `clock` follows the capture (see [`Clock`]).
pub fn spawn(source: Source, ports: Vec<u16>, syslog_port: u16, keys: Arc<KeyStore>, tx: mpsc::Sender<Input>, clock: Arc<Clock>) {
    std::thread::Builder::new()
        .name("shadow-capture".into())
        .spawn(move || {
            let mut backoff = Duration::from_secs(1);
            loop {
                let started = std::time::Instant::now();
                // A panic in the capture reader ends this run like an error does,
                // rather than shadow mode for good.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &source {
                    Source::Stdin => run_once(std::io::stdin(), &ports, syslog_port, &keys, &tx, &clock),
                    // The capture reader has its own buffer.
                    Source::Path(p) => match std::fs::File::open(p) {
                        Ok(f) => run_once(f, &ports, syslog_port, &keys, &tx, &clock),
                        Err(e) => Err(anyhow::anyhow!("opening {}: {e}", p.display())),
                    },
                    Source::Command(cmd) => run_command(cmd, &ports, syslog_port, &keys, &tx, &clock),
                }))
                .unwrap_or_else(|_| Err(anyhow::anyhow!("the capture reader panicked")));
                clock.reset();
                match result {
                    Ok(()) => tracing::warn!("shadow capture from {source} ended"),
                    Err(e) => tracing::warn!("shadow capture from {source} failed: {e:#}"),
                }
                // Stdin and regular files are read once; FIFOs and commands are
                // live feeds that are reopened when they end.
                let is_regular_file = matches!(&source, Source::Path(p) if p.metadata().is_ok_and(|m| m.is_file()));
                if matches!(source, Source::Stdin) || is_regular_file || tx.is_closed() {
                    return;
                }
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = Duration::from_secs(1);
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        })
        .expect("spawning the capture thread");
}

fn run_command(cmd: &str, ports: &[u16], syslog_port: u16, keys: &KeyStore, tx: &mpsc::Sender<Input>, clock: &Clock) -> anyhow::Result<()> {
    tracing::info!("starting shadow capture: {cmd}");
    let mut child = Command::new("sh").arg("-c").arg(cmd).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    // The command is stopped even when the reader panics.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_once(stdout, ports, syslog_port, keys, tx, clock)));
    let _ = child.kill();
    let _ = child.wait();
    result.unwrap_or_else(|_| Err(anyhow::anyhow!("the capture reader panicked")))
}

/// A capture's input that ends at the next read once `stop` is set.
struct Until<'a, R> {
    input: R,
    stop: &'a AtomicBool,
}

impl<R: Read> Read for Until<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Ok(0);
        }
        self.input.read(buf)
    }
}

/// Reads one capture into the engine. Once the engine is gone, the capture
/// ends (a live one would otherwise be read for ever) with an error.
fn run_once<R: Read + Send>(
    input: R,
    ports: &[u16],
    syslog_port: u16,
    keys: &KeyStore,
    tx: &mpsc::Sender<Input>,
    clock: &Clock,
) -> anyhow::Result<()> {
    let mut pairer = Pairer::default();
    let mut feed = Feed::default();
    let stop = AtomicBool::new(false);
    // Blocks when the engine is behind, which back-pressures the capture.
    let send = |input: Input| {
        if tx.blocking_send(input).is_err() {
            stop.store(true, Ordering::Relaxed);
        }
    };
    let end = capture::run_with_udp(Until { input, stop: &stop }, ports, &[syslog_port], |event| {
        // Once the engine is gone the run stops; what is left of the reader's buffer is not decoded.
        if stop.load(Ordering::Relaxed) {
            return ControlFlow::Break(());
        }
        // AP syslog sent to the other controller's address.
        if let capture::HttpEvent::Datagram { ts, src, payload, .. } = event {
            send(Input::Datagram { ts: ts / 1_000_000, src_ip: src.ip().to_string(), payload, captured: true });
            return ControlFlow::Continue(());
        }
        // A message the decoder cannot cope with is skipped, not the whole capture:
        // the pairer starts afresh, as its half-paired exchanges may be inconsistent.
        let ev = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pairer.handle(keys, event))) {
            Ok(Some(ev)) => ev,
            Ok(None) => return ControlFlow::Continue(()),
            Err(_) => {
                tracing::warn!("skipped a captured message the decoder panicked on");
                pairer = Pairer::default();
                return ControlFlow::Continue(());
            }
        };
        let mut tick = None;
        let input = match ev {
            InformEvent::Inform { ts, decoded: Ok(decoded), .. } => {
                let ts = ts / 1_000_000;
                tick = feed.inform(clock, ts, Boot::now()).map(Input::Tick);
                Some(Input::Inform { ts, payload: decoded.payload })
            }
            InformEvent::Inform { decoded: Err(e), mac, .. } => {
                tracing::debug!("undecodable inform from {mac:?}: {e:#}");
                Some(Input::DecodeError)
            }
            InformEvent::Reply { ts, mac: Some(mac), decoded: Some(Ok(decoded)), .. } => {
                Some(Input::Reply { ts: ts / 1_000_000, mac, payload: decoded.payload })
            }
            InformEvent::Reply { .. } => None,
        };
        if let Some(input) = input {
            send(input);
        }
        if let Some(tick) = tick {
            send(tick);
        }
        ControlFlow::Continue(())
    });
    if stop.load(Ordering::Relaxed) {
        anyhow::bail!("the engine has stopped");
    }
    let end = end?;
    if end == capture::End::Truncated {
        tracing::warn!("the shadow capture ends in the middle of a packet (truncated?); ignoring the rest");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_follows_a_lagging_capture_and_pauses_for_a_replay() {
        let clock = Clock::default();
        let now = crate::clock::now_ts();
        assert!(clock.now().is_some_and(|t| (now..now + 2).contains(&t)), "no capture yet: the wall clock");
        // A live capture 90 s behind: ticks in its time, or every AP would look offline.
        clock.observe(now - 90, Boot::now(), Paced::Live);
        assert!(clock.now().is_some_and(|t| (now - 90..now - 88).contains(&t)));
        // A replay sends its own ticks.
        clock.observe(now - 3600, Boot::now(), Paced::Replay);
        assert_eq!(clock.now(), None);
        // One that has sent nothing for a while has stalled: its time runs on from where it got to.
        let stalled = REPLAY_LAG_SECS + 10;
        clock.seen().as_mut().unwrap().at = Boot::now() - Duration::from_secs(stalled as u64);
        assert!(clock.now().is_some_and(|t| (now - 3600 + stalled..now - 3598 + stalled).contains(&t)));
        // A capture ahead of the wall clock (the host's clock set back, not the capture's), or an hour behind it at a
        // live pace (the host's clock set ahead, not the capture's): its time.
        for off in [600, -3600] {
            clock.observe(now + off, Boot::now(), Paced::Live);
            assert!(clock.now().is_some_and(|t| (now + off..now + off + 2).contains(&t)), "{off}");
        }
    }

    #[test]
    fn a_capture_that_ends_leaves_the_engines_time_running_on_from_its_latest_inform() {
        let now = crate::clock::now_ts();
        let around = |clock: &Clock, t: Ts| clock.now().is_some_and(|n| (t..t + 2).contains(&n));
        // Before the first inform ever, the wall clock's, also once a capture without one has ended.
        let clock = Clock::default();
        clock.reset();
        assert!(around(&clock, now), "{:?}", clock.now());
        // A live capture on another host's clock, five minutes behind, ends: a second later its time has run on by a
        // second, not to the wall clock's, and the restarted capture's first inform goes on from there.
        clock.observe(now - 300, Boot::now(), Paced::Live);
        clock.reset();
        clock.age(Duration::from_secs(1));
        assert!(around(&clock, now - 299), "{:?}", clock.now());
        clock.observe(now - 298, Boot::now(), Paced::Live);
        assert!(around(&clock, now - 298), "{:?}", clock.now());
        // A replay of a day ago (a FIFO's file) that ends is one no more: time runs on from where it got to, its tail
        // still history, until a live capture's first inform takes the engine's time to its own.
        let clock = Clock::default();
        clock.observe(now - 86400, Boot::now(), Paced::Replay);
        assert_eq!(clock.now(), None);
        clock.reset();
        clock.age(Duration::from_secs(5));
        assert!(around(&clock, now - 86395), "{:?}", clock.now());
        assert!(!clock.is_news(now - 86400) && clock.is_news(now));
        clock.observe(now - 2, Boot::now(), Paced::Live);
        assert!(around(&clock, now - 2), "{:?}", clock.now());
        assert!(clock.is_news(now - 2) && !clock.is_news(now - 86400));
    }

    #[test]
    fn a_capture_is_a_replay_while_its_time_runs_faster_than_the_boot_clock() {
        let base = Boot::now();
        let at = |ms: u64| base + Duration::from_millis(ms);
        // A file: an inform every 2 s of capture time, read 1 ms apart. Told 11 ms after its first PACE_STEP (measured
        // from the latest inform of it), and so to its end; unmeasured before.
        let mut pace = Pace::default();
        let told: Vec<Paced> = (0..5000).map(|i| pace.note(1_000_000 + 2 * i, at(i as u64))).collect();
        assert!(told[..1010].iter().all(|p| *p == Paced::Unmeasured), "{:?}", told.iter().position(|p| *p != Paced::Unmeasured));
        assert!(told[1010..].iter().all(|p| *p == Paced::Replay));
        assert!(pace.marks.len() <= 7, "{}", pace.marks.len());
        // A live feed, an inform every 2 s and read up to 1.5 s late, that stalls for 30 s and then delivers what it
        // buffered meanwhile at once, and goes on: never; unmeasured for its first PACE_WINDOW, live from then on.
        let mut pace = Pace::default();
        let live = |pace: &mut Pace, ts: Ts, ms: u64| pace.note(ts, at(ms + (ts as u64 * 7919) % 1500));
        for ts in (0..60).step_by(2) {
            assert_eq!(live(&mut pace, ts, ts as u64 * 1000), if ts < 10 { Paced::Unmeasured } else { Paced::Live }, "{ts}");
        }
        for (i, ts) in (60..90).step_by(2).enumerate() {
            assert_eq!(pace.note(ts, at(90_000 + i as u64)), Paced::Live, "buffered {ts}");
        }
        for ts in (90..300).step_by(2) {
            assert_eq!(live(&mut pace, ts, ts as u64 * 1000), Paced::Live, "{ts}");
        }
        // Its clock (the host's, for a capture on it, or the capture host's) steps an hour ahead at 300, and ten
        // minutes more at 400: a step is no replay, so it stays live.
        for ts in (300..500).step_by(2) {
            assert_eq!(live(&mut pace, ts + if ts < 400 { 3600 } else { 4200 }, ts as u64 * 1000), Paced::Live, "{ts}");
        }
        // A capture an hour behind the wall clock (the host's clock stepped ahead, the capture's on another's): the
        // pace knows no wall clock, so it is no replay, and the engine's time runs on (see the clock's test).
    }

    #[test]
    fn a_step_of_a_live_captures_time_is_no_replay_and_a_file_after_it_is_one() {
        let base = Boot::now();
        let at = |ms: u64| base + Duration::from_millis(ms);
        // A live feed, an inform every 2 s read up to 1.5 s late, whose clock steps ten minutes ahead at 100: live
        // throughout, and no tick of its own.
        let (clock, mut feed) = (Clock::default(), Feed::default());
        for s in (0..200).step_by(2) {
            let ts = 1_000_000 + s + if s < 100 { 0 } else { 600 };
            assert_eq!(feed.inform(&clock, ts, at(s as u64 * 1000 + (s as u64 * 7919) % 1500)), None, "{s}");
            assert_eq!(clock.seen().unwrap().paced, if s < 10 { Paced::Unmeasured } else { Paced::Live }, "{s}");
        }
        assert_eq!(clock.since_replay(), None);
        // Then it runs as fast as a file, an inform every 2 s read 1 ms apart: the first fast inform (the 7th) is taken
        // for a step, and the capture is a replay a PACE_STEP after it (measured from the latest inform of that), and
        // so to its end, ticking every REPLAY_TICK_SECS of its time.
        let told: Vec<(Paced, Option<Ts>)> = (0..3000)
            .map(|i| {
                let ts = 1_000_600 + 200 + 2 * i;
                let tick = feed.inform(&clock, ts, at(200_000 + i as u64));
                (clock.seen().unwrap().paced, tick)
            })
            .collect();
        let from = told.iter().position(|(p, _)| *p == Paced::Replay).unwrap();
        assert!(from == 1016 && told[..from].iter().all(|t| *t == (Paced::Live, None)), "{from}");
        assert!(told[from..].iter().all(|(p, _)| *p == Paced::Replay));
        let ticks: Vec<Ts> = told.iter().filter_map(|(_, t)| *t).collect();
        assert!(ticks.windows(2).all(|w| w[1] - w[0] == 6) && ticks[0] == 1_000_800 + 2 * from as Ts, "{ticks:?}");
        assert_eq!(clock.since_replay(), Some(Duration::ZERO));
    }

    #[test]
    fn a_live_capture_that_delivers_its_first_informs_at_once_is_no_replay() {
        let base = Boot::now();
        let at = |ms: u64| base + Duration::from_millis(ms);
        // tcpdump writing to a pipe without -U: 30 s of informs, one every 2 s, read in one instant at 30 s; then an
        // inform every 2 s, read up to 1.5 s late. Never a replay; live once the latest inform of the burst's PACE_STEP
        // (the first live one, read at 30.57 s) was read PACE_WINDOW before.
        let mut pace = Pace::default();
        for (i, ts) in (0..30).step_by(2).enumerate() {
            assert_eq!(pace.note(ts, at(30_000 + i as u64)), Paced::Unmeasured, "buffered {ts}");
        }
        let mut live = |ts: Ts| {
            let read = ts as u64 * 1000 + (ts as u64 * 7919) % 1500;
            (read, pace.note(ts, at(read)))
        };
        let told: Vec<(u64, Paced)> = (30..300).step_by(2).map(&mut live).collect();
        let from = told.iter().position(|(_, p)| *p == Paced::Live).unwrap();
        assert!(told[..from].iter().all(|(_, p)| *p == Paced::Unmeasured), "{told:?}");
        assert!(told[from..].iter().all(|(_, p)| *p == Paced::Live) && told[from - 1].0 < 40_570 && told[from].0 >= 40_570, "{told:?}");
    }

    #[test]
    fn a_captures_events_are_history_until_its_pace_is_measured_unless_they_are_near_the_wall_clock() {
        let now = crate::clock::now_ts();
        let base = Boot::now();
        // An inform noted as the capture reader notes it, read `ms` after the capture opened.
        let read = |pace: &mut Pace, clock: &Clock, ts: Ts, ms: u64| {
            let at = base + Duration::from_millis(ms);
            clock.observe(ts, at, pace.note(ts, at));
        };
        // A month-old file, an inform every 2 s read 1 ms apart, whose AP's firmware changed at its third: the event is
        // history when it is made, and when it reaches the alert watcher after the reader has gone on to tell a replay.
        let (clock, mut pace, old) = (Clock::default(), Pace::default(), now - 30 * 86400);
        for i in 0..3 {
            read(&mut pace, &clock, old + 2 * i, i as u64);
        }
        let changed = old + 4;
        assert!(!clock.is_news(changed));
        for i in 3..1100 {
            read(&mut pace, &clock, old + 2 * i, i as u64);
        }
        assert!(clock.seen().is_some_and(|s| s.paced == Paced::Replay) && !clock.is_news(changed));
        // A live capture on the host's clock: its first inform's event is news at once.
        let (clock, mut pace) = (Clock::default(), Pace::default());
        read(&mut pace, &clock, now - 1, 0);
        assert!(clock.is_news(now - 1));
        // A capture on another host's clock, an hour behind the wall clock at a live pace: its events are history until
        // its pace is measured, over PACE_WINDOW, and news from then on, by its own time.
        let (clock, mut pace, behind) = (Clock::default(), Pace::default(), now - 3600);
        for s in (0..10).step_by(2) {
            read(&mut pace, &clock, behind + s, s as u64 * 1000);
            assert!(!clock.is_news(behind + s), "{s}");
        }
        read(&mut pace, &clock, behind + 10, 10_000);
        assert!(clock.is_news(behind + 10) && clock.is_news(behind));
    }

    #[test]
    fn a_capture_far_behind_the_wall_clock_gives_the_engine_no_time_until_its_pace_is_measured() {
        let now = crate::clock::now_ts();
        let base = Boot::now();
        // An inform noted as the capture reader notes it, read `ms` after the capture opened.
        let read = |pace: &mut Pace, clock: &Clock, ts: Ts, ms: u64| {
            let at = base + Duration::from_millis(ms);
            clock.observe(ts, at, pace.note(ts, at));
        };
        // A month-old file, an inform every 2 s read 1 ms apart: no time of its own while it is unmeasured (its first
        // second) nor once it is told a replay, so no tick or status check runs on a time a month ago.
        let (clock, mut pace, old) = (Clock::default(), Pace::default(), now - 30 * 86400);
        for i in 0..1100 {
            read(&mut pace, &clock, old + 2 * i, i as u64);
            assert_eq!(clock.now(), None, "{i}");
        }
        // A short one that ends while unmeasured runs on from its end, as a replay that ends does; so does one that
        // has gone REPLAY_LAG_SECS without an inform.
        let (clock, mut pace) = (Clock::default(), Pace::default());
        read(&mut pace, &clock, old, 0);
        assert_eq!(clock.now(), None);
        clock.age(Duration::from_secs(REPLAY_LAG_SECS as u64 + 1));
        assert!(clock.now().is_some_and(|t| (old + REPLAY_LAG_SECS + 1..old + REPLAY_LAG_SECS + 3).contains(&t)), "{:?}", clock.now());
        read(&mut pace, &clock, old + 2, 1);
        clock.reset();
        assert!(clock.now().is_some_and(|t| (old + 2..old + 4).contains(&t)), "{:?}", clock.now());
        // A live capture on the host's clock, a few seconds behind: its time from its first inform.
        let (clock, mut pace) = (Clock::default(), Pace::default());
        read(&mut pace, &clock, now - 3, 0);
        assert!(clock.now().is_some_and(|t| (now - 3..now - 1).contains(&t)), "{:?}", clock.now());
        // One on another host's clock, an hour behind at a live pace: none until its pace is measured, over
        // PACE_WINDOW, then its time.
        let (clock, mut pace, behind) = (Clock::default(), Pace::default(), now - 3600);
        for s in (0..10).step_by(2) {
            read(&mut pace, &clock, behind + s, s as u64 * 1000);
            assert_eq!(clock.now(), None, "{s}");
        }
        read(&mut pace, &clock, behind + 10, 10_000);
        assert!(clock.now().is_some_and(|t| (behind + 10..behind + 12).contains(&t)), "{:?}", clock.now());
    }

    #[test]
    fn events_are_news_by_their_own_time() {
        let clock = Clock::default();
        let now = crate::clock::now_ts();
        // A live capture 90 s behind: its events are news.
        clock.observe(now - 90, Boot::now(), Paced::Live);
        assert!(clock.is_news(now - 90));
        // A replay's events are history, also those still queued once it has ended.
        clock.observe(now - 3600, Boot::now(), Paced::Replay);
        assert!(!clock.is_news(now - 3600));
        clock.reset();
        assert!(!clock.is_news(now - 3590) && clock.is_news(now));
    }

    /// An endless live capture: a pcap header, then the same syslog datagram for ever.
    struct Endless {
        data: Vec<u8>,
        /// Where the record starts in `data`, and how far it has been read.
        record: usize,
        at: usize,
        served: usize,
    }

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            // Read this far, the capture was not stopped.
            assert!(self.served < 64 << 20, "the capture is still being read");
            if self.at == self.data.len() {
                self.at = self.record;
            }
            let n = buf.len().min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            (self.at, self.served) = (self.at + n, self.served + n);
            Ok(n)
        }
    }

    #[test]
    fn a_live_capture_stops_once_the_engine_is_gone() {
        use wire::synth::{Endpoint, udp_frame, write_pcap_header, write_pcap_record};
        let (ap, controller) = (Endpoint { mac: [2, 0, 0, 0, 0, 1], ip: [192, 0, 2, 10], port: 40000 }, Endpoint { mac: [2, 0, 0, 0, 0, 2], ip: [192, 0, 2, 1], port: 5514 });
        let mut data = Vec::new();
        write_pcap_header(&mut data, 65535).unwrap();
        let record = data.len();
        write_pcap_record(&mut data, 1_000_000, &udp_frame(ap, controller, b"<14>hostapd: hello").unwrap()).unwrap();
        let (tx, rx) = mpsc::channel(4);
        drop(rx);
        let mut input = Endless { data, record, at: 0, served: 0 };
        let err = run_once(&mut input, &[8080], 5514, &KeyStore::default(), &tx, &Clock::default()).unwrap_err();
        assert!(err.to_string().contains("the engine has stopped"), "{err:#}");
        // It ends within a buffer or so of the first send that failed.
        assert!(input.served <= 4 << 20, "{} bytes read", input.served);
    }
}
