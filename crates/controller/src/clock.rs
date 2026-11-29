//! Local time for schedules set in the site's time zone (e.g. the nightly
//! channel optimisation at 05:00). The image has no zoneinfo, so the zone's
//! POSIX rule (`apcfg::tz`, the same table the APs get) is evaluated here.
//! Also the wall clock, how a jump of it either way is told ([`jump`]), and when one
//! counts ([`Jumps`]).

use crate::model::Ts;

/// Seconds since the Unix epoch by the wall clock (0 if it is set before 1970).
pub fn now_ts() -> Ts {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The wall clock read with the monotonic clock beside it, to tell a jump of the
/// one from the time the other measured (see [`jump`]), and with the clock that
/// counts a suspend ([`Boot`]).
#[derive(Debug, Clone, Copy)]
pub struct Reading {
    pub wall: Ts,
    /// Stands still while the host is suspended, and a step of the wall clock leaves it alone.
    pub at: std::time::Instant,
    pub boot: Boot,
}

impl Reading {
    pub fn now() -> Self {
        Reading { wall: now_ts(), at: std::time::Instant::now(), boot: Boot::now() }
    }

    /// A test's reading with the host never suspended: [`Boot`] measures what the monotonic clock does.
    #[cfg(test)]
    pub fn awake(wall: Ts, at: std::time::Instant) -> Self {
        static BASE: std::sync::OnceLock<(std::time::Instant, Boot)> = std::sync::OnceLock::new();
        let (base, boot) = *BASE.get_or_init(|| (std::time::Instant::now(), Boot::now()));
        Reading { wall, at, boot: boot + at.saturating_duration_since(base) - base.saturating_duration_since(at) }
    }
}

/// A time on the clock that runs on while the host is suspended, as the APs' clocks
/// (and a client's uptime) do, and that a step of the wall clock leaves alone: on Linux
/// CLOCK_BOOTTIME, in nanoseconds since the host booted (negative before it). Elsewhere,
/// or on a kernel without it, the monotonic clock's since the first reading, which
/// stands still in a suspend as [`Reading::at`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Boot(i64);

impl Boot {
    pub fn now() -> Self {
        #[cfg(target_os = "linux")]
        {
            let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: `t` is a timespec the call only writes.
            if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } == 0 {
                return Boot(0) + std::time::Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
            }
        }
        static FIRST: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        Boot(0) + FIRST.get_or_init(std::time::Instant::now).elapsed()
    }

    /// The time from `earlier` to this one (zero if `earlier` is later).
    pub fn since(self, earlier: Boot) -> std::time::Duration {
        std::time::Duration::from_nanos(u64::try_from(self.0.saturating_sub(earlier.0)).unwrap_or(0))
    }
}

fn nanos(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

impl std::ops::Add<std::time::Duration> for Boot {
    type Output = Boot;
    fn add(self, d: std::time::Duration) -> Boot {
        Boot(self.0.saturating_add(nanos(d)))
    }
}

impl std::ops::Sub<std::time::Duration> for Boot {
    type Output = Boot;
    fn sub(self, d: std::time::Duration) -> Boot {
        Boot(self.0.saturating_sub(nanos(d)))
    }
}

/// A jump of the wall clock over this many seconds, either way, is one (see [`jump`]): well
/// over the rounding of two readings to whole seconds, under the shortest silence that counts.
pub const JUMP_SECS: Ts = 30;

/// A jump of the wall clock between two readings (see [`jump`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Jump {
    /// Seconds: ahead if positive (the host was suspended, or the clock set ahead), back if negative.
    pub by: Ts,
    /// The wall time of the reading that found it.
    pub wall: Ts,
    /// The seconds the monotonic clock measured since the reading before.
    measured: Ts,
    /// The seconds it measured since the reader's last reading, in which the engine's time made
    /// the jump (see [`Jumps::read`]): all of `measured`, unless the jump was held for a capture
    /// to show it.
    made_in: Ts,
    /// How long the host was suspended between the two readings ([`Boot`] measured more
    /// than the monotonic clock): the part of a jump ahead that is no step of the wall clock.
    pub slept: std::time::Duration,
}

impl Jump {
    /// Whether the wall clock can have read `t` only before the jump. Since it, the clock read
    /// from `wall − measured` to `wall`, one second more either side for the rounding of the
    /// readings to whole seconds; any other time was read before it. (A gap between the two
    /// readings longer than the jump would blur the two: those who read the clocks do it far
    /// more often.) A time on the engine's clock is told by [`Jump::on_engine`].
    pub fn before(&self, t: Ts) -> bool {
        t < self.wall - self.measured - 1 || t > self.wall + 1
    }

    /// Whether an input's time `t`, handled at a reading at `wall` with no jump since this one,
    /// was read before the jump (it waited in a queue across it): below what the clock read
    /// since a jump ahead, or ahead of the reading after a step back. A time ahead of the
    /// reading after a jump ahead, or below what the clock read since a step back, is not.
    pub fn queued_before(&self, t: Ts, wall: Ts) -> bool {
        if self.by > 0 { t < self.wall - self.measured - 1 } else { t > wall.max(self.wall) + 1 }
    }

    /// The jump as the engine's time made it, to tell a time on the engine's clock by (told on
    /// the wall clock: with the capture's lag at the reading added). Since the jump, that clock
    /// read only what it read since the reader's last reading: outside a jump held for a capture
    /// to show it, all of `measured`. A held one is measured from the reading before the step of
    /// the wall clock, up to [`FOLLOW`] earlier, while the engine's clock ran on as it was until
    /// the capture showed the step: a time it read in that span, before the step or after, was
    /// read before the jump.
    pub fn on_engine(self) -> Jump {
        Jump { measured: self.made_in, ..self }
    }

    /// The part of the jump that is a step of the wall clock, either way: the jump less the time
    /// the host was suspended, which passed for everything outside it (an AP's uptime ran on).
    pub fn step(&self) -> Ts {
        self.by.saturating_sub(Ts::try_from(self.slept.as_secs()).unwrap_or(Ts::MAX))
    }
}

/// How far the wall clock jumped between two readings: the time it moved less the time
/// the monotonic clock measured (ahead: the host was suspended, or the clock stepped;
/// back: the clock was set back). None within [`JUMP_SECS`] either way, so a late reading,
/// a stalled task or queue, or a change in what a reader keeps beside the wall clock (a
/// capture's lag) is never one.
pub fn jump(last: Reading, now: Reading) -> Option<Jump> {
    let mono = now.at.saturating_duration_since(last.at);
    let measured = Ts::try_from(mono.as_secs()).unwrap_or(Ts::MAX);
    let by = now.wall.saturating_sub(last.wall).saturating_sub(measured);
    let slept = now.boot.since(last.boot).saturating_sub(mono);
    (!(-JUMP_SECS..=JUMP_SECS).contains(&by)).then_some(Jump { by, wall: now.wall, measured, made_in: measured, slept })
}

/// How long a jump of the wall clock waits for the engine's time to make it too (see
/// [`Jumps::read`]): a capture on the host's clock shows it from its next inform.
pub const FOLLOW: std::time::Duration = std::time::Duration::from_secs(120);

/// What [`Jumps::read`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<T> {
    /// No jump, or one of the wall clock the engine's time has not made yet (it is waited for).
    Nothing,
    /// A jump of the wall clock the engine's time made too, with what was noted with the
    /// reading before it.
    Jump(Jump, T),
    /// A jump of the wall clock the engine's time did not make within [`FOLLOW`]: the host's
    /// clock stepped and a capture's did not.
    Alone(Jump),
}

/// The clocks as a reader last read them, to tell a jump of the wall clock the engine's time
/// made too (see [`Jumps::read`]), each reading with what the reader noted with it (`T`).
#[derive(Debug, Clone, Copy)]
pub struct Jumps<T> {
    /// The last reading, with the engine's time then; none while a capture was replayed.
    last: Option<(Reading, Ts, T)>,
    /// The reading before a jump of the wall clock the engine's time has not made yet.
    held: Option<(Reading, Ts, T)>,
}

impl<T> Default for Jumps<T> {
    fn default() -> Self {
        Jumps { last: None, held: None }
    }
}

impl<T: Copy> Jumps<T> {
    /// Notes the clocks read at `read`, the engine's time then being `now` (none while a
    /// capture is replayed: nothing is found across it), and `note` with them. A jump of the
    /// wall clock since the last reading ([`jump`]) counts when the engine's time made it too:
    /// it moved by more than [`JUMP_SECS`] beyond the monotonic clock, the same way, over the
    /// same readings. Outside shadow mode the engine's time is the wall clock's, so every jump
    /// counts as it is found. In shadow mode it is the capture's, which shows a step of the
    /// host's clock only from the capture's next inform, and only if the capture is on that
    /// clock (a capture taken on another host, with its own clock, does not): until then, for
    /// up to [`FOLLOW`], the jump is measured from the reading before it, then given up. The
    /// amount is the wall clock's either way. The engine's time made it since the last reading
    /// (at that one it had not, or the jump would have been found there): [`Jump::on_engine`].
    pub fn read(&mut self, read: Reading, now: Option<Ts>, note: T) -> Found<T> {
        let last = std::mem::replace(&mut self.last, now.map(|now| (read, now, note)));
        let Some(now) = now else {
            self.held = None;
            return Found::Nothing;
        };
        let last_at = last.map(|(r, ..)| r.at);
        let Some((from, then, noted)) = self.held.take().or(last) else { return Found::Nothing };
        let Some(mut j) = jump(from, read) else { return Found::Nothing };
        if jump(Reading { wall: then, ..from }, Reading { wall: now, ..read }).is_some_and(|m| m.by.signum() == j.by.signum()) {
            if let Some(at) = last_at {
                j.made_in = j.made_in.min(Ts::try_from(read.at.saturating_duration_since(at).as_secs()).unwrap_or(Ts::MAX));
            }
            Found::Jump(j, noted)
        } else if read.at.saturating_duration_since(from.at) > FOLLOW {
            Found::Alone(j)
        } else {
            self.held = Some((from, then, noted));
            Found::Nothing
        }
    }
}

/// Civil date (year, month, day) of a day number.
pub use wire::civil_from_days;
use wire::days_from_civil;

fn days_in_month(y: i64, m: i64) -> i64 {
    days_from_civil(if m == 12 { y + 1 } else { y }, if m == 12 { 1 } else { m + 1 }, 1) - days_from_civil(y, m, 1)
}

/// `[+-]hh[:mm[:ss]]` in seconds.
fn hms(s: &str) -> Option<i64> {
    let (sign, rest) = match s.as_bytes().first()? {
        b'-' => (-1, &s[1..]),
        b'+' => (1, &s[1..]),
        _ => (1, s),
    };
    let mut total = 0;
    for (i, part) in rest.split(':').enumerate() {
        total += part.parse::<i64>().ok()? * [3600, 60, 1].get(i)?;
    }
    Some(sign * total)
}

/// Splits a zone name (`CET` or `<+03>`) off the front.
fn name(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('<') {
        let end = rest.find('>')?;
        return Some((&rest[..end], &rest[end + 1..]));
    }
    let end = s.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(s.len());
    (end >= 3).then(|| (&s[..end], &s[end..]))
}

/// Splits an offset off the front.
fn offset(s: &str) -> (Option<i64>, &str) {
    let end = s.find(|c: char| !(c.is_ascii_digit() || c == ':' || c == '+' || c == '-')).unwrap_or(s.len());
    (hms(&s[..end]), &s[end..])
}

/// The day of the week of a day number (days since 1970-01-01), Sunday = 0
/// as in POSIX rules: 1970-01-01 was a Thursday.
pub fn weekday(day: i64) -> i64 {
    (day + 4).rem_euclid(7)
}

/// A change rule, `Mm.w.d` (day d of week w of month m), `Jn` (day n of
/// 1..=365, never counting February 29) or `n` (day n of 0..=365), with an
/// optional `/time`: the local day number of the change and its time, in
/// seconds after midnight.
fn rule_day(rule: &str, year: i64) -> Option<(i64, i64)> {
    let (date, time) = rule.split_once('/').map_or((rule, None), |(d, t)| (d, Some(t)));
    let jan1 = days_from_civil(year, 1, 1);
    let num = |s: &str, range: std::ops::RangeInclusive<i64>| s.parse::<i64>().ok().filter(|n| range.contains(n));
    let day = if let Some(mwd) = date.strip_prefix('M') {
        let mut parts = mwd.split('.');
        let (m, w, d) = (num(parts.next()?, 1..=12)?, num(parts.next()?, 1..=5)?, num(parts.next()?, 0..=6)?);
        let first = days_from_civil(year, m, 1);
        let first_wd = weekday(first);
        let mut day = 1 + (d - first_wd).rem_euclid(7) + (w - 1) * 7;
        while day > days_in_month(year, m) {
            day -= 7;
        }
        first + day - 1
    } else if let Some(n) = date.strip_prefix('J') {
        let n = num(n, 1..=365)?;
        jan1 + n - 1 + i64::from(n >= 60 && days_in_month(year, 2) == 29)
    } else {
        jan1 + num(date, 0..=365)?
    };
    Some((day, time.map_or(Some(7200), hms)?))
}

/// The UTC offset (seconds east) a POSIX TZ rule gives at a UTC time. A
/// summer time part that cannot be read leaves the standard offset.
pub fn utc_offset(tz: &str, at: Ts) -> Option<i64> {
    let (_, rest) = name(tz)?;
    let (std, rest) = offset(rest);
    let std = -std?;
    Some(if rest.is_empty() { std } else { summer_offset(rest, std, at).unwrap_or(std) })
}

/// The offset at a UTC time by a rule's summer time part (`EDT,M3.2.0,M11.1.0`),
/// the standard offset being `std`.
fn summer_offset(rest: &str, std: i64, at: Ts) -> Option<i64> {
    let (_, rest) = name(rest)?;
    let (dst, rest) = offset(rest);
    let dst = dst.map_or(std + 3600, |o| -o);
    let mut rules = rest.strip_prefix(',')?.split(',');
    let (start, end) = (rules.next()?, rules.next()?);
    let year = civil_from_days((at + std).div_euclid(86400)).0;
    // A change happens at local wall time: the start in standard time, the end in summer time.
    let (sd, st) = rule_day(start, year)?;
    let (ed, et) = rule_day(end, year)?;
    let start_utc = sd * 86400 + st - std;
    let end_utc = ed * 86400 + et - dst;
    let summer = if start_utc < end_utc { at >= start_utc && at < end_utc } else { at >= start_utc || at < end_utc };
    Some(if summer { dst } else { std })
}

/// Local (day number, minute of the day) at a UTC time in an Olson zone;
/// unknown zones are treated as UTC.
pub fn local(olson: Option<&str>, at: Ts) -> (i64, i64) {
    let off = olson.and_then(apcfg::tz::posix).and_then(|tz| utc_offset(tz, at)).unwrap_or(0);
    let t = at + off;
    (t.div_euclid(86400), t.rem_euclid(86400) / 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(y: i64, m: i64, d: i64, h: i64, min: i64) -> Ts {
        days_from_civil(y, m, d) * 86400 + h * 3600 + min * 60
    }

    #[test]
    fn a_jump_is_the_wall_clock_moving_further_than_the_monotonic_clock_measured() {
        let base = std::time::Instant::now();
        let at = |wall, mono| Reading::awake(wall, base + std::time::Duration::from_secs(mono));
        let by = |last, now| jump(last, now).map(|j| j.by);
        assert_eq!(by(at(1000, 0), at(1601, 1)), Some(600), "stepped ten minutes in a second");
        assert_eq!(by(at(1000, 0), at(1065, 65)), None, "a reading 65 s late");
        assert_eq!(by(at(1000, 0), at(1031, 1)), None, "within JUMP_SECS");
        assert_eq!(by(at(1000, 0), at(1032, 1)), Some(31));
        assert_eq!(by(at(1000, 5), at(400, 6)), Some(-601), "a step back");
        assert_eq!(by(at(1000, 0), at(980, 10)), None, "back within JUMP_SECS");
        assert_eq!(by(at(1000, 0), at(979, 10)), Some(-31));
        // What the clock read since the jump: from the step (at 1000 + s by the monotonic clock) to the reading.
        let ahead = jump(at(1000, 0), at(1610, 10)).unwrap();
        assert_eq!([995, 1010, 1598, 1599, 1611, 1612].map(|t| ahead.before(t)), [true, true, true, false, false, true]);
        let back = jump(at(1000, 0), at(-6190, 10)).unwrap();
        assert_eq!([1005, 0, -6202, -6201, -6189, -6188].map(|t| back.before(t)), [true, true, true, false, false, true]);
        // An input's time queued across it, handled at a later reading.
        assert_eq!([995, 1598, 1599, 1612, 5000].map(|t| ahead.queued_before(t, 1700)), [true, true, false, false, false]);
        assert_eq!([1005, -6099, -6100, -6202, -9000].map(|t| back.queued_before(t, -6101)), [true, true, false, false, false]);
        // How long the host slept: what the clock that counts a suspend measured past the monotonic clock.
        assert_eq!((ahead.slept, back.slept), (std::time::Duration::ZERO, std::time::Duration::ZERO), "steps of the wall clock");
        let woke = Reading { boot: at(0, 10).boot + std::time::Duration::from_secs(3600), ..at(4610, 10) };
        assert_eq!(jump(at(1000, 0), woke).map(|j| (j.by, j.slept)), Some((3600, std::time::Duration::from_secs(3600))));
        // The step of the wall clock in it: all of a step, none of a suspend, and what a suspend's resume set it by.
        assert_eq!((ahead.step(), back.step(), jump(at(1000, 0), woke).unwrap().step()), (600, -7200, 0));
        let woke_set_back = Reading { wall: 4610 - 1800, ..woke };
        assert_eq!(jump(at(1000, 0), woke_set_back).map(|j| (j.by, j.step())), Some((1800, -1800)));
    }

    #[test]
    fn a_jump_counts_when_the_engines_time_made_it_too() {
        let base = std::time::Instant::now();
        let at = |wall, mono| Reading::awake(wall, base + std::time::Duration::from_secs(mono));
        let found = |f: Found<u8>| match f {
            Found::Nothing => None,
            Found::Jump(j, n) => Some((j.by, Some(n))),
            Found::Alone(j) => Some((j.by, None)),
        };
        // The engine's time is the wall clock's: a step back counts as it is found.
        let mut j = Jumps::default();
        assert_eq!(found(j.read(at(1000, 0), Some(1000), 1)), None);
        assert_eq!(found(j.read(at(405, 5), Some(405), 2)), Some((-600, Some(1))), "with what was noted before it");
        assert_eq!(found(j.read(at(410, 10), Some(410), 3)), None);
        // A capture 10 s behind on the host's clock: it shows the step from its next inform, 20 s on.
        let mut j = Jumps::default();
        j.read(at(1000, 0), Some(990), 1);
        assert_eq!(found(j.read(at(405, 5), Some(995), 2)), None, "not yet");
        assert_eq!(found(j.read(at(415, 15), Some(1005), 3)), None);
        assert_eq!(found(j.read(at(425, 25), Some(405), 4)), Some((-600, Some(1))), "measured from before it");
        assert_eq!(found(j.read(at(430, 30), Some(410), 5)), None);
        // A capture on another clock never does: given up after FOLLOW, once.
        let mut j = Jumps::default();
        j.read(at(1000, 0), Some(999), 1);
        for mono in (5..=120).step_by(5) {
            assert_eq!(found(j.read(at(400 + mono as Ts, mono), Some(999 + mono as Ts), 2)), None, "at {mono}");
        }
        assert_eq!(found(j.read(at(525, 125), Some(1124), 3)), Some((-600, None)));
        assert_eq!(found(j.read(at(530, 130), Some(1129), 4)), None);
        // Nor does one the engine's time made the other way, or a change of the capture's lag alone.
        let mut j = Jumps::default();
        j.read(at(1000, 0), Some(1000), 1);
        assert_eq!(found(j.read(at(405, 5), Some(1100), 2)), None);
        let mut j = Jumps::default();
        j.read(at(1000, 0), Some(900), 1);
        assert_eq!(found(j.read(at(1005, 5), Some(1005), 2)), None);
        // A step a minute back that a capture 10 s behind shows 110 s on, found at the reading 120 s on: the engine's clock
        // ran on as it was until the reading before, so what it read before that one is before the jump.
        let mut j = Jumps::default();
        for mono in [0, 30, 60, 90] {
            assert_eq!(j.read(at(1000 + mono as Ts - if mono > 0 { 60 } else { 0 }, mono), Some(990 + mono as Ts), ()), Found::Nothing);
        }
        let Found::Jump(held, ()) = j.read(at(1060, 120), Some(1050), ()) else { panic!("found") };
        assert_eq!(held.by, -60);
        // The engine's times at 0, 60 and 90 s on (on its clock as it was) and 115 s on (as it is), with the lag added.
        let engine = [990, 1050, 1080, 1045].map(|t| t + 10);
        assert_eq!(engine.map(|t| held.before(t)), [false, false, true, false], "on the wall clock: since the reading before the step");
        assert_eq!(engine.map(|t| held.on_engine().before(t)), [true, false, true, false], "since the reading before this one; 60 s on reads as the clock now does");
        assert_eq!(jump(at(1000, 0), at(400, 5)).map(|j| j.on_engine()), jump(at(1000, 0), at(400, 5)), "a jump found at once is the engine's");
        // Nothing across a replay (no engine time).
        let mut j = Jumps::default();
        j.read(at(1000, 0), Some(1000), 1);
        assert_eq!(found(j.read(at(405, 5), None, 2)), None);
        assert_eq!(found(j.read(at(410, 10), Some(410), 3)), None);
    }

    #[test]
    fn weekdays_count_from_sunday() {
        assert_eq!(weekday(0), 4, "1970-01-01, a Thursday");
        assert_eq!(weekday(-1), 3);
        assert_eq!(weekday(days_from_civil(2026, 10, 25)), 0, "a Sunday");
    }

    #[test]
    fn european_summer_time_starts_and_ends_on_the_right_sundays() {
        let cet = apcfg::tz::posix("Europe/Berlin").unwrap();
        // 2026: last Sunday of March (29th) and of October (25th), at 01:00 UTC.
        assert_eq!(utc_offset(cet, ts(2026, 3, 29, 0, 59)), Some(3600));
        assert_eq!(utc_offset(cet, ts(2026, 3, 29, 1, 0)), Some(7200));
        assert_eq!(utc_offset(cet, ts(2026, 10, 25, 0, 59)), Some(7200));
        assert_eq!(utc_offset(cet, ts(2026, 10, 25, 1, 0)), Some(3600));
        assert_eq!(local(Some("Europe/Berlin"), ts(2026, 7, 1, 3, 0)).1, 5 * 60, "05:00 local in summer is 03:00 UTC");
        assert_eq!(local(Some("Europe/Berlin"), ts(2026, 12, 1, 4, 0)).1, 5 * 60);
    }

    #[test]
    fn other_hemispheres_and_plain_offsets() {
        let us = apcfg::tz::posix("America/New_York").unwrap();
        assert_eq!(utc_offset(us, ts(2026, 3, 8, 6, 59)), Some(-5 * 3600));
        assert_eq!(utc_offset(us, ts(2026, 3, 8, 7, 0)), Some(-4 * 3600));
        assert_eq!(utc_offset("AEST-10AEDT,M10.1.0,M4.1.0/3", ts(2026, 1, 15, 0, 0)), Some(11 * 3600), "summer in January");
        assert_eq!(utc_offset("AEST-10AEDT,M10.1.0,M4.1.0/3", ts(2026, 6, 15, 0, 0)), Some(10 * 3600));
        assert_eq!(utc_offset("<+0530>-5:30", 0), Some(5 * 3600 + 1800));
        assert_eq!(local(Some("Nowhere/Unknown"), ts(2026, 1, 1, 5, 7)).1, 5 * 60 + 7);
    }

    #[test]
    fn julian_day_rules_and_unreadable_ones() {
        // In 2024, a leap year, J60 is March 1 (February 29 is never counted)
        // and a zero-based 59 is February 29.
        for tz in ["XST-1XDT,J60/0,J301/0", "XST-1XDT,59/0,300/0"] {
            assert_eq!(utc_offset(tz, ts(2024, 2, 29, 12, 0)), Some(if tz.contains('J') { 3600 } else { 7200 }), "{tz}");
            assert_eq!(utc_offset(tz, ts(2024, 3, 1, 12, 0)), Some(7200), "{tz}");
            assert_eq!(utc_offset(tz, ts(2024, 10, 28, 12, 0)), Some(3600), "{tz}");
        }
        // A summer time part that cannot be read: the standard offset, not UTC.
        assert_eq!(utc_offset("XST-1XDT,M13.1.0,M10.5.0", ts(2026, 7, 1, 0, 0)), Some(3600));
        assert_eq!(utc_offset("XST-1XDT", ts(2026, 7, 1, 0, 0)), Some(3600));
    }
}
