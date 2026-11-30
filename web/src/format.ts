import { useSyncExternalStore } from "react";
import type { Series, TimeSpan } from "./api";

const BANDS: Record<string, string> = { ng: "2.4 GHz", na: "5 GHz", "6e": "6 GHz" };

export const band = (radio: string | null | undefined) => (radio ? (BANDS[radio] ?? radio) : "—");

/** "5 GHz ch 36", or the band alone when the channel isn't known. */
export const bandChannel = (radio: string | null | undefined, channel: number | null | undefined) => `${band(radio)}${channel ? ` ch ${channel}` : ""}`;

/** An uplink's state: down, else its speed, else "—" (the AP doesn't say). */
export const uplinkText = (u: { up: boolean | null; speed: number | null; full_duplex: boolean | null }) =>
  u.up === false ? "down" : u.speed ? `${u.speed} Mbps${u.full_duplex ? " FD" : ""}` : "—";

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}

/** How long before `now` (`useNow()`) `ts` was: "5m ago". */
export function ago(ts: number | null | undefined, now: number): string {
  if (!ts) return "—";
  const d = now - ts;
  if (d < 10) return "just now";
  return `${duration(d)} ago`;
}

/** A date formatter for the browser's locale. */
const formatter = (options: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(undefined, options);
const timeFmt = formatter({ hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dayFmt = formatter({ day: "numeric", month: "short" });
const minuteFmt = formatter({ hour: "2-digit", minute: "2-digit" });
const dateTimeFmt = formatter({ day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

/** "13 Oct 2026, 06:00" in the browser's locale. */
export const dateTime = (ts: number) => dateTimeFmt.format(new Date(ts * 1000));

/** "13 Oct 06:00" in the browser's locale, for a time within the last year. */
export const dayTime = (ts: number) => dayMinute(new Date(ts * 1000));
const dayMinute = (d: Date) => `${dayFmt.format(d)} ${minuteFmt.format(d)}`;

/** "HH:MM" for minutes after midnight. */
export const hhmm = (minutes: number) =>
  `${String(Math.floor(minutes / 60) % 24).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;

/** Minutes after midnight for "HH:MM" (a time input's value), the inverse of `hhmm`. */
export const minutesOf = (hhmm: string) => {
  const [h = 0, m = 0] = hhmm.split(":").map(Number);
  return h * 60 + m;
};

/** The local date of `now`, worked out once for all the times a list shows with the same `now`. */
let dayOfNow = { now: NaN, day: "" };
function dayOf(now: number): string {
  if (dayOfNow.now !== now) dayOfNow = { now, day: new Date(now * 1000).toDateString() };
  return dayOfNow.day;
}

/** Whether two times (Unix seconds) fall on the same local date. */
export const sameDay = (a: number, b: number) => a === b || new Date(a * 1000).toDateString() === new Date(b * 1000).toDateString();

/** The time of day, with the date unless it is the date of `now` (`useNow()`). */
export function clock(ts: number, now: number): string {
  const d = new Date(ts * 1000);
  const time = timeFmt.format(d);
  return d.toDateString() === dayOf(now) ? time : `${dayFmt.format(d)} ${time}`;
}

const unixNow = () => Math.floor(Date.now() / 1000);

/** A clock shared by the components that show times relative to now: one timer, every minute while they're shown. */
const ticker = (() => {
  const listeners = new Set<() => void>();
  let timer: number | undefined;
  let now = unixNow();
  return {
    subscribe(onTick: () => void) {
      listeners.add(onTick);
      timer ??= window.setInterval(() => {
        now = unixNow();
        for (const l of listeners) l();
      }, 60_000);
      return () => {
        listeners.delete(onTick);
        if (listeners.size > 0) return;
        window.clearInterval(timer);
        timer = undefined;
      };
    },
    // While nothing is subscribed the timer is off: the first reading after a while is a fresh one.
    read() {
      if (timer === undefined && unixNow() !== now) now = unixNow();
      return now;
    },
  };
})();

/**
 * The time (Unix seconds), renewed every minute: what `ago` and `clock` measure from. Read during render, the
 * time would be kept by React Compiler's memoisation; this re-renders the component as it passes instead.
 */
export const useNow = (): number => useSyncExternalStore(ticker.subscribe, ticker.read);

/** `v` in the largest of `units` (each `step` times the one before) it reaches: "1.5 MB", "120 kbps", "950 B". */
function scaled(v: number, step: number, units: readonly string[]): string {
  let i = 0;
  while (v >= step && i < units.length - 1) {
    v /= step;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

/** A rate in bits per second. */
export const rate = (bps: number) => scaled(bps, 1000, ["bps", "kbps", "Mbps", "Gbps"]);

/** A Wi-Fi rate in kbps as Mbps, with its decimal below 100 Mbps, where rates such as 5.5 and 6.5 Mbps are distinct: "5.5 Mbps", "866 Mbps". */
export const mbps = (kbps: number) => `${kbps >= 100_000 ? Math.round(kbps / 1000) : +(kbps / 1000).toFixed(1)} Mbps`;

/** PHY rate reported in kbps. */
function phy(kbps: number | null | undefined): string {
  if (!kbps) return "—";
  return kbps >= 1000 ? mbps(kbps) : `${kbps} kbps`;
}

/** A client's PHY rates, "down / up": the AP's transmit rate, then its receive rate. */
export const rates = (s: { tx_rate: number | null; rx_rate: number | null }) => `${phy(s.tx_rate)} / ${phy(s.rx_rate)}`;

/** A client's Wi-Fi standard and spatial streams, "802.11ax 2×2", or "—" when unknown. */
export const wifiText = (s: { wifi_gen: string | null; nss: number | null }) => (s.wifi_gen ? `802.11${s.wifi_gen}${s.nss ? ` ${s.nss}×${s.nss}` : ""}` : "—");

/** A size in bytes, in units of 1024. */
export const bytes = (n: number | null | undefined) => (n === null || n === undefined ? "—" : scaled(n, 1024, ["B", "KB", "MB", "GB", "TB"]));

/** The usual seconds between a series' samples: the median step, which a few missing samples don't change; 0 with fewer than two. */
export function typicalStep(ts: number[]): number {
  const steps = ts.slice(1).map((t, i) => t - ts[i]!).sort((a, b) => a - b);
  return steps[Math.floor(steps.length / 2)] ?? 0;
}

/** The longest gap between two `/api/series` samples that the server works a rate out over (series.rs `interval`): its charts break their lines at longer ones, the gauges' as the rates'. */
export const SERIES_GAP = 7200;

/** The seconds one sample of a roll-up tier stands for: its bucket's width. */
const TIER_STEP: Partial<Record<Series<string>["tier"], number>> = { "5m": 300, "1h": 3600 };

/**
 * What a `/api/series` counter, sent as per-second rates, adds up to over the samples. The server works each rate out over
 * the gap since the sample before it, and sends none across a gap of over two hours, so a rate counts for that gap and the
 * sum is the counter's own increase; a gap without one counts nothing. The first sample's rate is over a gap from a sample
 * before the window, which isn't sent: it counts for one step of `tier` (5 min, 1 h), on the raw tier the series' usual
 * step (nothing when it is the only sample).
 */
export function moved(ts: number[], perSecond: (number | null)[], tier: Series<string>["tier"]): number {
  const first = perSecond[0] ?? 0;
  // The median only when it is needed.
  let sum = first ? first * (TIER_STEP[tier] ?? typicalStep(ts)) : 0;
  for (let i = 1; i < ts.length; i++) sum += (perSecond[i] ?? 0) * (ts[i]! - ts[i - 1]!);
  return sum;
}

export const pct = (v: number | null | undefined) => (v === null || v === undefined ? "—" : `${Math.round(v)}%`);

/** A value with its unit, "80 MHz", or "—" when there is none. */
export const unit = (v: number | null | undefined, u: string) => (v === null || v === undefined ? "—" : `${v} ${u}`);

/** A percentage with one decimal: "12.5%". */
export const pct1 = (v: number | null | undefined) => (v === null || v === undefined ? "—" : `${v.toFixed(1)}%`);

/** The tone a level is shown in: good, needing attention, or bad (styles.css's `tone-*` text and `fill-*` fills). */
export type Tone = "good" | "warn" | "bad";

/** The class that shows a tone as text (`tone-*`) or as a fill (`fill-*`); none for "" (no tone). */
export const toneClass = (t: Tone | "", as: "tone" | "fill" = "tone") => (t ? `${as}-${t}` : "");

/**
 * Client signal levels (dBm) commonly used for Wi-Fi: at least `good` is good
 * (at least `excellent` excellent), at least `fair` is fair, below it poor.
 */
export const SIGNAL = { excellent: -60, good: -65, fair: -75 } as const;

/** A signal's tone: fair is "warn", poor "bad", and "" when it isn't known. */
export function signalTone(dbm: number | null | undefined): Tone | "" {
  if (dbm === null || dbm === undefined) return "";
  if (dbm >= SIGNAL.good) return "good";
  if (dbm >= SIGNAL.fair) return "warn";
  return "bad";
}

/**
 * TX retry shares (%) as the official dashboard colours its retry buckets: at
 * least `bad` is bad, at least `warn` needs attention, below it is fine.
 */
const RETRY = { warn: 20, bad: 25 } as const;

/** A TX retry share's tone: "bad", "warn", or "" (fine or unknown). */
export const retryTone = (pct: number | null | undefined): Exclude<Tone, "good"> | "" =>
  pct === null || pct === undefined ? "" : pct >= RETRY.bad ? "bad" : pct >= RETRY.warn ? "warn" : "";

/** A meter's level (% of its maximum: CPU, memory, channel use): from `warn` it needs attention, from `bad` it is bad. */
const LOAD = { warn: 50, bad: 80 } as const;

export const loadTone = (pct: number): Tone => (pct >= LOAD.bad ? "bad" : pct >= LOAD.warn ? "warn" : "good");

/** The share (%) of clients that get past a connection stage: from `good` it is good, from `warn` it needs attention. */
const STAGE = { good: 80, warn: 60 } as const;

/** A connection stage's tone, or "" when no client got past it (or it isn't known). */
export const stageTone = (pct: number | null): Tone | "" =>
  pct === null || pct === 0 ? "" : pct >= STAGE.good ? "good" : pct >= STAGE.warn ? "warn" : "bad";

/** Wi-Fi experience scores as the official controller colours them: from `good` excellent, from `warn` good. */
const EXPERIENCE = { good: 90, warn: 70 } as const;

export const experienceTone = (v: number | null): Tone | "" =>
  v === null ? "" : v >= EXPERIENCE.good ? "good" : v >= EXPERIENCE.warn ? "warn" : "bad";

/** Roaming success (%) as the official roaming map colours it: green above `good`, orange above `warn`. */
const ROAM = { good: 67, warn: 33 } as const;

export const roamTone = (pct: number): Tone => (pct > ROAM.good ? "good" : pct > ROAM.warn ? "warn" : "bad");

/** The multicast and broadcast share (%) of all packets from which it needs attention. */
const MULTICAST_WARN = 30;

export const multicastTone = (pct: number | null): "warn" | "" => (pct !== null && pct >= MULTICAST_WARN ? "warn" : "");

/** A level in whole dBm, "−75 dBm" with a real minus sign, or "—" when it isn't known. */
export function dbm(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  const r = Math.round(v);
  return `${r < 0 ? "−" : ""}${Math.abs(r)} dBm`;
}

const compactFmt = new Intl.NumberFormat(undefined, { notation: "compact" });

/** A count for people: "950", "12K", "3.4M". */
export const compact = (n: number | null | undefined) => (n === null || n === undefined ? "—" : compactFmt.format(n));

/**
 * A limit for people: "5 Mbps", "1.01 Mbps", "500 kbps", or "none"; as the server's history text words it
 * (usergroups.rs `rate_label`): hundredths of a Mbps rounded half up. kbps / 10 is exact at the half, where
 * kbps / 1000 isn't (1.005 is stored just below it).
 */
export const speed = (kbps: number | null | undefined) => (kbps && kbps > 0 ? (kbps >= 1000 ? `${Math.round(kbps / 10) / 100} Mbps` : `${kbps} kbps`) : "none");

/** "13 Oct 06:00 – 09:00", or with both dates when the window spans days. */
function spanLabel(from: number, to: number): string {
  const f = new Date(from * 1000);
  const t = new Date(to * 1000);
  return `${dayMinute(f)} – ${f.toDateString() === t.toDateString() ? minuteFmt.format(t) : dayMinute(t)}`;
}

/** "today" from this day's midnight on, else "from 13 Oct 06:00 to now". */
function sinceLabel(since: number): string {
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  return since * 1000 === midnight.getTime() ? "today" : `from ${dayMinute(new Date(since * 1000))} to now`;
}

/** "last 24h", "last 6h", "last 7d", "last 1h 30m", a range until now, or the fixed window. */
export const spanText = (span: TimeSpan): string =>
  "from" in span ? spanLabel(span.from, span.to) : "since" in span ? sinceLabel(span.since) : `last ${duration(span.last).replace(/^1d 0h$/, "24h").replace(/ 0[hm]$/, "")}`;

/** Value for an <input type="datetime-local"> in the browser's time zone. */
export function toLocalInput(ts: number): string {
  const d = new Date(ts * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function fromLocalInput(v: string): number | null {
  const t = new Date(v).getTime();
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

/** A MAC as apctl writes it, "aa:bb:cc:dd:ee:ff", from any form the server reads (colons, dashes or neither, any case); anything else as it is. */
export function canonicalMac(s: string): string {
  const hex = /^[0-9a-f]{12}$/i.test(s) || /^[0-9a-f]{2}([:-])([0-9a-f]{2}\1){4}[0-9a-f]{2}$/i.test(s) ? s.replace(/[:-]/g, "").toLowerCase() : null;
  return hex ? (hex.match(/../g) ?? []).join(":") : s;
}

/** A chart value as a whole number: "12". */
export const whole = (v: number) => `${Math.round(v)}`;

/** One decimal below 10, none from 10: "2.5", "14". */
export const tenths = (v: number) => v.toFixed(v < 10 ? 1 : 0);

/** A rate per second, one decimal below 10: "2.5/s", "14/s". */
export const perSecond = (v: number) => `${tenths(v)}/s`;

/** A time in milliseconds: "120 ms", "2.3 s", "1.5 min". */
export const ms = (v: number) => (v < 1000 ? `${Math.round(v)} ms` : v < 60000 ? `${(v / 1000).toFixed(1)} s` : `${(v / 60000).toFixed(1)} min`);
