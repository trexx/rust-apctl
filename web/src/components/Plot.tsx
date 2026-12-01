import {
  useContext,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type { CSSProperties } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import { isFixed, spanBounds } from "../api";
import type { TimeSpan } from "../api";
import { dayTime, typicalStep } from "../format";
import { SpanContext, ZoomContext } from "./span";
import { placeTip } from "./tip";

/** Breaks lines where samples are missing for much longer than usual (an AP
 *  offline, apctl not running), or for over `maxGap` seconds, by inserting a
 *  point with no values. */
function withGaps(
  ts: number[],
  cols: (number | null)[][],
  maxGap: number | undefined,
): uPlot.AlignedData {
  if (ts.length < 2) return [ts, ...cols] as uPlot.AlignedData;
  const gap = Math.min(maxGap ?? Infinity, Math.max(3 * typicalStep(ts), 120));
  const outTs: number[] = [ts[0]!];
  const out = cols.map((c) => [c[0] ?? null]);
  for (let i = 1; i < ts.length; i++) {
    const t = ts[i]!;
    const prev = ts[i - 1]!;
    if (t - prev > gap) {
      outTs.push(Math.round((t + prev) / 2));
      out.forEach((c) => c.push(null));
    }
    outTs.push(t);
    out.forEach((c, j) => c.push(cols[j]![i] ?? null));
  }
  return [outTs, ...out] as uPlot.AlignedData;
}

/** The samples of series `si` with no value on either side, which no line
 *  reaches: drawn as dots in the series' colour, so they don't vanish. */
const lone = (u: uPlot, si: number): number[] | null => {
  const v = u.data[si]!;
  const has = (i: number) => v[i] !== null && v[i] !== undefined;
  const idx: number[] = [];
  for (let i = 0; i < v.length; i++)
    if (has(i) && !has(i - 1) && !has(i + 1)) idx.push(i);
  return idx.length ? idx : null;
};

export interface ChartSeries {
  label: string;
  values: (number | null)[];
  color: string;
  /** Fill the area under the line (use for one series per chart at most). */
  fill?: boolean;
  /** Plot against the right-hand axis (formatted with `formatRight`). */
  right?: boolean;
  /** Dashed line, for secondary measures. */
  dashed?: boolean;
  /** Multiplies every value (8 for bytes to bits), so callers can pass the
   *  query's own arrays and the chart only redraws when those change. */
  scale?: number;
  /** Shown after the label while the cursor is off the chart (the span's
   *  total, say); without it the legend shows only the label until then. */
  summary?: string;
  /** Where the series sits in the legend, lowest first; by default its place in `series`. */
  rank?: number;
}

const scaled = (s: ChartSeries) =>
  s.scale === undefined || s.scale === 1
    ? s.values
    : s.values.map((v) => (v === null ? null : v * s.scale!));

/** What was last drawn: the chart skips drawing the same arrays again. */
interface Drawn {
  ts: number[];
  values: (number | null)[][];
  scales: (number | undefined)[];
  span: TimeSpan | null;
}

/** The sample under the cursor, which the legend and the floating tip show. */
interface Hover {
  ts: number;
  values: (number | null | undefined)[];
}

const sameData = (a: Drawn | null, b: Drawn) =>
  !!a &&
  a.ts === b.ts &&
  a.span === b.span &&
  a.values.length === b.values.length &&
  a.values.every((v, i) => v === b.values[i] && a.scales[i] === b.scales[i]);

/** Whether the page is in dark mode, kept once for all charts: one
 *  media-query listener while any chart is shown, not one per chart. */
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
const darkListeners = new Set<() => void>();
const onDarkChange = () => darkListeners.forEach((l) => l());
const subscribeDark = (onChange: () => void) => {
  if (darkListeners.size === 0)
    darkQuery.addEventListener("change", onDarkChange);
  darkListeners.add(onChange);
  return () => {
    darkListeners.delete(onChange);
    if (darkListeners.size === 0)
      darkQuery.removeEventListener("change", onDarkChange);
  };
};
const readDark = () => darkQuery.matches;

/** Whether the page is in dark mode now, following changes. */
const useDarkMode = () => useSyncExternalStore(subscribeDark, readDark);

export interface ChartProps {
  title: string;
  ts: number[];
  series: ChartSeries[];
  format: (v: number) => string;
  formatRight?: (v: number) => string;
  rightMax?: number;
  height?: number;
  min?: number;
  max?: number;
  /** Seconds between samples past which the line always breaks, however
   *  sparse the series (by default only gaps much longer than usual do). */
  maxGap?: number;
}

/** Axis width that fits its longest tick label (11px font). */
const fitLabels = (_u: uPlot, values: string[] | null) =>
  values && values.length
    ? Math.max(36, Math.max(...values.map((v) => v.length)) * 6.6 + 16)
    : 48;

function cssVar(name: string): string {
  return getComputedStyle(document.documentElement)
    .getPropertyValue(name)
    .trim();
}

/** A colour the canvas can draw: a `var(--x)` is read from the page's CSS. */
function resolve(color: string): string {
  const v = /^var\((--[\w-]+)\)$/.exec(color)?.[1];
  return v ? cssVar(v) || "#888" : color;
}

/**
 * `color` at `alpha` opacity, in whatever notation it is written: the canvas
 * reads it back as "#rrggbb", or "rgba(r, g, b, a)" when it is translucent.
 */
function withAlpha(color: string, alpha: number): string {
  const ctx = document.createElement("canvas").getContext("2d");
  if (ctx) {
    ctx.fillStyle = color;
    const c = String(ctx.fillStyle);
    const hex = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(c);
    if (hex) {
      const [r, g, b] = hex.slice(1).map((x) => parseInt(x, 16));
      return `rgba(${r}, ${g}, ${b}, ${alpha})`;
    }
    const rgb = /^rgba?\((.*)\)$/.exec(c)?.[1]?.split(",").map(Number);
    if (rgb && rgb.length >= 3 && rgb.every(Number.isFinite)) {
      const [r, g, b, a = 1] = rgb;
      return `rgba(${r}, ${g}, ${b}, ${alpha * a})`;
    }
  }
  return `color-mix(in srgb, ${color} ${alpha * 100}%, transparent)`;
}

/** The chart that [`Chart`] shows once uPlot has loaded. */
export function Plot({
  title,
  ts,
  series,
  format,
  formatRight,
  rightMax,
  height: heightProp,
  min,
  max,
  maxGap,
}: ChartProps) {
  // Not a default in the parameter: the React Compiler can't compile those.
  const height = heightProp ?? 180;
  const box = useRef<HTMLDivElement>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  // Where the cursor is, from the top left of `wrap`: the tip goes beside it.
  const at = useRef({ x: 0, y: 0 });
  const plot = useRef<uPlot | null>(null);
  const drawn = useRef<Drawn | null>(null);
  const zoom = useContext(ZoomContext);
  const span = useContext(SpanContext);
  const dark = useDarkMode();
  const [hover, setHover] = useState<Hover | null>(null);
  // Series switched off from the legend, by label, so they stay off when the chart is rebuilt.
  const [hidden, setHidden] = useState<ReadonlySet<string>>(new Set());
  // uPlot's callbacks are set up when the chart is built, and read these as they are now.
  const spanNow = useEffectEvent(() => span);
  const zoomTo = useEffectEvent((from: number, to: number) => zoom?.(from, to));
  const formatted = useEffectEvent((v: number, right: boolean) =>
    (right ? (formatRight ?? format) : format)(v),
  );

  // Rebuild when the shape (or the colour scheme, for the axes and series) changes; otherwise only push new data.
  const shape =
    series
      .map(
        (s) =>
          s.label +
          s.color +
          (s.right ? "r" : "") +
          (s.fill ? "f" : "") +
          (s.dashed ? "d" : ""),
      )
      .join("|") + `|${min}|${max}|${maxGap}|${height}|${rightMax}|${!!zoom}|${dark}`;
  const hasRight = series.some((s) => s.right);
  const current = (): Drawn => ({
    ts,
    values: series.map((s) => s.values),
    scales: series.map((s) => s.scale),
    span,
  });

  // Builds the chart from what is shown now; everything it reads that the
  // chart's options hold is part of `shape`.
  const build = useEffectEvent((el: HTMLDivElement) => {
    const text = cssVar("--text-muted") || "#888";
    const grid = cssVar("--grid") || "rgba(128,128,128,0.15)";
    const axis = (): uPlot.Axis => ({
      stroke: text,
      grid: { stroke: grid, width: 1 },
      ticks: { stroke: grid, width: 1 },
      font: "11px system-ui, sans-serif",
    });
    let shownIdx: number | null = null;
    let shownData: uPlot.AlignedData | null = null;
    const opts: uPlot.Options = {
      width: el.clientWidth,
      height,
      padding: [8, 8, 0, 0],
      cursor: {
        points: { size: 6 },
        drag: { x: true, y: false, setScale: !zoom },
      },
      hooks: {
        // Every mouse move fires this: the tip follows the cursor without a
        // render, and the legend and the tip only re-render when the sample
        // under the cursor, or the data, changes.
        setCursor: [
          (u) => {
            const { left, top } = u.cursor;
            const outer = wrap.current;
            if (outer && left !== undefined && top !== undefined && left >= 0) {
              const o = u.over.getBoundingClientRect();
              const b = outer.getBoundingClientRect();
              at.current = { x: o.left - b.left + left, y: o.top - b.top + top };
              placeTip(tip.current, at.current.x, at.current.y);
            }
            const i = u.cursor.idx ?? null;
            if (i === shownIdx && u.data === shownData) return;
            shownIdx = i;
            shownData = u.data;
            setHover(
              i === null
                ? null
                : { ts: u.data[0][i]!, values: u.data.slice(1).map((c) => c[i]) },
            );
          },
        ],
        ...(zoom && {
          setSelect: [
            (u: uPlot) => {
              const { left, width } = u.select;
              if (width > 4)
                zoomTo(
                  Math.floor(u.posToVal(left, "x")),
                  Math.ceil(u.posToVal(left + width, "x")),
                );
              u.setSelect({ left: 0, top: 0, width: 0, height: 0 }, false);
            },
          ],
        }),
      },
      // The legend is the chart's own, below it.
      legend: { show: false },
      scales: {
        x: {
          time: true,
          // The selected window, so charts line up and missing data shows as a gap.
          // A live one ends at the server's now: on to its newest sample where the
          // browser's clock is behind.
          range: (_u, lo, hi) => {
            const span = spanNow();
            if (!span) return [lo, hi];
            const [from, to] = spanBounds(span);
            const end =
              !isFixed(span) && Number.isFinite(hi) ? Math.max(to, hi) : to;
            return [from, end];
          },
        },
        y: {
          range: (_u, lo, hi) => [
            min ?? Math.min(0, lo),
            max ?? (hi > 0 ? hi * 1.1 : 1),
          ],
        },
        r: { range: (_u, _lo, hi) => [0, rightMax ?? (hi > 0 ? hi * 1.1 : 1)] },
      },
      axes: [
        axis(),
        {
          ...axis(),
          size: fitLabels,
          values: (_u, vals) =>
            vals.map((v) => (v === null ? "" : formatted(v, false))),
        },
        ...(hasRight
          ? [
              {
                ...axis(),
                scale: "r",
                side: 1 as const,
                grid: { show: false },
                size: fitLabels,
                values: (_u: uPlot, vals: number[]) =>
                  vals.map((v) => (v === null ? "" : formatted(v, true))),
              },
            ]
          : []),
      ],
      series: [
        {},
        ...series.map((s) => {
          const color = resolve(s.color);
          return {
            label: s.label,
            show: !hidden.has(s.label),
            stroke: color,
            width: 1.5,
            scale: s.right ? "r" : "y",
            dash: s.dashed ? [4, 3] : undefined,
            fill: s.fill ? withAlpha(color, 0.13) : undefined,
            spanGaps: false,
            // A lone sample is a solid dot in the series' colour (uPlot fills
            // points white unless told otherwise).
            points: { show: false, filter: lone, fill: color },
          };
        }),
      ],
    };
    drawn.current = current();
    plot.current = new uPlot(
      opts,
      withGaps(ts, series.map(scaled), maxGap),
      el,
    );
    // uPlot drew itself at its size, and a resize redraws even at the same
    // size: only a new width (the height is part of `shape`) is worth one.
    const ro = new ResizeObserver(() => {
      const p = plot.current;
      if (p && el.clientWidth !== p.width)
        p.setSize({ width: el.clientWidth, height });
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      plot.current?.destroy();
      plot.current = null;
      drawn.current = null;
      setHover(null);
    };
  });
  useEffect(() => {
    const el = box.current;
    return el ? build(el) : undefined;
  }, [shape]);
  // The tip is only there while a sample is under the cursor: placed once it has its size.
  useLayoutEffect(() => placeTip(tip.current, at.current.x, at.current.y), [hover]);

  // Callers build `series` on every render: only draw when the data arrays
  // themselves (or the span) change, not on every parent render.
  useEffect(() => {
    const now = current();
    if (sameData(drawn.current, now)) return;
    drawn.current = now;
    plot.current?.setData(withGaps(ts, series.map(scaled), maxGap));
  });

  const toggle = (i: number, label: string) => {
    const next = new Set(hidden);
    const show = next.delete(label);
    if (!show) next.add(label);
    setHidden(next);
    plot.current?.setSeries(i + 1, { show });
  };

  const empty = ts.length === 0;
  const keys = series
    .map((s, i) => ({ s, i }))
    .sort((a, b) => (a.s.rank ?? a.i) - (b.s.rank ?? b.i));
  const valueAt = (s: ChartSeries, v: number | null | undefined) =>
    v === null || v === undefined
      ? "—"
      : (s.right ? (formatRight ?? format) : format)(v);
  const swatch = (s: ChartSeries) => (
    <i
      className={s.dashed ? "swatch dashed" : "swatch"}
      style={{ "--swatch": s.color } as CSSProperties}
    />
  );
  return (
    <div className="chart">
      <div className="chart-title">{title}</div>
      <div ref={wrap} className="chart-box">
        <div
          ref={box}
          className={empty ? "chart-plot chart-empty" : "chart-plot"}
        />
        {hover && (
          <div ref={tip} className="chart-tip">
            <div className="muted">{dayTime(hover.ts)}</div>
            {keys
              .filter(({ s }) => !hidden.has(s.label))
              .map(({ s, i }) => (
                <div key={s.label} className="chart-tip-row">
                  {swatch(s)}
                  {s.label}
                  <b>{valueAt(s, hover.values[i])}</b>
                </div>
              ))}
          </div>
        )}
      </div>
      {empty && (
        <div className="chart-empty-note">No data in this range yet</div>
      )}
      <div className="chart-legend small">
        {keys.map(({ s, i }) => {
          const value = hover ? valueAt(s, hover.values[i]) : s.summary;
          const off = hidden.has(s.label);
          return (
            <button
              key={s.label}
              type="button"
              className={off ? "plain chart-key off" : "plain chart-key"}
              aria-pressed={!off}
              title={off ? "Show on the chart" : "Hide from the chart"}
              onClick={() => toggle(i, s.label)}
            >
              {swatch(s)}
              {s.label}
              {value !== undefined && <b>{value}</b>}
            </button>
          );
        })}
        {hover && <span className="muted">{dayTime(hover.ts)}</span>}
      </div>
    </div>
  );
}
