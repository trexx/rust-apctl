import { useState } from "react";
import type { ReactNode } from "react";
import type { TimeSpan } from "../../api";
import { band, spanText } from "../../format";
import { QueryState, Segmented } from "../common";

const RADIOS = (["ng", "na"] as const).map((b) => [b, band(b)] as const);
const ALL = ["all", "All radios"] as const;

/** A radio band: 2.4 GHz ("ng") or 5 GHz ("na"). */
export type Radio = (typeof RADIOS)[number][0];

/** "All radios" or one of the bands of `radios` (ordered as `BandInsight` offers them). */
export function BandPicker({
  radios,
  value,
  onChange,
}: {
  radios: Iterable<string>;
  value: string;
  onChange: (b: string) => void;
}) {
  return (
    <Segmented
      label="Band"
      options={bandChoices(radios)}
      value={value}
      onChange={onChange}
    />
  );
}

/** One of the two bands. */
export function RadioPicker({
  value,
  onChange,
}: {
  value: Radio;
  onChange: (b: Radio) => void;
}) {
  return (
    <Segmented
      label="Band"
      options={RADIOS}
      value={value}
      onChange={onChange}
    />
  );
}

/** The bands in the order the pickers show them; any other after them. */
const BAND_ORDER = ["ng", "na", "6e"];

const bandRank = (radio: string) => {
  const i = BAND_ORDER.indexOf(radio);
  return i < 0 ? BAND_ORDER.length : i;
};

/** "All radios", then each band of `radios` once, 2.4 GHz first. */
function bandChoices(radios: Iterable<string>): (readonly [string, string])[] {
  const present = [...new Set(radios)]
    .filter((r) => r !== "all")
    .sort((a, b) => bandRank(a) - bandRank(b) || a.localeCompare(b));
  return [ALL, ...present.map((r) => [r, band(r)] as const)];
}

/**
 * An insight panel with a band picker: the title (fixed, or worked out from
 * the data and band, as a verdict is), the range and the picker on top, then
 * `children` for the chosen band ("all" at first). The picker offers "All
 * radios" and the bands of the data's `radios`; a band picked that the data
 * no longer has is "all" again, and stays so if the band returns.
 */
export function BandInsight<T>({
  q,
  span,
  title,
  radios,
  children,
}: {
  q: { data: T | undefined; error: unknown };
  span: TimeSpan;
  title: ReactNode | ((data: T, band: string) => ReactNode);
  radios: (data: T) => Iterable<string>;
  children: (data: T, band: string) => ReactNode;
}) {
  const [picked, setPicked] = useState("all");
  const choices = q.data === undefined ? null : bandChoices(radios(q.data));
  // A band picked that the data no longer has (another range) is "all" again,
  // and stays "all" when the band comes back.
  if (choices && !choices.some(([k]) => k === picked)) setPicked("all");
  return (
    <QueryState q={q} panel>
      {(data) =>
        choices && (
          <div className="panel">
            <div className="panel-head">
              {typeof title === "function" ? (
                title(data, picked)
              ) : (
                <b>{title}</b>
              )}
              <span className="muted small">{spanText(span)}</span>
              <span className="spacer" />
              <Segmented
                label="Band"
                options={choices}
                value={picked}
                onChange={setPicked}
              />
            </div>
            {children(data, picked)}
          </div>
        )
      }
    </QueryState>
  );
}

/** A verdict over a panel's data, coloured by how it came out. */
export interface Verdict {
  text: string;
  tone: "good" | "warn";
}

export function VerdictHead({
  verdict,
  fallback,
}: {
  verdict: Verdict | null;
  fallback: string;
}) {
  return verdict ? (
    <b className={`tone-${verdict.tone}`}>{verdict.text}</b>
  ) : (
    <b>{fallback}</b>
  );
}

export interface DensityPin {
  key: string;
  /** dBm, placed on a −90 … −30 scale. */
  signal: number;
  tone?: "quiet" | "warn" | "bad";
  title: string;
}

const AXIS = [-90, -80, -70, -60, -50, -40, -30];

const pos = (s: number) => `${((s + 90) / 60) * 100}%`;

/** Pins on a signal scale; pins in the same 3 dB step stack upwards, and those
 *  beyond either end stack at that end. */
export function DensityStrip({
  pins,
  reverse,
}: {
  pins: DensityPin[];
  /** Colour the scale for "louder is worse" (AP spacing). */
  reverse?: boolean;
}) {
  const stack = new Map<number, number>();
  return (
    <div className="density">
      <div className={reverse ? "density-scale reverse" : "density-scale"} />
      {pins.map((p) => {
        const s = Math.min(-30, Math.max(-90, p.signal));
        const step = Math.round(s / 3);
        const level = stack.get(step) ?? 0;
        stack.set(step, level + 1);
        return (
          <div
            key={p.key}
            className={`density-mark ${p.tone ?? ""}`}
            style={{ left: pos(s), top: 8 - level * 14 }}
            title={p.title}
          />
        );
      })}
      <div className="density-axis muted small">
        {AXIS.map((v) => (
          <span key={v}>{v}</span>
        ))}
      </div>
    </div>
  );
}

/** Centre frequency (MHz) of a channel of the given width. */
export function centre(
  channel: number,
  width: number | null,
  radio: string | null,
): number {
  if (radio === "ng" || channel <= 14) {
    if (channel === 14) return 2484;
    const f = 2407 + 5 * channel;
    // At 40 MHz the AP picks the side of the second channel: taken as above
    // on 1–7 and below on 8–13, the usual choice and the only one at the ends.
    return width && width > 20 ? f + (channel <= 7 ? 10 : -10) : f;
  }
  const w = width && width > 20 ? width : 20;
  const group = w / 5;
  const base = channel >= 149 ? 149 : 36;
  const start = Math.floor((channel - base) / group) * group + base;
  return 5000 + 5 * (start + (group - 4) / 2);
}
