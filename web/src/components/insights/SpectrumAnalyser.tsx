import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { CSSProperties, PointerEvent } from "react";
import { Link as RouterLink } from "react-router";
import { useSpectral, useSpectralBlocks, useSshRefusal } from "../../api";
import type { RadioOverview, SpectralRead, Sweep } from "../../api";
import { ErrorNote, SshNote } from "../common";
import { ago, dbm, useNow } from "../../format";
import { useDarkMode } from "../../theme";
import { placeTip } from "../tip";

/** Reads kept for the waterfall (one a second). */
const ROWS = 60;

/** A radio's spectrum, live: what it hears across its channel block (or, on 5 GHz,
 *  another block), read from the AP over SSH every second while open. Only what the user
 *  picked is read: one band's (its page gives each band its own panel), and once the AP or
 *  block picked goes, the reading stops rather than move on to another. */
export function SpectrumAnalyser({ band, radios }: { band: "ng" | "na"; radios: RadioOverview[] }) {
  const on = radios.filter((r) => r.radio === band && r.channel !== null);
  const [picked, setPicked] = useState<string | null>(null);
  const [block, setBlock] = useState<number | null>(null);
  // The AP being read (none: closed), and why a reading stopped by itself.
  const [reading, setReading] = useState<string | null>(null);
  const [stopped, setStopped] = useState<string | null>(null);
  const refused = useSshRefusal();
  const ap = reading !== null ? on.find((r) => r.mac === reading) : (on.find((r) => r.mac === picked) ?? on[0]);
  // The other blocks it may read (of its width, allowed here, not its own), as the server
  // has them: known once the list is of the radio as it is now.
  const width = ap?.bw ?? null;
  const channel = ap?.channel ?? null;
  const listed = useSpectralBlocks(ap?.mac ?? "", band, [width, channel], band === "na" && ap !== undefined);
  const known = listed.data !== undefined && listed.data.width === width && listed.data.channel === channel;
  const others = known ? listed.data!.blocks : [];
  const offered = block !== null && others.some((b) => b.centre_mhz === block);
  if (reading !== null && ap === undefined) {
    setReading(null);
    setStopped("Stopped: the AP's radio on this band went off, or the AP is gone.");
  } else if (reading !== null && block !== null && known && !offered) {
    setReading(null);
    setBlock(null);
    setStopped(`Stopped: the radio no longer reads the block picked (it is at ${width} MHz on channel ${channel}).`);
  }
  // While reading, the block picked (stopped above once it goes); else one still offered.
  const centre = reading !== null || offered ? block : null;
  // The AP's firmware reads nothing at 160 MHz (as the server).
  const unread = width !== null && width >= 160 ? `The AP's firmware doesn't read the spectrum with the radio at ${width} MHz.` : null;
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Spectrum analyser</b>
        <span className="muted small">what one AP's radio hears across its channels, live</span>
        <span className="spacer" />
        {on.length > 0 && (
          <>
            <select
              aria-label="AP"
              value={ap?.mac ?? ""}
              onChange={(e) => {
                // Picked while reading: read it instead, of its own block.
                setPicked(e.target.value);
                setBlock(null);
                if (reading !== null) setReading(e.target.value);
              }}
            >
              {on.map((r) => (
                <option key={r.mac} value={r.mac}>
                  {r.name ?? r.mac} (channel {r.channel})
                </option>
              ))}
            </select>
            {others.length > 0 && (
              <select aria-label="Block" value={centre ?? ""} onChange={(e) => setBlock(e.target.value ? Number(e.target.value) : null)}>
                <option value="">Its own channels</option>
                {others.map((b) => (
                  <option key={b.centre_mhz} value={b.centre_mhz}>
                    {b.first === b.last ? `Channel ${b.first}` : `Channels ${b.first}–${b.last}`}
                  </option>
                ))}
              </select>
            )}
          </>
        )}
      </div>
      {stopped && reading === null && <p className="muted">{stopped}</p>}
      {!ap ? (
        <p className="muted">No AP has a radio on in this band.</p>
      ) : reading !== null ? (
        <Reading key={`${ap.mac} ${band} ${centre}`} ap={ap} band={band} centre={centre} onStop={() => setReading(null)} />
      ) : (
        <p>
          <button
            type="button"
            className="btn small"
            disabled={refused !== null || unread !== null}
            title={refused?.why ?? unread ?? undefined}
            onClick={() => {
              // What the picker shows: a block remembered but no longer offered (or not known
              // to be yet) is not read.
              setBlock(offered ? block : null);
              setReading(ap.mac);
              setStopped(null);
            }}
          >
            Start
          </button>{" "}
          {refused ? (
            <SshNote refusal={refused} />
          ) : unread ? (
            <span className="muted">{unread}</span>
          ) : (
            <span className="muted">
              The radio's own measurement of the power on each frequency, read from {ap.name ?? ap.mac} over SSH every
              second while open. Clients stay connected.
            </span>
          )}
        </p>
      )}
    </div>
  );
}

function Reading({ ap, band, centre, onStop }: { ap: RadioOverview; band: "ng" | "na"; centre: number | null; onStop: () => void }) {
  const q = useSpectral(ap.mac, band, centre, true);
  const now = useNow();
  const name = ap.name ?? ap.mac;
  // Not one kept from an earlier opening.
  const [opened] = useState(() => Date.now());
  // The last ROWS reads for the waterfall; the strongest and the count over all of them.
  const [seen, setSeen] = useState<Seen>({ history: [], peak: [], reads: 0 });
  const { history, peak, reads } = seen;
  const d = q.dataUpdatedAt >= opened ? q.data : undefined;
  if (d && d !== history[0]) {
    // A read of another block (the radio moved) starts again.
    const same = history[0] && sameBlock(history[0].sweep, d.sweep);
    setSeen(same ? { history: [d, ...history].slice(0, ROWS), peak: peakWith(peak, d), reads: reads + 1 } : { history: [d], peak: peakWith([], d), reads: 1 });
  }
  const last = history[0];
  return (
    <>
      <p>
        <button type="button" className="btn small" onClick={onStop}>
          Stop
        </button>{" "}
        <span className="muted">
          {last
            ? `Read from ${name} ${ago(last.at, now)}, every second: ${last.sweep.samples} measurements a read, ${reads} reads since started.`
            : q.isFetching
              ? `Reading from ${name}…`
              : null}
        </span>
      </p>
      {q.error && (
        <>
          <ErrorNote error={q.error} />
          <p className="muted">
            apctl reads it over SSH, which the site's settings allow (<RouterLink to="/settings">Settings</RouterLink> → SSH
            access to the APs). It tries again every 10 s.
          </p>
        </>
      )}
      {last && <Plot band={band} sweep={last.sweep} peak={peak} />}
      {last && <Waterfall history={history} />}
      {last && (
        <p className="muted small">
          The top chart: the power in each of the {last.sweep.bins.length} slices of the block, in dBm, in the latest
          read (solid) and the strongest since started (dashed). A slice holds a part of a signal's power: a Wi-Fi
          network heard at −60 dBm reads lower in each. Below it each read is one row, newest at the top, more strongly
          coloured where it's stronger. The radio's measurement is coarse: a quiet band reads near the bottom of its
          range.
        </p>
      )}
    </>
  );
}

function sameBlock(a: Sweep, b: Sweep): boolean {
  return a.start_mhz === b.start_mhz && a.end_mhz === b.end_mhz && a.bins.length === b.bins.length;
}

interface Seen {
  history: SpectralRead[];
  /** Each bin's strongest over every read of the block. */
  peak: (number | null)[];
  reads: number;
}

/** `peak` with read `d`'s strongest in each bin taken in. */
function peakWith(peak: (number | null)[], d: SpectralRead): (number | null)[] {
  return d.sweep.bins.map((b, i) => {
    const m = peak[i] ?? null;
    const v = b.max_dbm;
    return v === null ? m : m === null ? v : Math.max(m, v);
  });
}

/** Every 20 MHz channel of the band, with its centre (MHz): on 5 GHz 36–144, then 149–177. */
function channels(band: "ng" | "na"): [number, number][] {
  const steps = (from: number, to: number, step: number) => Array.from({ length: (to - from) / step + 1 }, (_, i) => from + i * step);
  return band === "ng" ? steps(1, 13, 1).map((c) => [c, 2407 + 5 * c]) : [...steps(36, 144, 4), ...steps(149, 177, 4)].map((c) => [c, 5000 + 5 * c]);
}

/** The channel a frequency (MHz) is in: on 2.4 GHz the nearest (they overlap), on 5 GHz the one whose 20 MHz holds it. */
function channelAt(mhz: number, band: "ng" | "na"): number | null {
  const all = channels(band);
  if (band === "ng") return all.reduce((a, b) => (Math.abs(b[1] - mhz) < Math.abs(a[1] - mhz) ? b : a))[0];
  return all.find(([, f]) => Math.abs(f - mhz) <= 10)?.[0] ?? null;
}

/** The channels whose centre is inside the block, for the axis. */
function ticks(s: Sweep, band: "ng" | "na"): [number, number][] {
  return channels(band).filter(([, f]) => f >= s.start_mhz && f <= s.end_mhz);
}

function Plot({ band, sweep: s, peak }: { band: "ng" | "na"; sweep: Sweep; peak: (number | null)[] }) {
  const W = 900;
  const H = 220;
  const pad = { l: 40, r: 8, t: 8, b: 24 };
  const seen = [...s.bins.map((b) => b.avg_dbm), ...peak].filter((v): v is number => v !== null);
  const lo = Math.min(-120, Math.floor(Math.min(...seen, -120) / 10) * 10);
  const hi = Math.max(-80, Math.ceil((Math.max(...seen, -80) + 5) / 10) * 10);
  const x = (f: number) => pad.l + ((f - s.start_mhz) / (s.end_mhz - s.start_mhz)) * (W - pad.l - pad.r);
  const y = (v: number) => pad.t + ((hi - Math.max(lo, Math.min(hi, v))) / (hi - lo)) * (H - pad.t - pad.b);
  const floor = H - pad.b;
  // A line through the bins with a value, broken where one has none.
  const path = (vals: (number | null)[]) =>
    vals.map((v, i) => (v === null ? "" : `${i === 0 || vals[i - 1] === null ? "M" : "L"}${x(s.bins[i]!.mhz).toFixed(1)},${y(v).toFixed(1)}`)).join("");
  const grid: number[] = [];
  for (let v = hi - 10; v > lo; v -= 10) grid.push(v);
  // The radio's own primary 20 MHz, when inside the block and not all of it.
  const own = s.primary_mhz - 10 < s.end_mhz && s.primary_mhz + 10 > s.start_mhz && s.end_mhz - s.start_mhz > 20;
  const [hit, setHit] = useState<number | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const at = useRef({ x: 0, y: 0 });
  useLayoutEffect(() => placeTip(tip.current, at.current.x, at.current.y), [hit]);
  const point = (e: PointerEvent<SVGSVGElement>) => {
    const m = e.currentTarget.getScreenCTM();
    const box = wrap.current?.getBoundingClientRect();
    if (!m || !box) return;
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    const step = (W - pad.l - pad.r) / s.bins.length;
    const i = Math.floor((p.x - pad.l) / step);
    at.current = { x: e.clientX - box.left, y: e.clientY - box.top };
    setHit(i >= 0 && i < s.bins.length && p.y >= pad.t && p.y <= floor ? i : null);
    placeTip(tip.current, at.current.x, at.current.y);
  };
  // A read of fewer bins may come in while one is pointed at.
  const b = hit === null ? null : (s.bins[hit] ?? null);
  const strongest = b && hit !== null ? peak[hit] : null;
  const ch = b ? channelAt(b.mhz, band) : null;
  return (
    <div ref={wrap} className="spectrum-wrap">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="spectrum"
        role="img"
        aria-label={`Spectrum from ${s.start_mhz} to ${s.end_mhz} MHz`}
        onPointerMove={point}
        onPointerDown={point}
        onPointerLeave={(e) => e.pointerType !== "touch" && setHit(null)}
      >
        {own && (
          <rect
            x={x(Math.max(s.start_mhz, s.primary_mhz - 10))}
            width={x(Math.min(s.end_mhz, s.primary_mhz + 10)) - x(Math.max(s.start_mhz, s.primary_mhz - 10))}
            y={pad.t}
            height={floor - pad.t}
            className="spectral-own"
          />
        )}
        {grid.map((v) => (
          <g key={v}>
            <line x1={pad.l} x2={W - pad.r} y1={y(v)} y2={y(v)} className="spectrum-grid" />
            <text x={pad.l - 4} y={y(v) + 4} textAnchor="end" className="spectrum-label">
              {v}
            </text>
          </g>
        ))}
        {ticks(s, band).map(([c, f]) => (
          <text key={c} x={x(f)} y={H - 6} textAnchor="middle" className="spectrum-label">
            {c}
          </text>
        ))}
        <path d={path(peak)} className="spectral-peak" />
        <path d={path(s.bins.map((x) => x.avg_dbm))} className="spectral-now" />
        {b && <line x1={x(b.mhz)} x2={x(b.mhz)} y1={pad.t} y2={floor} className="spectral-cursor" />}
      </svg>
      {b && (
        <div ref={tip} className="chart-tip">
          <div>
            <b>{b.mhz.toFixed(1)} MHz</b>
            {ch !== null && ` · channel ${ch}`}
          </div>
          <div className="chart-tip-row">
            <span className="swatch" style={{ "--swatch": "var(--accent)" } as CSSProperties} /> latest
            <b>{b.avg_dbm === null ? "—" : dbm(b.avg_dbm)}</b>
          </div>
          <div className="chart-tip-row">
            <span className="swatch dashed" style={{ "--swatch": "var(--text-muted)" } as CSSProperties} /> strongest
            <b>{strongest === null || strongest === undefined ? "—" : dbm(strongest)}</b>
          </div>
        </div>
      )}
      <div className="chart-legend small">
        <span className="chart-key">
          <span className="swatch" style={{ "--swatch": "var(--accent)" } as CSSProperties} /> latest read
        </span>
        <span className="chart-key">
          <span className="swatch dashed" style={{ "--swatch": "var(--text-muted)" } as CSSProperties} /> strongest since
          started
        </span>
        {own && (
          <span className="chart-key">
            <span className="swatch spectral-own-key" /> its own channel ({channelAt(s.primary_mhz, band) ?? s.primary_mhz})
          </span>
        )}
        {s.noise_floor !== null && <span className="chart-key muted">the radio's noise floor: {dbm(s.noise_floor)} over the block</span>}
      </div>
    </div>
  );
}

/** A colour of the page's theme as [r, g, b]; `fallback` when it isn't a hex colour. */
function rgb(name: string, fallback: [number, number, number]): [number, number, number] {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(v);
  return m ? [parseInt(m[1]!, 16), parseInt(m[2]!, 16), parseInt(m[3]!, 16)] : fallback;
}

/** The reads one row each, newest at the top: the panel's colour where a bin read nothing, to the accent at the strongest. */
function Waterfall({ history }: { history: SpectralRead[] }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const dark = useDarkMode();
  const bins = history[0]!.sweep.bins.length;
  useEffect(() => {
    const ctx = canvas.current?.getContext("2d");
    if (!ctx) return;
    const [bg, fg] = [rgb("--panel", [255, 255, 255]), rgb("--accent", [47, 111, 223])];
    const vals = history.flatMap((r) => r.sweep.bins.map((b) => b.avg_dbm)).filter((v): v is number => v !== null);
    const [lo, hi] = [Math.min(...vals, -120), Math.max(...vals, -90)];
    const img = ctx.createImageData(bins, ROWS);
    for (let row = 0; row < ROWS; row++) {
      for (let i = 0; i < bins; i++) {
        const v = history[row]?.sweep.bins[i]?.avg_dbm ?? null;
        const t = v === null ? 0 : 0.15 + (0.85 * (v - lo)) / Math.max(1, hi - lo);
        const o = (row * bins + i) * 4;
        for (let c = 0; c < 3; c++) img.data[o + c] = Math.round(bg[c]! + (fg[c]! - bg[c]!) * t);
        img.data[o + 3] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);
  }, [history, bins, dark]);
  return (
    <canvas
      ref={canvas}
      width={bins}
      height={ROWS}
      className="spectral-waterfall"
      role="img"
      aria-label={`The last ${history.length} reads, newest at the top`}
    />
  );
}
