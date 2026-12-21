import { useLayoutEffect, useRef, useState } from "react";
import type { PointerEvent } from "react";
import { Link } from "react-router";
import {
  useChannelAi,
  useChannelPlan,
  useNeighbors,
  useRadios,
} from "../api";
import type { Neighbor, RadioOverview } from "../api";
import {
  ago,
  band as bandName,
  bytes,
  dbm,
  pct,
  pct1,
  retryTone,
  toneClass,
  unit,
  useNow,
} from "../format";
import { ApSpacing } from "../components/insights/ApSpacing";
import { ChannelScan } from "../components/insights/ChannelScan";
import { SpectrumAnalyser } from "../components/insights/SpectrumAnalyser";
import { DeploymentDensity } from "../components/insights/DeploymentDensity";
import { RadioPicker, centre } from "../components/insights/shared";
import type { Radio } from "../components/insights/shared";
import { ThreatList } from "../components/ThreatList";
import { RoamingView } from "../components/RoamingView";
import {
  DFS_INFO,
  InfoLink,
  Meter,
  QueryState,
  Segmented,
  Signal,
  THead,
  TextField,
  Toggle,
  useUrlTab,
} from "../components/common";
import {
  ChannelAiPanel,
  ChannelAiRuns,
  PlanActions,
} from "../components/ChannelAi";
import { placeTip } from "../components/tip";

const AXIS = {
  ng: { from: 2400, to: 2485, ticks: [1, 3, 5, 7, 9, 11, 13] },
  na: { from: 5160, to: 5845, ticks: [36, 52, 64, 100, 116, 132, 149, 165] },
} as const;

interface Shape {
  key: string;
  label: string;
  channel: number;
  freq: number;
  width: number;
  signal: number;
  own: boolean;
}

/** How many of the networks under the pointer the tip lists. */
const TIP_ROWS = 6;

const sameKeys = (a: Shape[], b: Shape[]) =>
  a.length === b.length && a.every((s, i) => s.key === b[i]!.key);

/** Channel occupancy: each network drawn as a trapezoid over the frequencies it uses, as tall as it is loud. */
function Spectrum({ band, shapes }: { band: "ng" | "na"; shapes: Shape[] }) {
  const ax = AXIS[band];
  const W = 900;
  const H = 220;
  const pad = { l: 36, r: 8, t: 8, b: 24 };
  const perMhz = (W - pad.l - pad.r) / (ax.to - ax.from);
  const x = (f: number) => pad.l + (f - ax.from) * perMhz;
  const y = (s: number) =>
    pad.t +
    ((-20 - Math.max(-100, Math.min(-20, s))) / 80) * (H - pad.t - pad.b);
  const floor = H - pad.b;
  const clip = `spectrum-plot-${band}`;
  // The networks under the pointer, the one it points at first; where the tip goes.
  const [hit, setHit] = useState<Shape[]>([]);
  const wrap = useRef<HTMLDivElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const at = useRef({ x: 0, y: 0 });
  // The tip is only there once something is under the pointer: placed once it has its size.
  useLayoutEffect(() => placeTip(tip.current, at.current.x, at.current.y), [hit]);

  const geometry = (s: Shape) => {
    const half = s.width / 2;
    return {
      l: x(s.freq - half),
      r: x(s.freq + half),
      top: y(s.signal),
      // How far in the sloped sides reach at the top.
      slope: Math.min(2, half / 4) * perMhz,
    };
  };
  // Every network whose trapezoid holds the point (in the chart's own units),
  // smallest first: a quiet network inside a loud one's span is the one the
  // eye is on, and the loud one is still there above it.
  const under = (px: number, py: number) => {
    if (px < pad.l || px > W - pad.r || py < pad.t || py > floor) return [];
    const area = (s: Shape) => s.width * (floor - y(s.signal));
    return shapes
      .filter((s) => {
        const g = geometry(s);
        if (py < g.top) return false;
        // The sides slope in from the floor to the top.
        const inset = g.slope * ((floor - py) / Math.max(1, floor - g.top));
        return px >= g.l + inset && px <= g.r - inset;
      })
      .sort((a, b) => area(a) - area(b) || b.signal - a.signal);
  };
  const point = (e: PointerEvent<SVGSVGElement>) => {
    const m = e.currentTarget.getScreenCTM();
    const box = wrap.current?.getBoundingClientRect();
    if (!m || !box) return;
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    const found = under(p.x, p.y);
    at.current = { x: e.clientX - box.left, y: e.clientY - box.top };
    setHit((prev) => (sameKeys(prev, found) ? prev : found));
    placeTip(tip.current, at.current.x, at.current.y);
  };

  const shown = hit[0]?.key;
  // Quiet ones first, so the loud ones and our own APs are drawn on top, and
  // the one under the pointer over all of them.
  const sorted = [...shapes].sort(
    (a, b) =>
      Number(a.key === shown) - Number(b.key === shown) ||
      Number(a.own) - Number(b.own) ||
      a.signal - b.signal,
  );
  return (
    <div ref={wrap} className="spectrum-wrap">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="spectrum"
        role="img"
        aria-label={`${bandName(band)} channel occupancy`}
        onPointerMove={point}
        onPointerDown={point}
        // A tap leaves the tip up until the next one.
        onPointerLeave={(e) => e.pointerType !== "touch" && setHit([])}
      >
        <defs>
          {/* A block reaching past the axis stays out of the labels. */}
          <clipPath id={clip}>
            <rect
              x={pad.l}
              y={pad.t}
              width={W - pad.l - pad.r}
              height={floor - pad.t}
            />
          </clipPath>
        </defs>
        {[-30, -50, -70, -90].map((s) => (
          <g key={s}>
            <line
              x1={pad.l}
              x2={W - pad.r}
              y1={y(s)}
              y2={y(s)}
              className="spectrum-grid"
            />
            <text
              x={pad.l - 4}
              y={y(s) + 4}
              textAnchor="end"
              className="spectrum-label"
            >
              {s}
            </text>
          </g>
        ))}
        {ax.ticks.map((c) => (
          <text
            key={c}
            x={x(centre(c, 20, band))}
            y={H - 6}
            textAnchor="middle"
            className="spectrum-label"
          >
            {c}
          </text>
        ))}
        <g clipPath={`url(#${clip})`}>
          {sorted.map((s) => {
            const g = geometry(s);
            const pts = [
              [g.l, floor],
              [g.l + g.slope, g.top],
              [g.r - g.slope, g.top],
              [g.r, floor],
            ]
              .map((p) => p.join(","))
              .join(" ");
            const cls = `spectrum-shape${s.own ? " own" : ""}${s.key === shown ? " hover" : ""}`;
            return <polygon key={s.key} points={pts} className={cls} />;
          })}
        </g>
      </svg>
      {hit.length > 0 && (
        <div ref={tip} className="chart-tip">
          {hit.slice(0, TIP_ROWS).map((s, i) => (
            <div key={s.key} className={i === 0 ? undefined : "muted"}>
              {i === 0 ? <b>{s.label}</b> : s.label}{" "}
              {dbm(s.signal)}
              {s.own && " at its clients"} · ch {s.channel}, {s.width} MHz
            </div>
          ))}
          {hit.length > TIP_ROWS && (
            <div className="muted">and {hit.length - TIP_ROWS} more here</div>
          )}
        </div>
      )}
    </div>
  );
}

function ChannelPlan({
  band,
  radios,
}: {
  band: "ng" | "na";
  radios: RadioOverview[];
}) {
  // As Channel AI's nightly run plans, until changed here. DFS is a 5 GHz
  // choice: that plan waits for the setting rather than load twice.
  const ai = useChannelAi();
  const [ownDfs, setDfs] = useState<boolean | null>(null);
  const dfs = band === "na" && (ownDfs ?? ai.data?.settings.dfs ?? false);
  const known = band !== "na" || ownDfs !== null || !ai.isPending;
  const plan = useChannelPlan(band, dfs, known);
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Channel plan, {bandName(band)}</b>
        <span className="spacer" />
        {band === "na" && (
          <span className="with-info">
            <Toggle
              value={dfs}
              onChange={setDfs}
              label="Consider DFS channels"
            />
            <InfoLink href={DFS_INFO} label="What DFS channels are" />
          </span>
        )}
      </div>
      <p className="muted small">
        Scores each channel your AP may use by how loudly it hears other
        networks and your other APs there (lower is better). APs only move when
        the plan as a whole is clearly better (by more than 10%), or when an AP
        is on a channel it may no longer use.
        {plan.data?.allowed &&
          ` Channels allowed: ${plan.data.allowed.join(", ")}.`}
      </p>
      <PlanActions band={band} plan={plan.data} />
      <QueryState q={plan}>
        {(data) => (
          <div className="table-wrap">
            <table className="table">
              <THead columns={["AP", "Now", "Score", "Suggested", "Why"]} />
              <tbody>
                {data.plan.map((p) => {
                  const r = radios.find(
                    (x) => x.mac === p.mac && x.radio === band,
                  );
                  return (
                    <tr key={p.mac}>
                      <td>
                        <Link to={`/devices/${p.mac}`}>{p.name ?? p.mac}</Link>
                        <div className="muted small">
                          {p.clients} clients
                          {p.pinned && " · kept as is"}
                        </div>
                      </td>
                      <td className="nowrap">
                        {p.current_channel}
                        <span className="muted small">
                          {" "}
                          / {r?.bw ?? p.width} MHz
                          {p.tx_power !== null && ` · ${p.tx_power} dBm`}
                        </span>
                      </td>
                      <td>{p.current_score}</td>
                      <td>
                        <div className="nowrap">
                          {p.change && p.not_allowed ? (
                            <b className="suggest">
                              → {p.suggested_channel}{" "}
                              <span className="muted small">
                                (now on a channel it may not use)
                              </span>
                            </b>
                          ) : p.change ? (
                            <b className="suggest">
                              → {p.suggested_channel}
                              {p.suggested_width !== p.width &&
                                ` / ${p.suggested_width} MHz`}{" "}
                              <span className="muted small">
                                (score {p.suggested_score})
                              </span>
                            </b>
                          ) : (
                            <span className="muted">keep</span>
                          )}
                        </div>
                        {p.suggested_power !== null && (
                          <div className="small">
                            <b className="suggest">
                              power → {p.suggested_power} dBm
                            </b>{" "}
                            <span className="muted">({p.power_reason})</span>
                          </div>
                        )}
                        {p.power_hint !== null && (
                          <div
                            className="muted small"
                            title="Set its power mode to Channel AI in its radio settings for Channel AI to change it"
                          >
                            {p.power_hint} dBm would be better ({p.power_reason})
                          </div>
                        )}
                        {p.width_hint !== null && (
                          <div
                            className="muted small"
                            title="Tick “Channel AI may change the width” in its radio settings for Channel AI to change it"
                          >
                            {p.width_hint} MHz would be better
                          </div>
                        )}
                      </td>
                      <td className="small">
                        {p.current_reasons.length > 0 && (
                          <div>Now hears {p.current_reasons.join(", ")}</div>
                        )}
                        {p.change && p.suggested_reasons.length > 0 && (
                          <div className="muted">
                            There: {p.suggested_reasons.join(", ")}
                          </div>
                        )}
                        {p.change && p.suggested_reasons.length === 0 && (
                          <div className="muted">
                            Nothing heard on {p.suggested_channel}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </QueryState>
    </div>
  );
}

function RadioTable({ radios }: { radios: RadioOverview[] }) {
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Radios</b>
        <span className="muted small">averages over the last 24 hours</span>
      </div>
      <div className="table-wrap">
        <table className="table">
          <THead
            columns={[
              "AP",
              "Band",
              "Channel",
              "TX power",
              "Clients",
              "Utilisation",
              "Interference",
              "TX retries",
              "Noise",
              "Client signal",
              "Traffic",
            ]}
          />
          <tbody>
            {radios.map((r) => (
              <tr
                key={r.mac + r.radio}
                className={r.channel === null ? "dim" : ""}
              >
                <td>
                  <Link to={`/devices/${r.mac}`}>{r.name ?? r.mac}</Link>
                </td>
                <td className="nowrap">{bandName(r.radio)}</td>
                {r.channel === null ? (
                  <td colSpan={2} className="muted small">
                    not in use (no SSIDs on this band)
                  </td>
                ) : (
                  <>
                    <td className="nowrap">
                      {r.channel}
                      <span className="muted small">
                        {" "}
                        / {unit(r.bw, "MHz")}
                      </span>
                    </td>
                    <td className="nowrap">
                      {dbm(r.tx_power)}
                      {r.eirp !== null && (
                        <span className="muted small">
                          {" "}
                          ({dbm(r.eirp)} EIRP)
                        </span>
                      )}
                    </td>
                  </>
                )}
                <td>{r.clients}</td>
                <td>
                  <Meter value={r.avg_utilization} label="Utilisation" />
                </td>
                <td>{pct(r.avg_interference)}</td>
                <td className={toneClass(retryTone(r.tx_retry_pct))}>
                  {pct1(r.tx_retry_pct)}
                </td>
                <td className="nowrap">{dbm(r.noise_floor)}</td>
                <td>
                  <Signal dbm={r.avg_client_signal} />
                </td>
                <td className="nowrap">{bytes(r.usage_bytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Channels() {
  const r = useRadios(86400);
  return (
    <QueryState q={r}>
      {(radios) => (
        <>
          <RadioTable radios={radios} />
          <ChannelAiPanel />
          <div className="grid2">
            <ChannelPlan band="na" radios={radios} />
            <ChannelPlan band="ng" radios={radios} />
          </div>
          <ChannelAiRuns />
        </>
      )}
    </QueryState>
  );
}

/** What the occupancy chart draws: the neighbouring networks heard and our radios on `band`. */
function occupancy(
  neighbors: Neighbor[],
  radios: RadioOverview[],
  band: string,
): Shape[] {
  const out: Shape[] = [];
  for (const nb of neighbors) {
    if (nb.channel === null || nb.signal === null) continue;
    const w = nb.bw ?? 20;
    out.push({
      key: nb.bssid,
      label: nb.essid || "hidden network",
      channel: nb.channel,
      freq:
        nb.center_freq && nb.bw && nb.bw > 20
          ? nb.center_freq
          : centre(nb.channel, w, nb.radio),
      width: w,
      signal: nb.best_signal ?? nb.signal,
      own: false,
    });
  }
  for (const radio of radios) {
    if (radio.radio !== band || radio.channel === null) continue;
    out.push({
      key: `own-${radio.mac}`,
      label: `${radio.name ?? radio.mac} (yours)`,
      channel: radio.channel,
      freq: centre(radio.channel, radio.bw, radio.radio),
      width: radio.bw ?? 20,
      // Our APs are drawn at the level our clients hear them at.
      signal: radio.avg_client_signal ?? -50,
      own: true,
    });
  }
  return out;
}

function Environment() {
  const [band, setBand] = useState<Radio>("na");
  const [q, setQ] = useState("");
  const n = useNeighbors(7 * 86400, band);
  const r = useRadios(86400);
  const now = useNow();

  // One row per network, strongest first (the server merges what our APs
  // heard, leaves out our own BSSIDs and sorts them).
  const heard = n.data?.neighbors ?? [];
  const shapes = occupancy(heard, r.data ?? [], band);
  const term = q.trim().toLowerCase();
  const list = heard.filter(
    (x) =>
      !term ||
      [x.essid, x.bssid, x.vendor, x.nearest_ap].some((v) =>
        v?.toLowerCase().includes(term),
      ),
  );

  return (
    <>
      <div className="panel">
        <div className="panel-head">
          <b>Channel occupancy</b>
          <RadioPicker value={band} onChange={setBand} />
        </div>
        <QueryState q={n}>
          {() => <Spectrum band={band} shapes={shapes} />}
        </QueryState>
        <div className="legend small">
          <span className="swatch own" /> your APs <span className="swatch" />{" "}
          neighbouring networks (strongest signal seen in the last 7 days)
        </div>
        <p className="muted small">
          Neighbours come from the APs' background scans, which they run on
          their own every so often, and from a quick or full scan on the Channels tab
          (active mode).
        </p>
      </div>

      <ChannelScan band={band} neighbors={heard} />

      {/* Each band its own: a reading of one doesn't go on with the other's radio. */}
      <SpectrumAnalyser key={band} band={band} radios={r.data ?? []} />

      <div className="panel">
        <div className="panel-head">
          <b>Neighbouring networks</b>
          <span className="muted small">
            {term ? `${list.length} of ${heard.length}` : heard.length} seen
          </span>
          <span className="spacer" />
          <TextField
            aria-label="Filter neighbouring networks"
            placeholder="Filter by name, BSSID, vendor…"
            value={q}
            onChange={setQ}
          />
        </div>
        <QueryState q={n}>
          {() =>
            list.length === 0 ? (
              <div className="muted small">
                {heard.length === 0
                  ? `Nothing heard yet on ${bandName(band)}.`
                  : "No network matches."}
              </div>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <THead
                    columns={[
                      "Network",
                      "Channel",
                      "Signal",
                      "Security",
                      "Vendor",
                      "Heard best by",
                      "Last seen",
                    ]}
                  />
                  <tbody>
                    {list.map((x) => (
                      <tr key={x.bssid}>
                        <td>
                          {x.essid || <span className="muted">hidden</span>}
                          <div className="muted small mono">{x.bssid}</div>
                        </td>
                        <td className="nowrap">
                          {x.channel ?? "—"}
                          <span className="muted small">
                            {" "}
                            / {unit(x.bw, "MHz")}
                          </span>
                        </td>
                        <td>
                          <Signal dbm={x.best_signal ?? x.signal} />
                        </td>
                        <td className="small">{x.security ?? "—"}</td>
                        <td className="small">{x.vendor ?? "—"}</td>
                        <td className="small">{x.nearest_ap ?? "—"}</td>
                        <td className="small nowrap">{ago(x.last_seen, now)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </QueryState>
      </div>
      <div className="grid2 align-top">
        <DeploymentDensity />
        <ApSpacing />
      </div>
    </>
  );
}

const TABS = [
  ["channels", "Channels"],
  ["environment", "Environment"],
  ["roaming", "Roaming"],
  ["rogue", "Rogue networks"],
] as const;

export function Radios() {
  const [tab, setTab] = useUrlTab(TABS);
  return (
    <div className="page">
      <div className="page-head">
        <h1>Radios</h1>
        <Segmented tabs options={TABS} value={tab} onChange={setTab} />
      </div>
      {tab === "channels" ? (
        <Channels />
      ) : tab === "environment" ? (
        <Environment />
      ) : tab === "roaming" ? (
        <RoamingView />
      ) : (
        <ThreatList />
      )}
    </div>
  );
}
