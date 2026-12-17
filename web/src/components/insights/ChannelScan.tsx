import { keys, startFullScan, startScan, useActive, useCanEdit, useSpectrum } from "../../api";
import type { ChannelScan as ApScan, Neighbor, SpectrumView } from "../../api";
import { ago, band as bandName, useNow } from "../../format";
import { Outcome, QueryState, useRunner } from "../common";
import { centre } from "./shared";

type Cell = ApScan["cells"][number];

/** The 20 MHz channels a channel of `width` spans: on 2.4 GHz a 40 MHz one runs to
 *  its partner four above on 1–7 and four below on 8–13 (as `centre` places it), the
 *  channels between included; on 5 GHz the block of its width that holds it. */
function spanned(channel: number, width: number | null, band: string): number[] {
  const w = width && width > 20 ? width : 20;
  if (band === "ng") {
    if (w === 20) return [channel];
    const lo = channel <= 7 ? channel : channel - 4;
    return [lo, lo + 1, lo + 2, lo + 3, lo + 4];
  }
  const group = w / 5;
  const base = channel >= 149 ? 149 : 36;
  const start = Math.floor((channel - base) / group) * group + base;
  return Array.from({ length: group / 4 }, (_, i) => start + 4 * i);
}

/** One of five steps of utilisation, 0–19% to 80% and more. */
const step = (u: number | null) =>
  u === null ? null : Math.min(4, Math.max(0, Math.floor(u / 20)));

const range = (chs: number[]) =>
  chs.length > 1 ? `${chs[0]}–${chs[chs.length - 1]}` : `${chs[0]}`;

/** The grid columns a scanned channel takes: on 2.4 GHz only its own, as wider ones
 *  overlap each other (each channel has its own 40 MHz entry); on 5 GHz its block. */
const columnsOf = (c: Cell, width: number, band: string) => (band === "ng" ? [c.channel] : spanned(c.channel, width, band));

/** What a cell says when hovered. */
function cellTitle(c: Cell, band: string, own: boolean) {
  const chs = spanned(c.channel, c.width, band);
  const pair = band === "ng" && chs.length > 1 ? ` (${c.channel} with ${c.channel === chs[0] ? chs[4] : chs[0]})` : "";
  return [
    `Channel ${range(chs)}${pair}${c.width ? ` · ${c.width} MHz` : ""}`,
    `busy ${c.utilization ?? "—"}%`,
    `interference ${c.interference ?? "—"} dBm`,
    own && "the AP's own channel: its own traffic counts as busy",
  ]
    .filter(Boolean)
    .join("\n");
}

/** Per 20 MHz channel: the neighbouring networks whose channel spans its centre, and the strongest of them. */
function heardOn(neighbors: Neighbor[], channels: number[], band: string) {
  const out = new Map<number, { count: number; best: number | null }>();
  for (const ch of channels) out.set(ch, { count: 0, best: null });
  for (const n of neighbors) {
    if (n.channel === null) continue;
    const w = n.bw ?? 20;
    const mid = n.center_freq && w > 20 ? n.center_freq : centre(n.channel, w, band);
    const signal = n.best_signal ?? n.signal;
    for (const ch of channels) {
      if (Math.abs(centre(ch, 20, band) - mid) >= w / 2) continue;
      const o = out.get(ch)!;
      o.count++;
      if (signal !== null && (o.best === null || signal > o.best)) o.best = signal;
    }
  }
  return out;
}

/** A row's cells at one width: each scanned channel over its columns (see `columnsOf`), a gap where none was scanned. */
function rowCells(cells: Cell[], width: number, columns: number[], band: string) {
  const out: { col: number; cell: Cell | null; chs: number[] }[] = [];
  for (let col = 0; col < columns.length; ) {
    const cell = cells.find((c) => (c.width ?? 20) === width && columnsOf(c, width, band)[0] === columns[col]);
    const chs = cell ? columnsOf(cell, width, band).filter((c) => columns.includes(c)) : [columns[col]!];
    out.push({ col, cell: cell ?? null, chs });
    col += Math.max(1, chs.length);
  }
  return out;
}

/** A width row measured this long before the AP's latest scan reads as of that scan; an older one is dimmed with its own age. */
const SAME_SCAN = 3600;

/** What a full scan does to the AP's settings, and what ends a stuck one. */
const fullScanHint =
  "While it shows the scan running, the AP applies no settings sent to it (it takes them after). A restart of the AP ends a scan that is stuck.";

/**
 * A full scan under way (about a minute): the scan buttons wait for it. A stuck one does not hold them (it lasts until the AP is
 * restarted); both scans skip that AP, and its label says why.
 */
const fullScanRunning = (ap: ApScan) => ["asked", "scanning"].includes(ap.full_scan?.state ?? "");

/** What the AP's label says of its scans, with a tone for one that needs a look. */
function scanStatus(ap: ApScan, now: number): { text: string; tone?: "warn" } {
  const f = ap.full_scan;
  if (f?.state === "stuck") return { text: "full scan stuck: restart the AP", tone: "warn" };
  if (f?.state === "asked" || f?.state === "scanning") return { text: "scanning all widths…" };
  if (ap.scanning) return { text: "scanning…" };
  // Said until the AP's next scan, for an hour.
  const ended = f && f.ended !== null && now - f.ended < 3600 && (ap.scanned_at ?? 0) < f.ended;
  if (ended && f.state === "not_started") return { text: "full scan didn't start", tone: "warn" };
  // While the AP is away: back, it shows its results.
  if (f?.state === "interrupted" && ap.full_scan_refusal === "offline") return { text: "full scan interrupted", tone: "warn" };
  return { text: ap.scanned_at === null ? "not scanned yet" : `scanned ${ago(ap.scanned_at, now)}` };
}

/** One AP's scan as rows of the grid: one per width it scanned at, each a run of cells spanning their channels. */
function ScanRows({ ap, view, now }: { ap: ApScan; view: SpectrumView; now: number }) {
  const columns = view.channels.map((c) => c.channel);
  const widths = [...new Set(ap.cells.map((c) => c.width ?? 20))].sort((a, b) => a - b);
  const status = scanStatus(ap, now);
  const label = (
    <th scope="row" className="scan-ap">
      {ap.name ?? ap.mac}
      <div className={`small ${status.tone ? `tone-${status.tone}` : "muted"}`} title={ap.full_scan?.state === "stuck" ? fullScanHint : undefined}>
        {status.text}
      </div>
    </th>
  );
  if (widths.length === 0)
    return (
      <tr>
        {label}
        <td colSpan={columns.length} className="muted small scan-none">
          No scan of {bandName(view.band)} yet.
        </td>
      </tr>
    );
  // The 20 MHz channels of the AP's own channel at its width.
  const own = ap.channel === null ? [] : spanned(ap.channel, ap.bw, view.band);
  return (
    <>
      {widths.map((w, i) => {
        const tds = rowCells(ap.cells, w, columns, view.band).map(({ col, cell, chs }) => {
          if (!cell) return <td key={col} className="scan-cell empty" />;
          // Within the AP's own channel, at whatever width the scan measured it.
          const mine = chs.some((c) => own.includes(c));
          const s = step(cell.utilization);
          return (
            <td
              key={col}
              colSpan={chs.length}
              className={`scan-cell${s === null ? "" : ` u${s}`}${mine ? " own" : ""}`}
              title={cellTitle(cell, view.band, mine)}
            >
              <b>{cell.utilization ?? "—"}%</b>
              {cell.interference !== null && <div className="small">{cell.interference}</div>}
            </td>
          );
        });
        // When this width was last measured: a scan measures one width (a quick scan) or all (a full scan), and the AP
        // keeps listing the others as they were.
        const at = Math.max(...ap.cells.filter((c) => (c.width ?? 20) === w).map((c) => c.ts));
        const older = ap.scanned_at !== null && ap.scanned_at - at > SAME_SCAN;
        return (
          <tr key={w} className={older ? "scan-older" : undefined}>
            {i === 0 ? label : <th scope="row" />}
            {tds}
            <td className="muted small nowrap" title={older ? `Measured ${ago(at, now)}, before the AP's latest scan` : undefined}>
              {w} MHz{older && ` · ${ago(at, now)}`}
            </td>
          </tr>
        );
      })}
    </>
  );
}

/** Quick scan: this band at one width. Full scan: both bands at every width, on every AP that can. */
function ScanButtons({ band, view }: { band: string; view: SpectrumView }) {
  const canEdit = useCanEdit();
  const active = useActive();
  const { busy, msg, run } = useRunner([keys.channelAi(), keys.rfSpectrum()]);
  if (!canEdit) return null;
  const scanning = view.aps.some((a) => a.scanning);
  const full = view.aps.some(fullScanRunning);
  // Why no AP may run a full scan, when none may (each AP's reason, "offline" and so on).
  const none = view.aps.length > 0 && view.aps.every((a) => a.full_scan_refusal !== null) && !full;
  const why = none ? view.aps.map((a) => `${a.name ?? a.mac}: ${a.full_scan_refusal}`).join("\n") : null;
  return (
    <>
      <button
        className="btn small"
        disabled={!active || busy || scanning || full}
        title={`Each AP measures this band's channels at ${band === "ng" ? 20 : 80} MHz, a few seconds a channel; clients stay connected`}
        onClick={() =>
          void run(async () => `${(await startScan(band)).scanning.length} APs scanning; the grid updates when they finish.`)
        }
      >
        {scanning ? "Scanning…" : "Quick scan"}
      </button>
      <button
        className="btn small"
        disabled={!active || busy || scanning || full || none}
        title={
          why ??
          `Each AP measures both bands' channels at every width, about a minute; clients stay connected. ${fullScanHint}`
        }
        onClick={() =>
          void run(async () => {
            const r = await startFullScan();
            const left = r.refused.map((x) => `${x.name ?? x.mac} (${x.why})`);
            return `${r.scanning.length} APs scanning all widths; the grid updates when they finish.${left.length ? ` Not scanning: ${left.join(", ")}.` : ""}`;
          })
        }
      >
        {full ? "Full scan running…" : "Full scan"}
      </button>
      <Outcome msg={msg} inline why={active === false ? "Scanning works in active mode." : null} />
    </>
  );
}

/** Each AP's latest channel scan of a band, side by side over its 20 MHz channels,
 *  with the networks heard on each. */
export function ChannelScan({ band, neighbors }: { band: string; neighbors: Neighbor[] }) {
  const q = useSpectrum(band);
  const now = useNow();
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Channel scan</b>
        <span className="muted small">how busy each channel was when each AP last scanned it</span>
        <span className="spacer" />
        {q.data && <ScanButtons band={band} view={q.data} />}
      </div>
      <QueryState q={q}>
        {(view) => {
          const columns = view.channels.map((c) => c.channel);
          const heard = heardOn(neighbors, columns, band);
          return (
            <>
              <div className="table-wrap">
                <table className="table scan-grid">
                  <thead>
                    <tr>
                      <th scope="col">Channel</th>
                      {view.channels.map((c) => (
                        <th
                          key={c.channel}
                          scope="col"
                          className={`scan-ch${c.allowed ? "" : " off"}${c.dfs ? " dfs" : ""}`}
                          title={[
                            `Channel ${c.channel}`,
                            c.dfs && "needs radar detection (DFS)",
                            !c.allowed && "not allowed in the site's country",
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        >
                          {c.channel}
                        </th>
                      ))}
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {view.aps.length === 0 ? (
                      <tr>
                        <td colSpan={columns.length + 2} className="muted small">
                          No AP reports {bandName(band)}.
                        </td>
                      </tr>
                    ) : (
                      view.aps.map((ap) => <ScanRows key={ap.mac} ap={ap} view={view} now={now} />)
                    )}
                    <tr className="scan-heard">
                      <th scope="row">
                        Networks heard
                        <div className="muted small">last 7 days</div>
                      </th>
                      {columns.map((ch) => {
                        const h = heard.get(ch)!;
                        return (
                          <td
                            key={ch}
                            className={h.count ? "" : "muted"}
                            title={h.count ? `${h.count} neighbouring networks span channel ${ch}; the strongest at ${h.best} dBm` : undefined}
                          >
                            {h.count}
                            {h.best !== null && <div className="small muted">{h.best}</div>}
                          </td>
                        );
                      })}
                      <td />
                    </tr>
                  </tbody>
                </table>
              </div>
              <div className="legend small">
                Each cell: how busy, and interference in dBm. Busy: <span className="swatch scan u0" /> 0–19% <span className="swatch scan u1" /> 20–39%{" "}
                <span className="swatch scan u2" /> 40–59% <span className="swatch scan u3" /> 60–79%{" "}
                <span className="swatch scan u4" /> 80% and more · <span className="swatch scan own" /> the AP's own channel
                {band === "na" && (
                  <>
                    {" "}
                    · <span className="scan-ch dfs">52</span> radar detection (DFS)
                  </>
                )}
              </div>
              <p className="muted small">
                Each AP measures the channels when it scans (in the background now and then, with a quick scan or with Channel AI)
                at the width it scans at: on 5 GHz whole 40 or 80 MHz blocks. A quick scan measures one width (20 MHz on 2.4 GHz,
                80 on 5 GHz); a full scan measures every width on both bands, 160 MHz included, in about a minute. A width a later
                scan did not measure keeps its older figures, dimmed with their age. Interference is the level of other signals it
                heard (dBm: lower is quieter). On its own channel the AP's own traffic counts as busy. Networks heard come from the
                APs' scans of neighbouring networks, counted on each channel they span, with the strongest signal (dBm).
              </p>
            </>
          );
        }}
      </QueryState>
    </div>
  );
}
