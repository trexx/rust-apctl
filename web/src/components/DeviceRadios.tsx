import { useState } from "react";
import { useRadioActivity, useSeries } from "../api";
import type {
  ListedClientView,
  RadioSample,
  TimeSpan,
  VapSample,
} from "../api";
import { COLORS, Chart } from "./Chart";
import { QueryState, Signal, THead } from "./common";
import {
  SERIES_GAP,
  SIGNAL,
  band,
  bandChannel,
  bytes,
  compact,
  dbm,
  moved,
  multicastTone,
  pct,
  pct1,
  perSecond,
  rate,
  tenths,
  toneClass,
  unit,
  whole,
} from "../format";
import type { Tone } from "../format";

const share = (part: number, whole: number) =>
  pct1(whole > 0 ? (100 * part) / whole : null);

/** The keys of `T` whose values are numbers (or null). */
type NumericKey<T> = {
  [K in keyof T]: T[K] extends number | null ? K : never;
}[keyof T];

/** Lower edges of the signal buckets, strongest first, with the tone of `signalTone`. */
const SIGNAL_BUCKETS: [number, string, Tone][] = [
  [SIGNAL.excellent, "Excellent", "good"],
  [SIGNAL.good, "Good", "good"],
  [SIGNAL.fair, "Fair", "warn"],
  [-Infinity, "Poor", "bad"],
];

/** How many of the radio's clients are in each signal band; those without a signal reading are left out. */
function SignalDistribution({ clients }: { clients: ListedClientView[] }) {
  const signals = clients.flatMap((c) => c.sample.signal ?? []);
  const counts = SIGNAL_BUCKETS.map(([min], i) => {
    const max = i === 0 ? Infinity : SIGNAL_BUCKETS[i - 1]![0];
    return signals.filter((s) => s >= min && s < max).length;
  });
  const total = signals.length;
  return (
    <div>
      <div className="dist-bar">
        {counts.map((n, i) =>
          n ? (
            <span
              key={i}
              className={`fill-${SIGNAL_BUCKETS[i]![2]}`}
              style={{ flex: n }}
              title={`${SIGNAL_BUCKETS[i]![1]}: ${n}`}
            />
          ) : null,
        )}
        {total === 0 && <span className="dist-empty" style={{ flex: 1 }} />}
      </div>
      <div className="dist-legend small muted">
        {SIGNAL_BUCKETS.map(([min, label], i) => (
          <span key={label}>
            {label} {i < 3 ? `≥ ${min}` : `< ${SIGNAL.fair}`}:{" "}
            <b>{counts[i]}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

/** "1 reset", "3 resets", "— resets". */
const count = (n: number | null, what: string) =>
  `${n === null ? "—" : compact(n)} ${what}${n === 1 ? "" : "s"}`;

export function RadioPanel({
  mac,
  radio,
  vaps,
  clients,
  range,
}: {
  mac: string;
  radio: RadioSample;
  vaps: VapSample[];
  clients: ListedClientView[];
  range: TimeSpan;
}) {
  const s = useSeries("radio", `${mac},${radio.radio}`, range, [
    "cu_total",
    "cu_self_rx",
    "cu_self_tx",
    "cu_interf",
  ]);
  // The radio's own retry counters stay at zero on this firmware, so totals come from its SSIDs.
  const sum = (k: NumericKey<VapSample>, of = vaps) =>
    of.reduce((a, v) => a + (v[k] ?? 0), 0);
  const txPkts = sum("tx_packets");
  // As the server's retry rate: an SSID without attempt counters is left out, not read as 100%.
  const counted = vaps.filter(
    (v) => v.tx_retries !== null && v.wifi_tx_attempts !== null,
  );
  const retries = sum("tx_retries", counted);
  const sent =
    retries +
    sum("wifi_tx_attempts", counted) +
    sum("wifi_tx_dropped", counted);
  const dropped = sum("tx_dropped");
  const mcast =
    sum("tx_mcast") + sum("rx_mcast") + sum("tx_bcast") + sum("rx_bcast");
  // As the server's multicast insight: none without packets, at most all of them.
  const pkts = txPkts + sum("rx_packets");
  const mcastShare = pkts > 0 ? Math.min(100, (100 * mcast) / pkts) : null;
  const eirp =
    radio.tx_power !== null && radio.antenna_gain !== null
      ? radio.tx_power + radio.antenna_gain
      : null;
  return (
    <div className="panel">
      <div className="panel-head">
        <b>{band(radio.radio)}</b>
        <span className="muted">
          {radio.channel !== null
            ? `channel ${radio.channel} · ${unit(radio.bw, "MHz")}`
            : "no SSIDs on this radio"}{" "}
          · noise {dbm(radio.noise_floor)}
        </span>
      </div>
      <dl className="kv">
        <dt>TX power</dt>
        <dd>
          {dbm(radio.tx_power)}
          {eirp !== null && <span className="muted"> · {dbm(eirp)} EIRP</span>}
          {radio.min_txpower !== null && radio.max_txpower !== null && (
            <span className="muted small">
              {" "}
              (range {radio.min_txpower}–{radio.max_txpower})
            </span>
          )}
        </dd>
        <dt>Channel use now</dt>
        <dd>
          {pct(radio.cu_total)} busy{" "}
          <span className="muted">
            · own RX {pct(radio.cu_self_rx)} · own TX {pct(radio.cu_self_tx)} ·
            interference {pct(radio.cu_interf)}
          </span>
        </dd>
        <dt>TX</dt>
        <dd>
          {compact(txPkts)} packets · {bytes(sum("tx_bytes"))}
        </dd>
        <dt>RX</dt>
        <dd>
          {compact(sum("rx_packets"))} packets · {bytes(sum("rx_bytes"))}
        </dd>
        <dt>TX retries</dt>
        {/* As the server's rate too: 0 when nothing was sent, none without attempt counters. */}
        <dd>
          {counted.length === 0
            ? "—"
            : pct1(sent > 0 ? (100 * retries) / sent : 0)}
        </dd>
        <dt>TX dropped</dt>
        <dd>{share(dropped, txPkts + dropped)}</dd>
        <dt>Multicast / broadcast</dt>
        <dd>
          <span
            className={toneClass(multicastTone(mcastShare))}
            title="Share of all packets on this radio"
          >
            {pct1(mcastShare)} of packets
          </span>
          <span className="muted">
            {" "}
            · to clients {compact(sum("tx_mcast") + sum("tx_bcast"))}, from
            clients {compact(sum("rx_mcast") + sum("rx_bcast"))}
          </span>
        </dd>
        <dt>Driver</dt>
        <dd>
          {radio.resets === null &&
          radio.tx_timeouts === null &&
          radio.cs_timeouts === null ? (
            "—"
          ) : (
            <span
              title="Carrier-sense timeouts: the channel never fell quiet enough to send. Many a second suggest interference."
            >
              {count(radio.resets, "reset")} ·{" "}
              {count(radio.tx_timeouts, "TX timeout")} ·{" "}
              {count(radio.cs_timeouts, "carrier-sense timeout")}
            </span>
          )}
          {radio.scan_failed && (
            <span className={toneClass("warn")}> · the last spectrum scan failed</span>
          )}
        </dd>
        <dt>Clients ({clients.length})</dt>
        <dd>
          <SignalDistribution clients={clients} />
        </dd>
      </dl>
      <div className="muted small">Counters are since the AP last started.</div>
      <QueryState q={s}>
        {(data) => (
          <Chart
            title="Airtime (channel utilisation)"
            ts={data.ts}
            maxGap={SERIES_GAP}
            format={pct}
            min={0}
            max={100}
            series={[
              {
                label: "Total",
                values: data.fields.cu_total,
                color: COLORS.blue,
                fill: true,
              },
              {
                label: "Own RX",
                values: data.fields.cu_self_rx,
                color: COLORS.green,
              },
              {
                label: "Own TX",
                values: data.fields.cu_self_tx,
                color: COLORS.purple,
              },
              {
                label: "Interference",
                values: data.fields.cu_interf,
                color: COLORS.red,
              },
            ]}
          />
        )}
      </QueryState>
    </div>
  );
}

/** Client activity, network performance and multicast for one radio, from its SSIDs' counters. */
export function RadioActivity({
  mac,
  radio,
  range,
}: {
  mac: string;
  radio: string;
  range: TimeSpan;
}) {
  const a = useRadioActivity(range, radio, mac);
  return (
    <QueryState q={a} panel>
      {({ activity: x }) => (
        <div className="panel">
          <div className="panel-head">
            <b>{band(radio)} activity</b>
          </div>
          <Chart
            title="Client activity"
            ts={x.ts}
            format={rate}
            formatRight={whole}
            series={[
              {
                label: "To clients",
                values: x.download_bps,
                color: COLORS.blue,
                fill: true,
                summary: bytes(x.download_bytes),
              },
              {
                label: "From clients",
                values: x.upload_bps,
                color: COLORS.purple,
                summary: bytes(x.upload_bytes),
              },
              {
                label: "Clients",
                values: x.clients,
                color: COLORS.green,
                right: true,
                dashed: true,
              },
            ]}
          />
          <Chart
            title="Network performance"
            ts={x.ts}
            height={130}
            min={0}
            format={(v) => `${tenths(v)}%`}
            series={[
              {
                label: "TX retries",
                values: x.tx_retry_pct,
                color: COLORS.orange,
              },
              {
                label: "TX dropped",
                values: x.tx_dropped_pct,
                color: COLORS.red,
              },
            ]}
          />
          <Chart
            title="Packets and multicast"
            ts={x.ts}
            height={130}
            format={perSecond}
            formatRight={pct}
            rightMax={100}
            series={[
              { label: "TX packets", values: x.tx_pps, color: COLORS.blue },
              { label: "RX packets", values: x.rx_pps, color: COLORS.purple },
              {
                label: "Multicast + broadcast share",
                values: x.multicast_pct,
                color: COLORS.teal,
                right: true,
                dashed: true,
              },
            ]}
          />
        </div>
      )}
    </QueryState>
  );
}

/** The AP's SSIDs (one row per radio), each with its traffic chart on demand. */
export function VapTable({
  vaps,
  range,
}: {
  vaps: VapSample[];
  range: TimeSpan;
}) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="panel">
      <table className="table">
        <THead
          columns={[
            "SSID",
            "Band",
            "Clients",
            "Avg signal",
            "Satisfaction",
            "BSSID",
          ]}
        />
        <tbody>
          {vaps.map((v) => (
            <VapRow
              key={v.bssid}
              vap={v}
              open={open === v.bssid}
              toggle={() => setOpen(open === v.bssid ? null : v.bssid)}
              range={range}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function VapRow({
  vap,
  open,
  toggle,
  range,
}: {
  vap: VapSample;
  open: boolean;
  toggle: () => void;
  range: TimeSpan;
}) {
  return (
    <>
      {/* The whole row toggles; the button (its click bubbles up) is for the keyboard. */}
      <tr className="clickable" onClick={toggle}>
        <td>
          <button className="plain" aria-expanded={open}>
            {open ? "▾" : "▸"} {vap.essid}
          </button>
        </td>
        <td>{bandChannel(vap.radio, vap.channel)}</td>
        <td>{vap.num_sta}</td>
        <td>
          <Signal dbm={vap.avg_client_signal} />
        </td>
        <td>{vap.satisfaction ?? "—"}</td>
        <td className="mono muted">{vap.bssid}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={6}>
            <VapChart bssid={vap.bssid} range={range} />
          </td>
        </tr>
      )}
    </>
  );
}

function VapChart({ bssid, range }: { bssid: string; range: TimeSpan }) {
  const s = useSeries("vap", bssid, range, ["tx_bytes", "rx_bytes"]);
  return (
    <QueryState q={s}>
      {(data) => (
        <Chart
          title="SSID traffic on this radio"
          ts={data.ts}
          maxGap={SERIES_GAP}
          format={rate}
          series={[
            {
              label: "To clients",
              values: data.fields.tx_bytes,
              scale: 8,
              color: COLORS.blue,
              fill: true,
              summary: bytes(moved(data.ts, data.fields.tx_bytes, data.tier)),
            },
            {
              label: "From clients",
              values: data.fields.rx_bytes,
              scale: 8,
              color: COLORS.purple,
              summary: bytes(moved(data.ts, data.fields.rx_bytes, data.tier)),
            },
          ]}
        />
      )}
    </QueryState>
  );
}
