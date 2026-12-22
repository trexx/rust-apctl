import { useState } from "react";
import { Link as RouterLink } from "react-router";
import { useLinkDetail, useSshRefusal } from "../api";
import type { Link, LinkDetail as Detail, LinkRate } from "../api";
import { ErrorNote, SshNote, Stat, THead } from "./common";
import { ago, dbm, mbps, pct1, useNow } from "../format";

/**
 * A client's link detail from its AP, read over SSH every 2 s while open (a page
 * view alone never logs in to the AP). The rates' counts are running totals: the
 * table shows those since it was opened, beside the shares since the client joined.
 */
export function LinkDetail({ mac, apName }: { mac: string; apName: string }) {
  const [open, setOpen] = useState(false);
  const refused = useSshRefusal();
  return (
    <>
      <h2>Link detail</h2>
      <div className="panel">
        {open ? (
          <Reading mac={mac} apName={apName} onStop={() => setOpen(false)} />
        ) : (
          <p>
            <button type="button" className="btn small" disabled={refused !== null} title={refused?.why} onClick={() => setOpen(true)}>
              Read link detail
            </button>{" "}
            {refused ? (
              <SshNote refusal={refused} />
            ) : (
              <span className="muted">
                The MCS used each way, retries and the signal on each of the AP's
                antennas, read from {apName} over SSH every 2 s while open.
              </span>
            )}
          </p>
        )}
      </div>
    </>
  );
}

/** The first reading since opened (the baseline), and the latest. */
interface Readings {
  first: Detail;
  last: Detail;
}

/** Whether `next` continues `first`'s counts: the same AP and interface, no total gone down. */
function continues(first: Detail, next: Detail): boolean {
  const [a, b] = [first.link, next.link];
  if (first.ap_mac !== next.ap_mac || a.vap !== b.vap) return false;
  const totals = (l: Link) => [l.tx_mpdu_tried, l.tx_mpdu_retries, l.rx_mpdu, l.rx_retries, l.tx_packets, l.rx_packets];
  return totals(a).every((v, i) => v === null || (totals(b)[i] ?? 0) >= v);
}

function Reading({ mac, apName, onStop }: { mac: string; apName: string; onStop: () => void }) {
  const q = useLinkDetail(mac, true);
  const now = useNow();
  const [readings, setReadings] = useState<Readings | null>(null);
  // Not one kept from an earlier opening: the counts since opened start now.
  const [opened] = useState(() => Date.now());
  // A new reading moves `last`; one that doesn't continue the baseline starts it again.
  const d = q.dataUpdatedAt >= opened ? q.data : undefined;
  if (d && d !== readings?.last) {
    setReadings(readings && continues(readings.first, d) ? { first: readings.first, last: d } : { first: d, last: d });
  }
  return (
    <>
      <p>
        <button type="button" className="btn small" onClick={onStop}>
          Stop
        </button>{" "}
        <span className="muted">
          {d ? `Read from ${apName} ${ago(d.at, now)}, every 2 s.` : q.isFetching ? `Reading from ${apName}…` : null}
        </span>
      </p>
      {q.error && (
        <>
          <ErrorNote error={q.error} />
          <p className="muted">
            apctl reads it over SSH, which the site's settings allow (
            <RouterLink to="/settings">Settings</RouterLink> → SSH access to the APs). It tries again every 10 s.
          </p>
        </>
      )}
      {readings && <Figures first={readings.first} last={readings.last} />}
    </>
  );
}

/** `part` of `whole` as a percentage; null when nothing was counted. */
const share = (part: number | null, whole: number | null) => (part === null || !whole ? null : (100 * part) / whole);

/** What a total grew by since the first reading. */
const grew = (last: number | null, first: number | null) => (last === null ? null : last - (first ?? 0));

function Figures({ first, last }: { first: Detail; last: Detail }) {
  const [a, l] = [first.link, last.link];
  const secs = last.at - first.at;
  // "−65 / −67 dBm", "229 / 163 Mbps": the unit once.
  const unitOnce = (parts: string[], unit: string) => `${parts.map((p) => p.replace(` ${unit}`, "")).join(" / ")} ${unit}`;
  const chains = l.chains.length ? unitOnce(l.chains.map((c) => dbm(c.rssi)), "dBm") : "—";
  const snrs = l.chains.length ? unitOnce(l.chains.map((c) => `${c.snr} dB`), "dB") : "";
  const both = (down: number | null, up: number | null) => unitOnce([down === null ? "—" : mbps(down), up === null ? "—" : mbps(up)], "Mbps");
  // Down: every send of a frame, the first and each resend (a frame sent three times
  // counts three, two of them resends). Up: the frames received, resends among them.
  const sent = (k: Link) => (k.tx_mpdu_tried === null ? null : k.tx_mpdu_tried + (k.tx_mpdu_retries ?? 0));
  const sentNow = grew(sent(l), sent(a));
  const rxNow = grew(l.rx_mpdu, a.rx_mpdu);
  return (
    <>
      <div className="stats">
        <Stat label="Signal per antenna" value={chains} sub={snrs ? `SNR ${snrs}` : ""} />
        <Stat label="Last rate (down/up)" value={both(l.last_tx_kbps, l.last_rx_kbps)} sub={`average ${both(l.avg_tx_kbps, l.avg_rx_kbps)}`} />
        <Stat label="Width" value={l.width === null ? "—" : `${l.width} MHz`} sub={`on ${l.vap}`} />
        <Stat
          label="Resends down"
          value={pct1(share(grew(l.tx_mpdu_retries, a.tx_mpdu_retries), sentNow))}
          sub={`of ${sentNow ?? "—"} sends in ${secs} s · ${pct1(share(l.tx_mpdu_retries, sent(l)))} since it joined`}
        />
        <Stat
          label="Resends up"
          value={pct1(share(grew(l.rx_retries, a.rx_retries), rxNow))}
          sub={`of ${rxNow ?? "—"} sends in ${secs} s · ${pct1(share(l.rx_retries, l.rx_mpdu))} since it joined`}
        />
        <Stat label="Given up (down)" value={grew(l.tx_failed, a.tx_failed) ?? "—"} sub={`in ${secs} s · ${l.tx_failed ?? "—"} since it joined`} />
      </div>
      <Rates first={a} last={l} secs={secs} />
    </>
  );
}

/** Where a rate sorts: legacy (CCK, then OFDM) by Mbps, then HT, VHT, HE and EHT by MCS. */
function rank(rate: string): number {
  const family = ["CCK", "OFDM", "HT", "VHT", "HE", "EHT"].indexOf(rate.split(" ")[0] ?? "");
  const n = parseFloat(rate.replace(/^\S+ (MCS )?/, ""));
  return (family < 0 ? 9 : family) * 1000 + (Number.isNaN(n) ? 999 : n);
}

/** One row per rate either way: the frames since opened, and the shares since opened and since the client joined. */
function Rates({ first, last, secs }: { first: Link; last: Link; secs: number }) {
  const key = (r: LinkRate) => r.rate;
  const rows = new Map<string, { rate: string; modulation: string | null }>();
  for (const r of [...last.tx_rates, ...last.rx_rates]) if (!rows.has(key(r))) rows.set(key(r), r);
  const count = (list: LinkRate[], rate: string) => list.find((r) => r.rate === rate)?.count ?? 0;
  const sum = (list: LinkRate[]) => list.reduce((t, r) => t + r.count, 0);
  const side = (lastList: LinkRate[], firstList: LinkRate[]) => {
    const now = (rate: string) => count(lastList, rate) - count(firstList, rate);
    const nowTotal = sum(lastList) - sum(firstList);
    const all = sum(lastList);
    return { now, nowTotal, all, ever: (rate: string) => count(lastList, rate) };
  };
  const [down, up] = [side(last.tx_rates, first.tx_rates), side(last.rx_rates, first.rx_rates)];
  if (rows.size === 0) return <p className="muted">No frames counted yet.</p>;
  const cell = (s: typeof down, rate: string) => (
    <>
      <td>{s.now(rate) || ""}</td>
      <td>{s.now(rate) ? pct1(share(s.now(rate), s.nowTotal)) : ""}</td>
      <td className="muted">{pct1(share(s.ever(rate), s.all))}</td>
    </>
  );
  return (
    <table className="table">
      <THead
        columns={[
          "Rate",
          "Modulation",
          ["Down", `Frames the AP sent at this rate in the last ${secs} s`],
          "%",
          ["Since joined", "Its share of the frames the AP sent since the client joined"],
          ["Up", `Frames the client sent at this rate in the last ${secs} s`],
          "%",
          ["Since joined", "Its share of the frames the client sent since it joined"],
        ]}
      />
      <tbody>
        {[...rows.values()].sort((x, y) => rank(x.rate) - rank(y.rate)).map((r) => (
          <tr key={r.rate}>
            <td>{r.rate}</td>
            <td>{r.modulation ?? ""}</td>
            {cell(down, r.rate)}
            {cell(up, r.rate)}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
