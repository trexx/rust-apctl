import { memo, useState } from "react";
import { Link } from "react-router";
import { useConnections } from "../api";
import type {
  ConnAttempt,
  Connections,
  Names,
  Roam,
  TimeSpan,
  Timings,
} from "../api";
import { band, clock, useNow } from "../format";
import {
  QueryState,
  Segmented,
  Signal,
  THead,
  sameRow,
  stableKeys,
} from "./common";

const STAGE_NAME = [
  "",
  "association",
  "authentication",
  "DHCP",
  "DNS",
  "first traffic",
  "",
];

/** A time in milliseconds: "120 ms", "2.3 s", "1.5 min". */
export const ms = (v: number) =>
  v < 1000
    ? `${Math.round(v)} ms`
    : v < 60000
      ? `${(v / 1000).toFixed(1)} s`
      : `${(v / 60000).toFixed(1)} min`;

/** How long each step of joining took: association, authentication, DHCP, DNS. */
function TimingBar({ t }: { t: Timings }) {
  const parts: [string, number | null, string][] = [
    ["Associate", t.association, "seg-assoc"],
    ["Authenticate", t.authentication, "seg-auth"],
    ["DHCP", t.dhcp, "seg-dhcp"],
    ["DNS", t.dns, "seg-dns"],
  ];
  const known = parts.filter((p) => p[1] !== null && p[1] > 0) as [
    string,
    number,
    string,
  ][];
  if (known.length === 0) return <span className="muted small">—</span>;
  const sum = known.reduce((a, p) => a + p[1], 0);
  return (
    <span
      className="timing"
      title={
        known.map(([l, v]) => `${l} ${ms(v)}`).join(", ") +
        (t.total ? `; total ${ms(t.total)}` : "")
      }
    >
      <span className="timing-bar">
        {known.map(([l, v, c]) => (
          <span
            key={l}
            className={c}
            style={{ flex: Math.max(v / sum, 0.06) }}
          />
        ))}
      </span>
      <span className="small muted">{ms(t.total ?? sum)}</span>
    </span>
  );
}

function Result({ a }: { a: ConnAttempt }) {
  if (a.success && a.roam)
    return <span className="tag tag-info">Roamed in</span>;
  if (a.success && a.fixed_up)
    return (
      <span className="tag tag-good" title="Failed at first, then recovered">
        Connected (recovered)
      </span>
    );
  if (a.success) return <span className="tag tag-good">Connected</span>;
  return (
    <span className="tag tag-bad" title={`Got stuck at ${STAGE_NAME[a.stage]}`}>
      Failed: {a.failure}
    </span>
  );
}

const where = (
  radio: string | null,
  channel: number | null,
  bw: number | null,
) =>
  [
    band(radio),
    channel !== null ? `ch ${channel}` : null,
    bw ? `${bw} MHz` : null,
  ]
    .filter((x) => x && x !== "—")
    .join(" ");

/** A row's props, of which `now` (the table's `useNow()`) matters only for its date. */
interface RowProps {
  apNames: Names;
  client?: string;
  now: number;
}

/**
 * One connection attempt as a table row: time, (with `client`, the client's
 * name), result, AP, network, signal and time to connect.
 */
const AttemptRow = memo(function AttemptRow({
  a,
  apNames,
  client,
  now,
}: RowProps & { a: ConnAttempt }) {
  return (
    <tr>
      <td className="nowrap small">{clock(a.ts, now)}</td>
      {client !== undefined && (
        <td>
          <Link to={`/clients/${a.client}`}>{client}</Link>
        </td>
      )}
      <td>
        <Result a={a} />
        {a.reason && <div className="muted small">AP reason: {a.reason}</div>}
      </td>
      <td>
        <Link to={`/devices/${a.ap}`}>{apNames[a.ap] ?? a.ap}</Link>
      </td>
      <td className="small">
        {a.essid ?? "—"}
        <div className="muted">{where(a.radio, a.channel, a.bw)}</div>
      </td>
      <td>
        <Signal dbm={a.rssi} />
      </td>
      <td>
        <TimingBar t={a.timings} />
      </td>
    </tr>
  );
}, sameRow);

/**
 * One roam as a table row, in the same columns as `AttemptRow` (`timing`
 * leaves the time-to-connect column empty).
 */
export const RoamRow = memo(function RoamRow({
  r,
  apNames,
  client,
  timing,
  now,
}: RowProps & { r: Roam; timing?: boolean }) {
  return (
    <tr>
      <td className="nowrap small">{clock(r.ts, now)}</td>
      {client !== undefined && (
        <td>
          <Link to={`/clients/${r.client}`}>{client}</Link>
        </td>
      )}
      <td>
        <span className={`tag ${r.success ? "tag-info" : "tag-bad"}`}>
          {r.success
            ? "Roamed"
            : `Roam failed${r.gap_s ? `, off for ${r.gap_s}s` : ""}`}
        </span>
        <div className="muted small">
          {[
            r.fast && "fast roaming (802.11r)",
            r.min_rssi && "pushed by minimum RSSI",
            r.assistant && "roaming assistant",
          ]
            .filter(Boolean)
            .join(" · ")}
        </div>
      </td>
      <td className="small">
        <Link to={`/devices/${r.from.ap}`}>
          {apNames[r.from.ap] ?? r.from.ap}
        </Link>{" "}
        → <Link to={`/devices/${r.to.ap}`}>{apNames[r.to.ap] ?? r.to.ap}</Link>
      </td>
      <td className="small">
        {r.to.essid ?? "—"}
        <div className="muted">
          {band(r.from.radio)} → {where(r.to.radio, r.to.channel, r.to.bw)}
        </div>
      </td>
      <td className="nowrap">
        <Signal dbm={r.from.rssi} /> → <Signal dbm={r.to.rssi} />
      </td>
      {timing && <td />}
    </tr>
  );
}, sameRow);

/**
 * The head of a table of `AttemptRow`s and `RoamRow`s: `client` adds the
 * client column; `roamsOnly` (roams, no attempts) names the AP column
 * "From → to" and leaves out time to connect.
 */
export function ConnHead({
  client,
  roamsOnly,
}: {
  client?: boolean;
  roamsOnly?: boolean;
}) {
  return (
    <THead
      columns={[
        "Time",
        client && "Client",
        "Result",
        roamsOnly ? "From → to" : "Access point",
        "Network",
        "Signal",
        !roamsOnly && "Time to connect",
      ]}
    />
  );
}

/** A roam's row key. */
export const roamId = (r: Roam) =>
  `r-${r.ts}-${r.client}-${r.from.ap}-${r.to.ap}`;

type Item =
  | { kind: "attempt"; ts: number; a: ConnAttempt; key: string }
  | { kind: "roam"; ts: number; r: Roam; key: string };

const attemptId = (a: ConnAttempt) => `a-${a.ts}-${a.client}-${a.ap}`;

/** Rows a client's log shows (attempts and roams merged, newest first). */
const LOG_ROWS = 100;
/** Rows the site's attempt list shows. */
const ATTEMPT_ROWS = 200;

/** One client's connection attempts and roams, newest first. */
export function ConnectionLog({
  client,
  span,
}: {
  client: string;
  span: TimeSpan;
}) {
  const c = useConnections(span, { client, limit: LOG_ROWS });
  return (
    <QueryState q={c}>{(data) => <ConnectionTable data={data} />}</QueryState>
  );
}

function ConnectionTable({ data }: { data: Connections }) {
  const now = useNow();
  // A roam's join is also reported as an attempt on the new AP: the server
  // pairs the leave with the report nearest it (often the association, the
  // attempt following seconds later). Each roam keeps out the successful
  // attempt of its client on its new AP nearest its join, within the pairing's
  // 15 s; a failed attempt always shows.
  const folded = new Set<ConnAttempt>();
  for (const r of data.roams) {
    let best: ConnAttempt | undefined;
    for (const a of data.attempts) {
      if (!a.success || a.client !== r.client || a.ap !== r.to.ap) continue;
      const d = Math.abs(a.ts - r.join_ts);
      if (d > 15 || folded.has(a)) continue;
      if (!best || d < Math.abs(best.ts - r.join_ts)) best = a;
    }
    if (best) folded.add(best);
  }
  const attempts = data.attempts.filter((a) => !folded.has(a));
  const attemptKeys = stableKeys(attempts, attemptId);
  const roamKeys = stableKeys(data.roams, roamId);
  const items: Item[] = [
    ...attempts.map((a, i) => ({
      kind: "attempt" as const,
      ts: a.ts,
      a,
      key: attemptKeys[i]!,
    })),
    ...data.roams.map((r, i) => ({
      kind: "roam" as const,
      ts: r.ts,
      r,
      key: roamKeys[i]!,
    })),
  ].sort((x, y) => y.ts - x.ts);
  if (items.length === 0)
    return (
      <div className="muted small">
        No connection attempts or roams in this range. They come from the APs'
        connection-tracking reports.
      </div>
    );
  return (
    <table className="table">
      <ConnHead />
      <tbody>
        {items
          .slice(0, LOG_ROWS)
          .map((it) =>
            it.kind === "attempt" ? (
              <AttemptRow
                key={it.key}
                a={it.a}
                apNames={data.ap_names}
                now={now}
              />
            ) : (
              <RoamRow
                key={it.key}
                r={it.r}
                apNames={data.ap_names}
                now={now}
                timing
              />
            ),
          )}
      </tbody>
    </table>
  );
}

const WHICH = [
  [false, "All"],
  [true, "Failed only"],
] as const;

/** Connection attempts across the site, newest first. */
export function AttemptList({ span }: { span: TimeSpan }) {
  const [failed, setFailed] = useState(false);
  const c = useConnections(span, { failed, limit: ATTEMPT_ROWS, roams: false });
  // Which attempts the list shows: while the other choice loads, the previous
  // list stays up (dimmed), and its empty text with it.
  const [shown, setShown] = useState(failed);
  if (!c.isPlaceholderData && c.data && shown !== failed) setShown(failed);
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Connection attempts</b>
        <span className="muted small">
          from the APs' connection-tracking reports
        </span>
        <span className="spacer" />
        <Segmented
          label="Which attempts"
          options={WHICH}
          value={failed}
          onChange={setFailed}
        />
      </div>
      <QueryState q={c}>
        {(data) => (
          <div className={c.isPlaceholderData ? "dim" : undefined}>
            {data.attempts.length === 0 ? (
              <div className="muted small">
                {shown
                  ? "No failed attempts in this range."
                  : "No attempts in this range."}
              </div>
            ) : (
              <AttemptTable data={data} />
            )}
          </div>
        )}
      </QueryState>
    </div>
  );
}

function AttemptTable({ data }: { data: Connections }) {
  const keys = stableKeys(data.attempts, attemptId);
  const now = useNow();
  return (
    <div className="table-wrap">
      <table className="table">
        <ConnHead client />
        <tbody>
          {data.attempts.map((a, i) => (
            <AttemptRow
              key={keys[i]}
              a={a}
              apNames={data.ap_names}
              client={data.client_names[a.client] ?? a.client}
              now={now}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}
