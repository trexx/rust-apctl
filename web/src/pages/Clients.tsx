import { memo, useDeferredValue, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { AttemptList } from "../components/Connections";
import { SpanPage, useTimeSpan } from "../components/Chart";
import { displayName, useClients } from "../api";
import type { ListedClient } from "../api";
import {
  QueryNote,
  Segmented,
  Signal,
  TextField,
  Toggle,
  useUrlTab,
} from "../components/common";
import {
  ago,
  bandChannel,
  duration,
  rates,
  useNow,
  wifiText,
} from "../format";

type SortKey =
  | "name"
  | "ap"
  | "essid"
  | "signal"
  | "rate"
  | "uptime"
  | "last_seen";

/** The text columns, which sort A→Z on their first click; the figures start largest first. */
const TEXT_KEYS: readonly SortKey[] = ["name", "ap", "essid"];

/** The AP column's text: the AP's name, else its MAC. */
const apText = (c: ListedClient) => c.ap_name ?? c.sample.ap_mac;

function value(c: ListedClient, key: SortKey): string | number {
  switch (key) {
    case "name":
      return displayName(c).toLowerCase();
    case "ap":
      return apText(c).toLowerCase();
    case "essid":
      return (c.sample.essid ?? "").toLowerCase();
    // A disconnected client's last sample isn't shown ("—"), so it sorts as unknown.
    case "signal":
      return c.connected ? (c.sample.signal ?? -999) : -1000;
    case "rate":
      return c.connected ? (c.sample.tx_rate ?? 0) : -1;
    case "uptime":
      return c.connected ? (c.sample.uptime ?? 0) : -1;
    case "last_seen":
      return c.last_seen ?? 0;
  }
}

const TABS = [
  ["clients", "Clients"],
  ["attempts", "Connection attempts"],
] as const;

export function Clients() {
  const [tab, setTab] = useUrlTab(TABS);
  const tabs = <Segmented tabs options={TABS} value={tab} onChange={setTab} />;
  return tab === "attempts" ? (
    <Attempts tabs={tabs} />
  ) : (
    <ClientList tabs={tabs} />
  );
}

function Attempts({ tabs }: { tabs: ReactNode }) {
  const [span, setSpan] = useTimeSpan(86400);
  return (
    <SpanPage
      span={span}
      onSpan={setSpan}
      head={
        <>
          <h1>Clients</h1>
          {tabs}
        </>
      }
    >
      <AttemptList span={span} />
    </SpanPage>
  );
}

type Sort = { key: SortKey; desc: boolean };

/** A sortable column's header. */
function SortHeader({
  k,
  label,
  sort,
  onSort,
}: {
  k: SortKey;
  label: string;
  sort: Sort;
  onSort: () => void;
}) {
  const on = sort.key === k;
  return (
    <th aria-sort={on ? (sort.desc ? "descending" : "ascending") : "none"}>
      <button className="plain sortable" onClick={onSort}>
        {label} {on ? (sort.desc ? "↓" : "↑") : ""}
      </button>
    </th>
  );
}

function ClientList({ tabs }: { tabs: ReactNode }) {
  const [filter, setFilter] = useState("");
  const [showGone, setShowGone] = useState(false);
  // The disconnected clients are fetched only when shown; the connected list
  // stays up while they load (and the full list while it is narrowed again).
  const clients = useClients(showGone);
  const [sort, setSort] = useState<Sort>({
    key: "signal",
    desc: true,
  });

  // Typing stays responsive however many clients there are: the list
  // follows the filter when React has time.
  const f = useDeferredValue(filter).trim().toLowerCase();
  // What "last seen" counts from: a minute's ticks.
  const now = useNow();
  // Worked out again only when the list, the filter or the order changes: not
  // for the urgent render of a keystroke (the deferred filter is still the
  // old one), a minute's tick or a refetch that changed nothing.
  const rows = useMemo(
    () =>
      (clients.data ?? [])
        .filter((c) => showGone || c.connected)
        .filter(
          (c) =>
            !f ||
            [
              c.alias,
              c.note,
              c.sample.hostname,
              c.sample.mac,
              c.sample.ip,
              c.sample.essid,
              apText(c),
            ].some((v) => v?.toLowerCase().includes(f)),
        )
        // Each client's key worked out once, not in every comparison.
        .map((c) => [value(c, sort.key), c] as const)
        .sort(([x], [y]) => {
          const cmp = x < y ? -1 : x > y ? 1 : 0;
          return sort.desc ? -cmp : cmp;
        })
        .map(([, c]) => c),
    [clients.data, showGone, f, sort],
  );

  const th = (key: SortKey, label: string) => (
    <SortHeader
      k={key}
      label={label}
      sort={sort}
      onSort={() =>
        setSort((s) => ({
          key,
          desc: s.key === key ? !s.desc : !TEXT_KEYS.includes(key),
        }))
      }
    />
  );

  return (
    <div className="page">
      <div className="page-head">
        <h1>Clients</h1>
        {tabs}
        {clients.data && <span className="muted">{rows.length} shown</span>}
        <span className="spacer" />
        <Toggle
          value={showGone}
          onChange={setShowGone}
          label="include disconnected"
        />
        <TextField
          aria-label="Filter clients"
          placeholder="Filter by name, note, MAC, IP, SSID or AP"
          value={filter}
          onChange={setFilter}
        />
      </div>
      {/* The head and its tabs stay while the list loads or has failed. */}
      {!clients.data ? (
        <QueryNote q={clients} panel />
      ) : (
        <div className="panel">
          <table className="table">
            <thead>
              <tr>
                {th("name", "Client")}
                <th>IP</th>
                {th("ap", "AP")}
                {th("essid", "SSID")}
                <th>Band</th>
                {th("signal", "Signal")}
                {th("rate", "Rate (down/up)")}
                <th>Wi-Fi</th>
                {th("uptime", "Connected")}
                {th("last_seen", "Last seen")}
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                // Only a disconnected row shows how long ago it was seen, so a
                // connected one needn't re-render as time passes.
                <ClientRow
                  key={c.sample.mac}
                  c={c}
                  now={c.connected ? 0 : now}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/**
 * One client. A refetch keeps an unchanged client's object (React Query's
 * structural sharing), so only the changed rows re-render, and the
 * disconnected ones once a minute for their "last seen".
 */
const ClientRow = memo(function ClientRow({
  c,
  now,
}: {
  c: ListedClient;
  /** What "last seen" counts from (`useNow()`); unused while connected. */
  now: number;
}) {
  return (
    <tr className={c.connected ? "" : "dim"}>
      <td>
        <Link to={`/clients/${c.sample.mac}`} title={c.note ?? undefined}>
          {displayName(c)}
        </Link>
        <div className="small muted">
          {c.alias && c.sample.hostname ? `${c.sample.hostname} · ` : ""}
          {(c.alias || c.sample.hostname) && (
            <span className="mono">{c.sample.mac}</span>
          )}
        </div>
      </td>
      <td className="mono">{c.sample.ip ?? "—"}</td>
      <td>
        <Link to={`/devices/${c.sample.ap_mac}`}>{apText(c)}</Link>
      </td>
      <td>{c.sample.essid ?? "—"}</td>
      <td>{bandChannel(c.sample.radio, c.sample.channel)}</td>
      <td>{c.connected ? <Signal dbm={c.sample.signal} /> : "—"}</td>
      <td>{c.connected ? rates(c.sample) : "—"}</td>
      <td>{wifiText(c.sample)}</td>
      <td>{c.connected ? duration(c.sample.uptime) : "—"}</td>
      <td>{c.connected ? "now" : ago(c.last_seen, now)}</td>
    </tr>
  );
});
