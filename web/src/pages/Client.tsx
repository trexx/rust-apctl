import { useState } from "react";
import { Link, Navigate, useLocation, useParams } from "react-router";
import {
  HttpError,
  displayName,
  keys,
  setAlias,
  useCanEdit,
  useClient,
  useClientControls,
  useDeviceNamesQuery,
  useEvents,
  useSeries,
} from "../api";
import { COLORS, Chart, SpanPage, useTimeSpan } from "../components/Chart";
import {
  Dot,
  ErrorNote,
  EventList,
  Outcome,
  QueryState,
  Signal,
  Stat,
  THead,
  TextField,
  useRunner,
} from "../components/common";
import {
  SERIES_GAP,
  ago,
  bandChannel,
  bytes,
  canonicalMac,
  compact,
  dbm,
  duration,
  moved,
  pct1,
  rate,
  rates,
  retryTone,
  tenths,
  toneClass,
  useNow,
  wifiText,
} from "../format";
import { mcastLabel, serviceNames } from "../components/insights/Multicast";
import { ConnectionLog } from "../components/Connections";
import { ClientActions } from "../components/Actions";
import { LinkDetail } from "../components/LinkDetail";
import type { GroupMember, Multicast } from "../api";

/**
 * TX retries as a share of all transmissions at each point of `ts`, from the
 * rates of retries, attempts and drops (no drops counted: none), as the
 * server's rate: 0 where nothing was sent, null where the counters started
 * again (`restarted`: a new association or a retry counter that went down,
 * whose step's rates are 0) or the retry or attempt counters are missing (data
 * from before attempts were kept).
 */
function retryPct(
  ts: number[],
  restarted: number[],
  retries: (number | null)[],
  attempts: (number | null)[],
  dropped: (number | null)[],
): (number | null)[] {
  const anew = new Set(restarted);
  return retries.map((r, i) => {
    const a = attempts[i];
    if (r === null || a === null || a === undefined) return null;
    // Its rates are 0, but what it sent is not known.
    if (anew.has(ts[i]!)) return null;
    const all = r + a + (dropped[i] ?? 0);
    return all > 0 ? (100 * r) / all : 0;
  });
}

/** Keyed by MAC: nothing typed or shown for one client carries over to the next. */
/** Milliseconds, or "—". */
const msText = (v: number | null) => (v === null ? "—" : `${v} ms`);

export function Client() {
  const typed = useParams().mac ?? "";
  const { search } = useLocation();
  // A MAC pasted in another form: the series, live updates and names all key by this one.
  const mac = canonicalMac(typed);
  if (mac !== typed)
    return <Navigate replace to={{ pathname: `/clients/${mac}`, search }} />;
  return <ClientPage key={mac} mac={mac} />;
}

function ClientPage({ mac }: { mac: string }) {
  const [range, setRange] = useTimeSpan(6 * 3600);
  const client = useClient(mac);
  const apNames = useDeviceNamesQuery();
  const names = apNames.data ?? {};
  const now = useNow();
  const c = client.data;
  const s = c?.sample;
  const events = useEvents({ client: mac, limit: 100 });
  const series = useSeries("client", mac, range, [
    "signal",
    "noise",
    "tx_rate",
    "rx_rate",
    "tx_bytes",
    "rx_bytes",
    "tx_retries",
    "wifi_tx_attempts",
    "wifi_tx_dropped",
    "latency_avg",
    "tcp_tx_latency",
    "tcp_rx_latency",
  ]);

  // The client list and this client's view come from the same live view, so
  // a client the server doesn't know (404) is in neither: only its MAC and
  // stored history show.
  const name = c ? displayName(c) : mac;
  // Every event in the timeline is this client's (a MAC alone shows as one).
  const cnames = name !== mac ? { [mac]: name } : {};
  // What was fetched stays up when a refetch fails.
  const unknown =
    !c && client.error instanceof HttpError && client.error.status === 404;
  // The settings may still block, lock or limit a client apctl has no record
  // of (one that only failed to join): its controls come from them.
  const controls = useClientControls(mac, unknown);
  const ctl = c ?? controls.data;

  return (
    <SpanPage
      span={range}
      onSpan={setRange}
      head={
        <AliasHeader
          mac={mac}
          name={name}
          connected={c?.connected}
          alias={c?.alias ?? null}
          note={c?.note ?? null}
          hostname={c?.sample.hostname ?? null}
          vendor={c?.vendor ?? null}
          firstSeen={c ? `first seen ${ago(c.first_seen, now)}` : null}
        />
      }
    >
      {/* An unknown client's controls show once they are read. */}
      {(!unknown || controls.data) && (
        <ClientActions
          mac={mac}
          name={name}
          connected={c?.connected ?? false}
          blocked={ctl?.blocked ?? false}
          lockedTo={ctl?.locked_to ?? null}
          aps={apNames}
          usergroupId={ctl?.usergroup_id ?? null}
        />
      )}
      {unknown && controls.error && <ErrorNote error={controls.error} />}
      {ctl?.blocked && (
        <div className="banner">
          Blocked: no AP lets this device join any SSID.
        </div>
      )}
      {ctl?.locked_to && (
        <div className="banner">
          Locked to {names[ctl.locked_to] ?? ctl.locked_to}: the other APs
          refuse it.
        </div>
      )}
      {unknown ? (
        <div className="banner">
          apctl has no record of this client (never seen, or forgotten after a
          year unseen without a name); showing what history is still stored.
        </div>
      ) : (
        !c && client.error && <ErrorNote error={client.error} />
      )}

      {s && c && (
        <div className="stats">
          <Stat
            label="Connected to"
            value={
              c.connected ? (
                <Link to={`/devices/${s.ap_mac}`}>
                  {names[s.ap_mac] ?? s.ap_mac}
                </Link>
              ) : (
                "Disconnected"
              )
            }
            sub={
              c.connected
                ? `${s.essid ?? "—"} · ${bandChannel(s.radio, s.channel)}`
                : `last seen ${ago(c.last_seen, now)}`
            }
          />
          {/* A disconnected client's last signal and rate aren't current: "—", as the client list shows them. */}
          <Stat
            label="Signal"
            value={c.connected ? <Signal dbm={s.signal} /> : "—"}
            sub={
              c.connected
                ? `noise ${dbm(s.noise)}${s.power_save ? " · power saving" : ""}`
                : ""
            }
          />
          <Stat
            label="Rate (down/up)"
            value={c.connected ? rates(s) : "—"}
            sub={s.wifi_gen ? wifiText(s) : ""}
          />
          <Stat
            label="TX retries"
            value={
              c.connected ? (
                <span className={toneClass(retryTone(c.tx_retry_pct))}>
                  {pct1(c.tx_retry_pct)}
                </span>
              ) : (
                "—"
              )
            }
            sub="of transmissions, over its AP's last reports"
          />
          {c.connected &&
            (s.tcp_tx_latency !== null || s.tcp_rx_latency !== null) && (
              <Stat
                label="TCP round trip (down/up)"
                value={`${msText(s.tcp_tx_latency)} / ${msText(s.tcp_rx_latency)}`}
                sub="as its AP measures its connections"
              />
            )}
          <Stat
            label={c.connected ? "Session" : "Last session"}
            value={duration(s.uptime)}
            sub={`${bytes(s.tx_bytes)} down · ${bytes(s.rx_bytes)} up · satisfaction ${s.satisfaction ?? "—"}`}
          />
        </div>
      )}

      <QueryState q={series}>
        {({ tier, ts, fields: f, restarted }) => (
          <div className="grid2">
            <div className="panel">
              <Chart
                title="Signal and noise"
                ts={ts}
                maxGap={SERIES_GAP}
                format={dbm}
                min={-100}
                max={-20}
                series={[
                  {
                    label: "Signal",
                    values: f.signal,
                    color: COLORS.blue,
                    fill: true,
                  },
                  { label: "Noise", values: f.noise, color: COLORS.red },
                ]}
              />
              <Chart
                title="PHY rate"
                ts={ts}
                maxGap={SERIES_GAP}
                format={(v) => `${Math.round(v)} Mbps`}
                series={[
                  {
                    label: "Down (AP→client)",
                    values: f.tx_rate,
                    scale: 1 / 1000,
                    color: COLORS.green,
                  },
                  {
                    label: "Up (client→AP)",
                    values: f.rx_rate,
                    scale: 1 / 1000,
                    color: COLORS.purple,
                  },
                ]}
              />
              <Chart
                title="Latency"
                ts={ts}
                maxGap={SERIES_GAP}
                min={0}
                format={(v) => `${tenths(v)} ms`}
                series={[
                  {
                    label: "TCP down",
                    values: f.tcp_tx_latency,
                    color: COLORS.blue,
                  },
                  {
                    label: "TCP up",
                    values: f.tcp_rx_latency,
                    color: COLORS.purple,
                  },
                  {
                    // In ms, as the AP reports its average (its `max` is in µs).
                    label: "Wi-Fi transmit",
                    values: f.latency_avg,
                    color: COLORS.teal,
                  },
                ]}
              />
            </div>
            <div className="panel">
              <Chart
                title="Throughput"
                ts={ts}
                maxGap={SERIES_GAP}
                format={rate}
                series={[
                  {
                    label: "Down",
                    values: f.tx_bytes,
                    scale: 8,
                    color: COLORS.blue,
                    fill: true,
                    summary: bytes(moved(ts, f.tx_bytes, tier)),
                  },
                  {
                    label: "Up",
                    values: f.rx_bytes,
                    scale: 8,
                    color: COLORS.purple,
                    summary: bytes(moved(ts, f.rx_bytes, tier)),
                  },
                ]}
              />
              <Chart
                title="TX retries"
                ts={ts}
                maxGap={SERIES_GAP}
                format={tenths}
                series={[
                  {
                    label: "TX retries/s",
                    values: f.tx_retries,
                    color: COLORS.orange,
                  },
                ]}
              />
              <Chart
                title="TX retry rate"
                ts={ts}
                height={130}
                maxGap={SERIES_GAP}
                min={0}
                format={(v) => `${tenths(v)}%`}
                series={[
                  {
                    label: "TX retries",
                    values: retryPct(
                      ts,
                      restarted,
                      f.tx_retries,
                      f.wifi_tx_attempts,
                      f.wifi_tx_dropped,
                    ),
                    color: COLORS.red,
                  },
                ]}
              />
            </div>
          </div>
        )}
      </QueryState>

      {c?.connected && (
        <LinkDetail
          mac={mac}
          apName={names[c.sample.ap_mac] ?? c.sample.ap_mac}
        />
      )}

      {c?.sample.multicast && (
        <ClientMulticast m={c.sample.multicast} peers={c.peers} />
      )}

      <h2>Connection log</h2>
      <div className="panel">
        <ConnectionLog client={mac} span={range} />
      </div>

      <h2>Timeline</h2>
      <div className="panel">
        <QueryState q={events}>
          {(data) => (
            <EventList events={data} names={names} clientNames={cnames} />
          )}
        </QueryState>
      </div>
    </SpanPage>
  );
}

/** The client's name with an inline editor for its alias and note. */
function AliasHeader(p: {
  mac: string;
  /** What the page calls the client (`displayName`). */
  name: string;
  connected?: boolean;
  alias: string | null;
  note: string | null;
  hostname: string | null;
  /** The manufacturer, by the MAC's prefix. */
  vendor: string | null;
  firstSeen: string | null;
}) {
  const canEdit = useCanEdit();
  const [editing, setEditing] = useState(false);
  const [alias, setAliasText] = useState("");
  const [note, setNote] = useState("");
  // The engine applies the change asynchronously; the live socket also refreshes.
  const { busy, msg, setMsg, run } = useRunner(
    [keys.client(p.mac), keys.clients()],
    300,
  );
  const start = () => {
    setAliasText(p.alias ?? "");
    setNote(p.note ?? "");
    setMsg(null);
    setEditing(true);
  };

  if (editing) {
    return (
      <form
        className="alias-form"
        onSubmit={(e) => {
          e.preventDefault();
          void run(async () => {
            await setAlias(p.mac, alias, note);
            setEditing(false);
          });
        }}
      >
        <TextField
          autoFocus
          maxLength={64}
          placeholder={p.hostname ?? "Name for this device"}
          value={alias}
          onChange={setAliasText}
          aria-label="Alias"
        />
        <TextField
          maxLength={500}
          placeholder="Note (optional)"
          value={note}
          onChange={setNote}
          aria-label="Note"
        />
        <button type="submit" className="btn primary" disabled={busy}>
          Save
        </button>
        <button type="button" className="btn" onClick={() => setEditing(false)}>
          Cancel
        </button>
        <Outcome msg={msg} inline />
        <span className="muted small">
          Leave both empty to remove the alias.
        </span>
      </form>
    );
  }
  return (
    <div className="alias-head">
      <h1>
        {p.connected !== undefined && <Dot ok={p.connected} />}{" "}
        {p.name}
        {canEdit && (
          <button
            className="btn small"
            onClick={start}
            title="Give this device a name you recognise"
          >
            {p.alias ? "Rename" : "Add name"}
          </button>
        )}
      </h1>
      <div className="muted small">
        {p.alias && p.hostname ? <>{p.hostname} · </> : null}
        <span className="mono">{p.mac}</span>
        {p.vendor ? <> · {p.vendor}</> : null}
        {p.firstSeen ? <> · {p.firstSeen}</> : null}
        {p.note ? <> · {p.note}</> : null}
      </div>
    </div>
  );
}

/** What this client sends and receives as multicast/broadcast, from the AP's latest report. */
function ClientMulticast({
  m,
  peers,
}: {
  m: Multicast;
  /** The other connected clients in each group (the server's). */
  peers: Record<string, GroupMember[]>;
}) {
  const types = Object.entries(m.types)
    .filter(([, c]) => c.tx_pkts + c.rx_pkts > 0)
    .sort(
      (a, b) => b[1].rx_pkts + b[1].tx_pkts - (a[1].rx_pkts + a[1].tx_pkts),
    );
  // Other connected clients that joined the same groups.
  const others = (group: string) => (peers[group] ?? []).map((c) => c.name);
  const services = serviceNames(m.services);
  return (
    <>
      <h2>Multicast</h2>
      <div className="grid2">
        <div className="panel">
          <div className="panel-head">
            <b>By type</b>
            <span className="muted small">packets since it connected</span>
          </div>
          {types.length === 0 ? (
            <div className="muted small">None.</div>
          ) : (
            <table className="table">
              <THead columns={["Type", "Sent", "Received"]} />
              <tbody>
                {types.map(([k, c]) => (
                  <tr key={k}>
                    <td>{mcastLabel(k, true)}</td>
                    <td>{compact(c.rx_pkts)}</td>
                    <td>{compact(c.tx_pkts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {services.length > 0 && (
            <p className="small">
              <span className="muted">Services it uses or announces: </span>
              {services.join(", ")}
            </p>
          )}
          {m.suppressor.length > 0 && (
            <p className="small">
              <span className="muted">
                Storm suppression (packets dropped above the AP's limit):{" "}
              </span>
              {m.suppressor
                .map(
                  (x) =>
                    `${x.class} ${compact(x.drops)} dropped (limit ${x.ceiling_pps ?? "—"}/s, usual ${x.baseline_pps === null ? "—" : x.baseline_pps.toFixed(1)}/s)`,
                )
                .join(" · ")}
            </p>
          )}
        </div>
        <div className="panel">
          <div className="panel-head">
            <b>Groups joined</b>
            <span className="muted small">
              {m.delivery === "optimized"
                ? "delivered only to members"
                : m.delivery === "flooding"
                  ? "flooded to everyone"
                  : "none"}
            </span>
          </div>
          {m.memberships.length === 0 ? (
            <div className="muted small">
              This client hasn't joined any multicast groups.
            </div>
          ) : (
            <table className="table">
              <THead columns={["Group", "Also joined by"]} />
              <tbody>
                {m.memberships.map((g) => {
                  const p = others(g);
                  return (
                    <tr key={g}>
                      <td className="mono">{g}</td>
                      <td className="small">
                        {p.length
                          ? p.slice(0, 4).join(", ") +
                            (p.length > 4 ? ` and ${p.length - 4} more` : "")
                          : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  );
}
