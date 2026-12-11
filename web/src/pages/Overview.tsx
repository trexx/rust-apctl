import { Suspense, useState } from "react";
import { Link } from "react-router";
import {
  useActive,
  useClientNames,
  useDeviceNames,
  useCanEdit,
  useDevices,
  useEvents,
  useSettingsState,
  useStatus,
} from "../api";
import type { DeviceSummary } from "../api";
import {
  Dot,
  EventList,
  Meter,
  QueryNote,
  QueryState,
  Stat,
} from "../components/common";
import {
  ago,
  band,
  compact,
  dbm,
  duration,
  pct,
  unit,
  uplinkText,
  useNow,
} from "../format";
import { ClientQuality } from "../components/insights/ClientQuality";
import { Connectivity } from "../components/insights/Connectivity";
import { DeploymentDensity } from "../components/insights/DeploymentDensity";
import { MulticastPanel } from "../components/insights/Multicast";
import { RetryBuckets } from "../components/insights/RetryBuckets";
import { SiteActivity } from "../components/insights/SiteActivity";
import { TopTalkers } from "../components/insights/TopTalkers";
import { useTimeSpan } from "../components/Chart";
import { SpanScope } from "../components/span";
import { ThreatBanner } from "../components/Threats";
import { GetStarted, NewSite } from "../components/GetStarted";
import { lazyNamed } from "../lazy";

/** An AP's firmware and address, as far as they are known. */
const about = (d: DeviceSummary) =>
  [d.version, d.ip].filter(Boolean).join(" · ");

// Only editors in active mode adopt APs: everyone else never loads the panel.
const AdoptionPanel = lazyNamed(
  () => import("../components/Adoption"),
  "AdoptionPanel",
);

export function Overview() {
  const devices = useDevices();
  const events = useEvents({ limit: 12 });
  // Also the client counters: the server counts them, so the overview needs no client list.
  const status = useStatus(true);
  const s = status.data;
  const names = useDeviceNames();
  const canEdit = useCanEdit();
  const active = useActive();
  const cnames = useClientNames();
  const now = useNow();
  const settings = useSettingsState();
  const noSettings = settings.data !== undefined && !settings.data.summary;
  const [startingOver, setStartingOver] = useState(false);

  if (!devices.data) return <QueryNote q={devices} />;
  const list = devices.data;

  return (
    <div className="page">
      {/* Not over stored settings that are unreadable: the banner below says what to do. */}
      {canEdit && noSettings && s && !s.settings_unreadable && <GetStarted />}
      <div className="stats">
        <Stat
          label="Access points"
          value={`${list.filter((d) => d.online).length} / ${list.length}`}
          sub="online"
        />
        {/* Unknown, not zero, while /api/status hasn't answered. */}
        <Stat
          label="Clients"
          value={s ? s.clients_connected : "—"}
          sub={
            s
              ? Object.entries(s.clients_by_band)
                  .map(([r, n]) => `${n} on ${band(r)}`)
                  .join(" · ") || "none connected"
              : ""
          }
        />
        <Stat
          label="Weak signal"
          value={s ? s.clients_weak : "—"}
          sub={s ? `clients below ${dbm(s.weak_signal_dbm)}` : ""}
        />
        <Stat
          label={s?.mode === "shadow" ? "Shadow feed" : "AP reports"}
          value={s ? compact(s.counters.informs) : "—"}
          sub={
            s
              ? `informs since start, ${compact(s.counters.decode_errors)} errors; syslog: ${compact(s.counters.log_errors)} unreadable, ${compact(s.counters.syslog_dropped)} dropped`
              : ""
          }
        />
      </div>

      {/* Spaced as the cards above are; hidden while none of them shows. */}
      <div className="notices">
        {s?.settings_unreadable && (
          <div className="banner banner-high">
            <b>The stored settings are unreadable</b>: apctl runs without
            them. <Link to="/settings#backups">Restore a backup</Link>,{" "}
            <Link to="/settings">import the settings again</Link>, or start
            over with a new site.{" "}
            {canEdit && (
              <button className="btn small" aria-expanded={startingOver} onClick={() => setStartingOver((v) => !v)}>
                Start over…
              </button>
            )}
            {canEdit && startingOver && <NewSite startOver />}
          </div>
        )}
        <ThreatBanner />
        {canEdit && active && (
          <Suspense fallback={null}>
            <AdoptionPanel />
          </Suspense>
        )}
      </div>
      <h2>Access points</h2>
      <div className="cards cards-fill">
        {list.map((d) => (
          <Link key={d.mac} to={`/devices/${d.mac}`} className="card card-link">
            <div className="card-head">
              <Dot ok={d.online} />
              <span className="card-title" title={d.name ?? d.mac}>
                {d.name ?? d.mac}
              </span>
              <span className="muted">{d.model_display ?? d.model}</span>
            </div>
            <div className="kv">
              <span>Clients</span>
              <b>{d.clients}</b>
              <span>CPU</span>
              <span className="meter-row">
                <Meter value={d.cpu} label="CPU" /> {pct(d.cpu)}
              </span>
              <span>Memory</span>
              <span className="meter-row">
                <Meter value={d.mem} label="Memory" /> {pct(d.mem)}
              </span>
              {d.radios
                .filter((r) => r.channel !== null)
                .map((r) => (
                  <RadioRow
                    key={r.radio}
                    band={band(r.radio)}
                    channel={r.channel}
                    bw={r.bw}
                    util={r.cu_total}
                    clients={r.clients}
                  />
                ))}
              <span>Uplink</span>
              <span>{d.uplink ? uplinkText(d.uplink) : "—"}</span>
              <span>Uptime</span>
              <span>{duration(d.uptime)}</span>
            </div>
            <div className="card-foot muted" title={about(d) || undefined}>
              {about(d) && `${about(d)} · `}
              {d.online
                ? `seen ${ago(d.last_seen, now)}`
                : `offline since ${ago(d.last_seen, now)}`}
            </div>
          </Link>
        ))}
      </div>

      <h2>Activity</h2>
      <SiteActivity />
      <div className="grid3">
        <RetryBuckets />
        <Connectivity />
        <DeploymentDensity />
      </div>
      <div className="grid1">
        <ClientQuality />
      </div>
      <div className="grid1">
        <TopTalkers />
      </div>
      <div className="grid1">
        <SiteMulticast />
      </div>

      <h2>
        Recent events{" "}
        <Link to="/events" className="small">
          all events →
        </Link>
      </h2>
      <div className="panel">
        <QueryState q={events}>
          {(data) => (
            <EventList events={data} names={names} clientNames={cnames} />
          )}
        </QueryState>
      </div>
    </div>
  );
}

function RadioRow(p: {
  band: string;
  channel: number | null;
  bw: number | null;
  util: number | null;
  clients: number;
}) {
  return (
    <>
      <span>{p.band}</span>
      <span
        className="meter-row"
        title={`Channel utilisation ${pct(p.util)} · channel ${p.channel ?? "—"}, ${unit(p.bw, "MHz")} · ${p.clients} clients`}
      >
        <Meter value={p.util} label={`${p.band} channel utilisation`} />
        <span className="meter-text">
          ch {p.channel ?? "—"} · {unit(p.bw, "MHz")} · {p.clients}{" "}
          {p.clients === 1 ? "client" : "clients"}
        </span>
      </span>
    </>
  );
}

/** Outside SiteActivity's zoom: dragging across its chart zooms the page all the same. */
function SiteMulticast() {
  const [span, setSpan] = useTimeSpan(86400);
  return (
    <SpanScope span={span} onSpan={setSpan}>
      <MulticastPanel span={span} />
    </SpanScope>
  );
}
