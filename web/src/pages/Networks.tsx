import { Suspense } from "react";
import { Link } from "react-router";
import { useWlans } from "../api";
import type { Wlan } from "../api";
import {
  band,
  bytes,
  compact,
  experienceTone,
  multicastTone,
  pct1,
  rate,
  retryTone,
  spanText,
  toneClass,
  whole,
} from "../format";
import { COLORS, Chart, SpanPage, useTimeSpan } from "../components/Chart";
import { QueryState, Signal } from "../components/common";
import { lazyNamed } from "../lazy";

// The settings panels load on demand, after the page's own figures.
const WlanSettingsPanel = lazyNamed(
  () => import("../components/settings/wlan/WlanSettingsPanel"),
  "WlanSettingsPanel",
);
const SpeedLimitsPanel = lazyNamed(
  () => import("../components/settings/speedLimits"),
  "SpeedLimitsPanel",
);

/** The SSID's security and other settings, as chips. */
function SecurityChips({ w }: { w: Wlan }) {
  const s = w.settings;
  // The settings say one thing, the APs broadcast another (e.g. WPA3 enabled but not advertised).
  const wpa3 = (x: string) => /wpa3/i.test(x);
  const open = (x: string) => /open|none/i.test(x);
  const differs =
    !!s &&
    !!w.security_on_air &&
    (wpa3(s.security) !== wpa3(w.security_on_air) ||
      open(s.security) !== open(w.security_on_air));
  return (
    <div className="chips-row small">
      {s ? (
        <>
          <span className="tag" title="From the imported controller settings">
            {s.security}
          </span>
          {s.network && <span className="tag">network {s.network}</span>}
          {s.vlan !== null && <span className="tag">VLAN {s.vlan}</span>}
          {s.hidden && <span className="tag">hidden</span>}
          {s.guest && <span className="tag">guest</span>}
          {s.fast_roaming && <span className="tag">fast roaming</span>}
          {s.bss_transition && <span className="tag">BSS transition</span>}
          {!s.enabled && <span className="tag tag-bad">disabled</span>}
        </>
      ) : (
        <span className="muted">Settings not imported</span>
      )}
      {w.security_on_air && (
        <span
          className={`tag ${differs ? "tag-warn" : ""}`}
          title="As your APs hear it broadcast"
        >
          on air: {w.security_on_air}
        </span>
      )}
    </div>
  );
}

function WlanPanel({ w }: { w: Wlan }) {
  return (
    <div className="panel">
      <div className="panel-head">
        <b>{w.essid}</b>
        <span className="muted small">
          {w.bands.map(band).join(" + ") || "not broadcast now"}
        </span>
        <span className="spacer" />
        <span className="small">
          on{" "}
          {w.broadcast.map((b, i) => (
            <span key={b.bssid}>
              {i > 0 && ", "}
              <Link to={`/devices/${b.ap}`}>{b.name ?? b.ap}</Link>
              <span className="muted">
                {" "}
                ({band(b.radio)} ch {b.channel})
              </span>
            </span>
          ))}
        </span>
      </div>
      <SecurityChips w={w} />
      <div className="wlan-stats">
        <div>
          <div className="muted small">Clients</div>
          <b>{w.clients}</b>{" "}
          <span className="muted small">now · {w.peak_clients} peak</span>
        </div>
        <div>
          <div
            className="muted small"
            title="Average of its SSIDs' Wi-Fi experience scores, now"
          >
            Experience
          </div>
          <b className={toneClass(experienceTone(w.satisfaction))}>
            {w.satisfaction ?? "—"}
          </b>{" "}
          <span className="muted small">
            now · {w.satisfaction_avg ?? "—"} avg
          </span>
        </div>
        <div>
          <div className="muted small">Client signal</div>
          <Signal dbm={w.signal_avg} />
        </div>
        <div>
          <div className="muted small">Traffic</div>
          <b>↓ {bytes(w.download_bytes)}</b>{" "}
          <span className="muted small">↑ {bytes(w.upload_bytes)}</span>
        </div>
        <div>
          <div className="muted small">TX retries</div>
          <b className={toneClass(retryTone(w.tx_retry_pct))}>
            {pct1(w.tx_retry_pct)}
          </b>
        </div>
        <div>
          <div className="muted small">Multicast + broadcast</div>
          <b className={toneClass(multicastTone(w.multicast_pct))}>
            {pct1(w.multicast_pct)}
          </b>
          <span className="muted small"> of packets</span>
        </div>
        {!!w.filter_rejections && (
          <div>
            <div
              className="muted small"
              title="Times the APs ignored or refused a device by this SSID's MAC filter, a block or a lock to another AP. Devices that only pass by count too: a refused attempt to join is an event."
            >
              MAC filter
            </div>
            <b>{compact(w.filter_rejections)}</b>{" "}
            <span className="muted small">turned away</span>
          </div>
        )}
      </div>
      <div className="grid2">
        <Chart
          title="Clients"
          ts={w.series.ts}
          height={120}
          min={0}
          format={whole}
          series={[
            {
              label: "Clients",
              values: w.series.clients,
              color: COLORS.green,
              fill: true,
            },
          ]}
        />
        <Chart
          title="Traffic"
          ts={w.series.ts}
          height={120}
          format={rate}
          series={[
            {
              label: "To clients",
              values: w.series.download_bps,
              color: COLORS.blue,
              fill: true,
              summary: bytes(w.download_bytes),
            },
            {
              label: "From clients",
              values: w.series.upload_bps,
              color: COLORS.purple,
              summary: bytes(w.upload_bytes),
            },
          ]}
        />
      </div>
    </div>
  );
}

export function Networks() {
  const [span, setSpan] = useTimeSpan(86400);
  const w = useWlans(span);
  return (
    <SpanPage
      span={span}
      onSpan={setSpan}
      head={
        <>
          <h1>Wi-Fi networks</h1>
          <span className="muted small">{spanText(span)}</span>
        </>
      }
    >
      <Suspense fallback={null}>
        <WlanSettingsPanel />
        <SpeedLimitsPanel />
      </Suspense>
      <QueryState q={w}>
        {({ wlans }) =>
          wlans.length === 0 ? (
            <div className="muted">No networks seen yet.</div>
          ) : (
            <div className="stack">
              {wlans.map((x) => (
                <WlanPanel key={x.essid} w={x} />
              ))}
            </div>
          )
        }
      </QueryState>
    </SpanPage>
  );
}
