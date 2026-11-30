import { useConnectivity } from "../../api";
import { ms, stageTone, toneClass } from "../../format";
import { useTimeSpan } from "../Chart";
import { BandInsight } from "./shared";

const STAGES = [
  ["association_pct", "Assoc"],
  ["authentication_pct", "Auth"],
  ["dhcp_pct", "DHCP"],
  ["dns_pct", "DNS"],
] as const;

const orDash = (v: number | null) => (v === null ? "—" : ms(v));

export function Connectivity() {
  const [span] = useTimeSpan(86400);
  const c = useConnectivity(span);
  return (
    <BandInsight
      q={c}
      span={span}
      title="Wi-Fi connectivity"
      radios={(d) => Object.keys(d.bands)}
    >
      {(data, band) => {
        const d = data.bands[band];
        return !d || d.attempts === 0 ? (
          <div className="muted small">
            No connection attempts recorded in this range. They come from the
            APs' connection-tracking reports.
          </div>
        ) : (
          <>
            <div className="stages">
              {STAGES.map(([k, label]) => (
                <div
                  key={k}
                  className={`stage-bar ${toneClass(stageTone(d[k]), "fill")}`}
                  title={`${d[k] ?? 0}% of clients got past ${label}`}
                >
                  {label}
                </div>
              ))}
              <div className="stage-success">
                Success{" "}
                <b className={toneClass(stageTone(d.success_pct))}>
                  {d.success_pct ?? 0}%
                </b>
              </div>
            </div>
            <div className="small muted">
              {d.clients} client{d.clients === 1 ? "" : "s"}, {d.attempts}{" "}
              attempt
              {d.attempts === 1 ? "" : "s"}
              {d.failed_clients > 0 &&
                ` · ${d.failed_clients} never connected (stopped at ${Object.entries(
                  d.failed_at,
                )
                  .filter(([, n]) => n > 0)
                  .map(([k, n]) => `${k} ${n}`)
                  .join(", ")})`}
              {d.latency_ms?.total != null &&
                ` · average time to connect ${ms(d.latency_ms.total)} (associate ${orDash(d.latency_ms.association)}, authenticate ${orDash(d.latency_ms.authentication)}, DHCP ${orDash(d.latency_ms.dhcp)}, DNS ${orDash(d.latency_ms.dns)})`}
            </div>
          </>
        );
      }}
    </BandInsight>
  );
}
