import { useClientQuality } from "../../api";
import type { SignalRetries } from "../../api";
import { pct1, retryTone, toneClass } from "../../format";
import { useTimeSpan } from "../Chart";
import { Meter, THead } from "../common";
import { BandInsight } from "./shared";

/**
 * A signal category's range at whole dBm, each holding its upper edge (see
 * `SignalRetries.category`).
 */
const RANGE: Record<SignalRetries["category"], string> = {
  40: "above −40 dBm",
  50: "−40 to −49 dBm",
  60: "−50 to −59 dBm",
  70: "−60 to −69 dBm",
  80: "−70 to −79 dBm",
  90: "−80 dBm and weaker",
};

/** "WIFI_6" as "Wi-Fi 6". */
const generationName = (g: string) => g.replace("WIFI_", "Wi-Fi ");

/**
 * The clients' TX retries by the signal they had, and their satisfaction by
 * Wi-Fi generation, over the range (all APs, or the AP `mac`), as the official
 * controller breaks them down.
 */
export function ClientQuality({ mac }: { mac?: string }) {
  const [span] = useTimeSpan(86400);
  const q = useClientQuality(span, mac);
  return (
    <BandInsight
      q={q}
      span={span}
      title="Clients by signal and Wi-Fi generation"
      radios={(d) => [
        ...d.signal.map((s) => s.radio),
        ...d.generations.map((g) => g.radio),
      ]}
    >
      {(data, band) => {
        const signal = data.signal.filter((s) => s.radio === band);
        const gens = data.generations.filter((g) => g.radio === band);
        if (signal.length === 0 && gens.length === 0)
          return (
            <div className="muted small">
              No client reports with a signal in this range.
            </div>
          );
        return (
          <div className="grid2">
            <table className="table">
              <THead
                columns={[
                  "Signal",
                  ["Time", "Share of the clients' time at this signal"],
                  [
                    "TX retries",
                    "Retries as a share of all transmissions to the clients at this signal",
                  ],
                ]}
              />
              <tbody>
                {signal.map((s) => (
                  <tr key={s.category}>
                    <td>{RANGE[s.category]}</td>
                    <td>
                      <span className="meter-row">
                        <Meter value={s.time_pct} label="Time" />{" "}
                        {pct1(s.time_pct)}
                      </span>
                    </td>
                    <td className={toneClass(retryTone(s.tx_retry_pct))}>
                      {pct1(s.tx_retry_pct)}
                    </td>
                  </tr>
                ))}
                {signal.length === 0 && (
                  <tr>
                    <td colSpan={3} className="muted small">
                      No client was listed with a signal for any time in this
                      range.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            <table className="table">
              <THead
                columns={[
                  "Wi-Fi generation",
                  "Clients",
                  [
                    "Satisfaction",
                    "The clients' average satisfaction over their reports",
                  ],
                ]}
              />
              <tbody>
                {gens.map((g) => (
                  <tr key={g.generation}>
                    <td>{generationName(g.generation)}</td>
                    <td>{g.clients}</td>
                    <td>{g.satisfaction}</td>
                  </tr>
                ))}
                {gens.length === 0 && (
                  <tr>
                    <td colSpan={3} className="muted small">
                      No client of Wi-Fi 4 or newer reported its satisfaction.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        );
      }}
    </BandInsight>
  );
}
