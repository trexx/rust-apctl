import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { cachedActivityBands, useSiteActivity } from "../../api";
import { bytes, pct, rate, whole } from "../../format";
import { COLORS, Chart, RangePicker, useTimeSpan } from "../Chart";
import { QueryState, Segmented } from "../common";
import { SpanScope } from "../span";
import { BandPicker } from "./shared";

const VIEWS = [
  ["activity", "Activity"],
  ["airtime", "Airtime"],
] as const;

/** Site-wide Wi-Fi activity and airtime, the first thing on the overview. */
export function SiteActivity() {
  const [view, setView] = useState<"activity" | "airtime">("activity");
  const [range, setRange] = useTimeSpan(86400);
  const [band, setBand] = useState("all");
  // The bands the last answer had (its SSIDs' in the window, whichever band it
  // is of): the picker keeps them while another band's answer loads. Before
  // the first, those of the newest answer cached, else the two every site has.
  const qc = useQueryClient();
  const [bands, setBands] = useState<string[]>(
    () => cachedActivityBands(qc) ?? ["ng", "na"],
  );
  const a = useSiteActivity(range, band);
  const got = a.data?.bands;
  if (got && got.join() !== bands.join()) setBands(got);
  // A band picked that the window no longer has (another range) is "all" again.
  if (band !== "all" && got && !got.includes(band)) setBand("all");
  return (
    <SpanScope span={range} onSpan={setRange}>
      <div className="panel">
        <div className="panel-head">
          <Segmented
            label="View"
            options={VIEWS}
            value={view}
            onChange={setView}
          />
          <BandPicker radios={bands} value={band} onChange={setBand} />
          <span className="spacer" />
          <RangePicker value={range} onChange={setRange} />
        </div>
        <QueryState q={a}>
          {({ activity, airtime }) =>
            view === "activity" ? (
              <>
                <Chart
                  title="Wi-Fi traffic"
                  ts={activity.ts}
                  height={200}
                  format={rate}
                  formatRight={whole}
                  series={[
                    {
                      label: "Download",
                      values: activity.download_bps,
                      color: COLORS.blue,
                      fill: true,
                      summary: bytes(activity.download_bytes),
                    },
                    {
                      label: "Upload",
                      values: activity.upload_bps,
                      color: COLORS.purple,
                      summary: bytes(activity.upload_bytes),
                    },
                    {
                      label: "Clients",
                      values: activity.clients,
                      color: COLORS.green,
                      right: true,
                      dashed: true,
                    },
                  ]}
                />
                <Chart
                  title="TX retries and multicast"
                  ts={activity.ts}
                  height={120}
                  min={0}
                  format={pct}
                  series={[
                    {
                      label: "TX retries",
                      values: activity.tx_retry_pct,
                      color: COLORS.orange,
                    },
                    {
                      label: "Multicast + broadcast share",
                      values: activity.multicast_pct,
                      color: COLORS.teal,
                      dashed: true,
                    },
                  ]}
                />
              </>
            ) : (
              <Chart
                title="Airtime (channel utilisation, average across radios)"
                ts={airtime.ts}
                height={240}
                min={0}
                format={pct}
                series={[
                  {
                    label: "Total",
                    values: airtime.total,
                    color: COLORS.orange,
                    fill: true,
                  },
                  {
                    label: "Own traffic",
                    values: airtime.own_traffic,
                    color: COLORS.blue,
                  },
                  {
                    label: "External interference",
                    values: airtime.external_interference,
                    color: COLORS.red,
                  },
                ]}
              />
            )
          }
        </QueryState>
      </div>
    </SpanScope>
  );
}
