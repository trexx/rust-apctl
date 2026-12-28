import type { WlanSettingsList } from "../../../api";
import { band } from "../../../format";
import { BAND_RADIO } from "./form";

/**
 * Names the APs chosen to broadcast this SSID whose radio is switched off on
 * one of its bands: choosing the AP doesn't turn its radio on.
 */
export function RadiosOff({
  bands,
  aps,
  list,
}: {
  bands: string[];
  aps: string[] | null;
  list: WlanSettingsList;
}) {
  const from = aps ?? list.aps.map((a) => a.mac);
  const name = (m: string) => list.aps.find((a) => a.mac === m)?.name ?? m;
  return bands.map((b) => {
    const radio = BAND_RADIO[b] ?? b;
    const off = (list.radios_off[radio] ?? []).filter((m) => from.includes(m));
    if (off.length === 0) return null;
    const one = off.length === 1;
    return (
      <div key={b} className="form-warn">
        The {band(radio)} radio is off on {off.map(name).join(", ")}:{" "}
        {one ? "it won't" : "they won't"} broadcast this SSID on {band(radio)}{" "}
        until you turn it on, with Transmit power in the AP&apos;s settings.
      </div>
    );
  });
}
