import { useState } from "react";
import type { WlanSettings, WlanSettingsList } from "../../../api";
import { useSettingsForm } from "../form";
import { EditorShell } from "../Review";
import {
  badName,
  badRekey,
  needsPassword,
  takesPassword,
  wlanForm,
  wlanPatch,
} from "./form";
import type { Protection, WlanForm } from "./form";
import { Advanced } from "./Advanced";
import { Basics } from "./Basics";
import { Iot } from "./Iot";
import { Mdns } from "./Mdns";
import { Multicast } from "./Multicast";
import { Roaming } from "./Roaming";
import { ScheduleEditor } from "./Schedule";

/** An SSID's editor, or a new SSID's when `wlan` is null. */
export function WlanEditor({
  wlan,
  list,
  onClose,
}: {
  wlan: WlanSettings | null;
  list: WlanSettingsList;
  onClose: () => void;
}) {
  const w = useSettingsForm(() => wlanForm(wlan));
  const { original, form, setForm, bind } = w;
  const [password, setPassword] = useState("");
  /**
   * The server derives PMF from the protection when the save changes it (or
   * turns Force Wi-Fi 4 on, or creates the SSID); otherwise an unset PMF is
   * no change at all.
   */
  const pmfDerives = (x: WlanForm) =>
    !wlan ||
    x.protection !== original.protection ||
    (x.enhanced_iot === true && original.enhanced_iot !== true);
  /** An unset PMF that the server wouldn't derive keeps what it was, so the form shows the truth. */
  const settle = (x: WlanForm): WlanForm =>
    x.pmf_mode === undefined && !pmfDerives(x)
      ? { ...x, pmf_mode: original.pmf_mode }
      : x;
  const setProtection = (p: Protection) =>
    setForm((x) => settle({ ...x, protection: p, pmf_mode: undefined }));
  /**
   * Force Wi-Fi 4 clears what it can't be combined with, as the official UI
   * does. WPA3 and WPA2/WPA3 become WPA2; Open and WPA2 stay, and a security
   * the editor doesn't offer is left to the server, which settles it on save.
   * It sets the bands itself: what `withBand` turned off is no longer its to
   * put back.
   */
  const setIot = (on: boolean) =>
    setForm((x) =>
      settle({
        ...x,
        enhanced_iot: on,
        ...(on && {
          wlan_bands: ["2g"],
          protection:
            x.protection === "wpa3" || x.protection === "wpa2_wpa3"
              ? "wpa2"
              : x.protection,
          pmf_mode: undefined,
          fast_roaming_enabled: false,
          wpa3_fast_roaming: false,
          bss_transition: false,
          proxy_arp: false,
          no2ghz_oui: false,
          group_rekey: 0,
          dtim_mode: "default",
          advertise_device_name_in_beacon: false,
          dns_assistance_mode: "off",
          roaming_assistant_na_enabled: false,
          bandOff: undefined,
        }),
      }),
    );
  const patch = wlanPatch(form, wlan ? w.changes() : null);
  // Only while its field shows: an open, Enhanced Open or Enterprise SSID takes none.
  if (password && takesPassword(form.protection, wlan))
    patch.passphrase = password;
  const section = { w, list };
  return (
    <EditorShell
      target={{ kind: "wlan", id: wlan?.id ?? null }}
      patch={patch}
      invalid={
        badName(w, !wlan) ||
        badRekey(w) ||
        needsPassword(form.protection, wlan, password)
      }
      onClose={onClose}
    >
      <Basics
        {...section}
        wlan={wlan}
        password={password}
        setPassword={setPassword}
        setProtection={setProtection}
      />
      <ScheduleEditor {...bind("schedule_with_duration")} />
      <Roaming {...section} />
      <Iot w={w} setIot={setIot} />
      <Mdns {...section} />
      <Multicast {...section} />
      <Advanced {...section} pmfDerives={pmfDerives(form)} />
    </EditorShell>
  );
}
