import type { WlanFields, WlanSettings, WlanSettingsList } from "../../../api";
import { toggled } from "../form";
import type { Fields, Option, SettingsForm } from "../form";

export type Protection = WlanSettings["protection"];
export type PmfMode = NonNullable<WlanFields["pmf_mode"]>;

/**
 * An SSID's fields as the form holds them (all of them: those it doesn't edit
 * ride along unchanged), and `bandOff`, the editor's own (never sent): what
 * `withBand` turned off, with the values it had, to put back.
 */
export type WlanForm = WlanFields & {
  bandOff?: Partial<
    Pick<
      WlanFields,
      "no2ghz_oui" | "iot_channel_lock" | "iot_dtim_lock" | "dtim_ng"
    >
  >;
};

/**
 * The form's fields for an SSID, or a new one's when `w` is null: with the
 * values the server creates it with where a control's own fallback differs
 * (create_wlan), so the form shows and sends what will be created.
 */
export function wlanForm(w: WlanSettings | null): WlanForm {
  if (!w)
    return {
      name: "",
      enabled: true,
      protection: "wpa2_wpa3",
      wlan_bands: ["2g", "5g"],
      aps: null,
      bss_transition: true,
      no2ghz_oui: true,
      group_rekey: 0,
      // Unset, client isolation follows Guest; a new SSID has it off.
      l2_isolation: false,
      // Their controls have no fallback (a stored SSID's view always has
      // them, as the APs read them): a new SSID is created with these.
      minrate_setting_preference: "auto",
      mac_filter_policy: "allow",
    };
  const {
    id: _id,
    editable: _e,
    has_passphrase: _h,
    psk: _p,
    security: _s,
    ...rest
  } = w;
  return rest;
}

/** An SSID name's length as the server counts it: UTF-8 bytes (an accented letter takes 2, most emoji 4). */
export const nameBytes = (name: string) =>
  new TextEncoder().encode(name.trim()).length;

/**
 * A name the server refuses (1 to 32 bytes once trimmed): a new SSID's
 * always, a stored one's only when changed, as only then is it sent.
 */
export function badName(
  { form, original }: SettingsForm<WlanForm>,
  isNew: boolean,
) {
  const n = nameBytes(form.name);
  return (isNew || form.name !== original.name) && (n === 0 || n > 32);
}

/**
 * A group rekey the server refuses (it takes off, 0, or 60 to 86400 seconds),
 * set in this editor: a stored one is not sent unless changed.
 */
export function badRekey({ form, original }: SettingsForm<WlanForm>) {
  const n = form.group_rekey ?? 0;
  return n !== original.group_rekey && n > 0 && n < 60;
}

/**
 * The DTIM lock set to `on`: on holds the 2.4 GHz DTIM at 3, off puts back
 * the one the editor opened with.
 */
export const withDtimLock = (
  x: WlanForm,
  on: boolean,
  original: WlanForm,
): WlanForm => ({
  ...x,
  iot_dtim_lock: on,
  dtim_ng: on ? 3 : original.dtim_ng,
});

const dualBand = (bands: string[]) =>
  bands.includes("2g") && bands.includes("5g");

/**
 * Band `b` added or removed, with what needs the bands going off with them
 * (the server refuses them otherwise): band steering unless the bands are
 * 2.4 and 5 GHz, the IoT locks without 2.4 GHz. Only a switch that is on is
 * turned off, so an unset one stays unset and out of the patch. What it turns
 * off it notes in `bandOff`, and puts back when the bands it needs come back:
 * so unticking and re-ticking a band changes nothing, and a switch the user
 * turned off stays off.
 */
export function withBand(
  x: WlanForm,
  b: string,
  on: boolean,
  original: WlanForm,
): WlanForm {
  const was = x.wlan_bands ?? [];
  const bands = toggled(was, b, on);
  const off = { ...x.bandOff };
  let next: WlanForm = { ...x, wlan_bands: bands };
  if (!dualBand(bands)) {
    if (x.no2ghz_oui === true) {
      next.no2ghz_oui = false;
      off.no2ghz_oui = true;
    }
  } else if (off.no2ghz_oui) {
    next.no2ghz_oui = true;
    delete off.no2ghz_oui;
  }
  if (!bands.includes("2g")) {
    if (x.iot_channel_lock === true) {
      next.iot_channel_lock = false;
      off.iot_channel_lock = true;
    }
    if (x.iot_dtim_lock === true) {
      next = withDtimLock(next, false, original);
      off.iot_dtim_lock = true;
      off.dtim_ng = x.dtim_ng;
    }
  } else {
    if (off.iot_channel_lock) {
      next.iot_channel_lock = true;
      delete off.iot_channel_lock;
    }
    if (off.iot_dtim_lock) {
      next = { ...next, iot_dtim_lock: true, dtim_ng: off.dtim_ng };
      delete off.iot_dtim_lock;
      delete off.dtim_ng;
    }
  }
  next.bandOff = Object.keys(off).length ? off : undefined;
  return next;
}

/**
 * The fields the form hides behind a switch or a mode: a value typed and then
 * hidden is not sent (see `wlanPatch`).
 */
export function hiddenFields(f: WlanForm): (keyof WlanForm)[] {
  const out: (keyof WlanForm)[] = [];
  if (f.dns_assistance_mode !== "manual") out.push("dns_assistance_servers");
  if (f.mac_filter_enabled !== true)
    out.push("mac_filter_policy", "mac_filter_list");
  if (f.mdns_proxy_mode !== "custom") out.push("mdns_proxy_custom");
  return out;
}

/**
 * What saving the form sends: a stored SSID's `changes`, or the whole form of
 * a new one (`changes` null), without the editor's own `bandOff`. A hidden
 * field (`hiddenFields`) sends nothing typed in it: a stored SSID's keeps what
 * it has, and a new one's is created with a new SSID's value
 * (`wlanForm(null)`), so a filter turned on later still starts at "allow".
 */
export function wlanPatch(form: WlanForm, changes: Fields | null): Fields {
  const patch: Fields = changes ?? { ...form };
  const fresh: Fields = changes ? {} : { ...wlanForm(null) };
  for (const k of hiddenFields(form)) {
    if (k in fresh) patch[k] = fresh[k];
    else delete patch[k];
  }
  delete patch.bandOff;
  return patch;
}

/** What each section of the SSID editor gets. */
export interface WlanSection {
  w: SettingsForm<WlanForm>;
  list: WlanSettingsList;
}

/**
 * Whether the SSID takes a password: with a Personal choice, or, when its
 * security is one the editor doesn't offer (null), as the stored one does.
 */
export const takesPassword = (p: Protection, wlan: WlanSettings | null) =>
  p === null ? wlan?.psk === true : p !== "open";

/**
 * A password needed and not typed: the SSID takes one and has none stored
 * (a new one, or one switched from open), which the server refuses.
 */
export const needsPassword = (
  p: Protection,
  wlan: WlanSettings | null,
  password: string,
) => takesPassword(p, wlan) && !password && !wlan?.has_passphrase;

export const PROTECTION: Option<NonNullable<Protection>>[] = [
  ["wpa2_wpa3", "WPA2/WPA3 Personal"],
  ["wpa2", "WPA2 Personal"],
  ["wpa3", "WPA3 Personal"],
  ["open", "Open (no password)"],
];

/** The SSID's bands (`2g`, `5g`, `6g`) as radio names, for `band()`. */
export const BAND_RADIO: Record<string, string> = {
  "2g": "ng",
  "5g": "na",
  "6g": "6e",
};
