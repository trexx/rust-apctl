import type { DeviceSettings, RadioSettings } from "../../../api";
import { NumberInput, RangeInput, Row, Select, Toggle, binder } from "../form";
import type { Option } from "../form";

/** A radio's editable fields, as the form holds them. */
type RadioForm = {
  radio: string;
  channel: number | "auto";
  ht: number;
  tx_power_mode: string;
  /** dBm; null while the AP decides. */
  tx_power: number | null;
  min_rssi_enabled: boolean;
  min_rssi: number;
  hard_noise_floor_enabled: boolean;
  sens_level_enabled: boolean;
  /** dBm; null while unset (the render then takes −94 dBm, below the −90…−50 the settings accept). */
  sens_level: number | null;
  loadbalance_enabled: boolean;
  /** Null while unset (the AP then keeps its own limit). */
  maxsta: number | null;
  /** Channel AI may change the width. */
  apctl_width_auto: boolean;
};

/** The sensitivity level shown while unset: the weakest the settings accept. */
const SENS_LEVEL = -90;
/** The client limit shown while unset: the official controller's, when it gave a radio load balancing without one. */
const MAXSTA = 30;

/**
 * The form's fields from the settings, with numbers held as text ("36") read
 * as numbers. The width starts at the one the radio runs at (a width set wider
 * than the band or the radio allows is cut to it), so the form offers and
 * keeps the channels the server accepts.
 */
export function radioForm(r: RadioSettings): RadioForm {
  return {
    radio: r.radio,
    channel: r.channel === "auto" ? "auto" : Number(r.channel),
    ht: r.width,
    tx_power_mode: r.tx_power_mode,
    tx_power:
      r.tx_power === null || r.tx_power === "auto" ? null : Number(r.tx_power),
    min_rssi_enabled: r.min_rssi_enabled ?? false,
    min_rssi: r.min_rssi ?? -80,
    hard_noise_floor_enabled: r.hard_noise_floor_enabled ?? false,
    sens_level_enabled: r.sens_level_enabled ?? false,
    sens_level: r.sens_level,
    loadbalance_enabled: r.loadbalance_enabled ?? false,
    maxsta: r.maxsta,
    apctl_width_auto: r.apctl_width_auto ?? false,
  };
}

/** The channels allowed at a width (the form's, which is never wider than the radio can), indoors or in outdoor mode. */
const allowed = (r: RadioSettings, outdoor: boolean, ht: number) =>
  (outdoor ? r.channels_outdoor : r.channels)[String(ht)] ?? [];

/**
 * The width the radio runs at once saved: while Channel AI may change it, the
 * narrower of the one a plan set (`ht_now`) and the one shown (the most it may
 * set), as the server keeps it; else the one shown.
 */
const runsAt = (r: RadioSettings, f: RadioForm) =>
  f.apctl_width_auto && r.ht_now != null ? Math.min(r.ht_now, f.ht) : f.ht;

/** A fixed channel that isn't allowed (at the width it runs at, indoors or out) falls back to auto. */
export const keepAllowed = (
  r: RadioSettings,
  f: RadioForm,
  outdoor: boolean,
): RadioForm =>
  f.channel !== "auto" && !allowed(r, outdoor, runsAt(r, f)).includes(f.channel)
    ? { ...f, channel: "auto" }
    : f;

const POWER: Option<string>[] = [
  ["auto", "Auto"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["custom", "Custom"],
  ["channel_ai", "Channel AI"],
  ["disabled", "Off (radio disabled)"],
];

/** A mode with a power of its own: custom, and Channel AI's (the power it starts from). */
export const hasPower = (mode: string | undefined) =>
  mode === "custom" || mode === "channel_ai";

export function RadioFields({
  r,
  form,
  onChange,
  outdoor,
  d,
}: {
  r: RadioSettings;
  form: RadioForm;
  onChange: (f: RadioForm) => void;
  outdoor: boolean;
  d: DeviceSettings;
}) {
  const set = <K extends keyof RadioForm>(k: K, v: RadioForm[K]) =>
    onChange({ ...form, [k]: v });
  const bind = binder(form, set);
  // The band's widths are the server's channel lists' keys (integer keys come
  // narrowest first), up to the radio's own limit.
  const widths = Object.keys(r.channels)
    .map(Number)
    .filter((w) => w <= r.caps.max_width);
  const legal = allowed(r, outdoor, runsAt(r, form));
  const lo = r.caps.min_txpower;
  const hi = r.caps.max_txpower;
  // Custom power, and the most Channel AI may set, start at the power set, else
  // the most the radio can do (what High gives), so the power shown is the one
  // sent; with none, the AP would stay on auto.
  const setPowerMode = (m: string) =>
    onChange({
      ...form,
      tx_power_mode: m,
      tx_power: hasPower(m) ? (form.tx_power ?? hi) : form.tx_power,
    });
  // Likewise a fixed level or a client limit, turned on while unset, starts at
  // the value shown, so that one is sent rather than the render's default.
  const setSwitch =
    (
      k: "sens_level_enabled" | "loadbalance_enabled",
      v: "sens_level" | "maxsta",
      shown: number,
    ) =>
    (on: boolean) =>
      onChange({ ...form, [k]: on, [v]: on ? (form[v] ?? shown) : form[v] });
  return (
    <>
      <Row label="Channel">
        <Select
          aria-label="Channel width"
          value={form.ht}
          onChange={(w) =>
            onChange(keepAllowed(r, { ...form, ht: w }, outdoor))
          }
          stray={(w) => `${w} MHz`}
          options={widths.map((w) => [w, `${w} MHz`] as const)}
        />
        <Select
          {...bind("channel")}
          stray={(c) => `${c} (not allowed here)`}
          options={[
            ["auto", "Auto"],
            ...legal.map((c) => {
              // DFS is a 5 GHz rule; 6 GHz reuses the channel numbers.
              const dfs = r.radio === "na" && c >= 52 && c <= 144;
              return [c, `${c}${dfs ? " (DFS)" : ""}`] as const;
            }),
          ]}
        />
        {r.radio === "na" && (
          <Toggle
            {...bind("apctl_width_auto")}
            label={`Channel AI may change the width, up to the one set${
              form.apctl_width_auto && r.ht_now != null && r.ht_now !== r.ht
                ? ` (now ${r.ht_now} MHz)`
                : ""
            }`}
          />
        )}
      </Row>
      <Row label="Transmit power">
        <Select
          value={form.tx_power_mode}
          onChange={setPowerMode}
          options={POWER}
        />
        {hasPower(form.tx_power_mode) && (
          <label className="small">
            <NumberInput
              {...bind("tx_power")}
              aria-label={
                form.tx_power_mode === "custom"
                  ? "Custom transmit power"
                  : "Most transmit power"
              }
              fallback={hi}
              min={lo}
              max={hi}
            />{" "}
            dBm ({lo}–{hi})
            {form.tx_power_mode === "channel_ai" &&
              `, the most: Channel AI turns it down from there where your APs contend, and back up${
                r.tx_power_now != null && r.tx_power_mode === "channel_ai"
                  ? ` (now ${r.tx_power_now} dBm)`
                  : ""
              }`}
          </label>
        )}
      </Row>
      <Row label="Minimum signal" hint="disconnect clients weaker than this">
        <Toggle {...bind("min_rssi_enabled")} label="Enabled" />
        {form.min_rssi_enabled && (
          <RangeInput
            {...bind("min_rssi")}
            aria-label="Minimum signal"
            fallback={-80}
            min={-90}
            max={-67}
            unit=" dBm"
          />
        )}
      </Row>
      {r.has_blocker && form.min_rssi_enabled && (
        <Row
          label="Interference blocker"
          hint="ignore signals below the minimum"
        >
          <Toggle {...bind("hard_noise_floor_enabled")} label="Enabled" />
        </Row>
      )}
      {r.has_blocker && (
        <Row
          label="Sensitivity"
          hint="ignore signals weaker than this, instead of deriving it from the minimum signal (not in the official UI)"
        >
          <Toggle
            value={form.sens_level_enabled}
            onChange={setSwitch("sens_level_enabled", "sens_level", SENS_LEVEL)}
            label="Fixed level"
          />
          {form.sens_level_enabled && (
            <RangeInput
              {...bind("sens_level")}
              aria-label="Sensitivity level"
              fallback={SENS_LEVEL}
              min={-90}
              max={-50}
              unit=" dBm"
            />
          )}
        </Row>
      )}
      <Row
        label="Client limit"
        hint="clients this radio accepts (not in the official UI)"
      >
        <Toggle
          value={form.loadbalance_enabled}
          onChange={setSwitch("loadbalance_enabled", "maxsta", MAXSTA)}
          label="Enabled"
        />
        {form.loadbalance_enabled && (
          <label className="small">
            <NumberInput
              {...bind("maxsta")}
              fallback={MAXSTA}
              min={1}
              max={200}
            />{" "}
            clients
          </label>
        )}
      </Row>
      {!d.advanced_features &&
        (form.min_rssi_enabled ||
          form.loadbalance_enabled ||
          form.sens_level_enabled) && (
          <div className="form-warn">
            The site's advanced features are off, so the minimum signal,
            sensitivity and client limit are not sent to the AP.
          </div>
        )}
    </>
  );
}
