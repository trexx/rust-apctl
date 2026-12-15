import {
  applyChannelPlan,
  keys,
  runChannelAi,
  saveChannelAi,
  startScan,
  useActive,
  useCanEdit,
  useChannelAi,
  useDeviceNamesQuery,
  useEvents,
} from "../api";
import type { ChannelPlanResult } from "../api";
import { band as bandName, clock, hhmm, useNow } from "../format";
import {
  Outcome,
  QueryNote,
  QueryState,
  Toggle,
  eventText,
  useRunner,
} from "./common";
import { ApChecklist, Row, Select, toggled } from "./settings/form";

/**
 * Runs Channel AI actions. The settings checkboxes each send a patch built
 * from the current settings, so `busy` lasts until the refetched settings are
 * in: a second click can't send a patch built from stale ones. (Event lists
 * refetch when the change's event arrives.)
 */
const useRun = () =>
  useRunner([keys.channelAi(), keys.rfPlan(), keys.rfRadios()]);

/** Scan now / Apply plan for one band's channel plan. */
export function PlanActions({
  band,
  plan,
}: {
  band: string;
  plan: ChannelPlanResult | undefined;
}) {
  const ai = useChannelAi();
  const canEdit = useCanEdit();
  const active = useActive();
  const { busy, msg, run } = useRun();
  if (!canEdit || !ai.data) return null;
  const scanning = ai.data.scans.filter((s) => s.band === band);
  // A run scans each band itself, and the server refuses a scan meanwhile.
  const running = ai.data.running;
  const changes = (plan?.plan ?? [])
    .filter((p) => p.change || p.suggested_power !== null)
    .map((p) => ({
      mac: p.mac,
      name: p.name,
      from: p.current_channel,
      // An AP the plan does not move keeps its channel, whichever a plan names its block by.
      to: p.change ? p.suggested_channel : p.current_channel,
      // Only for an AP the plan moves and whose width it may change, where the plan's is
      // not the one set (the one reported may differ from it): power alone changes none.
      width:
        p.change && p.width_auto && p.suggested_width !== p.set_width
          ? p.suggested_width
          : null,
      power: p.suggested_power,
    }))
    // Nothing to write: the same channel, at the width set, at the power it has.
    .filter((c) => c.from !== c.to || c.width !== null || c.power !== null);
  const say = (c: (typeof changes)[number]) => {
    const parts = [
      c.from !== c.to || c.width !== null ? `to channel ${c.to}` : "",
      c.width !== null ? `at ${c.width} MHz` : "",
      c.power !== null ? `at ${c.power} dBm` : "",
    ];
    return `${c.name ?? c.mac} ${parts.filter(Boolean).join(" ")}`;
  };
  return (
    <div className="actions">
      <div className="actions-row">
        <button
          className="btn small"
          disabled={!active || busy || running || scanning.length > 0}
          title={
            running
              ? "Channel AI is running: it scans each band itself"
              : "Each AP briefly listens on every channel of this band"
          }
          onClick={() =>
            void run(
              async () =>
                `${(await startScan(band)).scanning.length} APs scanning; the plan updates when they finish.`,
            )
          }
        >
          {scanning.length > 0
            ? `Scanning (${scanning.length} APs)…`
            : running
              ? "Channel AI is running…"
              : "Scan now"}
        </button>
        <button
          className="btn small primary"
          disabled={!active || busy || changes.length === 0}
          onClick={() =>
            window.confirm(
              `Set ${changes.map(say).join(", ")}? Clients reconnect briefly.`,
            ) &&
            void run(async () => {
              const { applied } = await applyChannelPlan(band, changes);
              return applied === 1
                ? "1 AP gets the new channel with its next report."
                : `${applied} APs get the new channel with their next report.`;
            })
          }
        >
          Apply plan
        </button>
      </div>
      <Outcome
        msg={msg}
        why={
          active === false
            ? "Scanning and applying work after the cutover."
            : null
        }
      />
    </div>
  );
}

/** The least power (dBm) Channel AI may set, to choose from (a radio's own least still holds). */
const LEAST_POWER = Array.from({ length: 15 }, (_, i) => i + 6);

/** The 5 GHz widths Channel AI may give an AP. */
const WIDTHS = [20, 40, 80, 160];

/** The hours to choose from, at the setting's minute (an imported one keeps it). */
const hours = (minute: number) =>
  Array.from({ length: 24 }, (_, h) => [h, hhmm(h * 60 + minute)] as const);

/** Channel AI: the nightly optimisation's settings, Run now, recent runs. */
export function ChannelAiPanel() {
  const ai = useChannelAi();
  const apNames = useDeviceNamesQuery();
  const canEdit = useCanEdit();
  const active = useActive();
  const runs = useEvents({ kind: "channel_plan", limit: 10 });
  const { busy, msg, run } = useRun();
  const now = useNow();
  if (!ai.data) return <QueryNote q={ai} panel />;
  const d = ai.data;
  const s = d.settings;
  const can = !!active && canEdit && !busy;
  const save = (patch: Record<string, unknown>) =>
    void run(async () => (await saveChannelAi(patch)).what);
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Channel AI</b>
        <span className="muted small">
          {s.enabled
            ? `nightly at ${hhmm(s.hour * 60 + s.minute)} ${d.timezone ?? "UTC"}`
            : "nightly optimisation off"}
          {active && d.next_run ? ` · next ${clock(d.next_run, now)}` : ""}
        </span>
        <span className="spacer" />
        {canEdit && (
          <button
            className="btn small"
            disabled={!can || d.running}
            title="Scan, plan and apply now"
            onClick={() =>
              window.confirm(
                "Scan and move APs to better channels now? APs that move drop their clients for a moment.",
              ) &&
              void run(
                () => runChannelAi(),
                "Running: band by band, the APs scan first (up to two minutes a band, longer if a scan is already going), then the plan is applied if it is clearly better.",
              )
            }
          >
            {d.running ? "Running…" : "Run now"}
          </button>
        )}
      </div>
      <p className="muted small">
        Each night every AP scans its bands, then APs move to clearly better
        channels among the ones allowed below, when the plan as a whole is
        better by more than 10%. An AP keeps its width unless widths are
        suggested below and Channel AI may change its width (in its radio
        settings): then never wider than the width set there. With widths not
        suggested, one it narrowed goes back to that width when it can.
        With power suggested, a radio whose power mode is Channel AI (in its
        radio settings) is turned down, 3 dB a night at most and not under the
        least below, while it and another of your APs on its channel, both busy
        5% of the time or more, hear each other at −82 dBm or louder: at most
        6 dB under the most set for it, and no further under it than its
        weakest regular client is over 9 dB above the radio's minimum signal
        (−80 dBm when unset), as every dB lowered is one less its clients hear.
        It is turned back up, towards that most, while no such AP would then
        hear it within 3 dB of that. An AP on a channel no longer
        allowed moves regardless. APs on a wireless uplink, excluded APs, APs
        being upgraded and, on 2.4 GHz, APs broadcasting an SSID locked to
        channel 6 keep their channel, even one no longer allowed.
        {active === false &&
          " In shadow mode your current controller does this; apctl takes over after the cutover."}
      </p>
      <div className="settings-form">
        <Row label="Nightly">
          <Toggle
            value={s.enabled}
            disabled={!can}
            onChange={(enabled) => save({ enabled })}
            label="Enabled"
          />
          <Select
            aria-label="Hour"
            value={s.hour}
            options={hours(s.minute)}
            disabled={!can}
            onChange={(hour) => save({ hour })}
          />
          {(["ng", "na"] as const).map((b) => (
            <Toggle
              key={b}
              value={s.radios.includes(b)}
              disabled={!can}
              onChange={(on) => save({ radios: toggled(s.radios, b, on) })}
              label={bandName(b)}
            />
          ))}
        </Row>
        <Row label="Allowed channels" hint="your country, minus the blacklist">
          <span className="small">
            2.4 GHz: {d.allowed.ng?.join(", ") ?? "any"}
          </span>
          <span className="small">
            5 GHz: {d.allowed.na?.join(", ") ?? "any"}
          </span>
          <Toggle
            value={s.dfs}
            disabled={!can}
            onChange={(dfs) => save({ dfs })}
            label="DFS channels (radar can force an AP off them)"
          />
        </Row>
        <Row
          label="5 GHz widths"
          hint="applied to radios whose width Channel AI may change; suggested for the rest"
        >
          <Toggle
            value={s.suggest_width}
            disabled={!can}
            onChange={(suggest_width) => save({ suggest_width })}
            label="Suggest widths"
          />
          {s.suggest_width &&
            WIDTHS.map((w) => (
              <Toggle
                key={w}
                value={s.widths.includes(w)}
                // At least one stays.
                disabled={!can || (s.widths.length === 1 && s.widths[0] === w)}
                onChange={(on) => save({ widths: toggled(s.widths, w, on) })}
                label={`${w} MHz`}
              />
            ))}
        </Row>
        <Row
          label="Transmit power"
          hint="set on radios whose power mode is Channel AI; suggested for the rest"
        >
          <Toggle
            value={s.suggest_power}
            disabled={!can}
            onChange={(suggest_power) => save({ suggest_power })}
            label="Suggest power"
          />
          {s.suggest_power && (
            <Select
              aria-label="Least power"
              value={s.power_min}
              disabled={!can}
              onChange={(power_min) => save({ power_min })}
              stray={(p) => `not under ${p} dBm`}
              options={LEAST_POWER.map(
                (p) => [p, `not under ${p} dBm`] as const,
              )}
            />
          )}
        </Row>
        <Row label="Excluded APs">
          {/* Once the APs are known: until then, every excluded AP would show as unknown. */}
          <QueryState q={apNames}>
            {(names) => (
              <ApChecklist
                aps={Object.entries(names).map(([mac, name]) => ({
                  mac,
                  name,
                }))}
                value={s.exclude_devices}
                disabled={!can}
                onChange={(v) => save({ exclude_devices: v })}
              />
            )}
          </QueryState>
        </Row>
      </div>
      <Outcome msg={msg} />
      <div className="small">
        <b>Recent runs</b>
        <QueryState q={runs}>
          {(data) =>
            data.length === 0 ? (
              <div className="muted">None yet.</div>
            ) : (
              <ul className="plain-list">
                {/* The event lists' own text, which says why a plan wasn't applied. */}
                {data.map((e) => (
                  <li key={e.id}>
                    <span className="muted nowrap">{clock(e.ts, now)}</span>{" "}
                    {eventText(e, apNames.data ?? {}).detail}
                  </li>
                ))}
              </ul>
            )
          }
        </QueryState>
      </div>
    </div>
  );
}
