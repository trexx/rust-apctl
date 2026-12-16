import { Link } from "react-router";
import {
  applyChannelPlan,
  keys,
  runChannelAi,
  saveChannelAi,
  startScan,
  useActive,
  useCanEdit,
  useChannelAi,
  useDeviceNames,
  useDeviceNamesQuery,
  useEvents,
} from "../api";
import type { ChannelPlanResult } from "../api";
import { band as bandName, clock, hhmm, useNow } from "../format";
import {
  DFS_INFO,
  EventList,
  InfoLink,
  Outcome,
  QueryNote,
  SHADOW_NOTE,
  QueryState,
  Toggle,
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

/** Quick scan / Apply plan for one band's channel plan. */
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
              : `Each AP measures this band's channels at ${band === "ng" ? 20 : 80} MHz; clients stay connected`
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
              : "Quick scan"}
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
        why={active === false ? SHADOW_NOTE : null}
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

/** Channel AI: the nightly optimisation's settings and Run now (its runs: `ChannelAiRuns`). */
export function ChannelAiPanel() {
  const ai = useChannelAi();
  const apNames = useDeviceNamesQuery();
  const canEdit = useCanEdit();
  const active = useActive();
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
            : "schedule off"}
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
        Moves APs to clearer channels each night, and tunes width and power
        where allowed.{" "}
        {active === false && `${SHADOW_NOTE} `}
        <a
          href="https://github.com/trexx/rust-apctl/wiki/About-Channel-AI"
          target="_blank"
          rel="noreferrer"
        >
          How it decides
        </a>
      </p>
      <div className="settings-form">
        <Row
          label="Schedule"
          hint="every night"
          on={{
            value: s.enabled,
            disabled: !can,
            onChange: (enabled) => save({ enabled }),
          }}
        >
          <Select
            aria-label="Hour"
            value={s.hour}
            options={hours(s.minute)}
            disabled={!can || !s.enabled}
            onChange={(hour) => save({ hour })}
          />
        </Row>
        <Row label="Bands" hint="for the schedule and Run now">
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
          <span className="with-info">
            <Toggle
              value={s.dfs}
              disabled={!can}
              onChange={(dfs) => save({ dfs })}
              label="DFS channels"
            />
            <InfoLink href={DFS_INFO} label="What DFS channels are" />
          </span>
        </Row>
        <Row
          label="5 GHz widths"
          hint="applied to radios whose width Channel AI may change; suggested for the rest"
          on={{
            value: s.suggest_width,
            disabled: !can,
            onChange: (suggest_width) => save({ suggest_width }),
          }}
        >
          {/* Shown while off too, greyed out. */}
          {WIDTHS.map((w) => (
            <Toggle
              key={w}
              value={s.widths.includes(w)}
              // At least one stays.
              disabled={
                !can ||
                !s.suggest_width ||
                (s.widths.length === 1 && s.widths[0] === w)
              }
              onChange={(on) => save({ widths: toggled(s.widths, w, on) })}
              label={`${w} MHz`}
            />
          ))}
        </Row>
        <Row
          label="Transmit power"
          hint="set on radios whose power mode is Channel AI; suggested for the rest"
          on={{
            value: s.suggest_power,
            disabled: !can,
            onChange: (suggest_power) => save({ suggest_power }),
          }}
        >
          <Select
            aria-label="Least power"
            value={s.power_min}
            disabled={!can || !s.suggest_power}
            onChange={(power_min) => save({ power_min })}
            stray={(p) => `not under ${p} dBm`}
            options={LEAST_POWER.map(
              (p) => [p, `not under ${p} dBm`] as const,
            )}
          />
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
    </div>
  );
}

/** Channel AI's latest runs, as the event lists show them (each says why a plan wasn't applied). */
export function ChannelAiRuns() {
  const runs = useEvents({ kind: "channel_plan", limit: 10 });
  const names = useDeviceNames();
  return (
    <div className="panel">
      <div className="panel-head">
        <b>Recent runs</b>
        <span className="muted small">
          Channel AI's plans, nightly and Run now
        </span>
        <span className="spacer" />
        <Link to="/events?kind=channel_plan" className="small">
          all runs →
        </Link>
      </div>
      <QueryState q={runs}>
        {(data) => (
          <EventList events={data} names={names} showDevice={false} />
        )}
      </QueryState>
    </div>
  );
}
