import { useEffect } from "react";
import { hashKey, keepPreviousData, replaceEqualDeep, useQuery, useQueryClient } from "@tanstack/react-query";
import type { QueryClient, QueryKey } from "@tanstack/react-query";
import { canonicalMac } from "./format";

export type Mac = string;

export interface RadioSummary {
  radio: string;
  channel: number | null;
  bw: number | null;
  cu_total: number | null;
  clients: number;
}

export interface DeviceSummary {
  mac: Mac;
  name: string | null;
  model: string | null;
  model_display: string | null;
  version: string | null;
  ip: string | null;
  online: boolean;
  last_seen: number;
  uptime: number | null;
  cpu: number | null;
  mem: number | null;
  clients: number;
  uplink: { speed: number | null; up: boolean | null; full_duplex: boolean | null } | null;
  radios: RadioSummary[];
}

export interface ClientSample {
  mac: Mac;
  ap_mac: Mac;
  essid: string | null;
  radio: string | null;
  channel: number | null;
  hostname: string | null;
  ip: string | null;
  signal: number | null;
  noise: number | null;
  tx_rate: number | null;
  rx_rate: number | null;
  tx_bytes: number | null;
  rx_bytes: number | null;
  uptime: number | null;
  satisfaction: number | null;
  nss: number | null;
  wifi_gen: string | null;
  multicast: Multicast | null;
  /** In power-save mode at the AP's last look. */
  power_save: boolean | null;
  /** TCP round trips the AP measured, in ms: on what it sent the client (tx) and what it received (rx); null without samples. */
  tcp_tx_latency: number | null;
  tcp_rx_latency: number | null;
}

/** A client's sample as the lists send it (the client list and an AP's page): the fields they show. */
export type ListedSample = Pick<ClientSample, "mac" | "ap_mac" | "essid" | "radio" | "channel" | "hostname" | "ip" | "signal" | "tx_rate" | "rx_rate" | "uptime" | "wifi_gen" | "nss">;

/** `tx` is what the AP delivered to the client, `rx` what the client sent. */
export interface McastCounts {
  tx_pkts: number;
  rx_pkts: number;
}

/** Traffic to or from one multicast service (mDNS, SSDP, …). */
export interface ServiceCount {
  name: string;
  pkts: number;
}

export interface Multicast {
  types: Record<string, McastCounts>;
  memberships: string[];
  services: ServiceCount[];
  /** How the AP delivers the client's groups: "optimized" only to members, "flooding" to everyone; null when it joined none. */
  delivery: "optimized" | "flooding" | null;
  /** The AP's storm suppression of the client's multicast, per class: its learnt usual rate, the most it lets through, and what it dropped. */
  suppressor: { class: string; baseline_pps: number | null; ceiling_pps: number | null; drops: number }[];
}

/** A client as an AP's page lists it: the listed fields of its latest sample, and when it was seen. */
export interface ListedClientView {
  sample: ListedSample;
  connected: boolean;
  last_seen: number;
}

/** A client in the client list: its view, its alias and note, and the name of the AP it is on (null when that AP has no name, or was forgotten). */
export interface ListedClient extends ListedClientView {
  alias: string | null;
  note: string | null;
  ap_name: string | null;
}

/** A client in a multicast group, as a client's page lists its peers. */
export type GroupMember = { mac: Mac; name: string };

/** A client's page: its whole sample (the multicast tables too), its name, manufacturer and controls, and the peers in its groups. */
export interface ClientDetail extends ListedClientView {
  sample: ClientSample;
  first_seen: number;
  /** TX retries as a share of all transmissions between its AP's last two listings of it (to a tenth; 0 when nothing was sent between them; the one before when both came in one second); null before the association's second listing. */
  tx_retry_pct: number | null;
  vendor: string | null;
  alias: string | null;
  note: string | null;
  /** From the settings: blocked from every SSID. */
  blocked: boolean;
  /** From the settings: the only AP the client may connect to. */
  locked_to: Mac | null;
  /** From the settings: the client's own speed limit (user group). */
  usergroup_id: string | null;
  /** For each group it joined, the other connected clients that joined it too (groups without any are left out). */
  peers: Record<string, GroupMember[]>;
}

/** The name to show for a client: the user's alias, else its hostname, else its MAC. */
export const displayName = (c: { alias: string | null; sample: Pick<ClientSample, "hostname" | "mac"> }) => c.alias || c.sample.hostname || c.sample.mac;

export interface VapSample {
  bssid: string;
  essid: string | null;
  radio: string | null;
  channel: number | null;
  num_sta: number | null;
  satisfaction: number | null;
  avg_client_signal: number | null;
  /** Counters since the AP started. */
  rx_bytes: number | null;
  tx_bytes: number | null;
  rx_packets: number | null;
  tx_packets: number | null;
  tx_retries: number | null;
  tx_dropped: number | null;
  tx_mcast: number | null;
  rx_mcast: number | null;
  tx_bcast: number | null;
  rx_bcast: number | null;
  wifi_tx_attempts: number | null;
  wifi_tx_dropped: number | null;
}

export interface RadioSample {
  radio: string;
  channel: number | null;
  bw: number | null;
  tx_power: number | null;
  cu_total: number | null;
  cu_self_rx: number | null;
  cu_self_tx: number | null;
  cu_interf: number | null;
  noise_floor: number | null;
  antenna_gain: number | null;
  min_txpower: number | null;
  max_txpower: number | null;
  /** The radio's last spectrum scan went wrong. */
  scan_failed: boolean;
  /** Driver counters since the AP started: transmit and carrier-sense timeouts, radio resets. */
  tx_timeouts: number | null;
  cs_timeouts: number | null;
  resets: number | null;
}

/** One of an AP's failed attempts to reach its controller, as it recorded it. */
export interface InformError {
  /** Seconds since the epoch; null when the AP's clock was not set. */
  at: number | null;
  reason: string | null;
  /** The AP's own words, with the address it tried. */
  detail: string | null;
}

export interface DeviceDetail {
  device: {
    snapshot: {
      ap: {
        hostname: string | null;
        model: string | null;
        model_display: string | null;
        version: string | null;
        ip: string | null;
        uptime: number | null;
        cpu: number | null;
        mem: number | null;
        load1: number | null;
        load5: number | null;
        load15: number | null;
        mem_total: number | null;
        mem_used: number | null;
        satisfaction: number | null;
        /** eMMC wear estimate: 1 is 0–10% of its life used … 10 is 90–100%, 11 past it; null without eMMC. */
        flash_wear: number | null;
        /** The AP's own pings of its gateway (moving averages). */
        gateway: { address: string | null; latency_ms: number | null; jitter_ms: number | null; loss_pct: number | null } | null;
        /** Its last failures to reach a controller, newest first. */
        inform_errors: InformError[];
      };
      uplink: {
        ifname: string;
        speed: number | null;
        up: boolean | null;
        full_duplex: boolean | null;
        rx_bytes: number | null;
        tx_bytes: number | null;
        rx_packets: number | null;
        tx_packets: number | null;
        /** The switch or router it is plugged into, when the AP hears it over LLDP. */
        neighbor: LldpNeighbor | null;
      } | null;
      radios: RadioSample[];
      vaps: VapSample[];
    };
    online: boolean;
    last_seen: number;
    interval: number;
    /** Known from the database only: hasn't reported since apctl started. */
    stored_only?: boolean;
  };
  /** Its connected clients, without their names (`useClientNames` has them). */
  clients: ListedClientView[];
  locating: boolean;
  /** The manufacturer of the switch or router its uplink is plugged into, by its MAC. */
  uplink_vendor: string | null;
}

/** An AP's LLDP neighbour on its uplink, as its firmware passes it on (no name). */
export interface LldpNeighbor {
  chassis_id: string;
  /** Only when it is not the chassis ID again. */
  port_id: string | null;
  mgmt_ips: string[];
  /** PoE power in milliwatts, when not 0. */
  power_allocated_mw: number | null;
  power_requested_mw: number | null;
}

/** `fields`: a column for each field asked for (`useSeries` types them by its list, so a chart draws only what it fetched). */
export interface Series<F extends string> {
  tier: "raw" | "5m" | "1h";
  ts: number[];
  fields: Record<F, (number | null)[]>;
  /** The times (of `ts`) whose step a TX retry rate has none over, its counters having started again (a client's new association, or a retry, attempt or drop counter asked for that went down): counters' rates there are 0, as the official controller counts nothing; another counter that went down (bytes) marks nothing. */
  restarted: number[];
}

export interface AppEvent {
  /** The row's id: stable, and newer events have larger ones. */
  id: number;
  ts: number;
  kind: string;
  device_mac: Mac | null;
  client_mac: Mac | null;
  data: Record<string, unknown> | null;
}

/** One changed key of a config file: `old` on a removed or changed one, `new` on an added or changed one (secrets redacted). */
export interface CfgKeyChange {
  op: "+" | "-" | "~";
  key: string;
  old?: string;
  new?: string;
}

/** What a config push records for one config file (system_cfg or mgmt_cfg). */
export interface CfgChange {
  /** Older pushes only (before `changes`): the changes as text, a line each: "+ key=value", "- key=value", "~ key: old -> new". */
  diff?: string;
  /** The changes, structured; missing from older pushes, which have `diff` instead. */
  changes?: CfgKeyChange[];
  /** The first config seen for the AP: nothing to compare with. */
  baseline?: boolean;
  lines?: number;
  added?: number;
  removed?: number;
  changed?: number;
}

interface RadioLevels {
  channel?: number | null;
  bw?: number | null;
  tx_power?: number | null;
}

/** One end of a roam as its event records it: the connection log's fields, and the signal. */
type RoamEndData = Partial<Pick<RoamEnd, "ap" | "radio" | "essid" | "channel">> & { signal?: number | null };

/** A config push's payload, also the shape of a settings preview's per-AP entry. */
export interface ConfigPushed {
  system_cfg?: CfgChange;
  mgmt_cfg?: CfgChange;
  /** Names for numbered config sections ("wireless.3" → "Home (5 GHz)"). */
  labels?: Record<string, string>;
}

export interface ChannelPlanRun {
  band?: string;
  trigger?: string;
  /** `width`: the width (MHz) it runs at after (older events lack it). */
  changes?: { mac: Mac; name?: string | null; from?: number | null; to: number | null; width?: number | null; power?: number | null }[];
  applied?: boolean;
  error?: string | null;
}

/** Event payloads by kind: the fields the UI reads (all optional; older events may lack some). */
export interface EventPayloads {
  ap_seen: { model?: string | null; version?: string | null; ip?: string | null };
  ap_online: { offline_for?: number | null };
  ap_offline: { last_seen?: number };
  ap_restarted: { uptime?: number | null };
  ap_firmware_changed: { from?: string | null; to?: string | null };
  config_applied: { seconds_after_push?: number | null };
  client_connect_failed: { essid?: string | null; reason?: string | null; rssi?: number | null };
  dfs_radar: { channel?: number | null };
  /** The AP's notification as it came; its channel may be text, and the signal's unit isn't documented (probably dBm when negative). */
  rogue_ap: { essid?: string | null; bssid?: string | null; channel?: number | string | null; signal?: number | null };
  network_threat: { essid?: string | null; detail?: string; severity?: "high" | "medium" | "low" };
  client_kicked: { reason?: string | null; signal?: number | null; vap?: string | null };
  ap_upgrade_sent: { target?: string | null };
  ap_upgrade_started: { by?: string | null };
  ap_upgrade_progress: { step?: "preparing" | "downloading" | "writing" | null };
  ap_upgrade_failed: { detail?: string | null; reason?: string | null };
  ap_upgraded: { from?: string | null; to?: string | null; custom?: boolean };
  /**
   * One of the AP's own records of failing to reach its controller, at the time it recorded it. `detail`: its own words, with the address it tried.
   * `clock_unset`: recorded before its clock was set, so placed at its start.
   */
  ap_inform_failed: { reason?: string | null; detail?: string | null; clock_unset?: boolean };
  client_wrong_password: { vap?: string | null };
  client_steered: { signal?: number | null; result?: string | null; candidates?: { bssid: string; channel: number | null }[] };
  client_experience: { anomalies?: string[]; satisfaction?: number | null; signal?: number | null };
  /**
   * `lines`: from the fault on, for one caught in the AP's syslog; else the last 200 lines of the crash or recovery report from the AP's crash store.
   * `summary`: the first fault line, else the first line (absent without lines).
   */
  ap_crash: { process?: string | null; kind?: string | null; lines?: string[]; summary?: string };
  /** The AP's notification. `exit_status`: its exit code as a number (left out when it sent none, or none that is a number). */
  ap_process_restarted: { proc?: string | null; exit_status?: number; caller?: string | null };
  ap_isolated: { heard_by?: Mac | null };
  ap_scan_done: { radio?: string };
  /** `seconds`: from its start (as apctl asked for it, else as it was first seen running); `asked`: whether apctl asked for it. */
  ap_full_scan_done: { asked?: boolean; seconds?: number };
  ap_full_scan_stuck: { asked?: boolean; seconds?: number };
  ap_full_scan_failed: { asked?: boolean; seconds?: number };
  ap_full_scan_requested: object;
  /** `capture`: its id; what it captures on, for how long (s) and its size cap (KB). */
  ap_capture_requested: { capture?: number; interfaces?: string[]; duration?: number; max_kb?: number };
  /** `reason`: why it ended early, as the AP says (as "Capture stopped at low memory"); `bytes`: its upload's size. */
  ap_capture_done: { capture?: number; reason?: string | null; bytes?: number | null };
  ap_capture_failed: { capture?: number; reason?: string | null };
  /** Any other AP notification, as it came: `event_string` names it ("EVT_AP_…"). */
  ap_event: { event_string?: string; msg?: string };
  radio_changed: { radio?: string | null; from?: RadioLevels; to?: RadioLevels };
  config_pushed: ConfigPushed;
  /** `joined`: when the association began (older events lack it; null when the AP listed no uptime). */
  client_connected: { essid?: string | null; radio?: string | null; channel?: number | null; signal?: number | null; new?: boolean; joined?: number | null };
  /** `last_seen`, `essid` and `radio`: where and when it was last listed (older events lack them); `joined`: when that association began (null for one restored at a start). */
  client_disconnected: {
    reason?: "stale" | "ap_offline" | "not_seen" | "ap_forgotten" | null; connected_for?: number | null; last_signal?: number | null; last_seen?: number; essid?: string | null;
    radio?: string | null; joined?: number | null;
  };
  /** `joined`: as a connect's; `from.last_seen` and `from.joined`: when the old AP last listed it, and its association there began (null for one restored at a start). */
  client_roamed: { from?: RoamEndData & { last_seen?: number; joined?: number | null }; to?: RoamEndData; joined?: number | null };
  client_renamed: { from?: string | null; to?: string | null };
  /** `mgmt_cfg` is missing from comparisons recorded before it was added. */
  dryrun_compared: { error?: string | null; matches?: boolean; system_cfg?: CfgChange; mgmt_cfg?: CfgChange };
  settings_imported: { wlans?: unknown[]; networks?: unknown[] };
  settings_changed: { what?: string };
  channel_plan: ChannelPlanRun;
  ap_pending: object;
  ap_adopting: object;
  ap_adopted: object;
  ap_forgotten: object;
  ap_host_key_mismatch: object;
  ap_restart_requested: object;
  ap_provision_requested: object;
  /** `user`: who opened it. */
  ap_terminal_opened: { user?: string | null };
  client_reconnect_requested: object;
  client_blocked: object;
  /**
   * An AP refused to let the client join by its list of MACs. `reason`: which setting refused it (`listed`: on the list of a filter that
   * keeps those out), null when none does now; `locked_to`: the AP it is locked to. `attempts`: those refused since the last such event.
   */
  client_refused: {
    essid?: string | null;
    reason?: "blocked" | "not_listed" | "listed" | "locked" | null;
    locked_to?: Mac;
    attempts?: number;
    rssi?: number | null;
  };
  client_unblocked: object;
}

export type EventKind = keyof EventPayloads;

/** An event's payload, unchecked: for a caller that already picked the kind's handling by `e.kind` (as `EVENTS` does). */
export const eventData = <K extends EventKind>(e: AppEvent) => (e.data ?? {}) as Partial<EventPayloads[K]>;

/** An event's payload as `kind`'s type if the event is of that kind, else null: `payload(e, "config_pushed")`. */
export const payload = <K extends EventKind>(e: AppEvent, kind: K): Partial<EventPayloads[K]> | null => (e.kind === kind ? eventData<K>(e) : null);

export interface LogLine {
  id: number;
  ts: number;
  /**
   * Null when the sender is not known to be an AP: an address no AP has, or an unencrypted line with a priority from the address of an AP that encrypts its syslog
   * (its netconsole lines, which have none, are attributed to it by address). `src_ip` names it.
   */
  device_mac: Mac | null;
  src_ip: string | null;
  severity: number | null;
  program: string | null;
  msg: string;
}

export interface Status {
  /** Active: apctl manages the APs; shadow: it watches another controller's traffic. */
  mode: "active" | "shadow";
  source: string;
  started: number;
  clients_connected: number;
  /** Connected clients by radio ("ng", "na", …). */
  clients_by_band: Record<string, number>;
  /** Connected clients with a signal below `weak_signal_dbm`. */
  clients_weak: number;
  /** The signal (dBm) below which a client counts as weak. */
  weak_signal_dbm: number;
  /** The stored settings did not parse at start, and apctl runs (in shadow mode) without them until a backup is restored or they are imported. */
  settings_unreadable: boolean;
  /** apctl's own version, shown beside its name in the header. */
  version: string;
  /** Since apctl started. */
  counters: Record<"informs" | "notifications" | "log_errors" | "replies" | "config_pushes" | "decode_errors" | "logs" | "events" | "syslog_dropped", number>;
}

/** Raised for 401s; the app shell then shows the login page. */
export class AuthError extends Error {}

/** A failed request, with the server's message and the HTTP status. */
export class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** Tells the app shell the session is gone: it checks /api/me, and shows the login page. */
export const announceUnauthorized = () => window.dispatchEvent(new Event("apctl:unauthorized"));

function unauthorized(): never {
  announceUnauthorized();
  throw new AuthError("login required");
}

/** Throws for a failed response: AuthError for a 401 (unless the caller handles those), else HttpError with the server's message. */
async function check(res: Response, handles401 = false): Promise<Response> {
  if (res.status === 401 && !handles401) unauthorized();
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      msg = (await res.json()).error ?? msg;
    } catch {
      /* not JSON */
    }
    throw new HttpError(res.status, msg);
  }
  return res;
}

/** Sends a JSON request. With `handles401`, a 401 is the caller's HttpError (a failed login) rather than a lost session. */
async function send<T>(method: string, path: string, body: unknown, { handles401 = false } = {}): Promise<T> {
  const res = await fetch(path, {
    method,
    // The server requires this header on writes (CSRF protection).
    headers: { "Content-Type": "application/json", "X-Requested-With": "apctl" },
    body: JSON.stringify(body),
  });
  return (await check(res, handles401)).json() as Promise<T>;
}

export const setAlias = (mac: Mac, alias: string, note: string) =>
  send<{ ok: boolean }>("PUT", `/api/clients/${mac}/alias`, { alias, note });

// Device and client actions (active mode only): each goes to the AP with its next report.
export const restartAp = (mac: Mac) => send("POST", `/api/devices/${mac}/restart`, {});
export const locateAp = (mac: Mac, on: boolean) => send("POST", `/api/devices/${mac}/locate`, { on });
export const provisionAp = (mac: Mac) => send("POST", `/api/devices/${mac}/provision`, {});
export const kickClient = (mac: Mac) => send("POST", `/api/clients/${mac}/kick`, {});
export const blockClient = (mac: Mac, blocked: boolean) => send("POST", `/api/clients/${mac}/block`, { blocked });
export const lockClient = (mac: Mac, ap: Mac | null) => send("POST", `/api/clients/${mac}/lock`, { ap });

/** GETs JSON; `signal` (React Query's) cancels it when nothing needs the answer any more. */
async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  // The header every change has: the reads that log in to an AP need it too.
  return (await check(await fetch(path, { signal, headers: { "X-Requested-With": "apctl" } }))).json() as Promise<T>;
}

/** A query function that GETs `path`. */
const getting = <T>(path: string) => ({ signal }: { signal: AbortSignal }) => get<T>(path, signal);

function qs(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

/** A family of query keys: `f()` is the prefix that matches all of them (for invalidation), `f(a, b)` one query. */
const family = <A extends unknown[] = []>(root: string) => (...args: Partial<A>): QueryKey => [root, ...args];

/**
 * Every query key, used by the hooks below and by everything that invalidates
 * them, so the two can't drift apart.
 */
export const keys = {
  me: family("me"),
  status: family("status"),
  devices: family("devices"),
  deviceNames: family("device-names"),
  device: family<[mac: Mac]>("device"),
  clients: family<[all: boolean]>("clients"),
  clientNames: family("client-names"),
  client: family<[mac: Mac]>("client"),
  series: family<[table: string, key: string, span: TimeSpan, fields: string]>("series"),
  events: family<[filter: EventFilter]>("events"),
  logs: family<[filter: LogFilter]>("logs"),
  alerts: family("alerts"),
  settingsState: family("settings-state"),
  newSiteChoices: family("new-site-choices"),
  accounts: family("accounts"),
  dryrun: family("dryrun"),
  threats: family("threats"),
  siteActivity: family<[span: TimeSpan, band: string]>("site-activity"),
  radioActivity: family<[span: TimeSpan, band: string, mac: Mac]>("radio-activity"),
  siteTop: family<[span: TimeSpan, mac: Mac | undefined]>("site-top"),
  connectivity: family<[span: TimeSpan]>("connectivity"),
  retries: family<[span: TimeSpan]>("retries"),
  clientQuality: family<[span: TimeSpan, mac: Mac | undefined]>("client-quality"),
  density: family<[span: TimeSpan]>("density"),
  connections: family<[span: TimeSpan, opts: object]>("connections"),
  roaming: family<[span: TimeSpan]>("roaming"),
  wlans: family<[span: TimeSpan]>("wlans"),
  multicast: family<[span: TimeSpan, mac: Mac | undefined]>("multicast"),
  backups: family("backups"),
  firmware: family("firmware"),
  rfRadios: family<[span: TimeSpan]>("rf-radios"),
  rfNeighbors: family<[span: TimeSpan, band: string]>("rf-neighbors"),
  rfLinks: family<[span: TimeSpan]>("rf-links"),
  rfPlan: family<[band: string, dfs: boolean]>("rf-plan"),
  rfSpectrum: family<[band: string]>("rf-spectrum"),
  channelAi: family("channel-ai"),
  adoption: family("adoption"),
  captures: family<[mac: Mac]>("captures"),
  /** The settings editor's data: `settings("site")`, `settings("device", mac)`, … */
  settings: family<[what: "site" | "wlans" | "device" | "usergroups", mac: Mac]>("settings"),
  settingsPreview: family<[target: SettingsTarget, patch: unknown]>("settings-preview"),
};

export interface Me {
  auth: boolean;
  user: string | null;
  /** Changes are refused: no users are configured. */
  read_only: boolean;
  /** Nobody is signed in and there is no account yet: the first is made with the setup code. */
  setup?: boolean;
}

/** What /api/me says while nobody is signed in (it answers 401). */
export const SIGNED_OUT: Me = { auth: true, user: null, read_only: true };

/** The logged-in user. `user` is null when a login is required. */
export const useMe = () =>
  useQuery({
    queryKey: keys.me(),
    queryFn: async ({ signal }): Promise<Me> => {
      const res = await fetch("/api/me", { signal });
      if (res.status === 401) {
        const body = (await res.json().catch(() => ({}))) as Partial<Me>;
        return { ...SIGNED_OUT, setup: body.setup === true };
      }
      return (await check(res, true)).json() as Promise<Me>;
    },
    staleTime: 60_000,
  });

/** Whether this user may change things: false until /api/me has answered. */
export const useCanEdit = () => useMe().data?.read_only === false;

/** Makes the account with the setup code from apctl's log, and signs in. */
export const setupAccount = (code: string, username: string, password: string) =>
  send<{ user: string }>("POST", "/api/setup", { code, username, password }, { handles401: true });

/** The account; `managed` when apctl keeps it (else it comes from `file`, or there is no login). */
export interface Accounts {
  managed: boolean;
  file: string | null;
  user: string | null;
}

export const useAccounts = () => useQuery({ queryKey: keys.accounts(), queryFn: getting<Accounts>("/api/accounts") });
/** Changes the signed-in account's password, given its current one. */
export const changePassword = (current: string, password: string) => send<{ ok: boolean }>("PUT", "/api/account/password", { current, password });

export const login = (username: string, password: string) => send<{ user: string }>("POST", "/api/login", { username, password }, { handles401: true });
export const logout = () => send<{ ok: boolean }>("POST", "/api/logout", {});

export interface StateSummary {
  imported_at: number | null;
  summary: { wlans: string[]; networks: string[]; ap_groups: string[]; devices: number; clients: number } | null;
}

export const useSettingsState = (enabled = true) => useQuery({ queryKey: keys.settingsState(), queryFn: getting<StateSummary>("/api/settings/state"), enabled });

/** The settings state, and whether settings are imported: what the server has only after an import (it answers 409 before) is asked for only once `imported`. */
export function useImported(enabled = true) {
  const state = useSettingsState(enabled);
  return { state, imported: !!state.data?.summary };
}

export const importState = (snapshot: unknown) => send<{ ok: boolean }>("POST", "/api/settings/state", snapshot);

/** What a backup of the other controller held, as imported. */
export interface BackupImport {
  /** The version of the controller that wrote it, when it says. */
  version: string | null;
  aps: number;
  aps_with_keys: number;
  wlans: number;
  clients: number;
}

/** What a new site may be set to. */
export interface NewSiteChoices {
  countries: { code: number; name: string }[];
  timezones: string[];
}

export const useNewSiteChoices = (enabled = true) =>
  useQuery({ queryKey: keys.newSiteChoices(), queryFn: getting<NewSiteChoices>("/api/settings/state/new"), enabled, staleTime: Infinity });

/** Starts a new site: only when there are no settings yet. */
/** Starts a new site; `startOver` replaces stored settings that are unreadable (and only those). */
export const createSite = (country: number, timezone: string, startOver = false) =>
  send<{ ok: boolean }>("POST", "/api/settings/state/new", { country, timezone, start_over: startOver });

/** The most a backup upload may be (the server's limit). */
export const MAX_BACKUP_IMPORT = 64 << 20;

/** Imports the settings in a backup of the other controller (a `.unf` file). */
export async function importBackup(file: File): Promise<BackupImport> {
  const res = await fetch("/api/settings/state/backup", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Requested-With": "apctl" },
    body: file,
  });
  return (await check(res)).json();
}

export interface FieldComparison {
  expected_lines: number;
  actual_lines: number;
  identical: boolean;
  same_content: boolean;
  equivalent?: boolean;
  added: number;
  removed: number;
  changed: number;
  diff: string;
}

export type StoredComparison = Omit<FieldComparison, "diff">;

export interface DryRun {
  devices: {
    mac: Mac;
    name: string | null;
    status: "match" | "equivalent" | "differs" | "error" | "no_settings" | "no_config_seen";
    comparison?: { mgmt_cfg: FieldComparison; system_cfg: FieldComparison };
    against_redacted?: boolean;
    error?: string;
    /** The AP runs a different config version than when the settings were imported. */
    settings_stale: boolean;
  }[];
  /** The comparison made at each of the newest 100 pushes, stored without the diffs. */
  history: { id: number; ts: number; mac: Mac; matches: boolean; comparison: { mgmt_cfg?: StoredComparison; system_cfg?: StoredComparison; error?: string } | null }[];
  /** Every stored comparison, and how many of them matched (`history` lists only the newest). */
  history_total: number;
  history_matches: number;
}

/** Refreshed by the live socket when a comparison is recorded or settings are imported. */
export const useDryRun = () => useQuery({ queryKey: keys.dryrun(), queryFn: getting<DryRun>("/api/dryrun") });

interface Activity {
  ts: number[];
  download_bps: number[];
  upload_bps: number[];
  tx_retry_pct: (number | null)[];
  clients: number[];
  multicast_pct: (number | null)[];
  /** Bytes moved in the window to and from clients: the counters' own increases, summed. */
  download_bytes: number;
  upload_bytes: number;
}

export interface SiteActivity {
  activity: Activity;
  /** Null in a bucket where no radio reported the figure. */
  airtime: { ts: number[]; total: (number | null)[]; external_interference: (number | null)[]; own_traffic: (number | null)[] };
  /** The bands ("ng", "na", "6e") of the SSIDs in the window, whichever band was asked for. */
  bands: string[];
}

export interface TopEntry {
  mac: Mac;
  name: string | null;
  vendor?: string | null;
  connected?: boolean;
  download_bytes: number;
  upload_bytes: number;
}

export interface Connectivity {
  attempts: number;
  clients: number;
  failed_clients: number;
  association_pct: number | null;
  authentication_pct: number | null;
  dhcp_pct: number | null;
  dns_pct: number | null;
  success_pct: number | null;
  failed_at: Record<string, number>;
  /** Average milliseconds per stage, over the attempts that have it. */
  latency_ms: Timings;
}

export interface RadioRetries {
  mac: Mac;
  name: string | null;
  radio: string;
  tx_retry_pct: number;
}

/** A band ("all" for every band) and signal category: the share of client time in it and the TX retry rate there (null without attempt counters). */
export interface SignalRetries {
  radio: string;
  /** The upper edge of the 10 dB band below 0 dBm, which it holds: 40 is above −40 dBm, 50 is −40 to −49 dBm (a roll-up's average of −49.5 too) … 80 is −70 to −79 dBm, 90 is −80 dBm and weaker. */
  category: 40 | 50 | 60 | 70 | 80 | 90;
  time_pct: number;
  tx_retry_pct: number | null;
}

/** A band ("all" for every band) and Wi-Fi generation: its clients and their average satisfaction. */
export interface GenerationSatisfaction {
  radio: string;
  generation: "WIFI_4" | "WIFI_5" | "WIFI_6" | "WIFI_7";
  clients: number;
  satisfaction: number;
}

export interface ClientQuality {
  /** Each band's six categories, strongest first, for the bands clients were on. */
  signal: SignalRetries[];
  /** Newest first, those with clients. */
  generations: GenerationSatisfaction[];
}

export interface DensityAp {
  mac: Mac;
  name: string | null;
  bands: { band: string; weakest_signal: number; signal_avg: number; clients: number; traffic_pct: number; tx_retry_pct: number | null }[];
}

export interface SiteMulticast {
  ts: number[];
  types: Record<string, { tx_pps: number[]; rx_pps: number[]; tx_pkts: number; rx_pkts: number }>;
  /** The 8 clients with the most multicast traffic. */
  clients: {
    mac: Mac;
    name: string | null;
    vendor: string | null;
    ap: string | null;
    tx_pkts: number;
    rx_pkts: number;
    services: ServiceCount[];
    delivery: "optimized" | "flooding" | null;
    memberships: number;
  }[];
}

export interface RadioOverview {
  mac: Mac;
  name: string | null;
  radio: string;
  channel: number | null;
  bw: number | null;
  tx_power: number | null;
  eirp: number | null;
  clients: number;
  noise_floor: number | null;
  avg_utilization: number | null;
  avg_interference: number | null;
  tx_retry_pct: number | null;
  usage_bytes: number;
  avg_client_signal: number | null;
}

/**
 * Where an AP's full scan is: `asked` (not seen running yet), `scanning`, `stuck` (still marked running well after it should have
 * ended: the AP applies no config until it is restarted), `done`, `not_started` (neither seen running nor with results in time), or
 * `interrupted` (running when the AP went offline).
 */
export type FullScanState = "asked" | "scanning" | "stuck" | "done" | "not_started" | "interrupted";

/**
 * An AP's latest full scan; `asked` is null for one apctl found running (asked before a restart of apctl, or by another controller).
 * `ended`: when it was over, given up, or its AP went offline; for one stuck, when its results came (no later ones are its).
 */
export interface FullScan {
  asked: number | null;
  /** When its command went out, with the AP's next inform reply. */
  sent: number | null;
  started: number | null;
  results: number | null;
  ended: number | null;
  state: FullScanState;
}

/**
 * One AP's latest channel scans of a band: utilisation and interference per channel and width, each with when the scan that measured it
 * ran (`ts`: a width a later scan did not measure keeps an earlier scan's figures and time).
 */
export interface ChannelScan {
  mac: Mac;
  name: string | null;
  /** The channel and width it is on now. */
  channel: number | null;
  bw: number | null;
  /** When its latest scan ran (the newest cell's `ts`); null when it has not scanned the band. */
  scanned_at: number | null;
  cells: { channel: number; width: number | null; utilization: number | null; interference: number | null; ts: number }[];
  /** A quick scan of this band is under way. */
  scanning: boolean;
  /** Its latest full scan, if apctl knows of one. */
  full_scan: FullScan | null;
  /** Why it cannot run a full scan now ("offline", "scanning already"...), if it cannot. */
  full_scan_refusal: string | null;
}

/** GET /api/rf/spectrum: the APs' scans beside the band's 20 MHz channels (`allowed` by the site's country, `dfs` needing radar detection). */
export interface SpectrumView {
  band: string;
  country: number | null;
  channels: { channel: number; allowed: boolean; dfs: boolean }[];
  aps: ChannelScan[];
}

/** A neighbouring network, one per BSSID, strongest first (`best_signal`, else `signal`). */
export interface Neighbor {
  bssid: string;
  radio: string | null;
  essid: string | null;
  channel: number | null;
  bw: number | null;
  center_freq: number | null;
  security: string | null;
  signal: number | null;
  best_signal: number | null;
  last_seen: number;
  vendor: string | null;
  nearest_ap: string | null;
}

export interface OwnLink {
  from: Mac;
  from_name: string | null;
  to: Mac;
  to_name: string | null;
  radio: string | null;
  signal: number | null;
}

export interface PlanEntry {
  mac: Mac;
  name: string | null;
  width: number;
  clients: number;
  current_channel: number;
  current_score: number;
  current_reasons: string[];
  suggested_channel: number;
  /** The width (MHz) with the suggested channel: another than `width` only for an AP whose width is auto. */
  suggested_width: number;
  /** The width its settings run it at, which the one it reports (`width`) may differ from. */
  set_width: number;
  suggested_score: number;
  suggested_reasons: string[];
  change: boolean;
  /** This plan may change its width: set so in its radio settings, with widths suggested. */
  width_auto: boolean;
  /** For an AP whose width isn't auto: the width that would be better, when another than its own. */
  width_hint: number | null;
  /** Its transmit power now (dBm), when the plan weighs power. */
  tx_power: number | null;
  /** Channel AI may set its power: its power mode is Channel AI. */
  power_auto: boolean;
  /** For an AP whose power Channel AI sets: the power the plan sets, when another than now. */
  suggested_power: number | null;
  /** For any other AP: the power that would be better, when another than now. */
  power_hint: number | null;
  power_reason: string | null;
  /** Kept as is: excluded, on a wireless uplink, or being upgraded. */
  pinned: boolean;
  /** Its channel is not one Channel AI may use, so it moves regardless. */
  not_allowed: boolean;
}

export interface ThreatFinding {
  kind: "spoofed_bssid" | "impersonation" | "lookalike" | "bridged" | "new_nearby";
  severity: "high" | "medium" | "low";
  bssid: string;
  essid: string | null;
  security: string | null;
  channel: number | null;
  radio: string | null;
  best_signal: number | null;
  heard_by: { mac: Mac; name: string | null; signal: number | null }[];
  first_seen: number;
  last_seen: number;
  target: string | null;
  detail: string;
  acknowledged: { note: string | null; ts: number } | null;
  vendor: string | null;
}

/** A new finding is announced (as a network_threat event); the slow poll catches the ones that go away. */
export const useThreats = () =>
  useQuery({
    queryKey: keys.threats(),
    queryFn: getting<{ watching_since: number; findings: ThreatFinding[] }>("/api/rf/threats"),
    refetchInterval: 300_000,
  });

export const ackThreat = (kind: string, bssid: string, ack: boolean, note?: string) => send("PUT", "/api/rf/threats/ack", { kind, bssid, ack, note });

const bandParam = (band: string) => (band === "all" ? undefined : band);

/**
 * A chart time range: the last N seconds (follows the clock), from a moment until now (`since`: its start stays, its end follows
 * the clock, as "Today"), or a fixed window. The two live ones are sent without an end (`range=`, or `from=` alone), so the
 * server's clock says where they end.
 */
export type TimeSpan = { last: number } | { since: number } | { from: number; to: number };

export const isFixed = (s: TimeSpan): s is { from: number; to: number } => "from" in s;

/** [from, to] in Unix seconds, as of now. A `since` range under ten minutes long starts ten minutes back, as the server reads it (series.rs `window_at`). */
export function spanBounds(s: TimeSpan): [number, number] {
  if (isFixed(s)) return [s.from, s.to];
  const now = Math.floor(Date.now() / 1000);
  return ["since" in s ? Math.min(s.since, now - 600) : now - s.last, now];
}

const spanParams = (s: TimeSpan) => (isFixed(s) ? { from: s.from, to: s.to } : "since" in s ? { from: s.since } : { range: s.last });

const spanLength = (s: TimeSpan) => {
  const [from, to] = spanBounds(s);
  return to - from;
};

/** A fixed window that ended over ten minutes ago: its data no longer changes. */
const settled = (s: TimeSpan) => isFixed(s) && s.to < Date.now() / 1000 - 600;

/** Live ranges refresh; fixed windows in the past don't change. Pass it as `refetchInterval: () => refreshFor(…)`, so it is asked again after
 *  each fetch: a fixed window ending at about now stops refreshing once it is ten minutes past. */
const refreshFor = (s: TimeSpan, live: number) => (settled(s) ? false : live);

/** A settled window's data stays fresh, so a focus or remount doesn't fetch it again; others keep the default staleness. */
const freshFor = (s: TimeSpan) => (settled(s) ? { staleTime: Infinity } : {});

/** Whether two keys `useSpanQuery` built differ in the span alone (it puts the span first, after the family's name). */
const onlySpanDiffers = (a: QueryKey, b: QueryKey) => hashKey([a[0], ...a.slice(2)]) === hashKey([b[0], ...b.slice(2)]);

/**
 * How often a `useSpanQuery` view refreshes (ms; false: not at all). Every minute, and every 5 minutes where an answer changes only that
 * often: a view of the metric tables (`metrics`) over a window longer than 6 h, which it reads from the roll-ups, written every 5 minutes;
 * and any view over a window longer than 8 days, whose read of the hourly tier the server reuses for 5 minutes, unless the view is
 * `fresh`: the server reads it for each request (the neighbours; the connection attempts), or reuses a read of a window still changing
 * (live, or ended less than 156 s before, as rows for it still come in and are stored) for at most 15 s (the roams beside the connection attempts), so
 * a refresh every minute shows something new. A settled window is not refreshed, except a view that also shows the present
 * (`present`: who is connected now, the settings), every 5 minutes for its present parts alone; on a live window such a view refreshes
 * every minute, so its present parts are never older than that.
 */
function spanPoll(span: TimeSpan, opts: { metrics?: boolean; present?: boolean; fresh?: boolean }): number | false {
  if (settled(span)) return opts.present ? 300_000 : false;
  if (opts.present) return 60_000;
  const len = spanLength(span);
  return (opts.metrics && len > 6 * 3600) || (!opts.fresh && len > 8 * 86400) ? 300_000 : 60_000;
}

/**
 * A query over a time span, keyed `family(span, ...choices)`: refreshes while the span is live, as `spanPoll` says, and keeps the old
 * data on screen (`isPlaceholderData`) while another span loads. Another choice (a band, an AP) shows as loading instead, unless
 * `keepAcrossChoices`, for a caller that dims the old data while it shows it. A `present` view goes stale on a settled window as on any
 * other. `C`: the family's choices, after the span.
 */
function useSpanQuery<T, C extends unknown[] = []>(
  family: (span: TimeSpan, ...choices: C) => QueryKey,
  span: TimeSpan,
  choices: C,
  path: string,
  extra: Record<string, string | number | undefined> = {},
  opts: { keepAcrossChoices?: boolean; metrics?: boolean; present?: boolean; fresh?: boolean; structuralSharing?: (prev: unknown, next: unknown) => unknown } = {},
) {
  const key = family(span, ...choices);
  return useQuery<T>({
    queryKey: key,
    queryFn: getting<T>(`${path}${qs({ ...spanParams(span), ...extra })}`),
    refetchInterval: () => spanPoll(span, opts),
    ...(opts.present ? {} : freshFor(span)),
    placeholderData: (prev, prevQuery) => (prevQuery && (opts.keepAcrossChoices || onlySpanDiffers(prevQuery.queryKey, key)) ? prev : undefined),
    ...(opts.structuralSharing && { structuralSharing: opts.structuralSharing }),
  });
}

export const useSiteActivity = (span: TimeSpan, band: string) =>
  useSpanQuery<SiteActivity, [string]>(keys.siteActivity, span, [band], "/api/site/activity", { band: bandParam(band) }, { metrics: true });

/** The bands of the newest site-activity answer in the cache, of any span or band: what its band picker offers before its own answer comes. */
export const cachedActivityBands = (qc: QueryClient): string[] | undefined =>
  qc.getQueryCache().findAll({ queryKey: keys.siteActivity() }).filter((q) => q.state.data !== undefined).sort((a, b) => b.state.dataUpdatedAt - a.state.dataUpdatedAt).map((q) => (q.state.data as SiteActivity).bands)[0];

/** One radio's client activity alone (`parts=activity`), with its packet rates and dropped share: the server skips the airtime, which its radio's own series chart. */
export const useRadioActivity = (span: TimeSpan, band: string, mac: Mac) =>
  useSpanQuery<{ activity: Activity & { tx_pps: number[]; rx_pps: number[]; tx_dropped_pct: (number | null)[] } }, [string, Mac]>(keys.radioActivity, span, [band, mac], "/api/site/activity", { band: bandParam(band), mac, parts: "activity" }, { metrics: true });

/** The busiest APs and clients by traffic: the server lists 15 clients site-wide, 10 on an AP's page (`mac`); whether each is connected now. */
export const useSiteTop = (span: TimeSpan, mac?: Mac) =>
  useSpanQuery<{ aps: TopEntry[]; clients: TopEntry[] }, [Mac | undefined]>(keys.siteTop, span, [mac], "/api/site/top", { mac }, { metrics: true, present: true });

export const useConnectivity = (span: TimeSpan) => useSpanQuery<{ bands: Record<string, Connectivity> }>(keys.connectivity, span, [], "/api/site/connectivity");

export const useRetries = (span: TimeSpan) => useSpanQuery<RadioRetries[]>(keys.retries, span, [], "/api/site/retries", {}, { metrics: true });

/** The clients' TX retries by signal and satisfaction by Wi-Fi generation, site-wide or of one AP (`mac`). */
export const useClientQuality = (span: TimeSpan, mac?: Mac) =>
  useSpanQuery<ClientQuality, [Mac | undefined]>(keys.clientQuality, span, [mac], "/api/site/client-quality", { mac }, { metrics: true });

export const useDensity = (span: TimeSpan) => useSpanQuery<{ aps: DensityAp[] }>(keys.density, span, [], "/api/site/density", {}, { metrics: true });

/** Milliseconds each stage of joining took. */
export interface Timings {
  association: number | null;
  authentication: number | null;
  dhcp: number | null;
  dns: number | null;
  total: number | null;
}

export interface ConnAttempt {
  ts: number;
  client: Mac;
  ap: Mac;
  essid: string | null;
  radio: string | null;
  channel: number | null;
  bw: number | null;
  success: boolean;
  stage: number;
  failure: string | null;
  rssi: number | null;
  timings: Timings;
  roam: boolean;
  fixed_up: boolean;
  reason: string | null;
}

export interface RoamEnd {
  ap: Mac;
  essid: string | null;
  radio: string | null;
  channel: number | null;
  bw: number | null;
  rssi: number | null;
}

export interface Roam {
  /** The later of the leave and the join; of a roam the client listings show, the join, or 150 s before the listing where an AP listed it later than that (apctl stopped in between). Always inside the window asked for: from its start up to its end, at its end only when the window ends now, so a roam is in one of two windows that meet. */
  ts: number;
  /** The join's own report time: the client's association or attempt on `to.ap` that the server paired with the leave (of a roam the client listings show, when its association began, which may be before the window). */
  join_ts: number;
  client: Mac;
  from: Pick<RoamEnd, "ap" | "radio" | "rssi">;
  to: RoamEnd;
  success: boolean;
  gap_s: number | null;
  fast: boolean;
  min_rssi: boolean;
  assistant: boolean;
}

export interface RoamDir {
  attempts: number;
  fast: number;
  assistant: number;
  min_rssi: number;
}

export interface Roaming {
  /** Over every roam in the window; `clients` counts the clients that roamed, `to_weaker` and `quick_returns` sum theirs. */
  total: { roams: number; successes: number; fast: number; clients: number; to_weaker: number; quick_returns: number };
  /** The newest roams (the server lists 100). */
  roams: Roam[];
  pairs: {
    ap_1: Mac;
    ap_2: Mac;
    attempts: number;
    success_pct: number;
    forward: RoamDir;
    backward: RoamDir;
    /** The three clients that roamed most between the two. */
    top_clients: { mac: Mac; roams: number }[];
  }[];
  /** The ten clients that roamed most. */
  clients: { mac: Mac; roams: number; failed: number; avg_leave_rssi: number | null; to_weaker: number; quick_returns: number }[];
  ap_names: Record<string, string>;
  /** The names of the clients listed here (in `clients`, `top_clients` and `roams`). */
  client_names: Record<string, string>;
}

export interface Wlan {
  essid: string;
  settings: {
    enabled: boolean;
    security: string;
    hidden: boolean;
    guest: boolean;
    network: string | null;
    vlan: number | null;
    fast_roaming: boolean;
    bss_transition: boolean;
  } | null;
  security_on_air: string | null;
  broadcast: { ap: Mac; name: string | null; radio: string | null; channel: number | null; bssid: string }[];
  bands: string[];
  clients: number;
  peak_clients: number;
  satisfaction: number | null;
  satisfaction_avg: number | null;
  signal_avg: number | null;
  download_bytes: number;
  upload_bytes: number;
  tx_retry_pct: number | null;
  multicast_pct: number | null;
  /** Probe requests and joins the APs refused by the SSID's list of MACs (null: no such counter in the window). */
  filter_rejections: number | null;
  series: { ts: number[]; clients: number[]; download_bps: number[]; upload_bps: number[] };
}

/**
 * Each row's `id`, numbered among the rows of that id from the list's oldest end (`id#0` is the oldest), so that two rows of one id
 * keep their numbers when newer rows are put in front of them.
 */
function occurrenceIds<T>(rows: readonly T[], id: (row: T) => string): string[] {
  const seen = new Map<string, number>();
  const out = new Array<string>(rows.length);
  for (let i = rows.length - 1; i >= 0; i--) {
    const k = id(rows[i]!);
    const n = seen.get(k) ?? 0;
    seen.set(k, n + 1);
    out[i] = `${k}#${n}`;
  }
  return out;
}

/**
 * `next` with each row that equals the previous row of the same `id` (and the same place among that id's rows, `occurrenceIds`)
 * replaced by that row, and `prev` itself when no row changed or moved. React Query's own sharing compares a list by index, so a
 * newest-first list that gains a row would keep none of its rows.
 */
function shareRows<T>(prev: readonly T[] | undefined, next: readonly T[], id: (row: T) => string): readonly T[] {
  if (!prev) return next;
  const prevIds = occurrenceIds(prev, id);
  const nextIds = occurrenceIds(next, id);
  const old = new Map(prev.map((r, i) => [prevIds[i]!, r]));
  const rows = next.map((r, i) => {
    const o = old.get(nextIds[i]!);
    return o === undefined ? r : replaceEqualDeep(o, r);
  });
  return rows.length === prev.length && rows.every((r, i) => r === prev[i]) ? prev : rows;
}

/** A `structuralSharing` for an answer whose lists named in `rows` keep their rows by id (`shareRows`); the rest is shared as React Query does. */
function sharingRows<T extends object>(rows: { [K in keyof T]?: T[K] extends readonly (infer R)[] ? (row: R) => string : never }) {
  return (prev: unknown, next: unknown): unknown => {
    const p = prev as T | undefined;
    const n = next as T;
    const out = { ...n };
    let same = p !== undefined && Object.keys(p).length === Object.keys(n).length;
    for (const k of Object.keys(n) as (keyof T)[]) {
      const id = rows[k] as ((row: unknown) => string) | undefined;
      out[k] = (id ? shareRows(p?.[k] as unknown[] | undefined, n[k] as unknown[], id) : replaceEqualDeep(p?.[k], n[k])) as T[keyof T];
      same &&= out[k] === p?.[k];
    }
    return same ? p : out;
  };
}

/** What identifies an attempt, and a roam, in a list of them. */
const attemptKey = (a: ConnAttempt) => `${a.ts}-${a.client}-${a.ap}`;
const roamKey = (r: Roam) => `${r.ts}-${r.client}-${r.from.ap}-${r.to.ap}`;

/** What `useConnections` returns. */
export type Connections = { attempts: ConnAttempt[]; roams: Roam[]; ap_names: Record<string, string>; client_names: Record<string, string> };

/**
 * Connection attempts and roams, newest first: at most `limit` of each (the server's default is 500); `roams: false` skips the roams.
 * The old list stays on screen while another `opts` loads too (the attempt list dims it).
 */
export const useConnections = (span: TimeSpan, opts: { client?: Mac; failed?: boolean; limit?: number; roams?: boolean } = {}) =>
  useSpanQuery<Connections, [object]>(
    keys.connections,
    span,
    [opts],
    "/api/connections",
    { client: opts.client, failed: opts.failed ? "true" : undefined, limit: opts.limit, roams: opts.roams === false ? "false" : undefined },
    { keepAcrossChoices: true, fresh: true, structuralSharing: sharingRows<Connections>({ attempts: attemptKey, roams: roamKey }) },
  );

export const useRoaming = (span: TimeSpan) => useSpanQuery<Roaming>(keys.roaming, span, [], "/api/roaming", {}, { structuralSharing: sharingRows<Roaming>({ roams: roamKey }) });

export const useWlans = (span: TimeSpan) => useSpanQuery<{ wlans: Wlan[] }>(keys.wlans, span, [], "/api/wlans", {}, { metrics: true, present: true });

export interface BackupSettings {
  enabled: boolean;
  frequency: "daily" | "weekly" | "monthly";
  minute_utc: number;
  weekday: number;
  monthday: number;
  keep: number;
  days: number;
}

export interface BackupMeta {
  name: string;
  kind: "auto" | "manual" | "pre-restore";
  version: string;
  created: number;
  days: number;
  size: number;
  encrypted: boolean;
  /** The database files it holds ("config.db", "metrics.db", …); empty for one listed before the server named them. */
  files: string[];
}

export interface BackupManifest {
  version: string;
  created: number;
  days: number;
  /** Keyed by the database files it holds ("config.db", …). */
  files: Record<string, unknown>;
}

interface Backups {
  encrypted: boolean;
  /** The stored ones, else (when they can't be read) the defaults, as the form's starting values. */
  settings: BackupSettings;
  /** Why the stored settings can't be read (no automatic backup is made then, and `next_run` is null); null when they can. */
  settings_error: string | null;
  next_run: number | null;
  backups: BackupMeta[];
  restore_pending: boolean;
  restore_failed: string | null;
}

export const useBackups = () => useQuery({ queryKey: keys.backups(), queryFn: getting<Backups>("/api/backups") });

export const saveBackupSettings = (s: BackupSettings) => send("PUT", "/api/backups/settings", s);
export const createBackup = (days: number) => send<BackupMeta>("POST", "/api/backups", { days });
export const deleteBackup = (name: string) => send("DELETE", `/api/backups/file/${encodeURIComponent(name)}`, {});
export const restoreBackup = (target: { name?: string; staged?: string }) => send<{ ok: boolean }>("POST", "/api/backups/restore", target);

// ---- Packet capture ----

/** What an AP captures: its Wi-Fi networks of some bands, one network, or its wired uplink (Wi-Fi also records the air on those radios). */
export type CaptureTarget = { kind: "wifi"; bands: string[] } | { kind: "ssid"; essid: string } | { kind: "uplink" };

export type CaptureState = "asked" | "sent" | "capturing" | "uploading" | "done" | "failed";

export interface Capture {
  id: number;
  mac: Mac;
  asked: number;
  target: CaptureTarget;
  duration: number;
  max_kb: number;
  /** As the AP names them (wifi1ap0, eth0). */
  interfaces: string[];
  state: CaptureState;
  sent: number | null;
  ended: number | null;
  /** Why it failed, or why it ended early (the AP's words). */
  reason: string | null;
  bytes: number | null;
  gzip: boolean;
  /** Stop was asked for: the AP ends it and uploads what it has. */
  stopping: boolean;
}

export interface Captures {
  /** The AP's, newest first. */
  captures: Capture[];
  /** Why it cannot start one now; null when it can. */
  unavailable: string | null;
  /** Its Wi-Fi networks, with the bands each is on. */
  networks: { essid: string; bands: string[] }[];
}

export const captureOver = (c: Capture) => c.state === "done" || c.state === "failed";

/** An AP's captures: followed every 3 s while one is under way. */
export const useCaptures = (mac: Mac) =>
  useQuery({
    queryKey: keys.captures(mac),
    queryFn: getting<Captures>(`/api/devices/${mac}/captures`),
    refetchInterval: (q) => (q.state.data?.captures.some((c) => !captureOver(c)) ? 3_000 : false),
  });

export const startCapture = (mac: Mac, req: { target: CaptureTarget; duration: number; max_kb: number }) =>
  send<Capture>("POST", `/api/devices/${mac}/captures`, req);
export const stopCapture = (id: number) => send("POST", `/api/captures/${id}/stop`, {});
export const deleteCapture = (id: number) => send("DELETE", `/api/captures/${id}`, {});

/** Uploads a backup file to be checked and staged (not restored yet). */
export async function uploadBackup(file: File): Promise<{ staged: string; manifest: BackupManifest }> {
  const res = await fetch("/api/backups/upload", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Requested-With": "apctl" },
    body: file,
  });
  return (await check(res)).json();
}

/** The newest release for an AP's platform, as the page shows it. */
export interface FirmwareRelease {
  version: string;
  size: number | null;
  created: string | null;
}

export interface FirmwareJob {
  mac: Mac;
  name: string | null;
  from: string | null;
  /** The version to install, or "custom" for a firmware URL. */
  target: string;
  /** Queued, sent with an inform reply, then the AP's own steps. */
  state: "queued" | "sent" | "preparing" | "downloading" | "writing";
  sent_at: number | null;
  expires: number | null;
}

export interface FirmwareInfo {
  checked: number | null;
  error: string | null;
  channel: string;
  aps: {
    mac: Mac;
    name: string | null;
    model: string | null;
    platform: string | null;
    version: string | null;
    online: boolean;
    release: FirmwareRelease | null;
    status: "update_available" | "up_to_date" | "ahead" | "unknown";
  }[];
  jobs: { current: FirmwareJob | null; queue: FirmwareJob[]; stopped: string | null };
}

/** Polls quickly while an upgrade is under way or queued. */
export const useFirmware = () =>
  useQuery({
    queryKey: keys.firmware(),
    queryFn: getting<FirmwareInfo>("/api/firmware"),
    refetchInterval: (q) => (q.state.data?.jobs.current || q.state.data?.jobs.queue.length ? 5_000 : 60_000),
  });
export const checkFirmware = () => send<{ platforms: number }>("POST", "/api/firmware/check", {});
/** Why an AP asked for wasn't queued; "queued": it already is, or is updating. */
export type FirmwareSkip = "up_to_date" | "ahead" | "unknown" | "offline" | "not_found" | "queued";
export type FirmwareQueued = { queued: number; skipped: { mac: Mac; why: FirmwareSkip }[] };
export const upgradeFirmware = (macs: Mac[]) => send<FirmwareQueued>("POST", "/api/firmware/upgrade", { macs });
export const upgradeFirmwareUrl = (mac: Mac, url: string) => send<{ queued: number }>("POST", "/api/firmware/upgrade-url", { mac, url });
export const cancelFirmware = () => send<{ cancelled: number }>("POST", "/api/firmware/cancel", {});
export const resumeFirmware = () => send<{ resumed: boolean }>("POST", "/api/firmware/resume", {});

export const useMulticast = (span: TimeSpan, mac?: Mac) => useSpanQuery<SiteMulticast, [Mac | undefined]>(keys.multicast, span, [mac], "/api/site/multicast", { mac }, { metrics: true, present: true });

// The RF views cover the last `range` seconds.
/** Each radio's channel, power, clients, noise floor and whether its AP is online come from the live view, with averages over the window
 *  from `radio_stats` and the SSIDs' counters: not a `metrics` view, so its live fields refresh every minute over a day's window. */
export const useRadios = (range: number) => useSpanQuery<RadioOverview[]>(keys.rfRadios, { last: range }, [], "/api/rf/radios");

export const useNeighbors = (range: number, band: string) =>
  useSpanQuery<{ neighbors: Neighbor[] }, [string]>(keys.rfNeighbors, { last: range }, [band], "/api/rf/neighbors", { band: bandParam(band), neighbors_only: "true" }, { fresh: true });

/** Only how loudly our APs hear each other (no neighbour list). */
export const useOwnLinks = (range: number) => useSpanQuery<{ own_links: OwnLink[] }>(keys.rfLinks, { last: range }, [], "/api/rf/neighbors", { links_only: "true" }, { fresh: true });

/** `enabled` false waits, for a caller that doesn't know `dfs` yet. */
export const useChannelPlan = (band: string, dfs: boolean, enabled = true) =>
  useQuery({
    enabled,
    queryKey: keys.rfPlan(band, dfs),
    queryFn: getting<ChannelPlanResult>(`/api/rf/channel-plan${qs({ band, dfs: dfs ? "true" : undefined })}`),
  });

/**
 * The APs' latest channel scans of a band; they change only when an AP scans, which `ap_scan_done` and the full-scan events refresh.
 * Polled while a full scan is asked for or running (about a minute): an AP that goes offline meanwhile ends it with no event of its own.
 */
export const useSpectrum = (band: string) =>
  useQuery({
    queryKey: keys.rfSpectrum(band),
    queryFn: getting<SpectrumView>(`/api/rf/spectrum${qs({ band })}`),
    refetchInterval: (q) => (q.state.data?.aps.some((a) => a.full_scan?.state === "asked" || a.full_scan?.state === "scanning") ? 5_000 : false),
  });

/** The server's status; only the overview's counters need it to `poll`. */
export const useStatus = (poll = false) =>
  useQuery({ queryKey: keys.status(), queryFn: getting<Status>("/api/status"), refetchInterval: poll ? 15_000 : false });
/** Whether apctl manages the APs (active mode), which is fixed while it runs; undefined until /api/status answers. */
export function useActive(): boolean | undefined {
  const mode = useStatus().data?.mode;
  return mode === undefined ? undefined : mode === "active";
}

const fetchDevices = getting<DeviceSummary[]>("/api/devices");

/** Every AP with its latest report, refreshed by the live socket as they report: for the overview's cards. */
export const useDevices = () => useQuery({ queryKey: keys.devices(), queryFn: fetchDevices });

export const useDevice = (mac: Mac) =>
  useQuery({ queryKey: keys.device(mac), queryFn: getting<DeviceDetail>(`/api/devices/${mac}`) });

/**
 * The client list: the connected clients, or with `all` every client of the past year. Switching keeps the
 * rows shown until the other list arrives.
 */
export const useClients = (all: boolean) =>
  useQuery({
    queryKey: keys.clients(all),
    queryFn: getting<ListedClient[]>(`/api/clients${qs({ connected: all ? undefined : "true" })}`),
    placeholderData: keepPreviousData,
  });

/** Names by MAC, for links. */
export type Names = Readonly<Record<Mac, string>>;

const NO_NAMES: Names = Object.freeze({});
const deviceNames = (devices: DeviceSummary[]): Names => Object.fromEntries(devices.map((d) => [d.mac, d.name ?? d.mac]));

/**
 * AP names (else their MAC) by MAC, in the server's order; the same object until a name changes. Kept apart
 * from `useDevices`, which refetches as the APs report: the live socket refreshes the names when an AP is
 * adopted, forgotten or renamed (its new name comes with the config), and the slow poll catches the rest.
 * The query itself, for a view that must wait for the names (a list of every AP); links use `useDeviceNames`.
 */
export function useDeviceNamesQuery() {
  const qc = useQueryClient();
  return useQuery({
    queryKey: keys.deviceNames(),
    // Through the devices query, so that a page showing both (the overview, at mount) makes one request; always
    // a new one, unless that query's is under way, since a name may have changed since it was cached. The inner
    // fetch's retries are the only ones (the client's default): this query retrying too would repeat them, and
    // turning them off there would write `retry: false` onto the shared devices query.
    queryFn: async () => deviceNames(await qc.fetchQuery({ queryKey: keys.devices(), queryFn: fetchDevices, staleTime: 0 })),
    retry: false,
    refetchInterval: 300_000,
  });
}

/** The AP names, as `useDeviceNamesQuery` has them, and none until they are known: for links, which fall back to the MAC. */
export const useDeviceNames = (): Names => useDeviceNamesQuery().data ?? NO_NAMES;

/**
 * Client display names by MAC, for the clients that have one; the same object until a name changes.
 * The live socket refreshes them when a client is renamed or an unnamed one connects; the slow poll
 * catches a hostname an AP reports later.
 */
export const useClientNames = (): Names =>
  useQuery({ queryKey: keys.clientNames(), queryFn: getting<Names>("/api/clients/names"), refetchInterval: 300_000 }).data ?? NO_NAMES;

/**
 * One client, with the peers in its multicast groups. A 404 (HttpError) means apctl has no record of it: never
 * seen, or forgotten (unnamed and not seen for a year, store.rs `CLIENT_RETENTION`); a restart keeps every client.
 */
export const useClient = (mac: Mac) =>
  useQuery({ queryKey: keys.client(mac), queryFn: getting<ClientDetail>(`/api/clients/${mac}`) });

/** A rate a client's frames used, with how many (a running total). */
export interface LinkRate {
  /** "HE MCS 9", "CCK 1 Mbps Long", "OFDM 6 Mbps". */
  rate: string;
  /** "256-QAM 5/6", for an MCS. */
  modulation: string | null;
  count: number;
}

/** A client's link as its AP's driver counts it (`apstats`): totals since it joined, and current values. */
export interface Link {
  /** The AP's interface it is on. */
  vap: string;
  tx_packets: number | null;
  tx_bytes: number | null;
  rx_packets: number | null;
  rx_bytes: number | null;
  tx_mpdu_tried: number | null;
  tx_mpdu_ok: number | null;
  /** Every resend of an MPDU to the client. */
  tx_mpdu_retries: number | null;
  /** Frames the AP gave up on. */
  tx_failed: number | null;
  rx_mpdu: number | null;
  /** MPDUs the client sent again. */
  rx_retries: number | null;
  /** The rates used to the client (down) and by it (up): those used at all. */
  tx_rates: LinkRate[];
  rx_rates: LinkRate[];
  avg_tx_kbps: number | null;
  avg_rx_kbps: number | null;
  last_tx_kbps: number | null;
  last_rx_kbps: number | null;
  /** The last period's packet error rate, percent. */
  per: number | null;
  /** The client's signal on each of the AP's antennas. */
  chains: { chain: number; rssi: number; snr: number }[];
  /** MHz. */
  width: number | null;
}

export interface LinkDetail {
  ap_mac: Mac;
  /** When it was read, seconds since the epoch. */
  at: number;
  link: Link;
}

/** A client's link detail, read from its AP over SSH every 2 s while `enabled` (every 10 s while it can't be). */
export const useLinkDetail = (mac: Mac, enabled: boolean) =>
  useQuery({
    queryKey: ["link-detail", mac],
    queryFn: getting<LinkDetail>(`/api/clients/${mac}/link`),
    enabled,
    retry: false,
    refetchInterval: (q) => (q.state.status === "error" ? 10_000 : 2_000),
    refetchIntervalInBackground: false,
  });

/** One bin of a spectrum read: its centre, and the power in it (dBm) averaged over the read's FFTs and the strongest; null when it read nothing. */
export interface SpectralBin {
  mhz: number;
  avg_dbm: number | null;
  max_dbm: number | null;
}

/** One read of an AP radio's spectrum: the block measured (MHz) and its bins. */
export interface Sweep {
  primary_mhz: number;
  centre_mhz: number;
  start_mhz: number;
  end_mhz: number;
  samples: number;
  noise_floor: number | null;
  bins: SpectralBin[];
}

export interface SpectralRead {
  ap_mac: Mac;
  band: string;
  at: number;
  sweep: Sweep;
}

/** Another block a 5 GHz radio may read: its centre (MHz), first and last channels. */
export interface SpectralBlock {
  centre_mhz: number;
  first: number;
  last: number;
}

/** The radio's width and channel as reported, and the other blocks it may read (of its width, on channels allowed there, not its own). */
export interface SpectralBlocks {
  width: number | null;
  channel: number | null;
  blocks: SpectralBlock[];
}

/** The other blocks an AP's radio may read, while `enabled`; asked again when its width or channel (`at`) changes. */
export const useSpectralBlocks = (mac: Mac, band: string, at: [number | null, number | null], enabled: boolean) =>
  useQuery({ queryKey: ["spectral-blocks", mac, band, ...at], queryFn: getting<SpectralBlocks>(`/api/devices/${mac}/spectral/blocks?band=${band}`), enabled });

/** An AP radio's spectrum, read over SSH every second while `enabled` (every 10 s while it can't be); on 5 GHz of another block when `centre` is given. */
export const useSpectral = (mac: Mac, band: string, centre: number | null, enabled: boolean) =>
  useQuery({
    queryKey: ["spectral", mac, band, centre],
    queryFn: getting<SpectralRead>(`/api/devices/${mac}/spectral?band=${band}${centre === null ? "" : `&centre=${centre}`}`),
    enabled,
    retry: false,
    refetchInterval: (q) => (q.state.status === "error" ? 10_000 : 1_000),
    refetchIntervalInBackground: false,
  });

/** A client's block, lock and own speed limit, from the settings. */
export type ClientControls = Pick<ClientDetail, "blocked" | "locked_to" | "usergroup_id">;

/** `useClientControls`' key: its own, as every query under `keys.client` holds a ClientDetail. */
export const clientControlsKey = (mac: Mac): QueryKey => ["client-controls", mac];

/** The controls of a client apctl has no record of (`useClient` answered 404), which the settings may still block, lock or limit; asked only when `enabled`. */
export const useClientControls = (mac: Mac, enabled: boolean) =>
  useQuery({ queryKey: clientControlsKey(mac), queryFn: getting<ClientControls>(`/api/clients/${mac}/controls`), enabled });

/**
 * When the live socket last reconnected or was told to resync: a list or live series cached before then
 * is fetched whole, since what it missed was never announced (and a restored backup restarts the ids and
 * no longer holds every sample cached).
 */
let liveResetAt = 0;

/** `prev` with the samples of `add` (all newer) appended, and those before `from` dropped. */
function appendSeries<F extends string>(prev: Series<F>, add: Series<F>, from: number): Series<F> {
  const keep = prev.ts.findIndex((t) => t >= from);
  const start = keep < 0 ? prev.ts.length : keep;
  const fields = {} as Series<F>["fields"];
  for (const [f, values] of Object.entries(prev.fields) as [F, (number | null)[]][]) fields[f] = [...values.slice(start), ...add.fields[f]];
  return { ...prev, ts: [...prev.ts.slice(start), ...add.ts], fields, restarted: [...prev.restarted.filter((t) => t >= from), ...add.restarted] };
}

/**
 * Time-series for one entity over a time span: only the columns `fields` names (the charts draw). A live span is asked without an
 * end, so the server's clock ends it, and a browser clock behind the server's cuts none of its newest samples: the last N seconds
 * as `range` (the server's N seconds, so a 6 h window is read from the raw tier whatever the browser's clock), one from a moment
 * by its start. A live chart of raw samples (up to 6 hours) then asks only for what is newer than its last sample, unless it was
 * cached before the live socket last reconnected or its last sample is before the span's start, when it is fetched whole.
 */
export function useSeries<F extends string>(table: string, key: string, span: TimeSpan, fields: readonly F[]) {
  const qc = useQueryClient();
  const only = fields.join(",");
  const queryKey = keys.series(table, key, span, only);
  return useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const [from, to] = spanBounds(span);
      const url = (window: { from?: number; to?: number; range?: number }) => `/api/series/${table}${qs({ key, fields: only, ...window })}`;
      const cached = isFixed(span) ? undefined : qc.getQueryState<Series<F>>(queryKey);
      const prev = cached && cached.dataUpdatedAt > liveResetAt ? cached.data : undefined;
      const last = prev?.tier === "raw" ? prev.ts.at(-1) : undefined;
      if (prev && last !== undefined && last >= from) {
        const add = await get<Series<F>>(url({ from: last + 1 }), signal);
        if (add.tier === "raw") return appendSeries(prev, add, from);
      }
      return get<Series<F>>(url(isFixed(span) ? { from, to } : "last" in span ? { range: span.last } : { from }), signal);
    },
    refetchInterval: () => refreshFor(span, spanLength(span) <= 6 * 3600 ? 15_000 : 300_000),
    ...freshFor(span),
    placeholderData: keepPreviousData,
  });
}

/** `limit`: how many of the newest to show, within the server's maximum (2000 events, 5000 log lines), or a refetch keeps more than a fresh fetch. */
export type EventFilter = { device?: Mac; client?: Mac; kind?: string; limit: number };
export type LogFilter = { device?: Mac; q?: string; limit: number };

/** `prev` with the rows of `add` (stored after them), newest first as the server sorts them, and only the `limit` newest. */
function mergeNewest<T extends { id: number; ts: number }>(prev: T[], add: T[], limit: number): T[] {
  return [...add, ...prev].sort((a, b) => b.ts - a.ts || b.id - a.id).slice(0, limit);
}

/**
 * A newest-first list whose rows have rising ids (events, log lines). A refetch with something
 * cached asks only for the rows stored after its newest, and keeps the `limit` newest; the
 * previous list stays up (`isPlaceholderData`) while another filter's loads. The rows kept are
 * the previous objects, so a memoised row re-renders only when it is new: React Query's own
 * sharing, by index, would copy every row once one is prepended, so rows are shared by id
 * (`shareRows`), which also keeps the unchanged rows of a whole refetch (after a reconnect).
 */
function useNewestList<T extends { id: number; ts: number }>(queryKey: QueryKey, path: string, filter: Record<string, string | number | undefined> & { limit: number }) {
  const qc = useQueryClient();
  return useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const cached = qc.getQueryState<T[]>(queryKey);
      const prev = cached?.data;
      if (cached && prev?.length && cached.dataUpdatedAt > liveResetAt) {
        const after = prev.reduce((max, r) => Math.max(max, r.id), 0);
        const add = await get<T[]>(`${path}${qs({ ...filter, after })}`, signal);
        return add.length ? mergeNewest(prev, add, filter.limit) : prev;
      }
      return get<T[]>(`${path}${qs(filter)}`, signal);
    },
    placeholderData: keepPreviousData,
    structuralSharing: (p, n) => (n === p ? p : shareRows(p as T[] | undefined, n as T[], (r) => String(r.id))),
  });
}

export const useEvents = (filter: EventFilter) => useNewestList<AppEvent>(keys.events(filter), "/api/events", filter);

export const useLogs = (filter: LogFilter) => useNewestList<LogLine>(keys.logs(filter), "/api/logs", filter);

/** A filter's MAC against a message's (canonical), as the server compares them: it reads the filter in any form it accepts. */
const sameMac = (filter: Mac | undefined, mac: Mac | null) => !filter || canonicalMac(filter) === mac;

/**
 * Whether a list fetched with `f` would show the event, filtered as the server does: MACs exactly, kinds by comma-separated prefixes.
 * Several renames at once are announced as one `client_renamed` of no client (engine.rs `set_aliases`): any list may show them.
 */
function eventMatches(f: EventFilter, e: { kind: string; device_mac: Mac | null; client_mac: Mac | null }): boolean {
  const anyone = e.kind === "client_renamed" && !e.client_mac;
  if (!anyone && (!sameMac(f.device, e.device_mac) || !sameMac(f.client, e.client_mac))) return false;
  const kinds = (f.kind ?? "").split(",").map((k) => k.trim().toLowerCase()).filter(Boolean);
  return kinds.length === 0 || kinds.some((k) => e.kind.toLowerCase().startsWith(k));
}

/** Whether a log list fetched with `f` may show a new line from `device` (the text isn't announced, so a search always may). */
const logMatches = (f: LogFilter, device: Mac | null) => sameMac(f.device, device);

type LiveMsg =
  | { type: "device"; mac: Mac }
  | { type: "clients" }
  | ({ type: "event" } & Pick<AppEvent, "kind" | "device_mac" | "client_mac">)
  | { type: "log"; device_mac: Mac | null }
  | ({ type: "alert"; action: "raised" | "resolved" } & AlertItem)
  | { type: "resync" }
  // Every 30 s (api.rs `PING`): the socket is alive.
  | { type: "ping" };

export type AlertCategory = "ap_status" | "security" | "health" | "changes";

export interface AlertItem {
  id: string;
  ts: number;
  category: AlertCategory;
  severity: "high" | "medium" | "low" | "info";
  title: string;
  message: string;
  link: string | null;
  tag: string;
  resolved_ts: number | null;
  read?: boolean;
}

/** The newest 20 alerts, and counts over all of them: unread, open (not resolved) and open with high severity. */
export interface RecentAlerts {
  alerts: AlertItem[];
  unread: number;
  open: number;
  open_high: number;
}

export const useAlerts = () => useQuery({ queryKey: keys.alerts(), queryFn: getting<RecentAlerts>("/api/alerts?limit=20"), refetchInterval: 120_000 });

export const markAlertsRead = () => send("POST", "/api/alerts/read", {});

/** Event kinds that change what the adoption panel shows. */
const ADOPTION_EVENTS = new Set(["ap_pending", "ap_adopting", "ap_adopted", "ap_forgotten"]);

/** Event kinds that may change an AP's name, or which APs there are. */
const NAME_EVENTS = new Set(["ap_seen", "ap_adopted", "ap_forgotten", "config_applied", "settings_changed", "settings_imported"]);

/** Event kinds that change the channel plan and the RF views (for a scan's end, see `ap_scan_done` below). */
const RF_EVENTS = new Set(["channel_plan", "radio_changed"]);

/**
 * How long after queuing a write the server has committed it: its writer commits a batch once the batch's first write is a second
 * old (store.rs `BATCH`), so a write is in within about a second of being queued (sooner when it joins an older batch), later only
 * behind a commit or maintenance already under way or a backlog of writes. A stored row (an event, a log line, a dry-run result, an alert, a threat) is announced
 * when queued, and a request like marking the alerts read answers then: a refetch sooner can miss the change, and nothing would
 * fetch it again until the next message.
 */
export const STORED = 1500;

/** What a socket's `watchdog` gives: call `heard()` for every frame, `stop()` once it is closed. */
export interface Watchdog {
  heard(): void;
  stop(): void;
}

/**
 * What a socket's watchdog makes of a check at `now` (wall-clock ms): the socket was last heard at `heard` and last checked at
 * `checked`. Silence for longer than two of the server's pings is "dead"; but just after a pause (`woke`: the page shown again or
 * back online, or a check that comes over 30 s after the one before) it is "wait": the frames queued during it are not heard yet.
 */
function verdict(now: number, heard: number, checked: number, woke: boolean): "alive" | "dead" | "wait" {
  if (now - heard <= 75_000) return "alive";
  return woke || now - checked > 30_000 ? "wait" : "dead";
}

/**
 * Watches an open socket of apctl's (the live one, a terminal) that a path which died without closing (a suspended laptop, a
 * NAT that forgot it, a frozen phone tab) leaves open but silent. The server sends `{"type":"ping"}` with each of its pings
 * (every 30 s, api.rs `PING`), so silence for longer than two of them means it is gone: `onDead` is called, once.
 *
 * Silence is measured on the wall clock (time asleep counts, which timers skip), checked every 15 s and as soon as the page
 * is shown again or back online. After a pause (a sleep, a frozen tab) it is judged a second later, once the frames that
 * arrived meanwhile have been let in: a healthy socket has a ping among them, a dead one is noticed then.
 */
export function watchdog(onDead: () => void): Watchdog {
  let lastHeard = Date.now();
  let lastCheck = lastHeard;
  let later: number | undefined;
  const judge = () => {
    later = undefined;
    if (Date.now() - lastHeard <= 75_000) return;
    stop();
    onDead();
  };
  const check = (woke: boolean) => {
    const now = Date.now();
    const v = verdict(now, lastHeard, lastCheck, woke);
    lastCheck = now;
    // A wait already under way judges for this check too.
    if (later !== undefined || v === "alive") return;
    if (v === "dead") judge();
    else later = window.setTimeout(judge, 1000);
  };
  const tick = () => check(false);
  const wake = () => check(true);
  const shown = () => {
    if (!document.hidden) wake();
  };
  const timer = window.setInterval(tick, 15_000);
  document.addEventListener("visibilitychange", shown);
  window.addEventListener("pageshow", wake);
  window.addEventListener("online", wake);
  const stop = () => {
    window.clearInterval(timer);
    window.clearTimeout(later);
    document.removeEventListener("visibilitychange", shown);
    window.removeEventListener("pageshow", wake);
    window.removeEventListener("online", wake);
  };
  return {
    heard() {
      lastHeard = Date.now();
    },
    stop,
  };
}

/** An invalidation waiting in `useLiveUpdates`: when it may run, its key's gap, and when one more is due after it (`again`). */
interface Waiting {
  key: QueryKey;
  gap: number;
  due: number;
  again?: number;
}

/**
 * Queues an invalidation of `key` (`id`) 750 ms after `now` (ms on `performance.now()`), or `STORED` ms for a stored row's message
 * (`stored`), but no sooner than `gap` ms after the key's `last` one; another message for a waiting key rides on its refetch. A stored
 * row's message that comes while its key waits and would be due later is remembered: its batch may commit after that refetch, so one
 * more invalidation follows, at its own time, once the waiting one has run. A steady stream so gets one refetch per gap, none put off.
 */
function enqueue(pending: Map<string, Waiting>, last: ReadonlyMap<string, number>, id: string, key: QueryKey, now: number, gap: number, stored: boolean) {
  const at = now + (stored ? STORED : 750);
  const p = pending.get(id);
  if (!p) pending.set(id, { key, gap, due: Math.max(at, (last.get(id) ?? -Infinity) + gap) });
  else if (stored && at > p.due) p.again = at;
}

/**
 * Queues a stored row's follow-up of `key` (`id`) while the tab is hidden (see `sleepWaiting`): `STORED` ms after `now`, but no sooner
 * than `gap` ms after the key's `last` invalidation, as `enqueue` queues it, nor than one already waiting.
 */
function enqueueHidden(pending: Map<string, Waiting>, last: ReadonlyMap<string, number>, id: string, key: QueryKey, now: number, gap: number) {
  pending.set(id, { key, gap, due: Math.max(pending.get(id)?.due ?? -Infinity, now + STORED, (last.get(id) ?? -Infinity) + gap) });
}

/** Takes the invalidations due at `now` out of `pending` and returns their keys; one with a follow-up waits again, for it and its gap. */
function takeDue(pending: Map<string, Waiting>, last: Map<string, number>, now: number): QueryKey[] {
  const due: QueryKey[] = [];
  for (const [id, p] of pending) {
    if (p.due > now) continue;
    due.push(p.key);
    last.set(id, now);
    if (p.again === undefined) pending.delete(id);
    else pending.set(id, { key: p.key, gap: p.gap, due: Math.max(p.again, now + p.gap) });
  }
  return due;
}

/**
 * The tab is hidden: each waiting invalidation's key is marked `stale`, for React Query's refetch on return, and a stored row's
 * follow-up (`again`) is kept, due at its own time, since that refetch may come before the row is committed.
 */
function sleepWaiting(pending: Map<string, Waiting>, stale: (key: QueryKey) => void) {
  for (const [id, p] of pending) {
    stale(p.key);
    if (p.again === undefined) pending.delete(id);
    else pending.set(id, { key: p.key, gap: p.gap, due: p.again });
  }
}

/** The tab is shown again at `now`: the follow-ups due by then are covered by the refetch on return, which their keys are stale for. */
function wakeWaiting(pending: Map<string, Waiting>, now: number) {
  for (const [id, p] of pending) if (p.due <= now) pending.delete(id);
}

/**
 * Keeps queries fresh from the server's WebSocket: device and client changes
 * invalidate the cached lists, new events and logs refetch the lists whose
 * filters they match.
 *
 * Invalidations are batched (a burst of messages causes one refetch), the busy
 * lists are refreshed at most every few seconds, and nothing is refetched while
 * the tab is hidden: what changed meanwhile is only marked stale, and React
 * Query's own refetch on return catches it up (once), followed by one more for a
 * stored row announced less than `STORED` ms before the return. After a reconnect
 * everything is refetched, since messages sent meanwhile are lost.
 */
export function useLiveUpdates(): void {
  const qc = useQueryClient();
  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let dropped = false;
    let retry = 1000;
    let reconnectTimer: number | undefined;
    // Set while a socket is open.
    let dog: Watchdog | undefined;
    let flushTimer: number | undefined;
    let flushAt = Infinity;
    // Waiting invalidations by key, and when each key was last invalidated (for the minimum gaps): times on `performance.now()`,
    // which a change of the clock doesn't move.
    const pending = new Map<string, Waiting>();
    const last = new Map<string, number>();
    // Set from the tab's hiding until it is shown: `pending` then holds only the stored rows' follow-ups (`sleepWaiting`).
    let asleep = false;

    /** Marks `key` stale without refetching: the refetch on the tab's return picks it up. */
    const markStale = (key: QueryKey) => void qc.invalidateQueries({ queryKey: key, refetchType: "none" });
    const sleep = () => {
      if (asleep) return;
      asleep = true;
      window.clearTimeout(flushTimer);
      flushTimer = undefined;
      flushAt = Infinity;
      sleepWaiting(pending, markStale);
    };
    const shown = () => {
      if (document.hidden) return sleep();
      if (!asleep) return;
      asleep = false;
      wakeWaiting(pending, performance.now());
      schedule();
    };
    const flush = () => {
      flushTimer = undefined;
      flushAt = Infinity;
      if (document.hidden) return sleep();
      for (const key of takeDue(pending, last, performance.now())) void qc.invalidateQueries({ queryKey: key });
      schedule();
    };
    // One timer, for the earliest due invalidation.
    const schedule = () => {
      if (pending.size === 0 || document.hidden) return;
      const due = Math.min(...[...pending.values()].map((p) => p.due));
      if (due >= flushAt) return;
      window.clearTimeout(flushTimer);
      flushAt = due;
      flushTimer = window.setTimeout(flush, Math.max(0, due - performance.now()));
    };
    /**
     * Invalidates `key` in 750 ms, or `STORED` ms for a row the server announces before it commits it (`stored`), as `enqueue`
     * queues it: a burst of messages in that time causes one refetch, and no sooner than `gap` ms after the last. While the tab
     * is hidden, it is only marked stale, and a stored row's message is followed up at its own time and gap once the tab is shown.
     */
    const invalidate = (key: QueryKey, gap = 0, stored = false) => {
      if (document.hidden) {
        sleep();
        markStale(key);
        if (stored) enqueueHidden(pending, last, JSON.stringify(key), key, performance.now(), gap);
        return;
      }
      enqueue(pending, last, JSON.stringify(key), key, performance.now(), gap, stored);
      schedule();
    };
    /**
     * Invalidates (as above, stored rows) each query in `family` on screen whose filter `matches`. The rest are only marked stale,
     * all at once, so that they refetch when shown again.
     */
    const invalidateWhere = <F>(family: QueryKey, matches: (filter: F) => boolean, gap: number) => {
      for (const q of qc.getQueryCache().findAll({ queryKey: family, type: "active" })) {
        if (matches((q.queryKey[1] ?? {}) as F)) invalidate(q.queryKey, gap, true);
      }
      void qc.invalidateQueries({ queryKey: family, type: "inactive", refetchType: "none" });
    };
    /** Refetches everything (on return, if hidden): messages were missed. The event and log lists are fetched whole. */
    const refetchAll = () => {
      liveResetAt = Date.now();
      void qc.invalidateQueries({ refetchType: document.hidden ? "none" : "active" });
    };

    const onMessage = (m: MessageEvent) => {
      let msg: LiveMsg;
      try {
        msg = JSON.parse(m.data as string) as LiveMsg;
      } catch {
        return;
      }
      switch (msg.type) {
        case "device":
          // Only the overview's cards use the whole list; the names have their own query.
          invalidate(keys.devices(), 4000);
          invalidate(keys.device(msg.mac));
          // A client page changes when its AP reports (or with an event for the client, below).
          for (const q of qc.getQueryCache().findAll({ queryKey: keys.client(), type: "active" }))
            if ((q.state.data as ClientDetail | undefined)?.sample.ap_mac === msg.mac) invalidate(q.queryKey, 4000);
          break;
        case "clients":
          // Sent with every report that has clients, without saying which changed. The list may hold every
          // client of the past year, so it follows more slowly.
          invalidate(keys.clients(), 20_000);
          break;
        case "event": {
          const e = msg;
          invalidateWhere<EventFilter>(keys.events(), (f) => eventMatches(f, e), 2000);
          if (msg.kind === "dryrun_compared" || msg.kind === "settings_imported") {
            // Each AP pushed to records one, and every fetch renders and compares every AP's config: follow at most every 5 s.
            invalidate(keys.dryrun(), 5000, true);
          }
          if (msg.kind === "settings_changed" || msg.kind === "settings_imported") {
            // An editor keeps what it was opened with (it saves only the fields changed in it); the rest follows,
            // and the summary of the settings (their SSIDs and networks) too.
            invalidate(keys.settings());
            invalidate(keys.settingsState());
            // The networks' panels show their settings now, whatever their window.
            invalidate(keys.wlans());
          }
          if (ADOPTION_EVENTS.has(msg.kind)) invalidate(keys.adoption());
          // A forgotten AP leaves the cards, and its page says it is gone.
          if (msg.kind === "ap_forgotten" && msg.device_mac) {
            invalidate(keys.devices(), 4000);
            invalidate(keys.device(msg.device_mac));
          }
          if (NAME_EVENTS.has(msg.kind)) invalidate(keys.deviceNames(), 5000);
          if (msg.kind.startsWith("ap_upgrade")) invalidate(keys.firmware());
          if (msg.kind.startsWith("ap_capture") && msg.device_mac) invalidate(keys.captures(msg.device_mac));
          if (RF_EVENTS.has(msg.kind)) {
            // A plan run or a channel change can change the plan, and what the radios hear.
            for (const key of [keys.rfPlan(), keys.rfRadios(), keys.rfNeighbors(), keys.rfLinks(), keys.rfSpectrum()]) invalidate(key, 5000);
          }
          // A scan, including one started in another tab: what the radios hear changes, the plan and the links with it, as their
          // rows commit (a page without Channel AI on screen, as the AP spacing panel, has nothing else to follow it). The status lists
          // the scan until a later full inform, polls while it does, and `useChannelAi` refetches the plan, neighbours and links once
          // it is done; only a status on screen reads `scanAnnounced`.
          // A full scan's end is one event for both bands; asked for, stuck or not started, it changes what the scan view says of the AP.
          const fullScan = msg.kind.startsWith("ap_full_scan");
          if (msg.kind === "ap_scan_done" || fullScan) {
            for (const key of [keys.rfPlan(), keys.rfRadios(), keys.rfNeighbors(), keys.rfLinks(), keys.rfSpectrum()]) invalidate(key, 5000, true);
            scanAnnounced = qc.getQueryCache().findAll({ queryKey: keys.channelAi(), type: "active" }).length > 0;
          }
          if (msg.kind === "channel_plan" || msg.kind === "ap_scan_done" || fullScan) invalidate(keys.channelAi());
          // An AP gone or back: the scan view says whether it may scan, and ends a full scan it was running.
          if (msg.kind === "ap_offline" || msg.kind === "ap_online") invalidate(keys.rfSpectrum(), 5000);
          if (msg.kind === "network_threat") invalidate(keys.threats(), 0, true);
          // Connected, gone, roamed, renamed, blocked: its page shows it. Several renames at once name no client: any page may.
          // A client apctl has no record of shows its block, lock and speed limit from their own query.
          if (msg.client_mac) for (const key of [keys.client(msg.client_mac), clientControlsKey(msg.client_mac)]) invalidate(key);
          else if (msg.kind === "client_renamed") invalidate(keys.client());
          if (msg.kind === "client_renamed") invalidate(keys.clientNames());
          // A client without a name may have reported one as it connected.
          else if (msg.kind === "client_connected" && msg.client_mac && !qc.getQueryData<Names>(keys.clientNames())?.[msg.client_mac])
            invalidate(keys.clientNames(), 10_000);
          break;
        }
        case "log": {
          const device = msg.device_mac;
          invalidateWhere<LogFilter>(keys.logs(), (f) => logMatches(f, device), 3000);
          break;
        }
        case "alert":
          invalidate(keys.alerts(), 0, true);
          // The notifier decides whether this browser shows it.
          window.dispatchEvent(new CustomEvent("apctl:alert", { detail: msg }));
          break;
        case "resync":
          refetchAll();
          break;
      }
    };
    const connect = () => {
      reconnectTimer = undefined;
      if (closed) return;
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const socket = new WebSocket(`${proto}://${location.host}/api/ws`);
      ws = socket;
      let opened = false;
      const lost = (code: number) => {
        dog?.stop();
        if (closed) return;
        // 1008 (policy): the server closed it because the session ended (logged out or expired). One that never opened may have
        // been refused for a session that ended while it was down (the browser hides the 401): /api/me tells.
        if (code === 1008 || !opened) announceUnauthorized();
        dropped = true;
        reconnectTimer = window.setTimeout(connect, retry);
        retry = Math.min(retry * 2, 30_000);
      };
      socket.onopen = () => {
        opened = true;
        retry = 1000;
        // Gone without closing: dropped and opened again.
        dog = watchdog(() => {
          socket.onclose = null;
          socket.onmessage = null;
          socket.close();
          lost(1006);
        });
        // Whatever changed while disconnected (e.g. during a restart) was never announced.
        if (dropped) refetchAll();
      };
      socket.onmessage = (m) => {
        dog?.heard();
        onMessage(m);
      };
      socket.onclose = (e) => lost(e.code);
    };
    document.addEventListener("visibilitychange", shown);
    connect();
    return () => {
      closed = true;
      ws?.close();
      window.clearTimeout(reconnectTimer);
      dog?.stop();
      window.clearTimeout(flushTimer);
      document.removeEventListener("visibilitychange", shown);
    };
  }, [qc]);
}

/** A WebSocket to a shell on the AP (see `terminal.rs`), opened at this size. */
export const terminalSocket = (mac: Mac, cols: number, rows: number) =>
  new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/devices/${encodeURIComponent(mac)}/terminal?cols=${cols}&rows=${rows}`);

// ---- Settings editor ----

/** A time an SSID is off: from a start on some days, for a while. */
export interface Blackout {
  start_days_of_week: string[];
  start_hour: number;
  start_minute: number;
  duration_minutes: number;
  name?: string;
}

/**
 * An SSID's settings fields, as the server sends them (null when unset) and
 * the editor changes them; the protection and APs are worked out from them.
 */
export interface WlanFields {
  name: string;
  enabled?: boolean | null;
  hide_ssid?: boolean | null;
  protection: "wpa2" | "wpa2_wpa3" | "wpa3" | "open" | null;
  /** Unset: the server derives it from the protection. */
  pmf_mode?: "disabled" | "optional" | "required" | null;
  wlan_bands?: string[] | null;
  /** null: broadcast from every AP. */
  aps: Mac[] | null;
  networkconf_id?: string | null;
  usergroup_id?: string | null;
  schedule_with_duration?: Blackout[] | null;

  fast_roaming_enabled?: boolean | null;
  wpa3_fast_roaming?: boolean | null;
  rrm_enabled?: boolean | null;
  bss_transition?: boolean | null;
  roaming_assistant_na_enabled?: boolean | null;
  roaming_assistant_na_rssi?: number | null;
  no2ghz_oui?: boolean | null;

  enhanced_iot?: boolean | null;
  iot_channel_lock?: boolean | null;
  iot_dtim_lock?: boolean | null;

  mdns_proxy_mode?: "off" | "auto" | "custom" | null;
  mdns_proxy_custom?: MdnsRule[] | null;

  mcastenhance_enabled?: boolean | null;
  multicast_suppressor_mode?: "off" | "conservative" | "aggressive" | null;
  bc_filter_list?: string[] | null;
  proxy_arp?: boolean | null;

  dns_assistance_mode?: "off" | "auto" | "manual" | null;
  dns_assistance_servers?: string[] | null;
  advertise_device_name_in_beacon?: boolean | null;
  l2_isolation?: boolean | null;
  is_guest?: boolean | null;
  uapsd_enabled?: boolean | null;
  country_beacon?: boolean | null;
  minrate_setting_preference?: "auto" | "manual" | null;
  minrate_ng_data_rate_kbps?: number | null;
  minrate_na_enabled?: boolean | null;
  minrate_na_data_rate_kbps?: number | null;
  dtim_mode?: "default" | "custom" | null;
  dtim_ng?: number | null;
  dtim_na?: number | null;
  group_rekey?: number | null;
  sae_anti_clogging?: number | null;
  sae_sync?: number | null;
  tdls_prohibit?: boolean | null;
  p2p?: boolean | null;
  p2p_cross_connect?: boolean | null;
  log_level?: number | null;
  mac_filter_enabled?: boolean | null;
  mac_filter_policy?: "allow" | "deny" | null;
  mac_filter_list?: string[] | null;
}

/** An SSID in the settings editor's list. */
export interface WlanSettings extends WlanFields {
  id: string;
  /** False for SSIDs the settings mark as not editable. */
  editable: boolean;
  has_passphrase: boolean;
  /** It takes a passphrase (WPA2/WPA3 Personal), as its stored security is: an Enterprise or Enhanced Open one takes none. */
  psk: boolean;
  /** How its security reads for people (the Networks page's label): also a security the editor doesn't offer. */
  security: string;
  /** As the APs are given it: "deny" when the settings have none. */
  mac_filter_policy: "allow" | "deny";
  /** "auto" only when the settings say so. */
  minrate_setting_preference: "auto" | "manual";
}

export interface WlanSettingsList {
  wlans: WlanSettings[];
  /** `for_ssid`: an SSID may be put on it (a LAN network, not the inter-VLAN routing one), as the server checks it. */
  networks: { id: string; name: string; vlan: number | null; for_ssid: boolean }[];
  /** The minimum data rates an SSID may require, per band, in kbps (what the server accepts). */
  min_rates: { ng: number[]; na: number[] };
  aps: { mac: Mac; name: string | null }[];
  /** For each optional SSID feature, the APs that would broadcast without it. */
  unsupported: Record<string, Mac[]>;
  /** APs whose feature support is not known yet (no inform). */
  unknown: Mac[];
  /** For each band (`ng`, `na`, `6e`), the APs whose radios on it are all switched off: they broadcast no SSID on it. A band with none is left out. */
  radios_off: Record<string, Mac[]>;
  /** The predefined mDNS service codes. */
  mdns_services: { code: string; name: string }[];
}

export interface MdnsRule {
  ap_scope_mode: "all" | "specific" | "group";
  ap_macs?: Mac[];
  ap_group_ids?: string[];
  services_mode: "all" | "specific" | "none";
  predefined_services?: { code: string }[];
  custom_services?: { address: string; name?: string }[];
  networkconf_ids?: string[];
  isolation_enabled?: boolean;
}

/** An AP's radio as its settings document holds it: imported documents can hold a number as text (a channel of "36"), which `radioForm` reads. */
export interface RadioSettings {
  radio: string;
  /** "auto", or the channel. */
  channel: number | string;
  /** The width (MHz) it is set to: its own, else the site's for the band, else the band's default. */
  ht: number;
  /** The width (MHz) it runs at: `ht`, capped by its band and by `caps.max_width`, so never wider than either. The server judges a fixed channel at it. */
  width: number;
  /** For a width Channel AI may change: the width set now, which a plan may have narrowed (`ht` is then the width chosen, the most it may set). */
  ht_now?: number;
  /** As stored, but "channel_ai" for a radio whose power Channel AI sets (stored as a custom power). */
  tx_power_mode: string;
  /** dBm; for Channel AI's power mode, the most it may set (the power it has is `tx_power_now`). */
  tx_power: number | string | null;
  /** For Channel AI's power mode: the power the radio has now. */
  tx_power_now?: number | null;
  min_rssi_enabled: boolean | null;
  min_rssi: number | null;
  hard_noise_floor_enabled: boolean | null;
  sens_level_enabled: boolean | null;
  sens_level: number | null;
  antenna_gain: number | null;
  antenna_id: number | null;
  loadbalance_enabled: boolean | null;
  maxsta: number | null;
  /** apctl's own: Channel AI may change the width (never sent to the AP). */
  apctl_width_auto: boolean | null;
  has_blocker: boolean;
  /** What the radio can do, from the AP's record (the power range also from its inform, else 1 to 30 dBm): the ranges the server checks an edit against. */
  caps: { min_txpower: number; max_txpower: number; max_width: number };
  /** Legal channels by width (MHz) in the site's country, indoors and in outdoor mode. */
  channels: Record<string, number[]>;
  channels_outdoor: Record<string, number[]>;
}

export interface ConfigNetwork {
  type: "dhcp" | "static";
  ip?: string;
  netmask?: string;
  gateway?: string;
  dns1?: string;
  dns2?: string;
  dnssuffix?: string;
}

export interface DeviceSettings {
  mac: Mac;
  name: string | null;
  led_override: "default" | "on" | "off" | null;
  led_override_color: string | null;
  led_override_color_brightness: number | null;
  outdoor_mode_override: "default" | "on" | "off" | null;
  bandsteering_mode: "off" | "equal" | "prefer_5g" | null;
  /** As the AP is given it while the site's advanced features are on (unset is on, but off on four models); with them off it is sent off. */
  atf_enabled: boolean;
  green_ap_enabled: boolean | null;
  resetbtn_enabled: "on" | "off" | null;
  jumboframe_enabled: boolean | null;
  config_network: ConfigNetwork | null;
  snmp_location: string | null;
  snmp_contact: string | null;
  radios: RadioSettings[];
  /** AP-wide features its capability bits allow (all of them until it reports). */
  features: string[];
  reported: boolean;
  site_outdoor: boolean;
  /** The site's "advanced features" switch, which band steering, minimum signal and client limits need. */
  advanced_features: boolean;
  antennas: { id: number; name: string; default?: boolean }[];
}

/** What a settings change would send each AP (the shape of a config push). `error`: its config would
 *  not render; `fixes`: why its config does not render now, which the change mends. */
export interface SettingsPreview {
  what: string;
  aps: (ConfigPushed & { mac: Mac; name: string | null; error?: string; fixes?: string })[];
}

export type SettingsTarget =
  | { kind: "wlan"; id: string | null; remove?: boolean }
  | { kind: "device"; mac: Mac }
  | { kind: "usergroup"; id: string | null; remove?: boolean }
  | { kind: "site" };

export interface SshKey { name: string; type: string; key: string; comment: string }

/** Site-wide device settings (secrets are never sent back). */
export interface SiteSettings {
  /** The flags and the SSH account as the APs are given them (the stored value, else the render's default). */
  mgmt: {
    has_ssh_password: boolean;
    led_enabled: boolean;
    outdoor_mode_enabled: boolean;
    x_ssh_enabled: boolean;
    x_ssh_username: string;
    x_ssh_auth_password_enabled: boolean;
    x_ssh_keys: SshKey[] | null;
    /** The rounds of the SSH password's SHA-512 hash (5000 for the official controller's); null without one. */
    ssh_hash_rounds: number | null;
    /** apctl's own: whether the APs list apctl's SSH key (`ssh_key`), which apctl then logs in with first. */
    apctl_ssh_key: boolean;
  };
  /** apctl's own SSH key, as the APs list it; null while apctl has none (not in active mode). */
  ssh_key: { public: string; fingerprint: string } | null;
  /** Controller-wide: whether the APs send Ubiquiti reports of reboots, faults and crashes (off when unset). */
  super_mgmt: { enable_analytics: boolean };
  /** `debug` and `netconsole_enabled` as the APs are given them, as `mgmt`'s flags. */
  rsyslogd: {
    mode: "off" | "controller" | "server";
    ip: string | null;
    port: number | string | null;
    debug: boolean;
    netconsole_enabled: boolean;
    netconsole_host: string | null;
    netconsole_port: number | string | null;
  };
  /** The port apctl's syslog listener is on, where "controller" mode sends the APs; null when it runs without one (--syslog-listen). */
  syslog_port: number | null;
  /** The flags as the APs are given them; `community` too (the stored one, else "public"), null only when secrets aren't shown. */
  snmp: { enabled: boolean; enabledV3: boolean; community: string | null; username: string | null; has_v3_password: boolean };
  ntp: { setting_preference: "auto" | "manual" | null; ntp_server_1: string | null; ntp_server_2: string | null; ntp_server_3: string | null; ntp_server_4: string | null };
  /** ISO 3166 numeric: the site's, else 840 (the United States) when it has none or it can't be read, as the render takes it. */
  country: number;
  timezone: string | null;
  countries: { code: number; name: string }[];
  timezones: string[];
}

export const useSiteSettings = (enabled = true) => useQuery({ queryKey: keys.settings("site"), queryFn: getting<SiteSettings>("/api/settings/site"), enabled });

/** Why apctl can't log in to the APs over SSH now (link detail, the terminal), as far as the page
 *  can tell: `settings` when the site's settings are why. The server checks the same and more (the
 *  AP's host key, its answer). */
export interface SshRefusal {
  why: string;
  settings: boolean;
}

/** Why apctl can't use SSH on the APs now, if the page can tell; null while it doesn't know yet. */
export function useSshRefusal(): SshRefusal | null {
  const me = useMe().data;
  const active = useActive();
  const site = useSiteSettings(me?.read_only === false).data;
  if (me?.read_only) return { why: "Needs a login that can change settings.", settings: false };
  if (active === false) return { why: "Works in active mode.", settings: false };
  const m = site?.mgmt;
  if (!m) return null;
  // As the server reads them (ssh::ssh_refused).
  if (!m.x_ssh_enabled) return { why: "SSH to the APs is off in the site's settings.", settings: true };
  if (!m.x_ssh_auth_password_enabled && !(m.apctl_ssh_key && site.ssh_key))
    return { why: "Password logins to the APs are off, and apctl's key isn't on, in the site's settings.", settings: true };
  return null;
}
export const useWlanSettings = () => useQuery({ queryKey: keys.settings("wlans"), queryFn: getting<WlanSettingsList>("/api/settings/wlans") });
export const useDeviceSettings = (mac: Mac, enabled = true) =>
  useQuery({ queryKey: keys.settings("device", mac), queryFn: getting<DeviceSettings>(`/api/settings/devices/${mac}`), enabled });
export const wlanPassphrase = (id: string) => get<{ passphrase: string | null }>(`/api/settings/wlans/${id}/passphrase`);

/** Previews (or, with `save`, saves) a change to an SSID, a speed limit, an AP or the site. */
export function changeSettings<T>(target: SettingsTarget, patch: Record<string, unknown>, save: boolean): Promise<T> {
  const q = save ? "" : "?preview=true";
  if (target.kind === "device") return send<T>("PUT", `/api/settings/devices/${target.mac}${q}`, { patch });
  if (target.kind === "site") return send<T>("PUT", `/api/settings/site${q}`, { patch });
  // SSIDs and speed limits (user groups): create, change or remove.
  const base = `/api/settings/${target.kind === "usergroup" ? "usergroups" : "wlans"}`;
  if (target.remove) return send<T>("DELETE", `${base}/${target.id}${q}`, {});
  if (target.id === null) return send<T>("POST", `${base}${q}`, { patch });
  return send<T>("PUT", `${base}/${target.id}${q}`, { patch });
}

// ---- Channel AI ----

export interface ChannelPlanResult {
  /** The channels the plan could use (from the Channel AI settings); null: any. */
  allowed: number[] | null;
  plan: PlanEntry[];
}

export interface ChannelAiStatus {
  /** `suggest_width`: plans weigh other 5 GHz widths (`widths`), applied to APs whose width is auto; `suggest_power` likewise power. */
  settings: { enabled: boolean; hour: number; minute: number; radios: string[]; dfs: boolean; exclude_devices: Mac[]; suggest_width: boolean; widths: number[]; suggest_power: boolean; power_min: number };
  timezone: string | null;
  next_run: number | null;
  running: boolean;
  scans: { band: string }[];
  allowed: { ng: number[] | null; na: number[] | null };
}

/** The bands `prev` lists scans on and `next` lists none on: the server counts their scans as done. */
const scansDone = (prev: ChannelAiStatus | undefined, next: ChannelAiStatus): string[] =>
  [...new Set(prev?.scans.map((s) => s.band))].filter((band) => !next.scans.some((s) => s.band === band));

/**
 * Set by an AP's `ap_scan_done` while a status is on screen (else cleared), cleared by the next status fetch, whatever it lists: when
 * that fetch already lists no scan (an inform since the notification ended it, so this tab never saw it listed), the scan is done all
 * the same, and the follow-up runs `STORED` ms after that fetch, so it also has that inform's rows; when it still lists one,
 * `scansDone` tells when it is.
 */
let scanAnnounced = false;

/**
 * Polls quickly while a run or a scan is under way. When a band's scans are done, the plan, the neighbours and the links are fetched
 * again, `STORED` ms on: the scan's results come with each AP's next full inform, whose rows commit up to a second later.
 */
export function useChannelAi() {
  const qc = useQueryClient();
  return useQuery({
    queryKey: keys.channelAi(),
    queryFn: async ({ signal }) => {
      const prev = qc.getQueryData<ChannelAiStatus>(keys.channelAi());
      const next = await get<ChannelAiStatus>("/api/rf/channel-ai", signal);
      const announced = scanAnnounced && !next.scans.length;
      scanAnnounced = false;
      if (announced || scansDone(prev, next).length)
        window.setTimeout(() => {
          for (const key of [keys.rfPlan(), keys.rfNeighbors(), keys.rfLinks(), keys.rfSpectrum()]) void qc.invalidateQueries({ queryKey: key });
        }, STORED);
      return next;
    },
    refetchInterval: (q) => (q.state.data?.running || q.state.data?.scans.length ? 5_000 : 60_000),
  });
}
export const startScan = (band: string) => send<{ scanning: Mac[] }>("POST", "/api/rf/scan", { band });
/** Asks every AP that can for a full scan (both bands, every width); `refused` lists those that cannot, with why. */
export const startFullScan = () =>
  send<{ scanning: Mac[]; refused: { mac: Mac; name: string | null; why: string }[] }>("POST", "/api/rf/full-scan", {});
export const runChannelAi = (bands?: string[]) => send<{ started: boolean }>("POST", "/api/rf/channel-ai/run", { bands });
export const applyChannelPlan = (band: string, changes: { mac: Mac; name: string | null; from: number | null; to: number; width: number | null; power: number | null }[]) =>
  send<{ applied: number }>("POST", "/api/rf/channel-plan/apply", { band, changes });
export const saveChannelAi = (patch: Record<string, unknown>) => send<{ saved: boolean; what: string }>("PUT", "/api/rf/channel-ai", { patch });

// ---- Speed limits ----

export interface UserGroup {
  id: string;
  name: string;
  default: boolean;
  /** kbps, as the APs get them; -1: no limit (also for a rate the render can't read). */
  qos_rate_max_down: number;
  qos_rate_max_up: number;
  /** SSIDs and clients using it. */
  used_by: string[];
}

export const useUserGroups = (enabled = true) =>
  useQuery({ queryKey: keys.settings("usergroups"), queryFn: getting<{ groups: UserGroup[] }>("/api/settings/usergroups"), enabled });
export const setClientSpeedLimit = (mac: Mac, usergroup_id: string | null) => send<{ saved: boolean; what: string }>("PUT", `/api/clients/${mac}/speed-limit`, { usergroup_id });

// ---- Adoption ----

export interface PendingAp {
  mac: Mac;
  ip: string | null;
  model: string | null;
  model_display: string | null;
  version: string | null;
  hostname: string | null;
  /** apctl managed it before: it was reset. */
  known: boolean;
  first_seen: number;
}

export interface AdoptionStatus {
  pending: PendingAp[];
  adopting: { mac: Mac; since: number }[];
  /** How many APs are being forgotten: told to reset, then removed. */
  forgetting: number;
  /** `inform_url`: what adopting over SSH points the AP to; null when apctl doesn't know, and cannot adopt that way. */
  ssh: { inform_url: string | null };
}

/** APs waiting for adoption (only fetched when `enabled`); polls quickly while one is waiting, adopting or being forgotten. */
export const useAdoption = (enabled = true) =>
  useQuery({
    queryKey: keys.adoption(),
    queryFn: getting<AdoptionStatus>("/api/devices/pending"),
    enabled,
    refetchInterval: (q) => {
      const d = q.state.data;
      return d && (d.pending.length || d.adopting.length || d.forgetting > 0) ? 5_000 : 60_000;
    },
  });
export const adoptAp = (mac: Mac) => send<{ adopting: boolean }>("POST", `/api/devices/${mac}/adopt`, {});
/** Empty `username` and `password`: the site's device login, then the factory ones, are tried; one without the other is refused (400). */
export const adoptOverSsh = (ip: string, username: string, password: string) =>
  send<{ mac: Mac }>("POST", "/api/devices/adopt-ssh", { ip, username: username || null, password: password || null });
export const forgetAp = (mac: Mac) => send<{ forgetting?: boolean; forgotten?: boolean }>("POST", `/api/devices/${mac}/forget`, {});
