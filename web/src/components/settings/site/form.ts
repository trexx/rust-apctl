import type { SiteSettings, SshKey } from "../../../api";

// Each group of site settings as its form holds it; each is patched as its own object.

export type TopForm = { country: number; timezone: string };

export const topForm = (d: SiteSettings): TopForm => ({
  country: d.country,
  timezone: d.timezone ?? "UTC",
});

export type MgmtForm = {
  led_enabled: boolean;
  outdoor_mode_enabled: boolean;
  x_ssh_enabled: boolean;
  x_ssh_username: string;
  x_ssh_auth_password_enabled: boolean;
  /** One OpenSSH key line each. */
  x_ssh_keys: string[];
  /** The password hash's rounds; sent only when changed (then apctl hashes the password again). */
  ssh_hash_rounds: number;
  /** Whether the APs list apctl's own SSH key. */
  apctl_ssh_key: boolean;
};

/** The rounds apctl gives a new password's hash, and the range it takes. */
export const SSH_HASH_ROUNDS = { default: 50000, min: 5000, max: 100000 };

const keyLine = (k: SshKey) =>
  [k.type, k.key, k.comment].filter(Boolean).join(" ");

export const mgmtForm = ({ mgmt }: SiteSettings): MgmtForm => ({
  led_enabled: mgmt.led_enabled,
  outdoor_mode_enabled: mgmt.outdoor_mode_enabled,
  x_ssh_enabled: mgmt.x_ssh_enabled,
  x_ssh_username: mgmt.x_ssh_username,
  x_ssh_auth_password_enabled: mgmt.x_ssh_auth_password_enabled,
  x_ssh_keys: (mgmt.x_ssh_keys ?? []).map(keyLine),
  ssh_hash_rounds: mgmt.ssh_hash_rounds ?? SSH_HASH_ROUNDS.default,
  apctl_ssh_key: mgmt.apctl_ssh_key,
});

export type AnalyticsForm = { enable_analytics: boolean };

export const analyticsForm = ({ super_mgmt }: SiteSettings): AnalyticsForm => ({
  enable_analytics: super_mgmt.enable_analytics,
});

export type SyslogForm = {
  mode: SiteSettings["rsyslogd"]["mode"];
  ip: string;
  port: number;
  debug: boolean;
  netconsole_enabled: boolean;
  netconsole_host: string;
  netconsole_port: number;
};

export const syslogForm = ({ rsyslogd: r }: SiteSettings): SyslogForm => ({
  mode: r.mode,
  ip: r.ip ?? "",
  port: Number(r.port ?? 514),
  debug: r.debug,
  netconsole_enabled: r.netconsole_enabled,
  netconsole_host: r.netconsole_host ?? "",
  netconsole_port: Number(r.netconsole_port ?? 514),
});

/**
 * Netconsole stored with syslog off (saved before Off cleared it, or
 * imported): the APs are still sent it, so it shows, to be turned off.
 */
export const strayNetconsole = (f: SyslogForm, original: SyslogForm) =>
  f.mode === "off" && original.mode === "off" && original.netconsole_enabled;

/**
 * The syslog fields the form hides behind the mode or the netconsole switch:
 * a value typed and then hidden is not sent.
 */
export function syslogHidden(
  f: SyslogForm,
  original: SyslogForm,
): (keyof SyslogForm)[] {
  const server = f.mode === "server";
  const out: (keyof SyslogForm)[] = [];
  if (!server) out.push("ip", "port");
  if (f.mode === "off") out.push("debug");
  if (!server && !strayNetconsole(f, original)) out.push("netconsole_enabled");
  if (!server || !f.netconsole_enabled)
    out.push("netconsole_host", "netconsole_port");
  return out;
}

export type SnmpForm = {
  enabled: boolean;
  community: string;
  enabledV3: boolean;
  username: string;
};

export const snmpForm = ({ snmp }: SiteSettings): SnmpForm => ({
  enabled: snmp.enabled,
  community: snmp.community ?? "",
  enabledV3: snmp.enabledV3,
  username: snmp.username ?? "",
});

/** The SNMP fields hidden by their switches, which are not sent. */
export function snmpHidden(f: SnmpForm): (keyof SnmpForm)[] {
  const out: (keyof SnmpForm)[] = [];
  if (!f.enabled) out.push("community");
  if (!f.enabledV3) out.push("username");
  return out;
}

export const NTP_SERVERS = [
  "ntp_server_1",
  "ntp_server_2",
  "ntp_server_3",
  "ntp_server_4",
] as const;

export type NtpForm = {
  setting_preference: "auto" | "manual";
} & Record<(typeof NTP_SERVERS)[number], string>;

export const ntpForm = ({ ntp }: SiteSettings): NtpForm => ({
  setting_preference: ntp.setting_preference ?? "auto",
  ntp_server_1: ntp.ntp_server_1 ?? "",
  ntp_server_2: ntp.ntp_server_2 ?? "",
  ntp_server_3: ntp.ntp_server_3 ?? "",
  ntp_server_4: ntp.ntp_server_4 ?? "",
});
