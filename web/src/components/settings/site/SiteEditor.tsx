import { useState } from "react";
import { useCanEdit, useSiteSettings } from "../../../api";
import type { SiteSettings } from "../../../api";
import { QueryNote } from "../../common";
import { EditPanel, useImportGate } from "../EditPanel";
import { useSettingsForm } from "../form";
import type { Fields } from "../form";
import { EditorShell } from "../Review";
import {
  analyticsForm,
  mgmtForm,
  ntpForm,
  snmpForm,
  snmpHidden,
  syslogForm,
  syslogHidden,
  topForm,
} from "./form";
import {
  Analytics,
  ApDefaults,
  CountryTimezone,
  Logging,
  Ntp,
  Snmp,
  Ssh,
} from "./sections";

function SiteEditor({ d, onClose }: { d: SiteSettings; onClose: () => void }) {
  const top = useSettingsForm(() => topForm(d));
  const mgmt = useSettingsForm(() => mgmtForm(d));
  const analytics = useSettingsForm(() => analyticsForm(d));
  const syslog = useSettingsForm(() => syslogForm(d));
  const snmp = useSettingsForm(() => snmpForm(d));
  const ntp = useSettingsForm(() => ntpForm(d));
  const [password, setPassword] = useState("");
  const [v3password, setV3password] = useState("");
  const patch: Fields = top.changes();
  const m: Fields = mgmt.changes();
  if (password) m.x_ssh_password = password;
  if (Object.keys(m).length) patch.mgmt = m;
  const a: Fields = analytics.changes();
  if (Object.keys(a).length) patch.super_mgmt = a;
  // A value goes only while its field shows.
  const r: Fields = syslog.changes();
  for (const k of syslogHidden(syslog.form, syslog.original)) delete r[k];
  if (Object.keys(r).length) patch.rsyslogd = r;
  const sn: Fields = snmp.changes();
  for (const k of snmpHidden(snmp.form)) delete sn[k];
  // Only while its field shows, with SNMPv3 on.
  if (v3password && snmp.form.enabledV3) sn.x_password = v3password;
  if (Object.keys(sn).length) patch.snmp = sn;
  // Manual servers are sent as a whole list.
  if (Object.keys(ntp.changes()).length)
    patch.ntp =
      ntp.form.setting_preference === "manual"
        ? ntp.form
        : { setting_preference: ntp.form.setting_preference };
  return (
    <EditorShell target={{ kind: "site" }} patch={patch} onClose={onClose}>
      <CountryTimezone top={top} d={d} />
      <ApDefaults mgmt={mgmt} />
      <Analytics analytics={analytics} />
      <Ssh mgmt={mgmt} d={d} password={{ value: password, set: setPassword }} />
      <Logging syslog={syslog} d={d} />
      <Snmp
        snmp={snmp}
        d={d}
        v3password={{ value: v3password, set: setV3password }}
      />
      <Ntp ntp={ntp} />
    </EditorShell>
  );
}

/** Site-wide device settings: LED, outdoor, SSH, syslog, NTP, country, time zone. */
export function SiteSettingsPanel() {
  const { imported, gate } = useImportGate("Site settings");
  const q = useSiteSettings(imported);
  const readOnly = !useCanEdit();
  if (gate) return gate;
  if (!q.data) return <QueryNote q={q} panel />;
  const d = q.data;
  const country = d.countries.find((c) => c.code === d.country)?.name;
  return (
    <EditPanel
      title="Site settings"
      summary={`${country ?? `country ${d.country}`}, ${d.timezone ?? "UTC"}, SSH user ${d.mgmt.x_ssh_username}`}
      readOnly={readOnly}
      editor={(onClose) => <SiteEditor d={d} onClose={onClose} />}
    />
  );
}
