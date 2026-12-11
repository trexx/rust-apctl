import { useCanEdit, useSettingsState, useStatus } from "../api";
import { QueryState } from "../components/common";
import { Accounts } from "../components/Accounts";
import { ImportSettings, NewSite } from "../components/GetStarted";
import { NotificationSettings } from "../components/NotificationSettings";
import { BackupSection } from "../components/Backups";
import { SiteSettingsPanel } from "../components/settings/site/SiteEditor";
import { ago, clock, useNow } from "../format";

export function Settings() {
  return (
    <div className="page">
      <div className="page-head">
        <h1>Settings</h1>
      </div>
      {/* A link to #notifications or #backups shows the heading too. */}
      <section id="notifications">
        <h2>Notifications</h2>
        <NotificationSettings />
      </section>

      <section id="backups">
        <h2>Backups</h2>
        <BackupSection />
      </section>

      <section id="accounts">
        <h2>Accounts</h2>
        <Accounts />
      </section>

      <h2>Site settings</h2>
      <SiteSettingsPanel />

      <h2>Controller settings</h2>
      <ControllerSettings />
    </div>
  );
}

/** The imported controller settings and the import: only this panel waits
 *  for them or shows their error, and an import stays possible. */
function ControllerSettings() {
  const state = useSettingsState();
  const canEdit = useCanEdit();
  const now = useNow();
  // Stored settings that are unreadable get no new site here: the Overview offers to start over.
  const unreadable = useStatus().data?.settings_unreadable !== false;
  const none = state.data !== undefined && !state.data.summary;

  return (
    <div className="panel">
      <QueryState q={state}>
        {({ summary: s, imported_at }) =>
          s ? (
            <div className="kv kv-wide">
              <span>Imported</span>
              <span>
                {clock(imported_at!, now)} ({ago(imported_at, now)})
              </span>
              <span>SSIDs</span>
              <span>{s.wlans.join(", ") || "none"}</span>
              <span>Networks</span>
              <span>{s.networks.join(", ") || "none"}</span>
              <span>AP groups</span>
              <span>{s.ap_groups.join(", ") || "none"}</span>
              <span>Devices</span>
              <span>{s.devices}</span>
              <span>Known clients</span>
              <span>{s.clients}</span>
            </div>
          ) : (
            <p className="muted">
              No settings imported yet. Until there are some, apctl pushes
              nothing to the APs.
            </p>
          )
        }
      </QueryState>
      {canEdit && <ImportSettings />}
      {canEdit && none && !unreadable && <NewSite />}
    </div>
  );
}
