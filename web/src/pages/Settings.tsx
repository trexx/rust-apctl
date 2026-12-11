import { MAX_BACKUP_IMPORT, importBackup, importState, keys, useCanEdit, useSettingsState } from "../api";
import { Outcome, QueryState, useRunner } from "../components/common";
import { NotificationSettings } from "../components/NotificationSettings";
import { BackupSection } from "../components/Backups";
import { FileButton } from "../components/FileButton";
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
  const { busy, msg, run } = useRunner([keys.settingsState()], 500);

  const onFile = (file: File) => {
    void run(async () => {
      const name = file.name.toLowerCase();
      if (name.endsWith(".json")) {
        await importState(JSON.parse(await file.text()));
        return `Imported ${file.name}.`;
      }
      if (!name.endsWith(".unf")) {
        throw new Error(
          `${file.name} is neither a backup (.unf) nor a snapshot (.json).`,
        );
      }
      if (file.size > MAX_BACKUP_IMPORT) {
        throw new Error(
          `${file.name} is too large to import: download a settings-only backup instead.`,
        );
      }
      const b = await importBackup(file);
      const from = b.version ? ` (Network Application ${b.version})` : "";
      const withKeys = b.aps_with_keys < b.aps ? `, ${b.aps_with_keys} with their keys` : "";
      return `Imported ${file.name}${from}: ${count(b.aps, "AP")}${withKeys}, ${count(b.wlans, "SSID")} and ${count(b.clients, "named client")}.`;
    });
  };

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
      {canEdit && (
        <div className="import">
          <p className="muted small">
            Import the settings of the UniFi Network Application: in it,
            download a settings-only backup (a <code>.unf</code> file), or make
            a snapshot with <code>informdump import</code>. An import replaces
            the current settings. The file holds the APs' keys and the Wi-Fi
            passwords, so keep it private.
          </p>
          <FileButton
            accept=".unf,.json"
            disabled={busy}
            onFile={onFile}
          >
            {busy ? "Importing…" : "Choose backup or snapshot…"}
          </FileButton>
          <Outcome msg={msg} />
        </div>
      )}
    </div>
  );
}

/** "1 AP", "2 APs". */
function count(n: number, what: string) {
  return `${n} ${what}${n === 1 ? "" : "s"}`;
}
