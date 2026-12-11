import { useState } from "react";
import {
  MAX_BACKUP_IMPORT,
  createSite,
  importBackup,
  importState,
  keys,
  useNewSiteChoices,
} from "../api";
import { Outcome, Toggle, useRunner } from "./common";
import { FileButton } from "./FileButton";
import { Select } from "./settings/form";

/** "1 AP", "2 APs". */
function count(n: number, what: string) {
  return `${n} ${what}${n === 1 ? "" : "s"}`;
}

/** Imports the other controller's settings: a backup (`.unf`) or an
 *  `informdump import` snapshot (`.json`). */
export function useSettingsImport() {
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
      const withKeys =
        b.aps_with_keys < b.aps ? `, ${b.aps_with_keys} with their keys` : "";
      return `Imported ${file.name}${from}: ${count(b.aps, "AP")}${withKeys}, ${count(b.wlans, "SSID")} and ${count(b.clients, "named client")}.`;
    });
  };
  return { busy, msg, onFile };
}

/** The import's file button, its help and its outcome. */
export function ImportSettings() {
  const { busy, msg, onFile } = useSettingsImport();
  return (
    <div className="import">
      <p className="muted small">
        Import the settings of the UniFi Network Application: in it, download a
        settings-only backup (a <code>.unf</code> file), or make a snapshot
        with <code>informdump import</code>. An import replaces the current
        settings. The file holds the APs' keys and the Wi-Fi passwords, so
        keep it private.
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
  );
}

/** The browser's time zone, when it is one apctl knows. */
function browserZone(zones: string[]) {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return zones.includes(zone) ? zone : "UTC";
}

/** Starts a new site in a country and time zone (only before any settings). */
/** Starts a new site. `startOver`: in place of stored settings that are
 *  unreadable, which it replaces for good once its warning is ticked. */
export function NewSite({ startOver }: { startOver?: boolean }) {
  const choices = useNewSiteChoices();
  const [country, setCountry] = useState<number | null>(null);
  const [zone, setZone] = useState<string | null>(null);
  const [understood, setUnderstood] = useState(false);
  const { busy, msg, run } = useRunner([keys.settingsState(), keys.status()], 500);
  if (!choices.data) return null;
  const { countries, timezones } = choices.data;
  const timezone = zone ?? browserZone(timezones);
  return (
    <div className="import">
      {startOver ? (
        <>
          <p className="small">
            Starting over replaces the unreadable settings for good, with
            them the keys of the APs apctl adopted: those APs have to be
            reset to be adopted again. Backups made from now on push out the
            older ones, so download any you may still want first.
          </p>
          <Toggle
            value={understood}
            onChange={setUnderstood}
            label="Replace the unreadable settings with a new site"
          />
        </>
      ) : (
        <p className="muted small">
          Or start a new site, with no other controller: choose where the APs
          are, then add your SSIDs in Config and adopt the APs on the Overview.
        </p>
      )}
      <div className="new-site">
        <Select
          aria-label="Country"
          value={country}
          stray={() => "Choose the country…"}
          options={countries.map((c) => [c.code, c.name] as const)}
          onChange={setCountry}
        />
        <Select
          aria-label="Time zone"
          value={timezone}
          options={timezones.map((z) => [z, z] as const)}
          onChange={setZone}
        />
        <button
          className="btn"
          disabled={busy || country === null || (startOver === true && !understood)}
          onClick={() =>
            void run(async () => {
              await createSite(country!, timezone, startOver === true);
              return "Started a new site.";
            })
          }
        >
          {busy ? "Starting…" : startOver ? "Start over" : "Start a new site"}
        </button>
      </div>
      <Outcome msg={msg} />
    </div>
  );
}

/** For a start without settings: import them, or start a new site. */
export function GetStarted() {
  return (
    <div className="panel get-started">
      <h2>Get started</h2>
      <p>
        apctl has no settings yet, so it leaves the APs alone. Bring them over
        from the UniFi Network Application, or start a new site.
      </p>
      <ImportSettings />
      <NewSite />
    </div>
  );
}
