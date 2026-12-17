import { useState } from "react";
import { Link } from "react-router";
import {
  cancelFirmware,
  checkFirmware,
  keys,
  resumeFirmware,
  upgradeFirmware,
  upgradeFirmwareUrl,
  useActive,
  useCanEdit,
  useFirmware,
} from "../api";
import type {
  FirmwareInfo,
  FirmwareJob,
  FirmwareQueued,
  FirmwareSkip,
} from "../api";
import { ago, bytes, clock, useNow } from "../format";
import { Outcome, QueryNote, SHADOW_NOTE, THead, useRunner } from "./common";
import { TextInput } from "./settings/form";

const STATUS: Record<FirmwareInfo["aps"][number]["status"], [string, string]> =
  {
    update_available: ["Update available", "tag-warn"],
    up_to_date: ["Up to date", "tag-good"],
    ahead: ["Ahead of release", "tag-info"],
    unknown: ["Unknown", ""],
  };

const SKIP: Record<FirmwareSkip, string> = {
  up_to_date: "up to date",
  ahead: "ahead of the release",
  unknown: "no release for it",
  offline: "offline",
  not_found: "not a known AP",
  queued: "already queued or updating",
};

/** An upgrade request's outcome for `asked` APs: how many were queued, and which were not and why. */
function queuedText(
  r: FirmwareQueued,
  asked: number,
  name: (mac: string) => string,
): string {
  if (asked === 1)
    return r.queued
      ? "Queued."
      : `Not queued: ${r.skipped.map((k) => SKIP[k.why]).join(", ")}.`;
  const skipped = r.skipped.map((k) => `${name(k.mac)}: ${SKIP[k.why]}`);
  return `${[`${r.queued} queued`, ...skipped].join("; ")}.`;
}

const STEP: Record<FirmwareJob["state"], string> = {
  queued: "waiting for its next report",
  sent: "told to update",
  preparing: "preparing to download",
  downloading: "downloading",
  writing: "writing to flash",
};

export function FirmwarePanel() {
  const f = useFirmware();
  const readOnly = !useCanEdit();
  const active = useActive();
  const now = useNow();
  const [urlFor, setUrlFor] = useState<string | null>(null);
  const [url, setUrl] = useState("");
  const { busy, msg, setMsg, run } = useRunner([keys.firmware()]);
  // An outcome ("Queued.", or which APs were skipped and why) is said while the updates
  // run, and cleared once they are done: the table then shows what each AP runs. An
  // error stays until the next action.
  const jobs = f.data?.jobs;
  const updating = !!jobs && (!!jobs.current || jobs.queue.length > 0 || !!jobs.stopped);
  const [wasUpdating, setWasUpdating] = useState(updating);
  if (updating !== wasUpdating) {
    setWasUpdating(updating);
    if (!updating && msg?.ok) setMsg(null);
  }
  if (!f.data) return <QueryNote q={f} panel />;
  const d = f.data;
  const canAct = !!active && !readOnly;
  const updatable = d.aps.filter(
    (a) => a.status === "update_available" && a.online,
  );
  const job = d.jobs.current;
  const nameOf = (mac: string) => d.aps.find((a) => a.mac === mac)?.name ?? mac;
  const upgrade = async (macs: string[]) =>
    queuedText(await upgradeFirmware(macs), macs.length, nameOf);
  const urlName = urlFor && nameOf(urlFor);
  return (
    <div className="stack">
      <div className="panel">
        <div className="panel-head">
          <b>Firmware</b>
          <span className="muted small">
            {d.channel} channel ·{" "}
            {d.checked ? `checked ${ago(d.checked, now)}` : "not checked yet"}
          </span>
          <span className="spacer" />
          {!readOnly && (
            <button
              className="btn small"
              disabled={busy}
              onClick={() =>
                void run(
                  async () =>
                    `The feed lists ${(await checkFirmware()).platforms} platforms.`,
                )
              }
            >
              Check now
            </button>
          )}
          {canAct && updatable.length > 1 && (
            <button
              className="btn small primary"
              disabled={busy}
              onClick={() =>
                window.confirm(
                  `Update ${updatable.length} APs, one at a time? Each restarts and drops its clients for a few minutes.`,
                ) && void run(() => upgrade(updatable.map((a) => a.mac)))
              }
            >
              Update all ({updatable.length})
            </button>
          )}
        </div>
        {d.error && (
          <div className="small error">The last check failed: {d.error}</div>
        )}
        {active === false && (
          <p className="small muted">{SHADOW_NOTE}</p>
        )}
        <Outcome msg={msg} />
        <div className="table-wrap">
          <table className="table">
            <THead
              columns={[
                "Access point",
                "Running",
                "Latest release",
                "Status",
                "",
              ]}
            />
            <tbody>
              {d.aps.map((a) => (
                <tr key={a.mac}>
                  <td>
                    <Link to={`/devices/${a.mac}`}>{a.name ?? a.mac}</Link>
                    <div className="muted small">{a.model}</div>
                  </td>
                  <td className="mono small">{a.version ?? "—"}</td>
                  <td className="small">
                    {a.release ? (
                      <>
                        <span className="mono">{a.release.version}</span>
                        <div className="muted">
                          {a.release.created?.slice(0, 10)}
                          {a.release.size ? ` · ${bytes(a.release.size)}` : ""}
                        </div>
                      </>
                    ) : (
                      <span className="muted">
                        {a.platform ? `nothing listed for ${a.platform}` : "—"}
                      </span>
                    )}
                  </td>
                  <td>
                    <span className={`tag ${STATUS[a.status][1]}`}>
                      {STATUS[a.status][0]}
                    </span>
                    {a.status === "ahead" && (
                      <div className="muted small">
                        running a newer (early-access) build
                      </div>
                    )}
                  </td>
                  <td className="nowrap">
                    {canAct && a.status === "update_available" && a.online && (
                      <button
                        className="btn small primary"
                        disabled={busy}
                        onClick={() => {
                          if (
                            window.confirm(
                              `Update ${a.name ?? a.mac} from ${a.version} to ${a.release?.version}? It restarts and drops its clients for a few minutes.`,
                            )
                          )
                            void run(() => upgrade([a.mac]));
                        }}
                      >
                        Update
                      </button>
                    )}{" "}
                    {canAct && a.online && (
                      <button
                        className="btn small"
                        onClick={() =>
                          setUrlFor(urlFor === a.mac ? null : a.mac)
                        }
                      >
                        From URL…
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {urlFor && (
          <form
            className="banner backup-row"
            onSubmit={(e) => {
              e.preventDefault();
              if (
                !window.confirm(
                  `Install the firmware at ${url} on ${urlName}? apctl cannot check custom firmware; the AP verifies it before writing.`,
                )
              )
                return;
              void run(async () => {
                const { queued } = await upgradeFirmwareUrl(urlFor, url);
                setUrlFor(null);
                setUrl("");
                return queued ? "Queued." : `Not queued: it is ${SKIP.queued}.`;
              });
            }}
          >
            <span className="small">Firmware file for {urlName}:</span>
            <TextInput
              required
              placeholder="https://…/firmware.bin"
              aria-label={`Firmware file for ${urlName}`}
              value={url}
              onChange={setUrl}
            />
            <button className="btn small primary" type="submit" disabled={busy}>
              Install
            </button>
            <button
              className="btn small"
              type="button"
              onClick={() => setUrlFor(null)}
            >
              Cancel
            </button>
          </form>
        )}
      </div>

      {(job || d.jobs.queue.length > 0 || d.jobs.stopped) && (
        <div className="panel">
          <div className="panel-head">
            <b>Updates in progress</b>
            <span className="muted small">one AP at a time</span>
            <span className="spacer" />
            {!readOnly && d.jobs.queue.length > 0 && (
              <button
                className="btn small"
                disabled={busy}
                onClick={() =>
                  void run(
                    async () =>
                      `${(await cancelFirmware()).cancelled} cancelled.`,
                  )
                }
              >
                Cancel waiting
              </button>
            )}
          </div>
          {d.jobs.stopped && (
            <div className="small error">
              Stopped: {d.jobs.stopped}.{" "}
              {canAct && (
                <button
                  className="btn small"
                  disabled={busy || !!job}
                  onClick={() =>
                    void run(async () =>
                      (await resumeFirmware()).resumed
                        ? "Resuming."
                        : "Nothing to resume.",
                    )
                  }
                >
                  Resume
                </button>
              )}
            </div>
          )}
          {job && (
            <div className="small">
              <b>{job.name ?? job.mac}</b>: {job.from} → {job.target},{" "}
              {STEP[job.state]}
              {job.sent_at && ` since ${clock(job.sent_at, now)}`}
              {job.expires && (
                <span className="muted">
                  {" "}
                  · gives up at {clock(job.expires, now)}
                </span>
              )}
            </div>
          )}
          {d.jobs.queue.map((q) => (
            <div key={q.mac} className="small muted">
              Next: {q.name ?? q.mac} → {q.target}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
