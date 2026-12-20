import { Suspense, useState } from "react";
import { useNavigate } from "react-router";
import {
  blockClient,
  clientControlsKey,
  forgetAp,
  keys,
  kickClient,
  lockClient,
  locateAp,
  provisionAp,
  restartAp,
  setClientSpeedLimit,
  useActive,
  useCanEdit,
  useImported,
  useSshRefusal,
  useUserGroups,
} from "../api";
import type { Mac, Names } from "../api";
import { Outcome, SHADOW_NOTE, errorText, useRunner } from "./common";
import { lazyNamed } from "../lazy";
import { Select } from "./settings/form";
import {
  speedLimitLabel,
  speedLimitOptions,
} from "./settings/speedLimitOptions";

// The terminal (and xterm.js) loads only when one is opened; the capture dialog too.
const Terminal = lazyNamed(() => import("./Terminal"), "Terminal");
const PacketCapture = lazyNamed(() => import("./PacketCapture"), "PacketCapture");

/** Whether actions can be used: active mode, signed in. */
function useCanAct(): { can: boolean; why: string | null } {
  const active = useActive();
  const canEdit = useCanEdit();
  if (!canEdit) return { can: false, why: null };
  if (active === false)
    return { can: false, why: SHADOW_NOTE };
  return { can: active === true, why: null };
}

export function DeviceActions({
  mac,
  name,
  online,
  locating,
}: {
  mac: Mac;
  name: string;
  online: boolean;
  locating: boolean;
}) {
  const { can, why } = useCanAct();
  const { busy, msg, run } = useRunner([keys.device(mac), keys.devices()]);
  const [terminal, setTerminal] = useState(false);
  const [capture, setCapture] = useState(false);
  // Its other reasons (shadow mode, a read-only login) are `can`'s.
  const ssh = useSshRefusal();
  const navigate = useNavigate();
  if (!can && !why) return null;
  const off = !can || busy || !online;
  return (
    <div className="actions">
      <div className="actions-row">
        <button
          className={`btn small${locating ? " primary" : ""}`}
          // Stopping can wait for an AP that is away: the server queues it.
          disabled={!can || busy || (!online && !locating)}
          title="Flash the AP's LED so you can find it"
          onClick={() =>
            void run(
              () => locateAp(mac, !locating),
              locating
                ? "The LED goes back to normal with the AP's next report."
                : "The LED starts flashing with the AP's next report.",
            )
          }
        >
          {locating ? "Stop locating" : "Locate"}
        </button>
        <button
          className="btn small"
          disabled={off}
          title="Send the AP its configuration again"
          onClick={() =>
            void run(
              () => provisionAp(mac),
              "The configuration goes out with the AP's next report.",
            )
          }
        >
          Re-send config
        </button>
        <button
          className="btn small"
          disabled={off}
          onClick={() =>
            window.confirm(
              `Restart ${name}? Its clients drop off for a minute or two.`,
            ) &&
            void run(
              () => restartAp(mac),
              "The AP restarts with its next report.",
            )
          }
        >
          Restart
        </button>
        <button
          className="btn small"
          disabled={!can || busy}
          title="Remove this AP from apctl; if it is online it resets to factory defaults"
          onClick={() =>
            window.confirm(
              `Forget ${name}? apctl stops managing it${online ? ", and it resets to factory defaults (its clients drop off)" : ""}. To use it again, adopt it.`,
            ) &&
            void run(async () => {
              const r = await forgetAp(mac);
              // Gone at once (it was offline): its page has nothing left to show.
              if (r.forgotten) void navigate("/");
              return r.forgetting
                ? "It resets with its next report and is then removed."
                : "Removed.";
            })
          }
        >
          Forget
        </button>
        <button
          className={`btn small${terminal ? " primary" : ""}`}
          // An open one stays until closed, whatever the AP does.
          disabled={!can || (!terminal && (!online || ssh !== null))}
          title={(!terminal && ssh?.why) || "Open a shell on the AP over SSH, for debugging"}
          onClick={() => setTerminal((t) => !t)}
        >
          Terminal
        </button>
        <button
          className="btn small"
          // Open on an AP that is away too: its earlier captures are there to download.
          disabled={!can}
          title="Record the AP's traffic, to download for Wireshark"
          onClick={() => setCapture(true)}
        >
          Packet capture
        </button>
      </div>
      <Outcome msg={msg} why={why} />
      {terminal && (
        <Suspense fallback={<div className="small muted">Loading…</div>}>
          <Terminal mac={mac} name={name} onClose={() => setTerminal(false)} />
        </Suspense>
      )}
      {capture && (
        <Suspense fallback={null}>
          <PacketCapture mac={mac} name={name} onClose={() => setCapture(false)} />
        </Suspense>
      )}
    </div>
  );
}

export function ClientActions({
  mac,
  name,
  connected,
  blocked,
  lockedTo,
  aps,
  usergroupId,
}: {
  mac: Mac;
  name: string;
  connected: boolean;
  blocked: boolean;
  lockedTo: Mac | null;
  /** The AP names query (`useDeviceNamesQuery`), for the lock: it waits for them, as a locked AP would show as unknown until then. */
  aps: { data?: Names; error: unknown };
  usergroupId: string | null;
}) {
  const { can, why } = useCanAct();
  // A speed limit also changes who uses each group.
  const { busy, msg, run } = useRunner([
    keys.client(mac),
    clientControlsKey(mac),
    keys.clients(),
    keys.settings("usergroups"),
  ]);
  // The speed limits exist once settings are imported.
  const { imported } = useImported(can);
  const groups = useUserGroups(can && imported).data?.groups;
  const limits = speedLimitOptions(groups ?? []);
  // A group the options leave out still shows what it does: the default one,
  // set for the client, is its own limit (none) over its SSID's; one missing
  // from the settings counts as none, so its SSID's applies.
  const strayLimit = (id: string) => {
    const own = groups?.find((g) => g.id === id);
    return own
      ? `${speedLimitLabel(own)}, set for this client`
      : "A limit no longer in the settings: its SSID's applies";
  };
  if (!can && !why) return null;
  const off = !can || busy;
  return (
    <div className="actions">
      <div className="actions-row">
        <button
          className="btn small"
          disabled={off || !connected}
          title="Disconnect the client; it reconnects on its own"
          onClick={() =>
            void run(
              () => kickClient(mac),
              "It is disconnected with its AP's next report, and reconnects on its own.",
            )
          }
        >
          Reconnect
        </button>
        <button
          className="btn small"
          disabled={off}
          onClick={() =>
            (blocked ||
              window.confirm(
                `Block ${name}? It can't join any SSID until you unblock it.`,
              )) &&
            void run(
              () => blockClient(mac, !blocked),
              blocked
                ? "Unblocked: it can connect again."
                : "Blocked on every AP.",
            )
          }
        >
          {blocked ? "Unblock" : "Block"}
        </button>
        <label className="small">
          Lock to AP{" "}
          {aps.data ? (
            <Select
              disabled={off}
              value={lockedTo ?? ""}
              onChange={(v) => {
                const ap = v || null;
                void run(
                  () => lockClient(mac, ap),
                  ap
                    ? "Locked: the other APs refuse it once their config is updated."
                    : "Unlocked: it can use any AP.",
                );
              }}
              stray={(v) => `${v} (not known)`}
              options={[["", "Any AP"], ...Object.entries(aps.data)]}
            />
          ) : aps.error ? (
            <span className="error">{errorText(aps.error)}</span>
          ) : (
            <Select
              disabled
              value=""
              onChange={() => {}}
              options={[["", "loading APs…"]]}
            />
          )}
        </label>
        {limits.length > 0 && (
          <label className="small">
            Speed limit{" "}
            <Select
              disabled={off}
              value={usergroupId ?? ""}
              onChange={(v) => {
                const g = v || null;
                void run(
                  () => setClientSpeedLimit(mac, g),
                  g
                    ? "Limited: its AP gets the limit within a few seconds while it is connected."
                    : "Its own limit is removed: the SSID's limit applies again.",
                );
              }}
              stray={strayLimit}
              options={[["", "Same as its SSID"], ...limits]}
            />
          </label>
        )}
      </div>
      <Outcome msg={msg} why={why} />
    </div>
  );
}
