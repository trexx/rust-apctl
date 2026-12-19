import { useEffect, useRef, useState } from "react";
import {
  captureOver,
  deleteCapture,
  keys,
  startCapture,
  stopCapture,
  useCaptures,
} from "../api";
import type { Capture, CaptureTarget, Mac } from "../api";
import { Outcome, QueryState, THead, useRunner } from "./common";
import { Select } from "./settings/form";
import { ago, bytes, clock, duration, useNow } from "../format";

const DURATIONS = [10, 30, 60, 120, 300].map((s) => [s, duration(s)] as const);
const SIZES = [1, 5, 10, 25, 50].map((mb) => [mb, `${mb} MB`] as const);
const BANDS: Record<string, string> = { ng: "2.4 GHz", na: "5 GHz" };
const UPLINK: [string, string, CaptureTarget] = ["uplink", "Wired uplink", { kind: "uplink" }];

/** The choices of what to capture, keyed as the select holds them. */
function targets(networks: { essid: string; bands: string[] }[]): [string, string, CaptureTarget][] {
  const bands = ["ng", "na"].filter((b) => networks.some((n) => n.bands.includes(b)));
  const out: [string, string, CaptureTarget][] = [];
  if (bands.length > 1) out.push(["wifi:all", "Wi-Fi, both bands", { kind: "wifi", bands }]);
  for (const b of bands) out.push([`wifi:${b}`, `Wi-Fi ${BANDS[b]}`, { kind: "wifi", bands: [b] }]);
  for (const n of networks) out.push([`ssid:${n.essid}`, `Network “${n.essid}”`, { kind: "ssid", essid: n.essid }]);
  out.push(UPLINK);
  return out;
}

function targetText(t: CaptureTarget): string {
  switch (t.kind) {
    case "wifi":
      return `Wi-Fi ${t.bands.map((b) => BANDS[b] ?? b).join(" + ")}`;
    case "ssid":
      return `“${t.essid}”`;
    case "uplink":
      return "Wired uplink";
  }
}

/**
 * The time (Unix seconds): every second while `running` (a capture's countdown), else the
 * page's minute clock.
 */
function useSeconds(running: boolean): number {
  const minute = useNow();
  const [second, setSecond] = useState(minute);
  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(() => setSecond(Math.floor(Date.now() / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, [running]);
  return Math.max(minute, second);
}

function stateText(c: Capture, now: number): string {
  switch (c.state) {
    case "asked":
      return "waiting for the AP";
    case "sent":
      return "starting";
    case "capturing": {
      if (c.stopping) return "stopping";
      const left = c.sent != null ? c.sent + c.duration - now : null;
      return left != null && left > 0 ? `capturing, ${duration(left)} left` : "capturing";
    }
    case "uploading":
      return "uploading";
    case "done":
      return "done";
    case "failed":
      return "failed";
  }
}

/**
 * An AP's packet captures, in a dialog opened from its actions: start one (what, for how
 * long, up to what size), follow it, stop it, download and delete what it uploaded. Closing
 * it leaves a capture running; opening it again shows where it is.
 */
export function PacketCapture({ mac, name, onClose }: { mac: Mac; name: string; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  // Modal from the start: the page behind is inert, and Escape closes it.
  useEffect(() => {
    const d = dialog.current;
    d?.showModal();
    return () => d?.close();
  }, []);
  const q = useCaptures(mac);
  const now = useSeconds(q.data?.captures.some((c) => !captureOver(c)) ?? false);
  const { busy, msg, run } = useRunner([keys.captures(mac)]);
  const [choice, setChoice] = useState<string | null>(null);
  const [seconds, setSeconds] = useState(60);
  const [mb, setMb] = useState(10);
  return (
    <dialog ref={dialog} className="dialog panel" aria-labelledby="capture-title" onClose={onClose}>
      <div className="dialog-head">
        <h2 id="capture-title">Packet capture</h2>
        <span className="muted small">{name}</span>
        <button className="btn small dialog-close" onClick={() => dialog.current?.close()}>
          Close
        </button>
      </div>
      <div>
        <QueryState q={q}>
          {(d) => {
            const options = targets(d.networks);
            const chosen = options.find(([k]) => k === choice) ?? options[0] ?? UPLINK;
            return (
              <>
                <div className="muted small">
                  The AP captures with its own tools and uploads the files to apctl. A Wi-Fi capture also records
                  the air on each of its radios: every frame the radio hears, from any network nearby. The download
                  is a tar of one pcap file per interface, for Wireshark. apctl keeps an AP's five newest captures
                  for a week.
                </div>
                <div className="backup-row">
                  <label className="small">
                    Capture{" "}
                    <Select value={chosen[0]} options={options.map(([k, label]) => [k, label] as const)} onChange={setChoice} disabled={busy} />
                  </label>
                  <label className="small">
                    for <Select value={seconds} options={DURATIONS} onChange={setSeconds} disabled={busy} />
                  </label>
                  <label className="small">
                    up to <Select value={mb} options={SIZES} onChange={setMb} disabled={busy} />
                  </label>
                  <button
                    className="btn small primary"
                    disabled={busy || d.unavailable != null}
                    title={d.unavailable ?? undefined}
                    onClick={() =>
                      void run(
                        () => startCapture(mac, { target: chosen[2], duration: seconds, max_kb: mb * 1024 }),
                        "The capture starts with the AP's next report.",
                      )
                    }
                  >
                    Start
                  </button>
                  {d.unavailable && <span className="muted small">Not now: {d.unavailable}</span>}
                  <Outcome msg={msg} inline />
                </div>
                {d.captures.length > 0 && (
                  <div className="table-wrap">
                    <table className="table">
                      <THead columns={["Started", "Captured", "Status", "Size", ""]} />
                      <tbody>
                        {d.captures.map((c) => (
                          <tr key={c.id}>
                            <td className="nowrap">
                              {clock(c.asked, now)} <span className="muted small">({ago(c.asked, now)})</span>
                            </td>
                            <td>
                              {targetText(c.target)} for {duration(c.duration)}{" "}
                              <span className="muted small mono">{c.interfaces.join(", ")}</span>
                            </td>
                            <td>
                              <span className={c.state === "failed" ? "tone-bad" : c.state === "done" ? undefined : "tone-warn"}>{stateText(c, now)}</span>
                              {c.reason && <div className="muted small">{c.reason}</div>}
                            </td>
                            <td className="small nowrap">{c.bytes != null ? bytes(c.bytes) : "—"}</td>
                            <td className="nowrap">
                              {!captureOver(c) && (
                                <button
                                  className="btn small"
                                  disabled={busy || c.stopping}
                                  title="End it now: the AP uploads what it has"
                                  onClick={() => void run(() => stopCapture(c.id))}
                                >
                                  Stop
                                </button>
                              )}
                              {c.state === "done" && (
                                <>
                                  <a className="btn small" href={`/api/captures/${c.id}/file`} download>
                                    Download
                                  </a>{" "}
                                </>
                              )}
                              {captureOver(c) && (
                                <button
                                  className="btn small"
                                  disabled={busy}
                                  onClick={() => window.confirm("Delete this capture?") && void run(() => deleteCapture(c.id))}
                                >
                                  Delete
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            );
          }}
        </QueryState>
      </div>
    </dialog>
  );
}
