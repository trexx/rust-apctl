// Starts apctl in shadow mode on a free port, with a fresh data directory and
// `informdump demo --live` as its capture, signs in, imports the demo's settings
// and waits until the three demo APs and their clients are in. The returned
// function stops both (one process group) and removes the directory.
//
// It builds nothing: APCTL_BIN and APCTL_INFORMDUMP name the binaries
// (scripts/check.sh --e2e builds them, and web/dist, which a debug apctl reads
// from disk). APCTL_E2E_KEEP=1 keeps the directory and apctl's log.
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { request } from "@playwright/test";
import { demo, login, PASSWORD, USER, WRITE } from "./tests/demo";

function need(name: string): string {
  const v = process.env[name];
  if (!v)
    throw new Error(
      `${name} must name the ${name === "APCTL_BIN" ? "apctl" : "informdump"} binary (scripts/check.sh --e2e sets it)`,
    );
  return v;
}

/** A TCP port nothing listens on now. */
const freePort = () =>
  new Promise<number>((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });

/** Calls `check` every 250 ms until it returns true, failing with `what` after `ms` or once apctl has exited. */
async function until(
  what: string,
  ms: number,
  check: () => Promise<boolean>,
  log: string,
  alive: () => boolean,
) {
  const end = Date.now() + ms;
  for (;;) {
    try {
      if (await check()) return;
    } catch {
      /* not up yet */
    }
    const gone = !alive();
    if (gone || Date.now() > end)
      throw new Error(
        `apctl: ${gone ? "exited" : "not"} ${what} within ${ms / 1000} s; its log:\n${fs.readFileSync(log, "utf8").slice(-4000)}`,
      );
    await new Promise((r) => setTimeout(r, 250));
  }
}

/**
 * The demo's settings, with what some tests need and the demo lacks: band
 * steering on the dual-band SSID, a two-day off period on the IoT one, and a
 * blocked client that never connects (made-up, locally administered MAC).
 */
function settings(informdump: string) {
  const s = JSON.parse(
    execFileSync(informdump, ["demo-state"], { encoding: "utf8" }),
  );
  for (const w of s.wlanconf) {
    if (w.name === demo.ssid) w.no2ghz_oui = true;
    if (w.name === demo.iotSsid) w.schedule_with_duration = [demo.weekend];
  }
  s.clients.push({
    _id: { $oid: "0000000000000000000001ff" },
    mac: demo.blockedClient,
    blocked: true,
  });
  return s;
}

export default async function globalSetup() {
  const [apctl, informdump] = [need("APCTL_BIN"), need("APCTL_INFORMDUMP")];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apctl-e2e-"));
  const log = path.join(dir, "apctl.log");
  const state = settings(informdump);
  fs.writeFileSync(path.join(dir, "demo.json"), JSON.stringify(state));
  const hash = execFileSync(apctl, ["hash-password"], {
    input: PASSWORD,
    encoding: "utf8",
  }).trim();
  fs.writeFileSync(path.join(dir, "users"), `${USER}:${hash}\n`);
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const out = fs.openSync(log, "a");
  // Its own process group: the teardown stops apctl and the capture command
  // (sh, informdump) it started, by that group's id.
  const child = spawn(
    apctl,
    [
      "serve",
      "--data-dir",
      path.join(dir, "data"),
      "--keys",
      path.join(dir, "demo.json"),
      "--users-file",
      path.join(dir, "users"),
      "--listen",
      `127.0.0.1:${port}`,
      "--oui-file",
      path.join(dir, "no-oui.csv"),
      "--shadow-cmd",
      `'${informdump}' demo --live --hours 2`,
    ],
    { detached: true, stdio: ["ignore", out, out] },
  );
  fs.closeSync(out);
  let running = true;
  const exited = new Promise<void>((resolve) => {
    child.once("exit", () => resolve());
    // A binary that can't start: `until` reports it, with the log.
    child.once("error", (e) => {
      fs.appendFileSync(log, `starting ${apctl}: ${e.message}\n`);
      resolve();
    });
  }).then(() => {
    running = false;
  });
  const stop = async () => {
    if (running) {
      try {
        process.kill(-child.pid!, "SIGTERM");
      } catch {
        /* gone */
      }
      const killed = setTimeout(() => {
        try {
          process.kill(-child.pid!, "SIGKILL");
        } catch {
          /* gone */
        }
      }, 10_000);
      await exited;
      clearTimeout(killed);
    }
    if (process.env.APCTL_E2E_KEEP)
      console.log(`apctl's data and log are in ${dir}`);
    else fs.rmSync(dir, { recursive: true, force: true });
  };
  try {
    const api = await request.newContext({ baseURL: base });
    await until(
      "answering",
      30_000,
      async () => (await api.get("/api/me")).status() > 0,
      log,
      () => running,
    );
    await login(api);
    const imported = await api.post("/api/settings/state", {
      data: state,
      headers: WRITE,
    });
    if (!imported.ok())
      throw new Error(
        `importing the demo settings: ${imported.status()} ${await imported.text()}`,
      );
    // The capture's two hours of history are in once all three APs report in
    // real time and clients are connected.
    await until(
      "three demo APs online and clients connected",
      60_000,
      async () => {
        const now = Date.now() / 1000;
        const devices: { online: boolean; last_seen: number }[] = await (
          await api.get("/api/devices")
        ).json();
        const clients: unknown[] = await (
          await api.get("/api/clients?connected=true")
        ).json();
        return (
          devices.length === 3 &&
          devices.every((d) => d.online && d.last_seen > now - 60) &&
          clients.length > 0
        );
      },
      log,
      () => running,
    );
    const file = path.join(dir, "state.json");
    await api.storageState({ path: file });
    await api.dispose();
    process.env.APCTL_E2E_URL = base;
    process.env.APCTL_E2E_STATE = file;
  } catch (e) {
    await stop();
    throw e;
  }
  return stop;
}
