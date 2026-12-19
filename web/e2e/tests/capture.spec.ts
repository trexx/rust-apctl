// An AP's packet captures, in a dialog opened from its page: started, followed, stopped,
// downloaded and deleted.
import { demo, expect, test } from "./demo";

test("an AP's page starts a capture, follows it, and offers its file", async ({ page }) => {
  const now = Math.floor(Date.now() / 1000);
  const mac = demo.aps.livingRoom;
  const capture = (extra: object) => ({
    id: 1000,
    mac,
    asked: now - 5,
    target: { kind: "ssid", essid: "Home" },
    duration: 30,
    max_kb: 10240,
    interfaces: ["wifi0ap0", "wifi1ap0"],
    state: "asked",
    sent: null,
    ended: null,
    reason: null,
    bytes: null,
    gzip: true,
    stopping: false,
    ...extra,
  });
  const older = capture({ id: 900, asked: now - 3600, target: { kind: "uplink" }, interfaces: ["eth0"], state: "failed", reason: "packet capture already running" });
  let captures: object[] = [older];
  let asked: unknown = null;
  let stopped = false;
  // Active mode: captures are offered.
  await page.route("**/api/status", async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), mode: "active" } });
  });
  await page.route(new RegExp(`/api/devices/${mac}/captures$`), (route) => {
    if (route.request().method() === "POST") {
      asked = route.request().postDataJSON();
      captures = [capture({ state: "capturing", sent: now - 2 }), older];
      return route.fulfill({ json: captures[0] });
    }
    return route.fulfill({ json: { captures, unavailable: null, networks: [{ essid: "Home", bands: ["ng", "na"] }] } });
  });
  await page.route("**/api/captures/1000/stop", (route) => {
    stopped = true;
    captures = [capture({ state: "done", sent: now - 2, ended: now, bytes: 2048, reason: "Capture stopped at low memory" }), older];
    return route.fulfill({ json: {} });
  });
  await page.goto(`/devices/${mac}`);
  await page.getByRole("button", { name: "Packet capture" }).click();
  const panel = page.getByRole("dialog", { name: "Packet capture" });
  // An earlier one that failed, with the AP's reason; nothing to download.
  await expect(panel.getByRole("row", { name: /Wired uplink/ })).toContainText("packet capture already running");
  await expect(panel.getByRole("link", { name: "Download" })).toHaveCount(0);

  await panel.getByRole("combobox").first().selectOption({ label: "Network “Home”" });
  await panel.getByRole("combobox").nth(1).selectOption({ label: "30s" });
  await panel.getByRole("button", { name: "Start" }).click();
  await expect(panel.getByText("The capture starts with the AP's next report.")).toBeVisible();
  expect(asked).toEqual({ target: { kind: "ssid", essid: "Home" }, duration: 30, max_kb: 10240 });
  const row = panel.getByRole("row", { name: /“Home”/ });
  await expect(row).toContainText(/capturing, \d+s left/);
  await expect(row).toContainText("wifi0ap0, wifi1ap0");

  await row.getByRole("button", { name: "Stop" }).click();
  expect(stopped).toBe(true);
  await expect(row).toContainText("done");
  await expect(row).toContainText("Capture stopped at low memory");
  await expect(row).toContainText("2.0 KB");
  await expect(row.getByRole("link", { name: "Download" })).toHaveAttribute("href", "/api/captures/1000/file");
  await expect(row.getByRole("button", { name: "Delete" })).toBeEnabled();
  // Closed, it leaves the page as it was; opened again, it shows the captures.
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await page.getByRole("button", { name: "Packet capture" }).click();
  await expect(panel.getByRole("row", { name: /“Home”/ })).toContainText("done");
  await panel.getByRole("button", { name: "Close" }).click();
  await expect(panel).toHaveCount(0);
});

test("an AP that cannot capture says why, and its Start is off", async ({ page }) => {
  const mac = demo.aps.livingRoom;
  await page.route("**/api/status", async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), mode: "active" } });
  });
  await page.route(new RegExp(`/api/devices/${mac}/captures$`), (route) =>
    route.fulfill({ json: { captures: [], unavailable: "its firmware cannot capture", networks: [] } }),
  );
  await page.goto(`/devices/${mac}`);
  await page.getByRole("button", { name: "Packet capture" }).click();
  const panel = page.getByRole("dialog", { name: "Packet capture" });
  await expect(panel.getByText("Not now: its firmware cannot capture")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Start" })).toBeDisabled();
  // Without Wi-Fi networks, only the uplink is offered.
  await expect(panel.getByRole("combobox").first().locator("option")).toHaveText(["Wired uplink"]);
});

test("in shadow mode an AP's packet capture is off", async ({ page }) => {
  await page.goto(`/devices/${demo.aps.livingRoom}`);
  await expect(page.getByRole("button", { name: "Packet capture" })).toBeDisabled();
});

test("a capture's time left counts down by the second", async ({ page }) => {
  const mac = demo.aps.livingRoom;
  const start = Math.floor(Date.now() / 1000);
  await page.clock.install({ time: start * 1000 });
  await page.route("**/api/status", async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), mode: "active" } });
  });
  const capturing = {
    id: 1, mac, asked: start - 3, target: { kind: "uplink" }, duration: 30, max_kb: 1024, interfaces: ["eth0"], state: "capturing",
    sent: start - 2, ended: null, reason: null, bytes: null, gzip: false, stopping: false,
  };
  await page.route(new RegExp(`/api/devices/${mac}/captures$`), (route) =>
    route.fulfill({ json: { captures: [capturing], unavailable: "capturing already", networks: [] } }),
  );
  await page.goto(`/devices/${mac}`);
  await page.getByRole("button", { name: "Packet capture" }).click();
  const row = page.getByRole("dialog", { name: "Packet capture" }).getByRole("row", { name: /Wired uplink/ });
  const left = async () => Number((await row.textContent())?.match(/capturing, (\d+)s left/)?.[1]);
  await expect(row).toContainText(/capturing, \d+s left/);
  const before = await left();
  expect(before).toBeGreaterThan(20);
  // Well within the page's minute: the dialog's own clock moves it on (the installed clock
  // also runs on in real time).
  await page.clock.runFor(10_000);
  await expect(async () => expect(await left()).toBeLessThanOrEqual(before - 10)).toPass();
});
