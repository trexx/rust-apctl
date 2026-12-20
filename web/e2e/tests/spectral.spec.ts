// The spectrum analyser: an AP radio's spectrum, read over SSH only while it is open.
import { asActive, expect, test } from "./demo";

/** A read of the 80 MHz block from `start`, with a signal in its last 20 MHz. */
const sweep = (start: number) => ({
  primary_mhz: 5240,
  centre_mhz: start + 40,
  start_mhz: start,
  end_mhz: start + 80,
  samples: 50,
  noise_floor: -108,
  bins: Array.from({ length: 64 }, (_, i) => ({
    mhz: start + (i + 0.5) * 1.25,
    avg_dbm: i >= 48 ? -80 : i % 3 ? null : -118,
    max_dbm: i >= 48 ? -72 : i % 3 ? null : -115,
  })),
});

test("the spectrum analyser reads only while open, and of the block picked", async ({ page, problems }) => {
  const now = Math.floor(Date.now() / 1000);
  const asked: string[] = [];
  let refuse = false;
  await page.route("**/api/devices/*/spectral?*", (route) => {
    const url = new URL(route.request().url());
    asked.push(url.search);
    if (refuse) return route.fulfill({ status: 409, json: { error: "SSH access to the APs is off in the site's settings" } });
    const centre = Number(url.searchParams.get("centre") ?? 5210);
    return route.fulfill({ json: { ap_mac: url.pathname.split("/")[3], band: "na", at: now, sweep: sweep(centre - 40) } });
  });
  await asActive(page);
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  await expect(panel.getByRole("button", { name: "Start" })).toBeVisible();
  await page.waitForTimeout(500);
  expect(asked, "a page view alone reads nothing").toEqual([]);

  await panel.getByRole("button", { name: "Start" }).click();
  await expect(panel.getByRole("img", { name: "Spectrum from 5170 to 5250 MHz" })).toBeVisible();
  await expect(panel.getByText("its own channel (48)")).toBeVisible();
  await expect(panel.getByText("the radio's noise floor: −108 dBm over the block")).toBeVisible();
  expect(asked[0]).toBe("?band=na");
  // Its power where the pointer is.
  const chart = panel.getByRole("img", { name: /^Spectrum from/ });
  const box = (await chart.boundingBox())!;
  await chart.hover({ position: { x: box.width * 0.95, y: box.height / 2 } });
  await expect(panel.locator(".chart-tip")).toContainText("−80 dBm");
  await expect(panel.locator(".chart-tip")).toContainText("−72 dBm");
  await expect(panel.locator(".chart-tip")).toContainText("channel 48");

  // Another block: read again, of it.
  await panel.getByLabel("Block").selectOption({ label: "Channels 52–64" });
  await expect(panel.getByRole("button", { name: "Start" })).toHaveCount(0);
  await expect(panel.getByRole("img", { name: "Spectrum from 5250 to 5330 MHz" })).toBeVisible();
  expect(asked.at(-1)).toBe("?band=na&centre=5290");
  await expect(panel.getByText(/its own channel/)).toHaveCount(0);

  // Stopped: no more reads.
  await panel.getByRole("button", { name: "Stop" }).click();
  const count = asked.length;
  await page.waitForTimeout(1500);
  expect(asked.length).toBe(count);

  // Refused: why, and where to allow it.
  refuse = true;
  problems.allow(/\/api\/devices\/[^/]+\/spectral/);
  await panel.getByRole("button", { name: "Start" }).click();
  await expect(panel.getByText("SSH access to the APs is off in the site's settings")).toBeVisible();
  await expect(panel.getByRole("link", { name: "Settings" })).toBeVisible();
});

test("the spectrum analyser can't be started while SSH can't be used, and says why", async ({ page }) => {
  await asActive(page, { x_ssh_enabled: false });
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  await expect(panel.getByRole("button", { name: "Start" })).toBeDisabled();
  await expect(panel.getByText("SSH to the APs is off in the site's settings.")).toBeVisible();
  await expect(panel.getByRole("link", { name: "Settings" })).toBeVisible();
});

test("the axis names the block's channels, and a narrower read under the pointer is drawn", async ({ page }) => {
  const now = Math.floor(Date.now() / 1000);
  // Its own block: 160 MHz (two detectors, 128 bins) until the test narrows it to 80 MHz.
  let narrow = false;
  await asActive(page);
  await page.route("**/api/devices/*/spectral?*", (route) => {
    const url = new URL(route.request().url());
    const centre = url.searchParams.get("centre");
    const own = !narrow ? { ...sweep(5170), end_mhz: 5330, centre_mhz: 5250, bins: [...sweep(5170).bins, ...sweep(5250).bins] } : sweep(5170);
    return route.fulfill({ json: { ap_mac: url.pathname.split("/")[3], band: "na", at: now, sweep: centre ? sweep(Number(centre) - 40) : own } });
  });
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  await panel.getByRole("button", { name: "Start" }).click();
  const wide = panel.getByRole("img", { name: "Spectrum from 5170 to 5330 MHz" });
  await expect(wide).toBeVisible();
  // On its last bins, while the radio goes to 80 MHz.
  const box = (await wide.boundingBox())!;
  await wide.hover({ position: { x: box.width * 0.97, y: box.height / 2 } });
  await expect(panel.locator(".chart-tip")).toContainText("channel 64");
  narrow = true;
  await expect(panel.getByRole("img", { name: "Spectrum from 5170 to 5250 MHz" })).toBeVisible();
  await expect(panel.locator(".chart-tip")).toHaveCount(0);

  // Above 144 the channels are 149, 153 and so on.
  await panel.getByLabel("Block").selectOption({ label: "Channels 149–161" });
  const chart = panel.getByRole("img", { name: "Spectrum from 5735 to 5815 MHz" });
  await expect(chart.locator("text")).toContainText(["149", "153", "157", "161"]);
});
