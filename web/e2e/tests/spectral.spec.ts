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
  // Its own block: 80 MHz until the test narrows it to 40 MHz.
  let narrow = false;
  await asActive(page);
  await page.route("**/api/devices/*/spectral?*", (route) => {
    const url = new URL(route.request().url());
    const centre = url.searchParams.get("centre");
    const own = !narrow ? sweep(5170) : { ...sweep(5170), end_mhz: 5210, centre_mhz: 5190, bins: sweep(5170).bins.slice(0, 32) };
    return route.fulfill({ json: { ap_mac: url.pathname.split("/")[3], band: "na", at: now, sweep: centre ? sweep(Number(centre) - 40) : own } });
  });
  // As a US AP's: 149-161 among its blocks.
  await page.route("**/api/devices/*/spectral/blocks?*", async (route) => {
    const res = await route.fetch();
    const real = (await res.json()) as object;
    await route.fulfill({ response: res, json: { ...real, blocks: [{ centre_mhz: 5290, first: 52, last: 64 }, { centre_mhz: 5775, first: 149, last: 161 }] } });
  });
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  await panel.getByRole("button", { name: "Start" }).click();
  const wide = panel.getByRole("img", { name: "Spectrum from 5170 to 5250 MHz" });
  await expect(wide).toBeVisible();
  // On its last bins, while the radio goes to 40 MHz.
  const box = (await wide.boundingBox())!;
  await wide.hover({ position: { x: box.width * 0.97, y: box.height / 2 } });
  await expect(panel.locator(".chart-tip")).toContainText("channel 48");
  narrow = true;
  await expect(panel.getByRole("img", { name: "Spectrum from 5170 to 5210 MHz" })).toBeVisible();
  await expect(panel.locator(".chart-tip")).toHaveCount(0);

  // Above 144 the channels are 149, 153 and so on.
  await panel.getByLabel("Block").selectOption({ label: "Channels 149–161" });
  const chart = panel.getByRole("img", { name: "Spectrum from 5735 to 5815 MHz" });
  await expect(chart.locator("text")).toContainText(["149", "153", "157", "161"]);
});

test("the strongest since started, and the count of reads, go back further than the waterfall's minute", async ({ page }) => {
  const now = Math.floor(Date.now() / 1000);
  await page.clock.install({ time: now * 1000 });
  let reads = 0;
  await page.route("**/api/devices/*/spectral?*", (route) => {
    reads += 1;
    const s = sweep(5170);
    // A burst in the first read only, near the block's low end. Each read its own time, as
    // the AP's are: an unchanged answer is the same read to the page.
    if (reads === 1) s.bins = s.bins.map((b, i) => (i >= 8 && i <= 12 ? { ...b, avg_dbm: -60, max_dbm: -50 } : b));
    return route.fulfill({ json: { ap_mac: new URL(route.request().url()).pathname.split("/")[3], band: "na", at: now + reads, sweep: s } });
  });
  await asActive(page);
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  await panel.getByRole("button", { name: "Start" }).click();
  await expect(panel.getByText(/, 1 reads since started\./)).toBeVisible();
  // One read a second: a step at a time, each read answered before the next is due.
  for (let n = 2; n <= 65; n++) {
    await page.clock.runFor(1000);
    await expect(panel.getByText(new RegExp(`, ${n} reads since started\\.`))).toBeVisible();
  }
  const chart = panel.getByRole("img", { name: /^Spectrum from/ });
  const box = (await chart.boundingBox())!;
  // Bin 10 of 64, in the plot's 900-wide view with 40 to its left and 8 to its right.
  await chart.hover({ position: { x: (box.width * (40 + (10.5 / 64) * 852)) / 900, y: box.height / 2 } });
  await expect(panel.locator(".chart-tip-row").filter({ hasText: "latest" })).toContainText("—");
  await expect(panel.locator(".chart-tip-row").filter({ hasText: "strongest" })).toContainText("−50 dBm");
  await expect(panel.getByRole("img", { name: "The last 60 reads, newest at the top" })).toBeVisible();
});

test("the blocks offered are the AP's, and a radio at 160 MHz isn't read", async ({ page }) => {
  // A radio at 40 MHz: blocks of 40 MHz, as apctl lists them.
  let width = 40;
  await page.route("**/api/rf/radios*", async (route) => {
    const res = await route.fetch();
    const radios = (await res.json()) as { radio: string; bw: number | null }[];
    await route.fulfill({ response: res, json: radios.map((r) => (r.radio === "na" ? { ...r, bw: width } : r)) });
  });
  await page.route("**/api/devices/*/spectral/blocks?*", async (route) => {
    const res = await route.fetch();
    const real = (await res.json()) as object;
    await route.fulfill({ response: res, json: { ...real, width: 40, blocks: [{ centre_mhz: 5190, first: 36, last: 40 }, { centre_mhz: 5270, first: 52, last: 56 }] } });
  });
  await asActive(page);
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  await expect(panel.getByLabel("Block").locator("option")).toHaveText(["Its own channels", "Channels 36–40", "Channels 52–56"]);

  // The 5 GHz radios at 160 MHz: not read.
  width = 160;
  await page.reload();
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  await expect(panel.getByRole("button", { name: "Start" })).toBeDisabled();
  await expect(panel.getByText("The AP's firmware doesn't read the spectrum with the radio at 160 MHz.")).toBeVisible();
});

test("a reading stops when what it reads goes, and doesn't go on with the other band's radio", async ({ page }) => {
  const now = Math.floor(Date.now() / 1000);
  await page.clock.install({ time: now * 1000 });
  const asked: string[] = [];
  await page.route("**/api/devices/*/spectral?*", (route) => {
    const url = new URL(route.request().url());
    asked.push(url.search);
    const centre = Number(url.searchParams.get("centre") ?? 5210);
    return route.fulfill({ json: { ap_mac: url.pathname.split("/")[3], band: url.searchParams.get("band"), at: now + asked.length, sweep: sweep(centre - 40) } });
  });
  // What changes on the APs, seen when the page asks again (every minute).
  let change: "none" | "width" | "gone" = "none";
  await page.route("**/api/rf/radios*", async (route) => {
    const res = await route.fetch();
    const radios = (await res.json()) as { radio: string; bw: number | null }[];
    const now = radios.filter((r) => !(change === "gone" && r.radio === "na")).map((r) => (change === "width" && r.radio === "na" ? { ...r, bw: 40 } : r));
    await route.fulfill({ response: res, json: now });
  });
  await page.route("**/api/devices/*/spectral/blocks?*", async (route) => {
    const res = await route.fetch();
    const real = (await res.json()) as { channel: number | null };
    // At 40 MHz: its pairs, of which none is the block picked.
    await route.fulfill({ response: res, json: change === "width" ? { ...real, width: 40, blocks: [{ centre_mhz: 5270, first: 52, last: 56 }] } : real });
  });
  await asActive(page);
  await page.goto("/radios");
  await page.getByRole("button", { name: "Environment", exact: true }).click();
  const panel = page.locator(".panel").filter({ hasText: "Spectrum analyser" });
  const quiet = async () => {
    const count = asked.length;
    await page.clock.runFor(3000);
    expect(asked.length, "no more reads").toBe(count);
  };

  // The radio goes to 40 MHz while another 80 MHz block is read: stopped, not moved to its own.
  await panel.getByRole("button", { name: "Start" }).click();
  await panel.getByLabel("Block").selectOption({ label: "Channels 52–64" });
  await expect.poll(() => asked.at(-1)).toBe("?band=na&centre=5290");
  const own = asked.filter((q) => q === "?band=na").length;
  change = "width";
  await page.clock.runFor(61_000);
  await expect(panel.getByText("Stopped: the radio no longer reads the block picked (it is at 40 MHz on channel")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Start" })).toBeVisible();
  await quiet();
  expect(asked.filter((q) => q === "?band=na"), "not its own block unasked").toHaveLength(own);

  // A block picked while stopped, the radio's width changing before Start: Start reads what
  // the picker shows, its own block.
  change = "none";
  await page.clock.runFor(61_000);
  await panel.getByLabel("Block").selectOption({ label: "Channels 52–64" });
  change = "width";
  await page.clock.runFor(61_000);
  await expect(panel.getByLabel("Block")).toHaveValue("");
  await panel.getByRole("button", { name: "Start" }).click();
  await expect.poll(() => asked.at(-1)).toBe("?band=na");
  await expect(panel.getByRole("button", { name: "Stop" })).toBeVisible();
  await expect(panel.getByText(/^Stopped:/)).toHaveCount(0);
  await panel.getByRole("button", { name: "Stop" }).click();

  // The radio goes off while read: stopped, not moved to another AP.
  await panel.getByRole("button", { name: "Start" }).click();
  await expect.poll(() => asked.at(-1)).toBe("?band=na");
  change = "gone";
  await page.clock.runFor(61_000);
  await expect(panel.getByText("Stopped: the AP's radio on this band went off, or the AP is gone.")).toBeVisible();
  await quiet();

  // The other band picked while reading: its panel starts closed.
  change = "none";
  await page.clock.runFor(61_000);
  await panel.getByRole("button", { name: "Start" }).click();
  await expect.poll(() => asked.at(-1)).toBe("?band=na");
  await page.getByRole("group", { name: "Band" }).getByRole("button", { name: "2.4 GHz" }).click();
  await expect(panel.getByRole("button", { name: "Start" })).toBeVisible();
  await quiet();
  expect(asked.filter((q) => q.includes("band=ng"))).toHaveLength(0);
});
