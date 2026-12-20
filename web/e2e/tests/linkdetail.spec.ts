// A client's link detail, read from its AP over SSH while its panel is open.
import { asActive, connectedClient, expect, test } from "./demo";

const link = (n: number) => ({
  vap: "wifi0ap0",
  tx_packets: 1000 + n,
  tx_bytes: 100_000,
  rx_packets: 2000 + n,
  rx_bytes: 200_000,
  tx_mpdu_tried: 2000 + 10 * n,
  tx_mpdu_ok: 2000 + 10 * n,
  tx_mpdu_retries: 300 + 2 * n,
  tx_failed: 0,
  rx_mpdu: 12_000 + 20 * n,
  rx_retries: 1,
  tx_rates: [
    { rate: "CCK 1 Mbps Long", modulation: null, count: 900 },
    { rate: "HE MCS 8", modulation: "256-QAM 3/4", count: 850 + 2 * n },
    { rate: "HE MCS 9", modulation: "256-QAM 5/6", count: 720 + 8 * n },
  ],
  rx_rates: [
    { rate: "CCK 1 Mbps Long", modulation: null, count: 9500 },
    { rate: "HE MCS 7", modulation: "64-QAM 5/6", count: 2750 + 20 * n },
  ],
  avg_tx_kbps: 154_454,
  avg_rx_kbps: 165_679,
  last_tx_kbps: 229_400,
  last_rx_kbps: 162_500,
  per: 0,
  chains: [
    { chain: 1, rssi: -65, snr: 32 },
    { chain: 2, rssi: -67, snr: 30 },
  ],
  width: 20,
});

test("a client's link detail is read only while open, and shows what changed since", async ({ page }) => {
  const [client] = (await (await page.request.get("/api/clients?connected=true")).json()) as { sample: { mac: string; ap_mac: string } }[];
  const { mac, ap_mac } = client!.sample;
  const now = Math.floor(Date.now() / 1000);
  let reads = 0;
  // Once reopened: readings 8 s on.
  let reopened = false;
  await asActive(page);
  await page.route(`**/api/clients/${mac}/link`, (route) => {
    reads += 1;
    // The first read, then one 2 s on (again each time after).
    const n = reopened ? 5 : Math.min(reads - 1, 1);
    return route.fulfill({ json: { ap_mac, at: now + 2 * n, link: link(n) } });
  });
  await page.goto(`/clients/${mac}`);
  await expect(page.getByRole("heading", { name: "Link detail" })).toBeVisible();
  await page.waitForTimeout(500);
  expect(reads, "a page view alone reads nothing").toBe(0);

  await page.getByRole("button", { name: "Read link detail" }).click();
  await expect(page.getByText("−65 / −67 dBm")).toBeVisible();
  await expect(page.getByText("229 / 163 Mbps")).toBeVisible();
  // The next read, 2 s on: the change since the first.
  const row = page.getByRole("row", { name: /HE MCS 9/ });
  await expect(row).toContainText("256-QAM 5/6");
  await expect(row.getByRole("cell").nth(2)).toHaveText("8", { timeout: 5_000 });
  await expect(row.getByRole("cell").nth(3)).toHaveText("80.0%");
  await expect(page.getByText(/of 12 sends in 2 s/)).toBeVisible();
  // Legacy rates first, then by MCS, whichever way they were used.
  await expect(page.getByRole("table").filter({ has: page.getByRole("columnheader", { name: "Modulation" }) }).getByRole("row")).toHaveText([/^Rate/, /^CCK 1 Mbps Long/, /^HE MCS 7/, /^HE MCS 8/, /^HE MCS 9/]);
  await page.locator(".panel", { has: page.getByRole("button", { name: "Stop" }) }).screenshot({ path: "test-results/link-detail.png" });

  await page.getByRole("button", { name: "Stop" }).click();
  const stopped = reads;
  await page.waitForTimeout(2_500);
  expect(reads, "no reads once stopped").toBe(stopped);

  // Opened again: counted from then, not from the first opening (48 sends in 8 s).
  reopened = true;
  await page.getByRole("button", { name: "Read link detail" }).click();
  await expect(page.getByText(/of 0 sends in 0 s/), "down and up").toHaveCount(2);
  expect(reads).toBe(stopped + 1);
});

test("resends are a share of every send, under 100% on a poor link", async ({ page }) => {
  const [client] = (await (await page.request.get("/api/clients?connected=true")).json()) as { sample: { mac: string; ap_mac: string } }[];
  const { mac, ap_mac } = client!.sample;
  await asActive(page);
  // A weak HT client as a U6-Mesh counted it: 631 frames sent, resent 1534 times in all.
  const weak = { ...link(0), tx_mpdu_tried: 631, tx_mpdu_ok: 628, tx_mpdu_retries: 1534, tx_failed: 9, rx_mpdu: 9015, rx_retries: 85 };
  await page.route(`**/api/clients/${mac}/link`, (route) => route.fulfill({ json: { ap_mac, at: Math.floor(Date.now() / 1000), link: weak } }));
  await page.goto(`/clients/${mac}`);
  await page.getByRole("button", { name: "Read link detail" }).click();
  // 1534 of 631 + 1534 sends; up, 85 of 9015.
  await expect(page.getByText(/^of 0 sends in 0 s · 70\.9% since it joined$/)).toBeVisible();
  await expect(page.getByText(/^of 0 sends in 0 s · 0\.9% since it joined$/)).toBeVisible();
});

test("link detail the AP refuses says why and where SSH is allowed", async ({ page, problems }) => {
  const mac = await connectedClient(page.request);
  problems.allow(new RegExp(`/api/clients/${mac}/link`));
  await asActive(page);
  await page.route(`**/api/clients/${mac}/link`, (route) =>
    route.fulfill({ status: 409, json: { error: "apctl doesn't know the AP's SSH host key yet: it learns it from the AP's reports" } }),
  );
  await page.goto(`/clients/${mac}`);
  await page.getByRole("button", { name: "Read link detail" }).click();
  await expect(page.getByText("apctl doesn't know the AP's SSH host key yet")).toBeVisible();
  await expect(page.getByRole("main").getByRole("link", { name: "Settings" })).toBeVisible();
});

test("link detail and the terminal can't be opened while SSH can't be used, and say why", async ({ page }) => {
  const mac = await connectedClient(page.request);
  let reads = 0;
  await page.route(`**/api/clients/${mac}/link`, (route) => {
    reads += 1;
    return route.abort();
  });
  const button = page.getByRole("button", { name: "Read link detail" });

  // Shadow mode, as the suite runs.
  await page.goto(`/clients/${mac}`);
  await expect(button).toBeDisabled();
  await expect(page.getByText("Works in active mode.")).toBeVisible();

  // SSH off in the site's settings: where to turn it on.
  await asActive(page, { x_ssh_enabled: false });
  await page.reload();
  await expect(button).toBeDisabled();
  await expect(button).toHaveAttribute("title", "SSH to the APs is off in the site's settings.");
  await expect(page.getByText("SSH to the APs is off in the site's settings.")).toBeVisible();
  await expect(page.getByRole("main").getByRole("link", { name: "Settings" })).toHaveAttribute("href", "/settings");
  // The AP's terminal likewise.
  const ap = (await (await page.request.get("/api/clients?connected=true")).json()) as { sample: { mac: string; ap_mac: string } }[];
  await page.goto(`/devices/${ap.find((c) => c.sample.mac === mac)!.sample.ap_mac}`);
  const terminal = page.getByRole("button", { name: "Terminal" });
  await expect(terminal).toBeDisabled();
  await expect(terminal).toHaveAttribute("title", "SSH to the APs is off in the site's settings.");

  // Password logins off without apctl's key (the routes added last answer first).
  await asActive(page, { x_ssh_auth_password_enabled: false, apctl_ssh_key: false });
  await page.goto(`/clients/${mac}`);
  await expect(button).toBeDisabled();
  await expect(page.getByText("Password logins to the APs are off, and apctl's key isn't on, in the site's settings.")).toBeVisible();

  // A read-only login.
  await page.route("**/api/me", async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), read_only: true } });
  });
  await page.reload();
  await expect(button).toBeDisabled();
  await expect(page.getByText("Needs a login that can change settings.")).toBeVisible();
  expect(reads, "nothing read").toBe(0);
});
