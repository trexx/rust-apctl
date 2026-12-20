// A client's link detail, read from its AP over SSH while its panel is open.
import { connectedClient, expect, test } from "./demo";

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
  await expect(page.getByText(/of 10 frames in 2 s/)).toBeVisible();
  // Legacy rates first, then by MCS, whichever way they were used.
  await expect(page.getByRole("table").filter({ has: page.getByRole("columnheader", { name: "Modulation" }) }).getByRole("row")).toHaveText([/^Rate/, /^CCK 1 Mbps Long/, /^HE MCS 7/, /^HE MCS 8/, /^HE MCS 9/]);
  await page.locator(".panel", { has: page.getByRole("button", { name: "Stop" }) }).screenshot({ path: "test-results/link-detail.png" });

  await page.getByRole("button", { name: "Stop" }).click();
  const stopped = reads;
  await page.waitForTimeout(2_500);
  expect(reads, "no reads once stopped").toBe(stopped);

  // Opened again: counted from then, not from the first opening (40 frames in 8 s).
  reopened = true;
  await page.getByRole("button", { name: "Read link detail" }).click();
  await expect(page.getByText(/of 0 frames in 0 s/), "down and up").toHaveCount(2);
  expect(reads).toBe(stopped + 1);
});

test("link detail that can't be read says why and where SSH is allowed", async ({ page, problems }) => {
  const mac = await connectedClient(page.request);
  problems.allow(new RegExp(`/api/clients/${mac}/link`));
  await page.route(`**/api/clients/${mac}/link`, (route) =>
    route.fulfill({ status: 409, json: { error: "SSH to the APs is off in the site's settings (SSH access to the APs)" } }),
  );
  await page.goto(`/clients/${mac}`);
  await page.getByRole("button", { name: "Read link detail" }).click();
  await expect(page.getByText("SSH to the APs is off in the site's settings")).toBeVisible();
  await expect(page.getByRole("main").getByRole("link", { name: "Settings" })).toBeVisible();
});
