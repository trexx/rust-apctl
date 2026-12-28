// Devices an AP's MAC filter turns away: the event with its reason, and the
// Networks page's count.
import { demo, expect, test } from "./demo";

test("a refused connection says why", async ({ page }) => {
  const ts = Math.floor(Date.now() / 1000) - 60;
  const refused = (id: number, data: object) => ({
    id,
    ts,
    kind: "client_refused",
    device_mac: demo.aps.upstairs,
    client_mac: demo.blockedClient,
    data: { essid: demo.iotSsid, attempts: 1, rssi: -61, ...data },
  });
  await page.route("**/api/events?*", (route) =>
    route.fulfill({
      json: [
        refused(9005, { reason: null }),
        refused(9004, { reason: "locked", locked_to: demo.aps.studio }),
        refused(9003, { reason: "blocked" }),
        refused(9002, { reason: "listed" }),
        refused(9001, { reason: "not_listed", attempts: 7 }),
      ],
    }),
  );
  await page.goto("/events");
  await expect(page.getByText("Connection refused")).toHaveCount(5);
  for (const text of [
    `${demo.iotSsid} · not on the SSID's MAC filter list · 7 attempts · −61 dBm`,
    `${demo.iotSsid} · on the SSID's MAC filter list · −61 dBm`,
    `${demo.iotSsid} · blocked · −61 dBm`,
    `${demo.iotSsid} · locked to Studio · −61 dBm`,
    `${demo.iotSsid} · by the AP's MAC filter · −61 dBm`,
  ])
    await expect(page.getByText(text, { exact: true })).toBeVisible();
});

test("the Networks page counts what an SSID's MAC filter turned away", async ({
  page,
}) => {
  await page.route("**/api/wlans?*", async (route) => {
    const res = await route.fetch();
    const { wlans } = (await res.json()) as { wlans: { essid: string }[] };
    await route.fulfill({
      response: res,
      json: {
        wlans: wlans.map((w) => ({
          ...w,
          filter_rejections: w.essid === demo.iotSsid ? 38 : 0,
        })),
      },
    });
  });
  await page.goto("/networks");
  // Only the network with some shows the figure.
  await expect(page.getByText("turned away")).toHaveCount(1);
  await expect(
    page.locator(".wlan-stats > div", { hasText: "turned away" }),
  ).toContainText("38");
});
