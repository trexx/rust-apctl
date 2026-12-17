// The firmware panel: an update's "Queued." gives way to the updates panel, and is
// not left behind once the update is done.
import { expect, test } from "./demo";

test("an update's outcome is not said once the updates panel takes over", async ({ page }) => {
  const ap = {
    mac: "02:00:00:00:00:01",
    name: "Hall",
    model: "U6M",
    platform: "ipq50xx",
    version: "8.8.16.20189",
    online: true,
    release: { version: "8.9.5.21857", size: null, created: null },
    status: "update_available",
  };
  const job = { mac: ap.mac, name: ap.name, from: ap.version, target: "8.9.5.21857", state: "queued", sent_at: null, expires: null };
  let state: "idle" | "queued" | "done" = "idle";
  const firmware = () => ({
    checked: Math.floor(Date.now() / 1000) - 60,
    error: null,
    channel: "release",
    aps: [state === "done" ? { ...ap, version: "8.9.5.21857", status: "up_to_date" } : ap],
    jobs: { current: state === "queued" ? job : null, queue: [], stopped: null },
  });
  // Active mode, so the panel offers the update.
  await page.route("**/api/status", async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), mode: "active" } });
  });
  await page.route("**/api/firmware", (route) => route.fulfill({ json: firmware() }));
  await page.route("**/api/firmware/upgrade", (route) => {
    state = "queued";
    return route.fulfill({ json: { queued: 1, skipped: [] } });
  });
  page.on("dialog", (d) => void d.accept());

  await page.goto("/config?tab=firmware");
  const panel = page.locator(".panel").filter({ hasText: "Latest release" });
  await panel.getByRole("button", { name: "Update", exact: true }).click();
  await expect(page.getByText("Updates in progress")).toBeVisible();
  await expect(panel.getByText("Queued.")).toHaveCount(0);

  // Done (the panel polls while an update runs): the AP runs the release, and nothing
  // is left saying it is queued.
  state = "done";
  await expect(page.getByText("Updates in progress")).toHaveCount(0, { timeout: 10_000 });
  await expect(panel.getByRole("cell", { name: "Up to date" })).toBeVisible();
  await expect(panel.getByText("Queued.")).toHaveCount(0);
});
