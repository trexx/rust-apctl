// A time range under the ten minutes the server answers for is widened to ten
// in the URL, ending where it did (X2#7).
import { demo, expect, test } from "./demo";
import type { Page } from "@playwright/test";

const span = (page: Page) => {
  const q = new URL(page.url()).searchParams;
  return { from: Number(q.get("from")), to: Number(q.get("to")) };
};

test("a custom range of three minutes becomes ten", async ({ page }) => {
  await page.goto(`/devices/${demo.aps.livingRoom}`);
  await page.getByRole("button", { name: "Custom…" }).click();
  const dialog = page.getByRole("dialog", { name: "Custom time range" });
  // An hour ago, to the minute, in the browser's time zone (Europe/London).
  const local = (t: number) =>
    page.evaluate((t) => {
      const d = new Date(t * 1000);
      const p = (n: number) => String(n).padStart(2, "0");
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
    }, t);
  const to = Math.floor(Date.now() / 60_000) * 60 - 3600;
  await dialog.getByLabel("From").fill(await local(to - 180));
  await dialog.getByLabel("To").fill(await local(to));
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(page).toHaveURL(/[?&]to=/);
  expect(span(page)).toEqual({ from: to - 600, to });
});

test("a zoom into a few seconds of a chart becomes ten minutes", async ({
  page,
}) => {
  await page.goto(`/devices/${demo.aps.livingRoom}?range=3600`);
  const chart = page.locator(".u-over").first();
  await expect(chart).toBeVisible();
  const box = (await chart.boundingBox())!;
  const y = box.y + box.height / 2;
  // About a minute of an hour's chart.
  await page.mouse.move(box.x + box.width / 2, y);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2 + box.width / 60, y, {
    steps: 5,
  });
  await page.mouse.up();
  await expect(page).toHaveURL(/[?&]to=/);
  const { from, to } = span(page);
  expect(to - from).toBe(600);
});

// A range picked to end now is sent as a live range (`range=`), whose end the
// server's clock decides, so a browser clock a few seconds behind leaves out
// none of what came in since: the roams of the last seconds among them.
const live = (page: Page) => {
  const q = new URL(page.url()).searchParams;
  return { range: Number(q.get("range")), to: q.get("to") };
};

/** The next request to `path` of a live range: `range=` and no `to=`. */
const liveRequest = (page: Page, path: string) =>
  page.waitForRequest((r) => {
    const u = new URL(r.url());
    return (
      u.pathname === path &&
      u.searchParams.has("range") &&
      !u.searchParams.has("to")
    );
  });

test("Today, and a custom range left ending now, are live", async ({
  page,
}) => {
  await page.goto("/radios?tab=roaming&range=3600");
  await page.waitForLoadState("networkidle");
  const dialog = page.getByRole("dialog", { name: "Custom time range" });
  // Today: from midnight in the browser's time zone, then on with the clock.
  let asked = liveRequest(page, "/api/roaming");
  await page.getByTitle("Pick dates and times").click();
  await dialog.getByRole("button", { name: "Today" }).click();
  await asked;
  const since = await page.evaluate(
    () => (Date.now() - new Date().setHours(0, 0, 0, 0)) / 1000,
  );
  expect(live(page).to).toBeNull();
  expect(Math.abs(live(page).range - Math.max(since, 600))).toBeLessThan(30);
  // Two hours, to the minute, ending where the picker put the end: now.
  asked = liveRequest(page, "/api/roaming");
  await page.getByTitle("Pick dates and times").click();
  const twoHoursAgo = await page.evaluate(() => {
    const d = new Date(Date.now() - 7200_000);
    const p = (n: number) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
  });
  await dialog.getByLabel("From").fill(twoHoursAgo);
  await dialog.getByRole("button", { name: "Apply" }).click();
  await asked;
  expect(live(page).to).toBeNull();
  expect(live(page).range).toBeGreaterThanOrEqual(7200);
  expect(live(page).range).toBeLessThan(7200 + 90);
});

test("a zoom to the end of a live chart stays live", async ({ page }) => {
  await page.goto(`/devices/${demo.aps.livingRoom}?range=3600`);
  const chart = page.locator(".u-over").first();
  await expect(chart).toBeVisible();
  const box = (await chart.boundingBox())!;
  const y = box.y + box.height / 2;
  // The chart's second half, past its right end.
  await page.mouse.move(box.x + box.width / 2, y);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width + 40, y, { steps: 5 });
  await page.mouse.up();
  await expect.poll(() => live(page).range).not.toBe(3600);
  expect(live(page).to).toBeNull();
  expect(Math.abs(live(page).range - 1800)).toBeLessThan(120);
});
