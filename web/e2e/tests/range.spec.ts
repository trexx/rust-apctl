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

// A range picked to end now is sent without an end (`from=` alone), whose
// end the server's clock decides, so a browser clock a few seconds behind
// leaves out none of what came in since: the roams of the last seconds among
// them. Its start stays where it was picked.
const sinceOf = (page: Page) => {
  const q = new URL(page.url()).searchParams;
  return {
    from: Number(q.get("from")),
    to: q.get("to"),
    range: q.get("range"),
  };
};

/** The next request to `path` from `from` until now: `from=` and no `to=` or `range=`. */
const untilNowRequest = (page: Page, path: string, from: number) =>
  page.waitForRequest((r) => {
    const u = new URL(r.url());
    return (
      u.pathname === path &&
      u.searchParams.get("from") === String(from) &&
      !u.searchParams.has("to") &&
      !u.searchParams.has("range")
    );
  });

test("Today, and a custom range left ending now, run from their start until now", async ({
  page,
}) => {
  await page.goto("/radios?tab=roaming&range=3600");
  await page.waitForLoadState("networkidle");
  const dialog = page.getByRole("dialog", { name: "Custom time range" });
  const toggle = page.getByTitle("Pick dates and times");
  // Today: from midnight in the browser's time zone (Europe/London).
  const midnight = await page.evaluate(
    () => new Date().setHours(0, 0, 0, 0) / 1000,
  );
  let asked = untilNowRequest(page, "/api/roaming", midnight);
  await toggle.click();
  await dialog.getByRole("button", { name: "Today" }).click();
  await asked;
  expect(sinceOf(page)).toEqual({ from: midnight, to: null, range: null });
  await expect(toggle).toHaveText("Today");
  // Two hours back, to the minute, with the end left where the picker put it: now.
  const local = await page.evaluate(() => {
    const d = new Date(Date.now() - 7200_000);
    const p = (n: number) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
  });
  const from = await page.evaluate((v) => new Date(v).getTime() / 1000, local);
  asked = untilNowRequest(page, "/api/roaming", from);
  await toggle.click();
  await dialog.getByLabel("From").fill(local);
  await dialog.getByRole("button", { name: "Apply" }).click();
  await asked;
  expect(sinceOf(page)).toEqual({ from, to: null, range: null });
  await expect(toggle).toHaveText(/^From .* to now$/);
  // A reload keeps it.
  await page.reload();
  await expect(toggle).toHaveText(/^From .* to now$/);
});

test("a zoom to the end of a live chart runs from where it starts until now", async ({
  page,
}) => {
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
  await expect.poll(() => sinceOf(page).range).toBeNull();
  const { from, to } = sinceOf(page);
  expect(to).toBeNull();
  expect(Math.abs(Date.now() / 1000 - 1800 - from)).toBeLessThan(120);
});

test("Yesterday, picked just after midnight, stays the day it was", async ({
  page,
}) => {
  // Half a minute past this day's midnight in the browser's time zone (Europe/London).
  const midnight = await page.evaluate(() => new Date().setHours(0, 0, 0, 0));
  await page.clock.setFixedTime(midnight + 30_000);
  await page.goto("/radios?tab=roaming&range=3600");
  await page.waitForLoadState("networkidle");
  const before = await page.evaluate((m) => {
    const d = new Date(m);
    d.setDate(d.getDate() - 1);
    return d.getTime() / 1000;
  }, midnight);
  const day = { from: String(before), to: String(midnight / 1000) };
  const asked = page.waitForRequest((r) => {
    const u = new URL(r.url());
    return (
      u.pathname === "/api/roaming" &&
      u.searchParams.get("from") === day.from &&
      u.searchParams.get("to") === day.to
    );
  });
  await page.getByTitle("Pick dates and times").click();
  await page
    .getByRole("dialog", { name: "Custom time range" })
    .getByRole("button", { name: "Yesterday" })
    .click();
  await asked;
  const q = new URL(page.url()).searchParams;
  expect({ from: q.get("from"), to: q.get("to") }).toEqual(day);
});

test("a live chart ends at the server's now, with a browser clock behind it, and a poll asks for what is newer", async ({
  page,
}) => {
  // The server's now (this host's clock), and a browser 30 s behind it.
  const now = Math.floor(Date.now() / 1000);
  await page.clock.install({ time: (now - 30) * 1000 });
  // A sample a minute for the hour up to 35 s before now, then one at now, as
  // the server answers: from `from` (else `range` before its end) to `to` (else
  // its now).
  const ts = [
    ...Array.from({ length: 60 }, (_, i) => now - 35 - 60 * (59 - i)),
    now,
  ];
  const asked: URLSearchParams[] = [];
  await page.route("**/api/series/ap?*", (route) => {
    const q = new URL(route.request().url()).searchParams;
    asked.push(q);
    const to = Math.min(
      Number(q.get("to") ?? now),
      Math.floor(Date.now() / 1000),
    );
    const from = Number(q.get("from") ?? to - Number(q.get("range")));
    const shown = ts.filter((t) => t >= from && t <= to);
    const fields = Object.fromEntries(
      q
        .get("fields")!
        .split(",")
        .map((f) => [f, shown.map((t) => (t === now ? 77 : 10))]),
    );
    return route.fulfill({
      json: { tier: "raw", ts: shown, fields, restarted: [] },
    });
  });
  await page.goto(`/devices/${demo.aps.livingRoom}?range=3600`);
  const chart = page.locator(".chart").filter({
    has: page.locator(".chart-title", { hasText: "CPU and memory" }),
  });
  const plot = chart.locator(".u-over");
  await expect(plot).toBeVisible();
  expect(asked.length).toBeGreaterThan(0);
  const first = asked[0]!;
  expect({ range: first.get("range"), to: first.get("to") }).toEqual({
    range: "3600",
    to: null,
  });
  // The chart runs on to the sample after the browser's now: it is under the
  // cursor at the chart's right end, the one 35 s before now no longer.
  const box = (await plot.boundingBox())!;
  await page.mouse.move(box.x + box.width - 1, box.y + box.height / 2);
  await expect(chart.getByRole("button", { name: /CPU/ })).toContainText("77%");
  // The next poll asks only for what is newer than that sample, without an end.
  const poll = page.waitForRequest((r) => r.url().includes("/api/series/ap?"));
  await page.clock.fastForward(16_000);
  const q = new URL((await poll).url()).searchParams;
  expect({
    from: q.get("from"),
    to: q.get("to"),
    range: q.get("range"),
  }).toEqual({ from: String(now + 1), to: null, range: null });
});
