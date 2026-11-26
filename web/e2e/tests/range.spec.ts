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
