// The charts' floating tips: what is under the pointer, beside it.
import { demo, expect, test } from "./demo";

test("the occupancy chart points at a quiet network inside a loud one's span, not at the loud one", async ({
  page,
}) => {
  await page.goto("/radios?tab=environment");
  // The demo's Fibre-4F21-5G (ch 36, 80 MHz, −81 dBm at best) lies wholly
  // under the Living Room's own 5 GHz radio (ch 36, 80 MHz, louder).
  await expect(page.getByRole("cell", { name: "Fibre-4F21-5G" })).toBeVisible();
  const chart = page.getByRole("img", { name: "5 GHz channel occupancy" });
  const box = (await chart.boundingBox())!;
  // 5190 MHz at −90 dBm, in the chart's 900 × 220 units (as Spectrum lays them
  // out): inside both, and left of the Studio's ch 44 at 40 MHz.
  const s = box.width / 900;
  const at = { x: box.x + (36 + ((5190 - 5160) / 685) * 856) * s, y: box.y + (8 + (70 / 80) * 188) * s };
  await page.mouse.move(at.x, at.y);

  const tip = page.locator(".chart-tip");
  await expect(tip).toBeVisible();
  await expect(tip.locator("> div").first()).toContainText("Fibre-4F21-5G");
  await expect(tip).toContainText("Living Room");
  await expect(page.locator(".spectrum-shape.hover")).toHaveCount(1);
  // Beside the pointer.
  const t = (await tip.boundingBox())!;
  expect(Math.abs(t.x - at.x)).toBeLessThan(t.width + 30);
  expect(Math.abs(t.y - at.y)).toBeLessThan(t.height + 30);

  // Above every network there is nothing to point at.
  await page.mouse.move(at.x, box.y + 10 * s);
  await expect(tip).toBeHidden();
  await expect(page.locator(".spectrum-shape.hover")).toHaveCount(0);
});

test("a time chart's tip shows the sample under the cursor and goes with it", async ({
  page,
}) => {
  await page.goto(`/devices/${demo.aps.livingRoom}?range=3600`);
  const chart = page.locator(".chart").filter({
    has: page.locator(".chart-title", { hasText: "CPU and memory" }),
  });
  const plot = chart.locator(".u-over");
  await expect(plot).toBeVisible();
  const box = (await plot.boundingBox())!;
  const at = { x: box.x + box.width * 0.6, y: box.y + box.height / 2 };
  await page.mouse.move(at.x, at.y);

  const tip = chart.locator(".chart-tip");
  await expect(tip).toBeVisible();
  await expect(tip.locator(".chart-tip-row").first()).toContainText(/\d/);
  const t = (await tip.boundingBox())!;
  expect(Math.abs(t.x - at.x)).toBeLessThan(t.width + 30);
  expect(Math.abs(t.y - at.y)).toBeLessThan(t.height + 30);

  // Hiding a series from the legend leaves it out of the tip.
  const rows = await tip.locator(".chart-tip-row").count();
  await chart.locator(".chart-key").first().click();
  await page.mouse.move(at.x, at.y);
  await expect(tip.locator(".chart-tip-row")).toHaveCount(rows - 1);

  await page.mouse.move(box.x - 40, box.y - 40);
  await expect(tip).toBeHidden();
});
