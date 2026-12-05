// On a phone's screen (a Galaxy S22's: 360 × 780).
import { expect, test } from "./demo";

test.describe("on a phone", () => {
  test.use({
    viewport: { width: 360, height: 780 },
    deviceScaleFactor: 3,
    isMobile: true,
    hasTouch: true,
  });

  test("the alerts popup fits on the screen", async ({ page }) => {
    await page.goto("/");
    const bell = page.getByRole("button", { name: /^Alerts, / });
    await bell.tap();
    const pop = page.getByRole("dialog", { name: "Alerts" });
    await expect(pop).toBeVisible();
    // The bell is near the left of the wrapped header; the popup must not hang off that edge.
    const b = (await pop.boundingBox())!;
    expect(b.x).toBeGreaterThanOrEqual(0);
    expect(b.x + b.width).toBeLessThanOrEqual(360);
    expect(b.width).toBeGreaterThan(300);
    await pop.getByRole("link", { name: "Browser notification settings" }).tap();
    await expect(pop).toBeHidden();
    await expect(page).toHaveURL(/\/settings#notifications$/);
  });
});
