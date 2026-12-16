// The colour scheme: the system's by default, or light or dark chosen in the header, kept by the browser.
import { expect, test } from "./demo";

const theme = (page: import("@playwright/test").Page) => page.evaluate(() => document.documentElement.dataset.theme);
const background = (page: import("@playwright/test").Page) => page.evaluate(() => getComputedStyle(document.body).backgroundColor);

test("the system's scheme is followed until another is chosen, which stays", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  const button = page.getByRole("button", { name: /^Colours: / });
  await expect(button).toHaveAccessibleName(/the system's \(dark now\)/);
  expect(await theme(page)).toBe("dark");
  const dark = await background(page);

  // The system turns light: followed at once.
  await page.emulateMedia({ colorScheme: "light" });
  await expect.poll(() => theme(page)).toBe("light");
  const light = await background(page);
  expect(light).not.toBe(dark);

  // System → light → dark: dark stays though the system is light, after a reload too (set before the first paint).
  await button.click();
  await expect(button).toHaveAccessibleName(/^Colours: light\./);
  await button.click();
  await expect(button).toHaveAccessibleName(/^Colours: dark\./);
  expect(await theme(page)).toBe("dark");
  expect(await background(page)).toBe(dark);
  await page.reload();
  expect(await theme(page)).toBe("dark");
  await expect(page.getByRole("button", { name: /^Colours: dark\./ })).toBeVisible();

  // Back to the system's: light again, and nothing kept.
  await page.getByRole("button", { name: /^Colours: dark\./ }).click();
  await expect.poll(() => theme(page)).toBe("light");
  expect(await page.evaluate(() => localStorage.getItem("apctl-theme"))).toBeNull();
});
