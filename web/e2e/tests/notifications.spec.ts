// Browser notifications: Chrome on Android shows none a page makes itself
// (`new Notification`), so apctl shows them through its service worker (sw.js).
import { expect, test } from "./demo";

// Chromium's headless shell, Playwright's default, refuses every notification.
test.use({ channel: "chromium" });

test("notifications are shown through the service worker", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["notifications"]);
  await page.goto("/settings#notifications");
  await page.getByRole("button", { name: "Enable notifications" }).click();
  await page.getByRole("button", { name: "Send a test" }).click();
  await expect
    .poll(() =>
      page.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration("/");
        return (await reg?.getNotifications())?.map((n) => n.title) ?? [];
      }),
    )
    .toEqual(["apctl test notification"]);
});
