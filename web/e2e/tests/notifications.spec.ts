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
  // What the page asks for, and how it went: what the browser then displays (its
  // getNotifications) came back empty now and then in CI, and says nothing of why.
  await page.addInitScript(() => {
    const calls: string[] = [];
    (window as unknown as { calls: string[] }).calls = calls;
    const shown = ServiceWorkerRegistration.prototype.showNotification;
    ServiceWorkerRegistration.prototype.showNotification = function (title, options) {
      return shown.call(this, title, options).then(
        () => void calls.push(`worker: ${title}`),
        (e: unknown) => {
          calls.push(`worker failed: ${String(e)}`);
          throw e;
        },
      );
    };
    const Made = window.Notification;
    window.Notification = class extends Made {
      constructor(title: string, options?: NotificationOptions) {
        calls.push(`page: ${title}`);
        super(title, options);
      }
    };
  });
  await page.goto("/settings#notifications");
  await page.getByRole("button", { name: "Enable notifications" }).click();
  await page.getByRole("button", { name: "Send a test" }).click();
  await expect
    .poll(() => page.evaluate(() => (window as unknown as { calls: string[] }).calls))
    .toEqual(["worker: apctl test notification"]);
});
