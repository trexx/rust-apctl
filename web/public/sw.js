// Shows apctl's alert notifications (src/components/Alerts.tsx): Chrome on
// Android lets a page show one only through a service worker. It handles no
// requests, so the app loads and works as it would without it.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

// A tap on a notification: the alert's page in an open apctl tab (the app
// moves there itself, keeping its state), else in a new tab.
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const link = e.notification.data?.link ?? null;
  e.waitUntil(
    (async () => {
      const tabs = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      const tab = tabs.find((t) => t.focused) ?? tabs[0];
      if (!tab) return self.clients.openWindow(link ?? "/");
      await tab.focus().catch(() => undefined);
      if (link) tab.postMessage({ type: "apctl:navigate", link });
    })(),
  );
});
