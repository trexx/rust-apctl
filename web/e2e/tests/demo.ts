// What the tests share: the demo site's names, the login, and a `test` whose
// pages fail the test on a console error, an uncaught exception, a failed
// request or an error answer, unless the test expects that one (`allow`).
import { test as base, expect } from "@playwright/test";
import type { APIRequestContext, Page, Request } from "@playwright/test";

export const USER = "admin";
export const PASSWORD = "demo-password";

/** The demo site (crates/informdump/src/demo.rs), and what global-setup.ts adds to its settings. */
export const demo = {
  aps: {
    livingRoom: "0e:5d:7a:10:00:01",
    upstairs: "0e:5d:7a:10:00:02",
    studio: "0e:5d:7a:10:00:03",
  },
  ssid: "Homestead",
  iotSsid: "Homestead IoT",
  /** The IoT SSID's off period: Saturday 10:00 for two days. */
  weekend: {
    name: "Weekend",
    start_days_of_week: ["sat"],
    start_hour: 10,
    start_minute: 0,
    duration_minutes: 2880,
  },
  /** Blocked in the settings, never seen: apctl has no record of it. */
  blockedClient: "02:00:00:00:e2:01",
  /** An AP apctl has never heard of. */
  unknownAp: "02:00:00:00:e2:99",
};

/** The header the server wants on writes (CSRF protection). */
export const WRITE = { "X-Requested-With": "apctl" };

export async function login(api: APIRequestContext) {
  const r = await api.post("/api/login", {
    data: { username: USER, password: PASSWORD },
    headers: WRITE,
  });
  if (!r.ok()) throw new Error(`login: ${r.status()} ${await r.text()}`);
}

/** A connected client's MAC (who is connected depends on the demo's time of day). */
export async function connectedClient(api: APIRequestContext): Promise<string> {
  const clients: { sample: { mac: string } }[] = await (
    await api.get("/api/clients?connected=true")
  ).json();
  expect(clients.length).toBeGreaterThan(0);
  return clients[0]!.sample.mac;
}

/** The body of the next settings preview request (Review) the page sends. */
export async function previewPatch(
  page: Page,
  review: () => Promise<void>,
): Promise<Record<string, unknown>> {
  const [req] = await Promise.all([
    page.waitForRequest(
      (r) =>
        r.url().includes("/api/settings/") && r.url().endsWith("?preview=true"),
    ),
    review(),
  ]);
  return (req.postDataJSON() as { patch: Record<string, unknown> }).patch;
}

/** Opens the Networks page's editor of SSID `name`. */
export async function editSsid(page: Page, name: string) {
  await page.goto("/networks");
  await page
    .getByRole("row")
    .filter({ has: page.getByRole("cell", { name, exact: true }) })
    .getByRole("button", { name: "Edit" })
    .click();
  await expect(page.getByText(`Editing ${name}`)).toBeVisible();
}

type Problems = { allow: (re: RegExp) => void };

/** A request that failed because the page no longer wanted it (a navigation, React Query's cancelling). */
const cancelled = (r: Request) =>
  /ERR_ABORTED|NS_BINDING_ABORTED/.test(r.failure()?.errorText ?? "");

export const test = base.extend<{ problems: Problems }>({
  problems: [
    async ({ page }, use) => {
      const seen: string[] = [];
      const allowed: RegExp[] = [];
      page.on("console", (m) => {
        if (m.type() === "error")
          seen.push(`console: ${m.text()} (${m.location().url})`);
      });
      page.on("pageerror", (e) => seen.push(`uncaught: ${e.message}`));
      page.on("requestfailed", (r) => {
        if (!cancelled(r))
          seen.push(
            `failed: ${r.method()} ${r.url()}: ${r.failure()?.errorText}`,
          );
      });
      page.on("response", (r) => {
        if (r.status() >= 400)
          seen.push(`answer ${r.status()}: ${r.request().method()} ${r.url()}`);
      });
      await use({ allow: (re) => allowed.push(re) });
      expect(seen.filter((s) => !allowed.some((re) => re.test(s)))).toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

/** apctl as in active mode (the suite's runs in shadow mode), and the site's SSH settings `mgmt` changed. */
export async function asActive(page: Page, mgmt: object = {}) {
  await page.route("**/api/status", async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), mode: "active" } });
  });
  await page.route("**/api/settings/site", async (route) => {
    const res = await route.fetch();
    const site = await res.json();
    await route.fulfill({ response: res, json: { ...site, mgmt: { ...site.mgmt, x_ssh_enabled: true, x_ssh_auth_password_enabled: true, ...mgmt } } });
  });
}
