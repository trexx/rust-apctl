// Every page loads and draws without a console error, an uncaught exception or
// a failed request (the `problems` fixture), with its main content in.
import { connectedClient, demo, editSsid, expect, test } from "./demo";

const pages: [name: string, path: string, heading: string][] = [
  ["clients", "/clients", "Clients"],
  ["networks (insights, SSID settings)", "/networks", "Wi-Fi networks"],
  ["events", "/events", "Events"],
  ["logs", "/logs", "Logs"],
  ["config", "/config", "Config"],
  ["settings (site, backups)", "/settings", "Settings"],
];

test("the overview loads", async ({ page }) => {
  await page.goto("/");
  await expect(
    page.getByRole("link", { name: /^Living Room U6-Mesh/ }),
  ).toBeVisible();
  await page.waitForLoadState("networkidle");
});

for (const [name, path, heading] of pages)
  test(`${name} loads`, async ({ page }) => {
    await page.goto(path);
    await expect(
      page.getByRole("heading", { level: 1, name: heading }),
    ).toBeVisible();
    await page.waitForLoadState("networkidle");
  });

test("the radios page loads each tab", async ({ page }) => {
  await page.goto("/radios");
  await expect(
    page.getByRole("heading", { level: 1, name: "Radios" }),
  ).toBeVisible();
  for (const tab of ["Channels", "Environment", "Roaming", "Rogue networks"]) {
    await page.getByRole("button", { name: tab, exact: true }).click();
    await page.waitForLoadState("networkidle");
  }
});

test("the roaming tab names both sources of its roams", async ({ page }) => {
  await page.goto("/radios");
  await page.getByRole("button", { name: "Roaming", exact: true }).click();
  await expect(
    page.getByText(
      "from the APs' connection-tracking reports and client listings",
    ),
  ).toBeVisible();
});

test("an AP's page loads", async ({ page }) => {
  await page.goto(`/devices/${demo.aps.livingRoom}`);
  await expect(
    page.getByRole("heading", { level: 1, name: "Living Room" }),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "Radios" })).toBeVisible();
  await page.waitForLoadState("networkidle");
});

test("a client's page loads", async ({ page }) => {
  const mac = await connectedClient(page.request);
  await page.goto(`/clients/${mac}`);
  await expect(
    page.getByRole("heading", { name: "Connection log" }),
  ).toBeVisible();
  await page.waitForLoadState("networkidle");
});

test("the settings editors open: site, SSID and AP", async ({ page }) => {
  await page.goto("/settings");
  const edits = page.getByRole("button", { name: "Edit", exact: true });
  await expect(edits.first()).toBeVisible();
  for (const b of await edits.all()) await b.click();
  await expect(
    page.getByRole("button", { name: "No changes" }).first(),
  ).toBeVisible();

  await editSsid(page, demo.ssid);
  for (const s of await page.locator(".settings-form summary").all())
    await s.click();
  await expect(page.getByRole("button", { name: "No changes" })).toBeDisabled();

  await page.goto(`/devices/${demo.aps.livingRoom}`);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(
    page.getByRole("group", { name: "Client limit" }).first(),
  ).toBeVisible();
  await page.waitForLoadState("networkidle");
});
