// The SSID and speed limit editors: what Review sends (the preview request's
// patch) and when Review is held back.
import { demo, editSsid, expect, previewPatch, test } from "./demo";
import type { Page } from "@playwright/test";

const review = (page: Page) =>
  page.getByRole("button", { name: "Review changes" });
const section = async (page: Page, name: string) =>
  page.locator(".settings-form summary", { hasText: name }).click();

test("a value hidden by its switch or mode is not sent (11#4)", async ({
  page,
}) => {
  await editSsid(page, demo.ssid);
  await section(page, "Advanced");
  // The demo SSID has fallback DNS servers: edit them, then hide them.
  await page
    .getByRole("textbox", { name: "Fallback DNS servers" })
    .fill("9.9.9.9");
  await page
    .getByRole("group", { name: "DNS Assistance" })
    .getByRole("combobox")
    .selectOption("off");
  // The MAC filter's policy and list show only while it is on.
  const filter = page.getByRole("group", { name: "MAC address filter" });
  await filter.getByRole("checkbox", { name: "Enabled" }).check();
  await page
    .getByRole("group", { name: "Filtered addresses" })
    .getByRole("textbox")
    .fill("02:00:00:00:e2:02");
  await filter.getByRole("checkbox", { name: "Enabled" }).uncheck();
  const patch = await previewPatch(page, () => review(page).click());
  expect(patch).toEqual({ dns_assistance_mode: "off" });
});

test("a new SSID with its MAC filter off is created with the filter's default policy (11#4)", async ({
  page,
}) => {
  await page.goto("/networks");
  await page.getByRole("button", { name: "Add SSID" }).click();
  await page
    .getByRole("group", { name: "Name (SSID)" })
    .getByRole("textbox")
    .fill("E2E filter");
  await page
    .getByRole("group", { name: "Password" })
    .getByRole("textbox")
    .fill("a long password");
  await section(page, "Advanced");
  // An address typed while the filter is on, then the filter off: the list is not sent, the policy is.
  const filter = page.getByRole("group", { name: "MAC address filter" });
  await filter.getByRole("checkbox", { name: "Enabled" }).check();
  await page
    .getByRole("group", { name: "Filtered addresses" })
    .getByRole("textbox")
    .fill("02:00:00:00:e2:03");
  await filter.getByRole("checkbox", { name: "Enabled" }).uncheck();
  const patch = await previewPatch(page, () => review(page).click());
  expect(patch).toMatchObject({
    name: "E2E filter",
    mac_filter_policy: "allow",
  });
  expect(patch).not.toHaveProperty("mac_filter_list");
  await page.getByRole("button", { name: "Back" }).click();
  await filter.getByRole("checkbox", { name: "Enabled" }).check();
  await expect(filter.getByRole("combobox")).toHaveValue("allow");
  await expect(
    filter.getByRole("combobox").locator("option:checked"),
  ).toHaveText("Only these may join");
});

test("unticking 5 GHz turns band steering off, and ticking it again changes nothing (11#1)", async ({
  page,
}) => {
  await editSsid(page, demo.ssid);
  const fiveGhz = page
    .getByRole("group", { name: "Bands" })
    .getByRole("checkbox", { name: "5 GHz" });
  await fiveGhz.uncheck();
  await section(page, "Roaming");
  await expect(
    page.getByRole("group", { name: "Band steering" }).getByRole("checkbox"),
  ).not.toBeChecked();
  const patch = await previewPatch(page, () => review(page).click());
  expect(patch).toEqual({ wlan_bands: ["2g"], no2ghz_oui: false });
  await page.getByRole("button", { name: "Back" }).click();
  await fiveGhz.check();
  await expect(page.getByRole("button", { name: "No changes" })).toBeDisabled();
});

test("the editor says which chosen APs have a band's radio off", async ({
  page,
}) => {
  await page.route("**/api/settings/wlans", async (route) => {
    const res = await route.fetch();
    await route.fulfill({
      response: res,
      json: {
        ...(await res.json()),
        radios_off: { ng: [demo.aps.upstairs] },
      },
    });
  });
  await editSsid(page, demo.ssid);
  const warning = page.getByText("The 2.4 GHz radio is off on");
  await expect(warning).toHaveCount(1);
  await expect(warning).toContainText(
    "it won't broadcast this SSID on 2.4 GHz until you turn it on",
  );
  const bands = page.getByRole("group", { name: "Bands" });
  await bands.getByRole("checkbox", { name: "2.4 GHz" }).uncheck();
  await expect(warning).toHaveCount(0);
  await bands.getByRole("checkbox", { name: "2.4 GHz" }).check();
  await expect(warning).toBeVisible();
  // Only the APs the SSID is broadcast from count.
  const from = page.getByRole("group", { name: "Broadcast from" });
  await from.getByRole("checkbox", { name: "All APs" }).uncheck();
  await expect(warning).toBeVisible();
  await from.getByRole("checkbox", { name: "Upstairs" }).uncheck();
  await expect(warning).toHaveCount(0);
});

test("Review is held back for a speed limit out of range (11#5)", async ({
  page,
}) => {
  await page.goto("/networks");
  await page.getByRole("button", { name: "Add speed limit" }).click();
  await page
    .getByRole("group", { name: "Name" })
    .getByRole("textbox")
    .fill("E2E limit");
  const down = page.getByRole("spinbutton", { name: "Download" });
  await down.fill("200");
  await expect(
    page.getByText("0.002 to 100 Mbps, or empty for none"),
  ).toBeVisible();
  await expect(review(page)).toBeDisabled();
  await down.fill("50");
  await expect(review(page)).toBeEnabled();
});

test("Review is held back for a new password-protected SSID without a password (11#5)", async ({
  page,
}) => {
  await page.goto("/networks");
  await page.getByRole("button", { name: "Add SSID" }).click();
  await page
    .getByRole("group", { name: "Name (SSID)" })
    .getByRole("textbox")
    .fill("E2E network");
  const password = page
    .getByRole("group", { name: "Password" })
    .getByRole("textbox");
  await expect(password).toHaveAttribute("placeholder", "required");
  await expect(review(page)).toBeDisabled();
  await password.fill("a long password");
  await expect(review(page)).toBeEnabled();
});

test("an off period over two days keeps its days when its end time changes (11#9)", async ({
  page,
}) => {
  await editSsid(page, demo.iotSsid);
  const until = page.getByLabel("until");
  await expect(until).toHaveValue("10:00");
  await expect(page.getByText("+2 days")).toBeVisible();
  await until.fill("11:00");
  await expect(page.getByText("+2 days")).toBeVisible();
  const patch = await previewPatch(page, () => review(page).click());
  expect(patch).toEqual({
    schedule_with_duration: [
      { ...demo.weekend, duration_minutes: 2 * 1440 + 60 },
    ],
  });
});
