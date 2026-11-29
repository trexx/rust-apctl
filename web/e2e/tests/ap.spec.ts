// The AP editor and the page of an AP apctl doesn't manage.
import { demo, expect, previewPatch, test } from "./demo";

test("a radio's client limit is not sent while its switch is off (11#3)", async ({
  page,
}) => {
  await page.goto(`/devices/${demo.aps.livingRoom}`);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const limit = page
    .locator("details", { hasText: "2.4 GHz radio" })
    .getByRole("group", { name: "Client limit" });
  await limit.getByRole("checkbox", { name: "Enabled" }).check();
  await limit.getByRole("spinbutton").fill("50");
  await limit.getByRole("checkbox", { name: "Enabled" }).uncheck();
  // Another change, so that there is something to review.
  await page
    .getByRole("group", { name: "Name" })
    .getByRole("textbox")
    .fill("Living Room 2");
  const patch = await previewPatch(page, () =>
    page.getByRole("button", { name: "Review changes" }).click(),
  );
  expect(patch).toEqual({ name: "Living Room 2" });
});

test("an AP apctl has no record of says so, with no actions (10#4)", async ({
  page,
  problems,
}) => {
  problems.allow(new RegExp(`/api/devices/${demo.unknownAp}\\b`));
  await page.goto(`/devices/${demo.unknownAp}`);
  await expect(
    page.getByText(
      "apctl has no record of this AP (the capture has not shown it yet).",
    ),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Back to the overview" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Forget" })).toHaveCount(0);
});
