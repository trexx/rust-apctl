// The page of a client apctl has no record of.
import { demo, expect, test } from "./demo";

test("an unknown client's page shows the block its settings hold (10#1)", async ({
  page,
  problems,
}) => {
  problems.allow(new RegExp(`/api/clients/${demo.blockedClient}(?!/)`));
  const controls = page.waitForResponse(
    `/api/clients/${demo.blockedClient}/controls`,
  );
  await page.goto(`/clients/${demo.blockedClient}`);
  expect(await (await controls).json()).toEqual({
    blocked: true,
    locked_to: null,
    usergroup_id: null,
  });
  await expect(
    page.getByText("Blocked: no AP lets this device join any SSID."),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Unblock" })).toBeVisible();
});
