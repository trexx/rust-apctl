// The events list follows the live socket without a reload.
import { connectedClient, expect, test, WRITE } from "./demo";

test("renames announced 1.2 s apart both appear, and the rows already shown stay the same nodes (09#1, X2#1, 10#2)", async ({
  page,
}) => {
  const mac = await connectedClient(page.request);
  await page.goto("/events");
  const rows = page.locator("li.event");
  await expect(rows.first()).toBeVisible();
  const before = await rows.first().elementHandle();
  const tag = Date.now().toString(36);
  const rename = async (alias: string) =>
    expect(
      (
        await page.request.put(`/api/clients/${mac}/alias`, {
          data: { alias, note: "" },
          headers: WRITE,
        })
      ).ok(),
    ).toBe(true);
  // The second arrives while the list's refetch for the first is waiting, and is
  // stored after that refetch has run: it needs one more (finding 09#1's trace).
  await rename(`E2E first ${tag}`);
  await page.waitForTimeout(1200);
  await rename(`E2E second ${tag}`);
  // A rename's row ends with the new name (every row of the client shows it as its name).
  const renamed = (alias: string) =>
    rows.filter({
      has: page.locator(".event-detail", {
        hasText: new RegExp(`"${alias}"$`),
      }),
    });
  await expect(renamed(`E2E first ${tag}`)).toHaveCount(1);
  await expect(renamed(`E2E second ${tag}`)).toHaveCount(1, { timeout: 5000 });
  // The row that was first is still in the list, as the same element, below them.
  expect(await before!.evaluate((el) => el.isConnected)).toBe(true);
  const order = await rows.evaluateAll(
    (els, old) => ({ old: els.indexOf(old as Element), count: els.length }),
    before,
  );
  expect(order.old).toBeGreaterThanOrEqual(2);
});
