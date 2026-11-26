// The Settings page's backups.
import { expect, test } from "./demo";

test("the restore confirm says what a settings-only backup keeps (06#1)", async ({
  page,
}) => {
  await page.goto("/settings");
  // apctl makes a backup when it starts.
  await page.getByRole("button", { name: "Restore…" }).first().click();
  await expect(page.locator(".restore-confirm")).toContainText(
    "A settings-only backup keeps the current statistics, logs, events and client history.",
  );
  await page
    .locator(".restore-confirm")
    .getByRole("button", { name: "Cancel" })
    .click();
  await expect(page.locator(".restore-confirm")).toHaveCount(0);
});

test("a file over the upload limit is refused when chosen (11#6)", async ({
  page,
}) => {
  await page.goto("/settings");
  // A small file the page reads as 1 GiB and a byte: Blob's size getter answers so for it.
  await page.evaluate(() => {
    const size = Object.getOwnPropertyDescriptor(Blob.prototype, "size")!.get!;
    Object.defineProperty(Blob.prototype, "size", {
      get(this: Blob) {
        return this instanceof File && this.name === "huge.apb"
          ? 2 ** 30 + 1
          : size.call(this);
      },
    });
  });
  const uploads: string[] = [];
  page.on("request", (r) => {
    if (r.url().includes("/api/backups/upload")) uploads.push(r.url());
  });
  await page
    .locator('input[type="file"][accept=".apb"]')
    .setInputFiles({
      name: "huge.apb",
      mimeType: "application/octet-stream",
      buffer: Buffer.from("not a backup"),
    });
  await expect(
    page.getByText("the backup is too large (1 GiB at most)"),
  ).toBeVisible();
  expect(uploads).toEqual([]);
});
