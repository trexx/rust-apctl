// The clients' retry rates, retries by signal, satisfaction by Wi-Fi
// generation and roams, from the demo's two hours of history.
import { connectedClient, expect, test } from "./demo";

test("the overview breaks the clients' retries down by signal and their satisfaction by Wi-Fi generation", async ({
  page,
}) => {
  const answer = await (
    await page.request.get("/api/site/client-quality?range=7200")
  ).json();
  const all = answer.signal.filter((s: { radio: string }) => s.radio === "all");
  expect(all.map((s: { category: number }) => s.category)).toEqual([
    40, 50, 60, 70, 80, 90,
  ]);
  const time = all.reduce(
    (t: number, s: { time_pct: number }) => t + s.time_pct,
    0,
  );
  expect(Math.abs(time - 100)).toBeLessThan(0.5);
  expect(
    all.some((s: { tx_retry_pct: number | null }) => s.tx_retry_pct !== null),
  ).toBe(true);
  expect(
    answer.generations.map(
      (g: { radio: string; generation: string }) =>
        `${g.radio} ${g.generation}`,
    ),
  ).toContain("all WIFI_6");

  // Two hours, as the demo has (the roll-ups of a longer range are not made yet).
  await page.goto("/?range=7200");
  const panel = page
    .locator(".panel")
    .filter({ hasText: "Clients by signal and Wi-Fi generation" });
  await expect(panel.getByRole("cell", { name: "Wi-Fi 6" })).toBeVisible();
  await expect(
    panel.getByRole("cell", { name: "−50 to −59 dBm" }),
  ).toBeVisible();
});

test("a connected client's page has its TX retry rate", async ({ page }) => {
  const mac = await connectedClient(page.request);
  const detail = await (await page.request.get(`/api/clients/${mac}`)).json();
  expect(detail).toHaveProperty("tx_retry_pct");
  await page.goto(`/clients/${mac}`);
  await expect(
    page.locator(".stat").filter({ hasText: "TX retries" }),
  ).toContainText(/\d+\.\d%|—/);
  await expect(
    page.locator(".chart-title").filter({ hasText: "TX retry rate" }),
  ).toBeVisible();
});

test("a client's retry chart is at 0 where it sent nothing, as its retry rate is", async ({
  page,
}) => {
  const mac = await connectedClient(page.request);
  // Its counters standing still over the whole range: every step's rates are 0.
  await page.route("**/api/series/client?*", (route) => {
    const q = new URL(route.request().url()).searchParams;
    // A live range comes without its end, as `range` or `from`.
    const to = Number(q.get("to") ?? Math.floor(Date.now() / 1000));
    const from = Number(q.get("from") ?? to - Number(q.get("range")));
    const ts = Array.from({ length: 50 }, (_, i) =>
      Math.round(from + ((to - from) * (i + 1)) / 50),
    );
    const counters = ["tx_retries", "wifi_tx_attempts", "wifi_tx_dropped"];
    const fields = Object.fromEntries(
      q
        .get("fields")!
        .split(",")
        .map((f) => [f, ts.map(() => (counters.includes(f) ? 0 : null))]),
    );
    return route.fulfill({ json: { tier: "raw", ts, fields, restarted: [] } });
  });
  await page.goto(`/clients/${mac}`);
  const chart = page.locator(".chart").filter({
    has: page.locator(".chart-title", { hasText: "TX retry rate" }),
  });
  const plot = chart.locator(".u-over");
  await expect(plot).toBeVisible();
  // The mouse goes where the plot is on screen.
  await plot.scrollIntoViewIfNeeded();
  const box = (await plot.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await expect(chart.getByRole("button", { name: /TX retries/ })).toContainText(
    "0.0%",
  );
});

test("a client's retry chart has a gap where its counters started again, as at a roam", async ({
  page,
}) => {
  const mac = await connectedClient(page.request);
  // Its counters standing still, so every step's rates are 0, and the middle
  // half of the steps marked as of a new association.
  await page.route("**/api/series/client?*", (route) => {
    const q = new URL(route.request().url()).searchParams;
    // A live range comes without its end, as `range` or `from`.
    const to = Number(q.get("to") ?? Math.floor(Date.now() / 1000));
    const from = Number(q.get("from") ?? to - Number(q.get("range")));
    const ts = Array.from({ length: 50 }, (_, i) =>
      Math.round(from + ((to - from) * (i + 1)) / 50),
    );
    const counters = ["tx_retries", "wifi_tx_attempts", "wifi_tx_dropped"];
    const fields = Object.fromEntries(
      q
        .get("fields")!
        .split(",")
        .map((f) => [f, ts.map(() => (counters.includes(f) ? 0 : null))]),
    );
    const restarted = ts.slice(12, 38);
    return route.fulfill({ json: { tier: "raw", ts, fields, restarted } });
  });
  await page.goto(`/clients/${mac}`);
  const chart = page.locator(".chart").filter({
    has: page.locator(".chart-title", { hasText: "TX retry rate" }),
  });
  const plot = chart.locator(".u-over");
  await expect(plot).toBeVisible();
  // The mouse goes where the plot is on screen.
  await plot.scrollIntoViewIfNeeded();
  const box = (await plot.boundingBox())!;
  const key = chart.getByRole("button", { name: /TX retries/ });
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await expect(key).toContainText("—");
  // Before the restart, nothing sent: 0.
  await page.mouse.move(box.x + 2, box.y + box.height / 2);
  await expect(key).toContainText("0.0%");
});

test("a successful roam the APs paired and the listings showed too is counted once", async ({
  page,
}) => {
  const r = await (await page.request.get("/api/roaming?range=7200")).json();
  type Roam = {
    client: string;
    join_ts: number;
    to: { ap: string };
    success: boolean;
  };
  // The demo's clients move at set hours: there may be none in these two. A
  // move the APs paired as a failed roam is the listings' successful one too.
  const roams: Roam[] = r.roams;
  for (const [i, a] of roams.entries())
    for (const b of roams.slice(i + 1))
      expect(
        a.client === b.client &&
          a.to.ap === b.to.ap &&
          a.success &&
          b.success &&
          Math.abs(a.join_ts - b.join_ts) <= 15,
        `${a.client} to ${a.to.ap} at ${a.join_ts} and ${b.join_ts}`,
      ).toBe(false);
});

test("each signal band's label says which whole dBm it holds, its upper edge and not its lower", async ({
  page,
}) => {
  const categories = [40, 50, 60, 70, 80, 90];
  await page.route("**/api/site/client-quality?*", (route) =>
    route.fulfill({
      json: {
        signal: categories.map((category) => ({
          radio: "all",
          category,
          time_pct: 100 / 6,
          tx_retry_pct: null,
        })),
        generations: [],
      },
    }),
  );
  await page.goto("/?range=7200");
  const panel = page
    .locator(".panel")
    .filter({ hasText: "Clients by signal and Wi-Fi generation" });
  await expect(
    panel.locator("table").first().locator("tbody tr td:first-child"),
  ).toHaveText([
    "above −40 dBm",
    "−40 to −49 dBm",
    "−50 to −59 dBm",
    "−60 to −69 dBm",
    "−70 to −79 dBm",
    "−80 dBm and weaker",
  ]);
});

test("the signal table says so when no client had time at a signal", async ({
  page,
}) => {
  // A range whose clients were each listed once: generations, but no time.
  await page.route("**/api/site/client-quality?*", (route) =>
    route.fulfill({
      json: {
        signal: [],
        generations: [
          { radio: "all", generation: "WIFI_6", clients: 1, satisfaction: 90 },
        ],
      },
    }),
  );
  await page.goto("/?range=7200");
  const panel = page
    .locator(".panel")
    .filter({ hasText: "Clients by signal and Wi-Fi generation" });
  await expect(panel.getByRole("cell", { name: "Wi-Fi 6" })).toBeVisible();
  await expect(
    panel.getByRole("cell", {
      name: "No client was listed with a signal for any time in this range.",
    }),
  ).toBeVisible();
});

test("the band picker of the clients by signal offers the bands the answer has, 6 GHz too", async ({
  page,
}) => {
  const row = (radio: string, category: number, tx_retry_pct: number) => ({
    radio,
    category,
    time_pct: 50,
    tx_retry_pct,
  });
  await page.route("**/api/site/client-quality?*", (route) =>
    route.fulfill({
      json: {
        signal: [
          row("all", 40, 1),
          row("all", 50, 2),
          row("ng", 40, 1),
          row("ng", 50, 3),
          row("6e", 40, 4),
          row("6e", 50, 5),
        ],
        generations: [
          { radio: "all", generation: "WIFI_7", clients: 2, satisfaction: 95 },
          { radio: "6e", generation: "WIFI_7", clients: 1, satisfaction: 99 },
        ],
      },
    }),
  );
  await page.goto("/?range=7200");
  const panel = page
    .locator(".panel")
    .filter({ hasText: "Clients by signal and Wi-Fi generation" });
  const picker = panel.getByRole("group", { name: "Band" });
  await expect(picker.getByRole("button")).toHaveText([
    "All radios",
    "2.4 GHz",
    "6 GHz",
  ]);
  await picker.getByRole("button", { name: "6 GHz" }).click();
  await expect(
    panel.locator("table").first().locator("tbody tr td:last-child"),
  ).toHaveText(["4.0%", "5.0%"]);
  await expect(panel.getByRole("cell", { name: "99" })).toBeVisible();
});

test("the overview's activity offers the bands of the site's SSIDs, 6 GHz too, and asks for the one picked", async ({
  page,
}) => {
  // The demo's APs have 2.4 and 5 GHz radios.
  const answer = await (
    await page.request.get("/api/site/activity?range=7200")
  ).json();
  expect(answer.bands).toEqual(["na", "ng"]);
  // A site with a 6 GHz radio as well, whichever band is asked for.
  const asked: string[] = [];
  await page.route("**/api/site/activity?*", async (route) => {
    const band = new URL(route.request().url()).searchParams.get("band");
    asked.push(band ?? "all");
    const response = await route.fetch();
    const json = await response.json();
    return route.fulfill({
      response,
      json: { ...json, bands: ["6e", "na", "ng"] },
    });
  });
  await page.goto("/?range=7200");
  const panel = page.locator(".panel").filter({ hasText: "Wi-Fi traffic" });
  const picker = panel.getByRole("group", { name: "Band" });
  await expect(picker.getByRole("button")).toHaveText([
    "All radios",
    "2.4 GHz",
    "5 GHz",
    "6 GHz",
  ]);
  const six = picker.getByRole("button", { name: "6 GHz" });
  await six.click();
  await expect(six).toHaveAttribute("aria-pressed", "true");
  await expect.poll(() => asked).toContain("6e");
});

test("the overview's activity offers 2.4 and 5 GHz before its first answer, and a cached answer's bands before another range's", async ({
  page,
}) => {
  // Each answer is held until `release`, and has a 6 GHz radio too.
  let release = () => {};
  const hold = () => new Promise<void>((r) => (release = r));
  let held = hold();
  await page.route("**/api/site/activity?*", async (route) => {
    await held;
    const response = await route.fetch();
    const json = await response.json();
    return route.fulfill({
      response,
      json: { ...json, bands: ["6e", "na", "ng"] },
    });
  });
  const picker = page
    .locator(".panel")
    .filter({ has: page.getByRole("group", { name: "View" }) })
    .getByRole("group", { name: "Band" });
  // Nothing cached: the two bands every site has.
  await page.goto("/?range=7200");
  await expect(picker.getByRole("button")).toHaveText([
    "All radios",
    "2.4 GHz",
    "5 GHz",
  ]);
  release();
  const all = ["All radios", "2.4 GHz", "5 GHz", "6 GHz"];
  await expect(picker.getByRole("button")).toHaveText(all);
  // Back on the overview, in its default range, which nothing has asked for:
  // the bands of the answer cached.
  held = hold();
  const nav = page.locator("header nav");
  await nav.getByRole("link", { name: "Clients" }).click();
  await nav.getByRole("link", { name: "Overview" }).click();
  await expect(page).not.toHaveURL(/range=/);
  await expect(picker.getByRole("button")).toHaveText(all);
  await expect(page.getByText("Wi-Fi traffic")).toBeHidden();
  release();
  await expect(page.getByText("Wi-Fi traffic")).toBeVisible();
});

test("a band picked in an insight that another range doesn't have is All radios again, and stays so when the band returns", async ({
  page,
}) => {
  // 6 GHz in the last hour's answer only.
  const row = (radio: string) => ({
    radio,
    category: 40,
    time_pct: 100,
    tx_retry_pct: 1,
  });
  await page.route("**/api/site/client-quality?*", (route) => {
    const range = new URL(route.request().url()).searchParams.get("range");
    const radios = range === "3600" ? ["all", "ng", "6e"] : ["all", "ng"];
    return route.fulfill({
      json: { signal: radios.map(row), generations: [] },
    });
  });
  await page.goto("/?range=3600");
  const panel = page
    .locator(".panel")
    .filter({ hasText: "Clients by signal and Wi-Fi generation" });
  const picker = panel.getByRole("group", { name: "Band" });
  const all = picker.getByRole("button", { name: "All radios" });
  const six = picker.getByRole("button", { name: "6 GHz" });
  await six.click();
  await expect(six).toHaveAttribute("aria-pressed", "true");
  const ranges = page.getByRole("group", { name: "Time range" }).first();
  await ranges.getByRole("button", { name: "6h" }).click();
  await expect(picker.getByRole("button")).toHaveText([
    "All radios",
    "2.4 GHz",
  ]);
  await expect(all).toHaveAttribute("aria-pressed", "true");
  await ranges.getByRole("button", { name: "1h" }).click();
  await expect(six).toBeVisible();
  await expect(all).toHaveAttribute("aria-pressed", "true");
  await expect(six).toHaveAttribute("aria-pressed", "false");
});
