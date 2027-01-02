import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { crx, zip } from "../tests/build";

const ID = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const upload = (page: Page, name: string, body: Uint8Array) => page.getByTestId("files").setInputFiles({ name, mimeType: "application/octet-stream", buffer: Buffer.from(body) });
const openSample = async (page: Page) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Try the sample" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Margin Notes (sample)" })).toBeVisible();
};

test("the sample shows a report, its source and what the update changed", async ({ page }) => {
  await openSample(page);
  await expect(page.getByText("Review this closely before you allow it")).toBeVisible();

  await page.getByRole("button", { name: "Web address hidden in encoded text" }).click();
  await expect(page.getByText("Decodes to https://sync.margin-notes.example.net/v2/collect")).toBeVisible();
  await page.getByRole("button", { name: "background.js:13" }).first().click();
  const viewer = page.getByRole("dialog");
  await expect(viewer.locator("mark")).toHaveText(/^"aHR0.*"$/);
  await expect(viewer.getByRole("heading")).toHaveText("background.js, line 13");
  await page.keyboard.press("Escape");
  await expect(viewer).toBeHidden();

  await page.getByRole("button", { name: "Compare with version 1.4.0" }).click();
  await expect(page.getByRole("tab", { name: "Compare" })).toBeInViewport();
  await expect(page.getByText(/From version 1\.4\.0 to 1\.5\.0/)).toBeVisible();
  await expect(page.locator(".change-added", { hasText: "cookies" })).toBeVisible();
});

test("a report can be saved and opened again without the package", async ({ page }) => {
  await openSample(page);
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as JSON" }).click()]);
  const saved = readFileSync(await download.path());
  await page.reload();
  await upload(page, "saved.json", saved);
  await expect(page.getByRole("heading", { level: 1, name: "Margin Notes (sample)" })).toBeVisible();
  await page.getByRole("tab", { name: /Files/ }).click();
  await expect(page.getByText("File contents aren't part of this report")).toBeVisible();
});

test("the daily list can be searched and opens a full report", async ({ page }) => {
  await openSample(page);
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as JSON" }).click()]);
  const report = readFileSync(await download.path(), "utf8");
  const item = (rank: number, name: string, more = {}) => ({ rank, id: "abcdefghijklmnop".repeat(2).slice(0, 31) + "abcdefghijklmnop"[rank % 16], name, users: 5e6 - rank, version: "1.5.0", level: "high", access: 60, code: 10, known: false, scanned: "2026-12-22T00:00:00.000Z", ...more });
  const change = { date: "2026-12-21T00:00:00.000Z", from: "1.4.0", permissions: ["cookies"], hosts: [], addresses: 2, access: 9, code: 0 };
  const items = [...Array.from({ length: 12 }, (_, i) => item(i + 1, `Tool ${i + 1}`)), item(13, "Margin Notes", { change })];
  await page.route("**/api/popular", (r) => r.fulfill({ json: { schema: "fossick.popular/1", checked: "2026-12-22T00:00:00.000Z", items, failed: [] } }));
  await page.route("**/api/popular/*", (r) => r.fulfill({ body: report, contentType: "application/json" }));
  await page.goto("/");
  const list = page.getByRole("region", { name: "Most used extensions" });
  await expect(list.locator("tbody tr")).toHaveCount(10);
  await page.getByLabel("Search").fill("margin");
  await expect(list.locator("tbody tr")).toHaveCount(1);
  await expect(list).toContainText("1 new permission, 2 new addresses");
  await expect(list.locator("time")).toHaveText("22 Dec 2026");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await page.getByRole("button", { name: "Margin Notes" }).click();
  await expect(page.getByText("From Fossick's daily check")).toBeVisible();
  await expect(page.getByRole("button", { name: "Analyse it now" })).toBeVisible();
  await page.goto("/");
  await page.getByLabel("Search").fill("nothing like this");
  await expect(page.getByText("Not in this list")).toBeVisible();
});

test("second opinions are shown, explained, and saved with the report", async ({ page }) => {
  await openSample(page);
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as JSON" }).click()]);
  const report = readFileSync(await download.path(), "utf8");
  const item = { rank: 1, id: ID, name: "Margin Notes", users: 5e6, version: "1.5.0", level: "high", access: 60, code: 10, known: false, scanned: "2026-12-22T00:00:00.000Z" };
  const review = {
    verdict: "suspicious", confidence: "medium", summary: "It sends cookies to an outside server.", purpose: "It says it saves notes, and the code does more than that.", manipulation: true, version: "1.4.0", model: "claude-opus-5-6", reviewed: "2026-12-21T00:00:00.000Z",
    concerns: [{ title: "Takes every cookie", severity: "high", path: "background.js", quote: "chrome.cookies.getAll({})", why: "Cookies can keep someone signed in." }],
    coverage: { scripts: 4, filesRead: 3, charsRead: 900, charsTotal: 1000 },
  };
  const checked = "2026-12-22T00:00:00.000Z";
  const results = [
    { host: "sync.margin-notes.example.net", verdict: "clean", ip: "198.51.100.7", hits: [], notes: [], checked },
    { host: "203.0.113.24", verdict: "malicious", ip: "203.0.113.24", hits: [{ source: "AbuseIPDB", detail: "Abuse confidence 100%, from 90 reports in 90 days", link: "https://www.abuseipdb.com/check/203.0.113.24" }], notes: ["Network run by Example"], checked },
  ];
  let polls = 0;
  await page.route("**/api/popular", (r) => r.fulfill({ json: { schema: "fossick.popular/1", checked, items: [item], failed: [] } }));
  await page.route("**/api/popular/*", (r) => r.fulfill({ body: report, contentType: "application/json" }));
  await page.route("**/api/review/**", (r) => r.fulfill({ json: polls++ ? { status: "done", review } : { status: "running", since: 1 } }));
  await page.route("**/api/addresses", (r) => r.fulfill({ json: { results } }));
  await page.goto("/");
  await page.getByRole("button", { name: "Margin Notes" }).click();
  await expect(page.getByText("Claude is reading the code")).toBeVisible();
  await expect(page.locator(".opinion-verdict")).toContainText("The code looks suspicious", { timeout: 9000 });
  await expect(page.getByText("text written to influence an AI reviewer")).toBeVisible();
  await expect(page.getByText("This covers version 1.4.0, not 1.5.0")).toBeVisible();
  await expect(page.locator(".opinion").filter({ hasText: "AI review" }).getByRole("button", { name: /review|try again/i })).toHaveCount(0);
  await page.getByRole("button", { name: /^Check 2 addresses/ }).click();
  await expect(page.getByText("1 address has been reported")).toBeVisible();
  await expect(page.getByText("An address in this code is reported as malicious")).toBeVisible();
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  const [saved] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as JSON" }).click()]);
  const out = JSON.parse(readFileSync(await saved.path(), "utf8"));
  expect(out.results[0].review.verdict).toBe("suspicious");
  expect(out.results[0].addresses).toHaveLength(2);
});

test("past attacks are listed and each opens an example report", async ({ page }) => {
  await page.goto("/#/attacks");
  await expect(page.locator("article.attack")).toHaveCount(10);
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await page.locator("#attack-shadypanda-2025").getByRole("button", { name: "Open an example report" }).click();
  await expect(page.getByRole("button", { name: "Downloads text and runs it as code" }).first()).toBeVisible();
});

test("attack deep links keep their hash, follow hash changes, and ignore the skip link", async ({ page }) => {
  await page.goto("/#/attacks/shadypanda-2025");
  await expect(page.locator("article.attack")).toHaveCount(10);
  await expect(page).toHaveURL(/#\/attacks\/shadypanda-2025$/);
  await expect(page.locator("#attack-shadypanda-2025")).toBeInViewport();

  await page.evaluate(() => {
    location.hash = "#/attacks/cyberhaven-2024";
  });
  await expect(page.locator("#attack-cyberhaven-2024")).toBeInViewport();

  await page.locator("a.skip").focus();
  await page.locator("a.skip").click();
  await expect(page.locator("article.attack")).toHaveCount(10);

  await page.goto("/");
  await page.goto("/#/attacks");
  await expect(page.locator("article.attack")).toHaveCount(10);
  await page.goBack();
  await expect(page.getByRole("heading", { level: 1, name: "Dig into an extension before you trust it" })).toBeVisible();
});

test("second opinions recover from transient errors and allow retrying address checks", async ({ page }) => {
  await openSample(page);
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as JSON" }).click()]);
  const report = readFileSync(await download.path(), "utf8");
  const checked = "2026-12-22T00:00:00.000Z";
  const item = { rank: 1, id: ID, name: "Margin Notes", users: 5e6, version: "1.5.0", level: "high", access: 60, code: 10, known: false, scanned: checked };
  const review = {
    verdict: "no concerns", confidence: "high", summary: "Nothing worrying in the scripts read.", purpose: "Saves short notes.", manipulation: false, version: "1.5.0", model: "claude-opus-5-6", reviewed: checked,
    concerns: [], coverage: { scripts: 1, filesRead: 1, charsRead: 100, charsTotal: 100 },
  };
  const results = [
    { host: "sync.margin-notes.example.net", verdict: "clean", ip: "198.51.100.7", hits: [], notes: [], checked },
    { host: "203.0.113.24", verdict: "clean", ip: "203.0.113.24", hits: [], notes: [], checked },
  ];
  let reviewCalls = 0;
  let addressCalls = 0;
  await page.route("**/api/popular", (r) => r.fulfill({ json: { schema: "fossick.popular/1", checked, items: [item], failed: [] } }));
  await page.route("**/api/popular/*", (r) => r.fulfill({ body: report, contentType: "application/json" }));
  await page.route("**/api/review/**", (r) => {
    reviewCalls++;
    if (reviewCalls === 1) return r.fulfill({ json: { status: "running", since: 1 } });
    if (reviewCalls === 2) return r.fulfill({ status: 503, json: { error: "Temporary outage" } });
    return r.fulfill({ json: { status: "done", review } });
  });
  await page.route("**/api/addresses", (r) => {
    addressCalls++;
    if (addressCalls === 1) return r.abort("failed");
    if (addressCalls === 2) return r.fulfill({ status: 502, contentType: "text/html", body: "<h1>Bad gateway</h1>" });
    return r.fulfill({ json: { results } });
  });

  await page.goto("/");
  await page.getByRole("button", { name: "Margin Notes" }).click();
  await expect(page.getByText("Claude is reading the code")).toBeVisible();

  const checkBtn = page.getByRole("button", { name: /^Check 2 addresses/ });
  await checkBtn.click();
  await expect(checkBtn).toBeEnabled();
  await checkBtn.click();
  await expect(page.getByText("The lookup didn't work. Try again shortly.")).toBeVisible();
  await expect(checkBtn).toBeEnabled();
  await checkBtn.click();
  await expect(page.getByText("None of the 2 addresses checked have been reported")).toBeVisible();

  await expect(page.locator(".opinion-verdict")).toContainText("No concerns in the code it read", { timeout: 12_000 });
});

test("source viewer aligns highlights and reopens cleanly across files", async ({ page }) => {
  await page.goto("/");
  await upload(
    page,
    "blank-first.zip",
    zip({
      "manifest.json": { manifest_version: 3, name: "Blank First", version: "1.0" },
      "a.js": "\neval('payload');\n",
      "b.js": "chrome.cookies.getAll({});\n",
    }),
  );
  await expect(page.getByRole("heading", { level: 1, name: "Blank First" })).toBeVisible();
  await page.locator("#finding-eval summary").click();
  await page.getByRole("button", { name: "a.js:2" }).first().click();
  const viewer = page.getByRole("dialog");
  await expect(viewer.locator("mark")).toHaveText("eval('payload')");
  await page.keyboard.press("Escape");
  await expect(viewer).toBeHidden();

  await page.locator("#finding-cookies-bulk summary").click();
  await page.getByRole("button", { name: "b.js:1" }).first().click();
  await expect(viewer.locator("mark")).toHaveText("chrome.cookies.getAll({})");
  await page.keyboard.press("Escape");
  await expect(viewer).toBeHidden();
});

test("several extensions get a table, decisions and a policy file", async ({ page }) => {
  await page.goto("/");
  const make = async (name: string, permissions: string[]) => ({ name: `${name}.crx`, mimeType: "application/zip", buffer: Buffer.from((await crx(zip({ "manifest.json": { manifest_version: 3, name, version: "1", permissions } }))).bytes) });
  await page.getByTestId("files").setInputFiles([await make("Quiet", ["storage"]), await make("Loud", ["debugger", "history", "proxy"])]);
  const rows = page.locator(".fleet-table tbody tr");
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("Loud");
  await page.getByLabel("Decision for Loud").selectOption("block");
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as CSV" }).click()]);
  expect(readFileSync(await download.path(), "utf8")).toMatch(/Loud.*block/);
  const [policy] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save browser policy (1)" }).click()]);
  expect(JSON.parse(readFileSync(await policy.path(), "utf8")).ExtensionInstallBlocklist).toHaveLength(1);
});

test("a browser's Extensions folder is split into one report per extension", async ({ page }, info) => {
  // The same layout Chrome uses: Extensions/<id>/<version>/manifest.json
  const root = info.outputPath("Extensions");
  const write = (path: string, text: string) => {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), text);
  };
  const manifest = (name: string) => JSON.stringify({ manifest_version: 3, name, version: "1.0", permissions: ["tabs"] });
  write(`${ID}/1.0_0/manifest.json`, manifest("First"));
  write(`${ID}/1.0_0/app/manifest.json`, JSON.stringify({ name: "A web app manifest, not an extension" }));
  write(`${ID.replace("dd", "aa")}/1.0_0/manifest.json`, manifest("Second"));
  await page.goto("/");
  await page.getByTestId("folder").setInputFiles(root);
  await expect(page.locator(".fleet-table tbody tr")).toHaveCount(2);
  await page.getByRole("button", { name: "First", exact: true }).click();
  await expect(page.locator(".facts")).toContainText(ID);
});

test("files that are not extensions get a clear message", async ({ page }) => {
  await page.goto("/");
  await upload(page, "broken.crx", new TextEncoder().encode("definitely not a package"));
  await expect(page.getByText("This is not a ZIP-based extension package")).toBeVisible();
  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByLabel("Extension name, store link or ID").fill("https://example.com/not-a-store");
  await page.getByRole("button", { name: "Analyse" }).click();
  await expect(page.getByText("doesn't look like a name, a store link or an extension ID")).toBeVisible();
});

test("markup in a package is shown as text and never runs", async ({ page }) => {
  await page.goto("/");
  const name = "<img src=x onerror=document.title='owned'>";
  await upload(page, "x.zip", zip({ "manifest.json": { manifest_version: 3, name, version: "1", homepage_url: "javascript:alert(1)" }, "a.js": "eval('</script><script>1')" }));
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
  expect(await page.locator("a[href^='javascript']").count()).toBe(0);
  expect(await page.title()).not.toBe("owned");
});

test("the page and its worker can only contact this site and Firefox Add-ons", async ({ page }) => {
  await openSample(page);
  const reach = (url: string) => fetch(url).then(() => "reached", () => "blocked");
  expect(await page.evaluate(reach, "https://example.com/")).toBe("blocked");
  // The worker follows the policy sent with its own script, so it needs checking separately from the page.
  const worker = page.workers()[0]!;
  expect(await worker.evaluate(reach, "https://example.com/")).toBe("blocked");
  // It gets no network at all, not even this site.
  expect(await worker.evaluate(reach, new URL("/favicon.svg", page.url()).href)).toBe("blocked");
  expect(await page.evaluate(reach, new URL("/favicon.svg", page.url()).href)).toBe("reached");
  // Auditing files must never load the bot check.
  expect(await page.evaluate(() => performance.getEntriesByType("resource").filter((r) => r.name.includes("challenges.cloudflare.com")).length)).toBe(0);
});

test("the API refuses anything but a store and an ID", async ({ request }) => {
  expect((await request.get("/api/package/chrome/nope")).status()).toBe(404);
  expect((await request.get(`/api/package/chrome/${ID}`, { headers: { "Sec-Fetch-Site": "cross-site" } })).status()).toBe(403);
  const ungated = await request.get(`/api/package/chrome/${ID}`);
  expect(ungated.status()).toBe(401);
  expect(await ungated.text()).toContain("sitekey");
  expect((await request.post("/api/pass", { data: { token: "invented" }, headers: { "CF-Connecting-IP": "203.0.113.77" } })).status()).toBe(process.env.BASE_URL ? 403 : 200);
});

for (const scheme of ["light", "dark"] as const) {
  test(`no accessibility violations in ${scheme} mode`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto("/");
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await openSample(page);
    await page.getByRole("button", { name: "Reads cookies in bulk" }).click();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    for (const tab of ["Permissions", "Network", "Libraries", "Files", "Manifest", "Compare"]) {
      await page.getByRole("tab", { name: tab }).click();
      expect((await new AxeBuilder({ page }).analyze()).violations, tab).toEqual([]);
    }
  });
}

test("text uses two typefaces and one type scale everywhere", async ({ page }) => {
  const styles = () =>
    page.evaluate(() => {
      const fonts = new Set<string>();
      const sizes = new Set<number>();
      const weights = new Set<string>();
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (walker.nextNode()) {
        const e = walker.currentNode.parentElement!;
        if (!walker.currentNode.textContent!.trim() || !e.getClientRects().length || e.closest(".hidden, noscript")) continue;
        const s = getComputedStyle(e);
        fonts.add(s.fontFamily.split(",")[0]!.replace(/"/g, ""));
        sizes.add(Number.parseFloat(s.fontSize));
        weights.add(s.fontWeight);
      }
      return { fonts: [...fonts], sizes: [...sizes], weights: [...weights] };
    });
  const check = async () => {
    const { fonts, sizes, weights } = await styles();
    for (const f of fonts) expect(["Archivo Variable", "Atkinson Hyperlegible Mono Variable"]).toContain(f);
    for (const s of sizes) expect([14, 16, 20, 26, 48]).toContain(s);
    for (const w of weights) expect(["400", "600", "700"]).toContain(w);
  };
  await page.goto("/");
  await check();
  await page.goto("/#/attacks");
  await check();
  await openSample(page);
  for (const tab of ["Findings", "Permissions", "Network", "Libraries", "Files", "Manifest", "Compare"]) {
    await page.getByRole("tab", { name: tab }).click();
    await check();
  }
  await page.getByRole("button", { name: /^All 2/ }).click();
  await check();
});

test("your own scans are listed with their date, reopen after a reload, and can be cleared", async ({ page }) => {
  await page.goto("/");
  await upload(page, "mine.zip", zip({ "manifest.json": { manifest_version: 3, name: "My tool", version: "2.1", permissions: ["history"] } }));
  await expect(page.getByRole("heading", { level: 1, name: "My tool" })).toBeVisible();
  await page.goto("/");
  const recent = page.getByRole("region", { name: "Your recent scans" });
  await expect(recent.locator("tbody tr")).toHaveCount(1);
  await expect(recent.locator("time")).toContainText(String(new Date().getFullYear()));
  await recent.getByRole("button", { name: "My tool" }).click();
  await expect(page.getByText("You scanned this on")).toBeVisible();
  await page.goto("/");
  await page.getByRole("button", { name: "Clear" }).click();
  await expect(recent).toHaveCount(0);
  await page.reload();
  await expect(recent).toHaveCount(0);
});

for (const width of [320, 375, 768, 1280]) {
  test(`nothing overflows sideways at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    const overflow = () => page.evaluate(() => document.body.scrollWidth - document.documentElement.clientWidth);
    await page.goto("/");
    expect(await overflow()).toBeLessThanOrEqual(0);
    await openSample(page);
    expect(await overflow()).toBeLessThanOrEqual(0);
  });
}

/** Stands in for Turnstile when it wants a click, and for a store that has never heard of the extension. */
async function askForClick(page: Page) {
  await page.route("https://challenges.cloudflare.com/**", (r) =>
    r.fulfill({
      contentType: "text/javascript",
      body: `window.turnstile = {
        render(box, options) {
          const button = document.createElement("button");
          button.textContent = "I am human";
          button.onclick = () => { options["after-interactive-callback"](); options.callback("token"); };
          box.replaceChildren(button);
          setTimeout(options["before-interactive-callback"]);
          return "widget";
        },
        remove() { document.querySelectorAll(".bot-check button").forEach((b) => b.remove()); },
      };`,
    }),
  );
  await page.route("**/api/pass", (r) => r.fulfill({ json: { pass: "pass" } }));
  await page.route(/\/api\/(package|listing)\//, (r) => (r.request().headers()["x-fossick-pass"] ? r.fulfill({ status: 404, json: { error: "No public extension has that ID." } }) : r.fulfill({ status: 401, json: { sitekey: "site" } })));
}
const lookUp = async (page: Page, text: string) => {
  await page.getByLabel("Extension name, store link or ID").fill(text);
  await page.getByRole("button", { name: "Analyse" }).click();
};
const left = async (page: Page, selector: string) => Math.round((await page.locator(selector).boundingBox())!.x);

for (const width of [320, 1440]) {
  test(`the bot check opens beside the lookup that needs it at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await askForClick(page);
    await page.goto("/");
    const open = page.locator(".bot-check:not([inert])");
    const human = open.getByRole("button", { name: "I am human" });

    await lookUp(page, ID);
    await expect(page.locator(".pending").locator(open)).toHaveCount(1);
    await expect(human).toBeInViewport({ ratio: 1 });
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    // Leaving the screen part way through must not lose the check.
    await page.getByRole("button", { name: "Past attacks" }).click();
    await expect(open).toHaveCount(1);
    await expect(human).toBeInViewport({ ratio: 1 });
    await human.click();
    await page.getByRole("button", { name: "Back to results" }).click();
    await expect(page.getByText("No public extension has that ID.")).toBeVisible();
    await expect(open).toHaveCount(0);

    await page.reload();
    await page.goto("/");
    await lookUp(page, [ID, ID.replace("dd", "aa"), ID.replace("dd", "bb")].join("\n"));
    await expect(page.locator(".fleet").locator(open)).toHaveCount(1);
    await expect(human).toBeInViewport({ ratio: 1 });
    expect(await page.evaluate(() => document.body.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    expect(await left(page, ".rail")).toBe(await left(page, ".foot p"));
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await human.click();
    await expect(page.getByText("No public extension has that ID.")).toHaveCount(3);
    await expect(open).toHaveCount(0);
  });
}

test("an extension can be found by name in each store, then analysed", async ({ page }) => {
  await askForClick(page);
  const other = ID.replace("dd", "aa");
  const asked: string[] = [];
  await page.route(/\/api\/search\//, (r) => {
    if (!r.request().headers()["x-fossick-pass"]) return r.fulfill({ status: 401, json: { sitekey: "site" } });
    const url = new URL(r.request().url());
    asked.push(`${url.pathname} ${url.searchParams.get("q")}`);
    const store = url.pathname.split("/").pop()!;
    if (url.searchParams.get("q") === "nothing like it") return r.fulfill({ json: { results: [], building: false } });
    return r.fulfill({ json: { results: [{ store, id: ID, name: "Dark Reader", publisher: "Dark Reader Ltd", users: 7_000_000, rating: 4.7 }, { store, id: other, name: "Dark <b>Reader</b>", publisher: null, users: null, rating: null }], building: store === "chrome" } });
  });
  await page.route("https://addons.mozilla.org/api/v5/addons/search/**", (r) => r.fulfill({ json: { results: [{ slug: "darkreader", name: { "en-US": "Dark Reader" }, authors: [{ name: "Alexander" }], average_daily_users: 1_300_000, ratings: { average: 4.5 } }] } }));
  await page.goto("/");
  const box = page.getByLabel("Extension name, store link or ID");
  const matches = page.getByRole("region", { name: /(Search|matches) for/i });

  await box.fill("  dark   reader ");
  await expect(page.getByRole("button", { name: "Search", exact: true })).toBeVisible();
  await box.press("Enter");
  // The check opens under the box that asked for it.
  await page.locator(".intake .bot-check:not([inert])").getByRole("button", { name: "I am human" }).click();
  await expect(matches.getByRole("listitem")).toHaveCount(2);
  await expect(matches.getByRole("heading")).toHaveText("Matches for “dark reader”");
  await expect(matches.getByRole("listitem").first()).toContainText("Dark Reader Ltd, 7,000,000 users, rated 4.7 out of 5");
  await expect(matches.getByRole("listitem").last()).toContainText("Dark <b>Reader</b>");
  await expect(matches).toContainText("some may be missing");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);

  // Opening one starts a lookup, and coming back shows the same matches.
  await matches.getByRole("button", { name: "Analyse Dark Reader", exact: true }).click();
  await expect(page.locator(".pending")).toContainText(ID);
  await expect(page.getByText("No public extension has that ID.")).toBeVisible();
  await page.getByRole("button", { name: "Add extensions" }).click();
  await expect(matches.getByRole("listitem")).toHaveCount(2);
  await expect(box).toHaveValue("dark reader");

  await page.getByLabel("Look in").selectOption("edge");
  await box.fill("nothing like it");
  await box.press("Enter");
  await expect(matches).toContainText("Nothing in Edge Add-ons matches that name");
  await page.getByLabel("Look in").selectOption("firefox");
  await box.fill("dark reader");
  await box.press("Enter");
  await expect(matches.getByRole("listitem")).toContainText(["Alexander, 1,300,000 users"]);
  expect(asked).toEqual(["/api/search/chrome dark reader", "/api/search/edge nothing like it"]);

  // A list still works: Shift and Enter starts a line, and IDs go straight to a scan.
  await box.fill("");
  await box.pressSequentially(ID);
  await box.press("Shift+Enter");
  await box.pressSequentially(other);
  await expect(page.getByRole("button", { name: "Analyse", exact: true })).toBeVisible();
  await box.press("Enter");
  await expect(page.locator(".rail")).toContainText("All 3 extensions");
});

// Needs the real stores, so it only runs when asked: LIVE=1 pnpm test:e2e. Local builds use Turnstile's test keys. A
// deployed copy uses real ones, which are there to stop automated browsers like this one.
test.describe("live stores", () => {
  test.skip(!process.env.LIVE || !!process.env.BASE_URL, "Set LIVE=1 on a local build to contact the real stores");
  for (const [store, link, name] of [
    ["chrome", `https://chromewebstore.google.com/detail/ublock-origin-lite/${ID}`, "uBlock Origin Lite"],
    ["edge", "https://microsoftedge.microsoft.com/addons/detail/ublock-origin/odfafepnkmbhccpbejgmiehpchacaeak", "uBlock Origin"],
    ["firefox", "https://addons.mozilla.org/en-US/firefox/addon/ublock-origin/", "uBlock Origin"],
  ] as const) {
    test(store, async ({ page }) => {
      test.setTimeout(90_000);
      await page.goto("/");
      await page.getByLabel("Extension name, store link or ID").fill(link);
      await page.getByRole("button", { name: "Analyse" }).click();
      await expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible({ timeout: 80_000 });
      await expect(page.locator(".facts")).toContainText(store === "firefox" ? "Mozilla signature" : "Signatures verified");
      await expect(page.locator(".facts")).toContainText("users");
      expect(page.url()).toContain(`#/${store}/`);
    });
  }
});
