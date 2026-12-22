import { describe, expect, test, vi, afterEach } from "vitest";
import { analyse } from "../src/engine/analyse";
import { compare } from "../src/engine/compare";
import { readSavedReport, toCsv, toMarkdown, toPolicy } from "../src/engine/export";
import { parseTargets } from "../src/engine/lookup";
import { issuePass } from "../worker/gate";
import { handle } from "../worker/index";
import { readChromeListing, readEdgeListing } from "../worker/listing";
import { source } from "./build";

const ID = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const m = { manifest_version: 3, name: "Test", version: "1.0", permissions: ["storage"] };

test("compare reports what an update added", async () => {
  const before = await analyse(source({ "manifest.json": m, "a.js": "1", "gone.js": "1" }));
  const after = await analyse(source({ "manifest.json": { ...m, version: "1.1", permissions: ["storage", "cookies"], host_permissions: ["<all_urls>"] }, "a.js": "fetch('https://new.example.net/')" }));
  const c = compare(before, after);
  expect(c.permissions).toEqual({ added: ["cookies"], removed: [] });
  expect(c.hosts.added).toEqual(["<all_urls>"]);
  expect(c.endpoints.added).toEqual(["new.example.net"]);
  expect(c.files).toEqual({ added: [], removed: ["gone.js"], changed: ["a.js", "manifest.json"] });
  expect(c.access).toBeGreaterThan(0);
});

describe("exports", () => {
  test("CSV neutralises formulas in extension names", async () => {
    const r = await analyse(source({ "manifest.json": { ...m, name: '=HYPERLINK("http://x","y")' } }));
    expect(toCsv([r]).split("\r\n")[1]).toMatch(/^"'=HYPERLINK/);
    const split = await analyse(source({ "manifest.json": { ...m, name: "Safe;=cmd|'/C calc'!A0" } }));
    expect(toCsv([split])).not.toContain(";");
  });

  test("Markdown escapes markup from the package", async () => {
    const r = await analyse(source({ "manifest.json": { ...m, name: "<img src=x> [a](b)" } }));
    expect(toMarkdown(r).split("\n")[0]).toBe("# \\<img src=x\\> \\[a\\](b) 1.0");
  });

  test("policy only accepts real extension IDs", () => {
    expect(JSON.parse(toPolicy([{ id: "*", decision: "block" }, { id: ID, decision: "block" }, { id: null, decision: "allow" }, { id: ID, decision: "allow" }]))).toEqual({ ExtensionInstallBlocklist: [ID], ExtensionInstallAllowlist: [] });
  });

  test("a saved report round-trips, and other JSON is refused", async () => {
    const r = await analyse(source({ "manifest.json": m }));
    expect(readSavedReport(JSON.stringify(r))).toEqual(r);
    expect(() => readSavedReport("{}")).toThrow(/not a saved/);
    expect(() => readSavedReport('{"schema":"fossick.report/1"}')).toThrow(/damaged/);
    for (const change of [{ identity: { ...r.identity, name: { a: 1 } } }, { level: 5 }, { findings: [{ ...r.findings[0], title: {}, evidence: [] }] }, { files: "x" }]) expect(() => readSavedReport(JSON.stringify({ ...r, ...change }))).toThrow(/damaged/);
  });
});

test("store links, bare IDs and Firefox IDs are understood", () => {
  const { targets, unknown } = parseTargets(`https://chromewebstore.google.com/detail/ublock-origin-lite/${ID}?hl=en, ${ID.replace("d", "a")}
    https://microsoftedge.microsoft.com/addons/detail/x/odfafepnkmbhccpbejgmiehpchacaeak https://addons.mozilla.org/en-US/firefox/addon/ublock-origin/ uBlock0@raymondhill.net what`);
  expect(targets.map((t) => t.store)).toEqual(["chrome", "chrome", "edge", "firefox", "firefox"]);
  expect(unknown).toEqual(["what"]);
  expect(parseTargets("https://addons.mozilla.org/firefox/addon/100%/").targets).toEqual([{ store: "firefox", id: "100%" }]);
});

describe("worker", () => {
  afterEach(() => vi.unstubAllGlobals());
  const limiter = { limit: async () => ({ success: true }) };
  const env = { PASSES: limiter, LOOKUPS: limiter, AREA: limiter, EVERYONE: limiter, POPULAR_SOURCE: "https://data.test/x", TURNSTILE_SITEKEY: "site", TURNSTILE_SECRET: "not-a-real-secret" };
  const get = async (path: string, init: RequestInit = {}) => {
    const pass = await issuePass({ secret: env.TURNSTILE_SECRET, hostname: "fossick.test", net: "unknown" });
    return handle(new Request(`https://fossick.test${path}`, { ...init, headers: { "X-Fossick-Pass": pass, ...init.headers } }), env);
  };

  test("only answers for known stores and well-formed IDs", async () => {
    const upstream = vi.fn();
    vi.stubGlobal("fetch", upstream);
    for (const path of ["/api/package/chrome/short", `/api/package/opera/${ID}`, `/api/package/chrome/${ID}/../x`, `/api/other/chrome/${ID}`]) expect((await get(path)).status).toBe(404);
    expect((await get(`/api/package/chrome/${ID}`, { method: "POST" })).status).toBe(405);
    expect((await get(`/api/package/chrome/${ID}`, { headers: { "Sec-Fetch-Site": "cross-site" } })).status).toBe(403);
    expect(upstream).not.toHaveBeenCalled();
  });

  test("follows a store redirect and passes the bytes through without the CRX type", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: URL) => (url.hostname === "clients2.google.com" ? new Response(null, { status: 302, headers: { Location: "https://clients2.googleusercontent.com/x.crx" } }) : new Response("Cr24", { headers: { "Content-Type": "application/x-chrome-extension", "Content-Length": "4" } }))));
    const response = await get(`/api/package/chrome/${ID}`);
    expect(await response.text()).toBe("Cr24");
    expect(response.headers.get("Content-Type")).toBe("application/octet-stream");
  });

  test("refuses a redirect to any other host", async () => {
    const upstream = vi.fn(async () => new Response(null, { status: 302, headers: { Location: "http://169.254.169.254/latest" } }));
    vi.stubGlobal("fetch", upstream);
    expect((await get(`/api/package/chrome/${ID}`)).status).toBe(502);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  test("a store with no such extension gives a clear 404", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 204 })));
    const response = await get(`/api/package/chrome/${ID}`);
    expect(response.status).toBe(404);
    expect(await response.json()).toMatchObject({ error: expect.stringContaining("no public package") });
  });
});

test("listing facts are read from store responses", () => {
  const html = `<h1 class="x">Tidy &amp; Co</h1><span role="img" aria-label="Average rating 4.5 out of 5 stars."></span><div><span class="MH16jb">23M</span><span class="OPaHCf">users</span></div>
    <li><div class="a">Updated</div><div>December 19, 2026</div></li><li><div class="a">Offered by</div><div>Someone</div></li>`;
  expect(readChromeListing(html, ID)).toMatchObject({ name: "Tidy & Co", rating: "4.5", users: "23M", updated: "December 19, 2026", publisher: "Someone" });
  expect(readChromeListing("<html></html>", ID)).toEqual({ store: "chrome", url: `https://chromewebstore.google.com/detail/${ID}` });
  expect(readEdgeListing({ name: "A", developer: "B", activeInstallCount: 1234, averageRating: 4.5, lastUpdateDate: 1797810543.29 }, ID)).toMatchObject({ users: "1,234", updated: "2026-12-20" });
});
