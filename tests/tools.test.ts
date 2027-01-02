import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test, vi, afterEach } from "vitest";
import { loadTarget, parseScanArgs } from "../scripts/scan";
import { filesFromDrop } from "../src/app/intake";
import { rememberScan } from "../src/app/history";
import { analyse } from "../src/engine/analyse";
import { compare } from "../src/engine/compare";
import { toCsv, toMarkdown, toPolicy } from "../src/engine/export";
import { parseTargets } from "../src/engine/lookup";
import { describeChange } from "../src/engine/popular";
import { fits } from "../src/engine/shape";
import { issuePass } from "../worker/gate";
import { handle } from "../worker/handle";
import { readChromeListing, readEdgeListing } from "../worker/listing";
import { source } from "./build";

const ID = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const m = { manifest_version: 3, name: "Test", version: "1.0", permissions: ["storage"] };

test("compare reports what an update added, including optional-to-required promotions", async () => {
  const before = await analyse(source({ "manifest.json": m, "a.js": "1", "gone.js": "1" }));
  const after = await analyse(source({ "manifest.json": { ...m, version: "1.1", permissions: ["storage", "cookies"], host_permissions: ["<all_urls>"] }, "a.js": "fetch('https://new.example.net/')" }));
  const c = compare(before, after);
  expect(c.permissions).toEqual({ added: ["cookies"], removed: [] });
  expect(c.hosts.added).toEqual(["<all_urls>"]);
  expect(c.endpoints.added).toEqual(["new.example.net"]);
  expect(c.files).toEqual({ added: [], removed: ["gone.js"], changed: ["a.js", "manifest.json"] });
  expect(c.access).toBeGreaterThan(0);

  const opt = await analyse(source({ "manifest.json": { ...m, optional_permissions: ["cookies"], optional_host_permissions: ["<all_urls>"] } }));
  const req = await analyse(source({ "manifest.json": { ...m, version: "1.2", permissions: ["storage", "cookies"], host_permissions: ["<all_urls>"] } }));
  const promoted = compare(opt, req);
  expect(promoted.permissions).toEqual({ added: ["cookies (now required)"], removed: [] });
  expect(promoted.hosts).toEqual({ added: ["<all_urls> (now required)"], removed: [] });
  expect(describeChange(opt, req, "2027-01-02T00:00:00Z")).toMatchObject({
    permissions: ["cookies (now required)"],
    hosts: ["<all_urls> (now required)"],
  });

  const demoted = compare(req, opt);
  expect(demoted.permissions).toEqual({ added: [], removed: ["cookies (now optional)"] });
  expect(demoted.hosts).toEqual({ added: [], removed: ["<all_urls> (now optional)"] });
});

describe("exports", () => {
  test("CSV neutralises formulas including leading whitespace and supports index-based decision keys", async () => {
    const r = await analyse(source({ "manifest.json": { ...m, name: '=HYPERLINK("http://x","y")' } }));
    expect(toCsv([r]).split("\r\n")[1]).toMatch(/^"'=HYPERLINK/);
    const split = await analyse(source({ "manifest.json": { ...m, name: "Safe;=cmd|'/C calc'!A0" } }));
    expect(toCsv([split])).not.toContain(";");
    const tabbed = { ...r, identity: { ...r.identity, name: "\t=1+1" } };
    expect(toCsv([tabbed]).split("\r\n")[1]).toMatch(/^' =1\+1,/);
    const spaced = { ...r, identity: { ...r.identity, name: "  +cmd|' /C calc'!A0" } };
    expect(toCsv([spaced]).split("\r\n")[1]).toMatch(/^' {2}\+cmd/);

    const csv = toCsv([r, r], { "row-0": "block", "row-1": "allow" }, (_, i) => `row-${i}`);
    const rows = csv.trim().split("\r\n");
    expect(rows[1]).toContain(",block,");
    expect(rows[2]).toContain(",allow,");
  });

  test("Markdown escapes markup, untrusted metadata, table pipes and non-http listing URLs", async () => {
    const r = await analyse(source({ "manifest.json": { ...m, name: "<img src=x> [a](b)" } }));
    expect(toMarkdown(r).split("\n")[0]).toBe("# \\<img src=x\\> \\[a\\](b) 1.0");
    const tampered = {
      ...r,
      signature: { ...r.signature, summary: "[bad](https://evil.test)\n# injected" },
      listing: { store: "chrome" as const, url: "javascript:alert(1)" },
      permissions: [{ name: "a|b", severity: "low" as const, summary: "x|y", optional: false, known: false, referenced: null }],
    };
    const out = toMarkdown(tampered);
    expect(out).not.toContain("javascript:alert(1)");
    expect(out).toContain("- Signature: \\[bad\\](https://evil.test) \\# injected");
    expect(out).toContain("| `a\\|b` | low | x\\|y |");
  });

  test("policy only accepts real extension IDs", () => {
    expect(JSON.parse(toPolicy([{ id: "*", decision: "block" }, { id: ID, decision: "block" }, { id: null, decision: "allow" }, { id: ID, decision: "allow" }]))).toEqual({ ExtensionInstallBlocklist: [ID], ExtensionInstallAllowlist: [] });
  });

  test("shape fits rejects non-finite numbers", () => {
    expect(fits(42, "number")).toBe(true);
    expect(fits(Number.NaN, "number")).toBe(false);
    expect(fits(Number.POSITIVE_INFINITY, "number")).toBe(false);
  });
});

describe("intake, history and CLI", () => {
  afterEach(() => vi.unstubAllGlobals());

  test("filesFromDrop falls back to getAsFile when webkitGetAsEntry is unavailable or null", async () => {
    const file = new File(["hello"], "sample.zip");
    const list = [
      { webkitGetAsEntry: () => null, getAsFile: () => file },
      { getAsFile: () => new File(["world"], "second.crx") },
    ] as unknown as DataTransferItemList;
    const picked = await filesFromDrop(list);
    expect(picked.map((p) => p.path)).toEqual(["sample.zip", "second.crx"]);
  });

  test("rememberScan puts and trims old scans in a single IndexedDB transaction", async () => {
    const rows = new Map<string, { key: string; scanned: string }>();
    for (let i = 0; i < 31; i++) {
      const iso = new Date(Date.UTC(2027, 0, 1, 0, i)).toISOString();
      rows.set(`old-${i}@1`, { key: `old-${i}@1`, scanned: iso });
    }
    let opens = 0;
    let closed = 0;
    vi.stubGlobal("indexedDB", {
      open: () => {
        opens++;
        const req: Record<string, unknown> = {};
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: () => true },
            close: () => {
              closed++;
            },
            transaction: () => {
              const tx: Record<string, unknown> = {};
              const store = {
                put: (v: { key: string; scanned: string }) => {
                  rows.set(v.key, v);
                  return {};
                },
                getAll: () => {
                  const r: Record<string, unknown> = { result: [...rows.values()] };
                  queueMicrotask(() => {
                    (r.onsuccess as (() => void) | undefined)?.();
                    (tx.oncomplete as (() => void) | undefined)?.();
                  });
                  return r;
                },
                delete: (k: string) => {
                  rows.delete(k);
                  return {};
                },
              };
              tx.objectStore = () => store;
              return tx;
            },
          };
          req.result = db;
          (req.onsuccess as (() => void) | undefined)?.();
        });
        return req;
      },
    });
    const report = await analyse(source({ "manifest.json": { ...m, name: "Newest" } }));
    await rememberScan({ ...report, analysedAt: "2027-01-02T00:00:00.000Z" });
    expect(opens).toBe(1);
    expect(closed).toBe(1);
    expect(rows.size).toBe(30);
    expect(rows.has("old-0@1")).toBe(false);
    expect(rows.has("old-1@1")).toBe(false);
  });

  test("CLI parser rejects unknown flags and supports --help and --", () => {
    expect(parseScanArgs(["--json", "a.crx"])).toEqual({ json: true, help: false, paths: ["a.crx"] });
    expect(parseScanArgs(["--help"])).toEqual({ json: false, help: true, paths: [] });
    expect(parseScanArgs(["--jsno", "a.crx"]).error).toBe("Unknown option: --jsno");
    expect(parseScanArgs(["--", "-weird.crx"])).toEqual({ json: false, help: false, paths: ["-weird.crx"] });
  });

  test("CLI loads unpacked folders, skips symlinks and reports errors cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fossick-scan-"));
    try {
      const extDir = join(dir, ID, "1.0_0");
      mkdirSync(join(extDir, "sub"), { recursive: true });
      writeFileSync(join(extDir, "manifest.json"), JSON.stringify({ ...m, name: "Unpacked" }));
      writeFileSync(join(extDir, "sub", "bg.js"), "eval('x');");
      symlinkSync(join(extDir, "manifest.json"), join(extDir, "link.json"));

      const loaded = await loadTarget(extDir);
      expect(loaded.kind).toBe("folder");
      if (loaded.kind === "folder") {
        expect(loaded.id).toBe(ID);
        expect(loaded.files.map((f) => f.path).sort()).toEqual(["manifest.json", "sub/bg.js"]);
      }
      const report = await analyse(loaded);
      expect(report.identity.name).toBe("Unpacked");
      expect(report.identity.id).toBe(ID);

      const out = execFileSync("pnpm", ["exec", "tsx", "scripts/scan.ts", extDir, "--json"], { encoding: "utf8" });
      expect(JSON.parse(out).results[0].identity.name).toBe("Unpacked");

      const badFlag = spawnSync("pnpm", ["exec", "tsx", "scripts/scan.ts", "--nope", extDir], { encoding: "utf8" });
      expect(badFlag.status).toBe(2);
      expect(badFlag.stderr).toContain("Unknown option: --nope");

      const missing = spawnSync("pnpm", ["exec", "tsx", "scripts/scan.ts", join(dir, "does-not-exist.crx")], { encoding: "utf8" });
      expect(missing.status).toBe(1);
      expect(missing.stderr).toContain("does-not-exist.crx:");
      expect(missing.stderr).not.toContain("at async");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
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
  // Without "Offered by", a trader's company name is used, but never the street address under it.
  const trader = (inside: string) => readChromeListing(`<div class="x">Developer</div><div class="y">${inside}</div>`, ID).publisher;
  expect(trader('<div class="z">Dark Reader Ltd<br>Office 40\n399 Oxford Street</div>')).toBe("Dark Reader Ltd");
  expect(trader('<div class="z">5813 Some Street\nSan Francisco</div>')).toBeUndefined();
  expect(trader('<div class="z"><a href="https://a.test"><svg></svg></a></div>')).toBeUndefined();
  expect(readChromeListing("<html></html>", ID)).toEqual({ store: "chrome", url: `https://chromewebstore.google.com/detail/${ID}` });
  expect(readEdgeListing({ name: "A", developer: "B", activeInstallCount: 1234, averageRating: 4.5, lastUpdateDate: 1797810543.29 }, ID)).toMatchObject({ users: "1,234", updated: "2026-12-20" });
});
