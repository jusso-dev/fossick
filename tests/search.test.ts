import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, test, vi } from "vitest";
import { nameIn } from "../src/engine/lookup";
import { readResults } from "../src/engine/search";
import { issuePass } from "../worker/gate";
import { handle, type Env } from "../worker/handle";
import { readChromeListing, readEdgeListing, readListings, type Listed } from "../worker/listing";
import { Names, readSitemap, words } from "../worker/names";
import { readPages, type Book } from "../worker/search";

const HOST = "fossick.test";
const secret = "not-a-real-secret";
const id = (n: number) => n.toString(16).padStart(32, "0").replace(/./g, (c) => "abcdefghijklmnop"[Number.parseInt(c, 16)]!);
const listed = (n: number, name: string, users: number, more: Partial<Listed> = {}): Listed => ({ id: id(n), name, users, rating: 4.5, ratings: 10, version: "", category: "", theme: false, site: null, ...more });

function open() {
  const db = new DatabaseSync(":memory:");
  return new Names({ exec: (query, ...values) => ({ toArray: ((rows) => () => rows)(db.prepare(query).all(...values) as Record<string, unknown>[]) }) });
}
const found = (names: Names, query: string) => names.search(query).map((x) => x.name);

afterEach(() => vi.unstubAllGlobals());

describe("what counts as a name", () => {
  test.each([
    ["dark reader", "dark reader"],
    ["  Dark   Reader ", "Dark Reader"],
    ["色彩", "色彩"],
    ["1Password", "1Password"],
    ["v.ai", "v.ai"],
  ])("%s is searched for", (text, name) => expect(nameIn(text)).toBe(name));
  test.each(["", "a", "!!", "https://example.com/x", "www.example.com", "example.com/detail/x", "one\ntwo"])("%j is not", (text) => expect(nameIn(text)).toBeNull());
});

describe("the list of names", () => {
  test("spaces, accents, case and punctuation don't matter", () => {
    const names = open();
    names.add([{ id: id(1), slug: "dark-reader" }, { id: id(2), slug: "adblock-plus" }, { id: id(3), slug: "übersetzer" }, { id: id(4), slug: "json-formatter" }], 1);
    expect(found(names, "darkreader")).toEqual(["dark reader"]);
    expect(found(names, "Ad Block")).toEqual(["adblock plus"]);
    expect(found(names, "ubersetz")).toEqual(["übersetzer"]);
    expect(found(names, "form json")).toEqual(["json formatter"]);
    expect(found(names, "nothing here")).toEqual([]);
    // One letter is only ever a whole word.
    expect(found(names, "d")).toEqual([]);
    names.add([{ id: id(5), slug: "vitamin-d" }], 1);
    expect(found(names, "vitamin d")).toEqual(["vitamin d"]);
  });

  test("the well-used original comes before its copies, and themes are left out", () => {
    const names = open();
    names.add([1, 2, 3, 4].map((n) => ({ id: id(n), slug: "dark-reader" })), 1);
    names.learn([listed(3, "Dark Reader", 7_000_000), listed(2, "Dark Reader", 40), listed(4, "Dark Reader", 9_000_000, { theme: true })], 1, { id: id(3), publisher: "Dark Reader Ltd" });
    const [first, second, ...rest] = names.search("dark reader");
    expect(first).toMatchObject({ id: id(3), publisher: "Dark Reader Ltd", users: 7_000_000, read: true });
    expect(second).toMatchObject({ id: id(2), read: false });
    expect(rest.map((x) => x.id)).toEqual([id(1)]);
  });

  test("a publisher's website stands in until the extension's own page is read", () => {
    const names = open();
    names.learn([listed(1, "Dark Reader", 7_000_000, { site: "darkreader.org" })], 1);
    expect(names.search("dark reader")[0]!.publisher).toBe("darkreader.org");
    names.learn([listed(1, "Dark Reader", 7_000_000, { site: "darkreader.org" })], 1, { id: id(1), publisher: "Dark Reader Ltd" });
    names.learn([listed(1, "Dark Reader", 7_000_000, { site: "darkreader.org" })], 1);
    expect(names.search("dark reader")[0]!.publisher).toBe("Dark Reader Ltd");
  });

  test("a full name is found although the sitemap cuts it short", () => {
    const names = open();
    names.add([{ id: id(1), slug: "notion-web-clipper-and-sa" }], 1);
    expect(found(names, "Notion Web Clipper and Save to Pages")).toEqual(["notion web clipper and sa…"]);
    names.learn([listed(1, "Notion Web Clipper and Save to Pages", 5)], 1);
    expect(found(names, "pages")).toEqual(["Notion Web Clipper and Save to Pages"]);
  });

  test("search operators, quotes and long punctuation prefixes never break FTS5, and duplicate queries are skipped", () => {
    const db = new DatabaseSync(":memory:");
    const exec = vi.fn((query: string, ...values: (string | number | null)[]) => ({ toArray: ((rows) => () => rows)(db.prepare(query).all(...values) as Record<string, unknown>[]) }));
    const names = new Names({ exec });
    names.add([{ id: id(1), slug: "near-or-not" }], 1);
    for (const q of ['"', 'near" OR "', "a* OR b", "text:x", "NEAR(a b)", "'; DROP TABLE name; --", "^x", "(", "-near", `${"!".repeat(30)}nomatch`, `${"!".repeat(30)}near`]) {
      expect(() => names.search(q)).not.toThrow();
    }
    expect(found(names, `${"!".repeat(30)}near`)).toEqual(["near or not"]);
    exec.mockClear();
    expect(names.search("nonexistent")).toEqual([]);
    expect(exec).toHaveBeenCalledTimes(1);
    expect(names.count()).toBe(1);
  });

  test("renamed extensions are found by the new name only, and removed ones are dropped", () => {
    const names = open();
    names.add(Array.from({ length: 10 }, (_, n) => ({ id: id(n), slug: `tool-${n}` })), 1);
    names.learn([listed(0, "Tool 0", 5)], 1);
    names.add([{ id: id(0), slug: "fresh-start" }, ...Array.from({ length: 8 }, (_, n) => ({ id: id(n + 1), slug: `tool-${n + 1}` }))], 2);
    expect(found(names, "fresh start")).toEqual(["fresh start"]);
    expect(found(names, "tool 0")).not.toContain("Tool 0");
    expect(names.forget(2)).toBe(1);
    expect(found(names, "tool 9")).not.toContain("tool 9");
    // A sitemap that has suddenly lost most of its contents is a fault, not news.
    names.add([{ id: id(1), slug: "tool-1" }], 3);
    expect(names.forget(3)).toBe(0);
    expect(names.count()).toBe(9);
  });

  test("the sitemap reader takes listing addresses and nothing else", () => {
    const loc = (url: string) => `<url><loc>${url}</loc></url>`;
    const site = "https://chromewebstore.google.com/detail";
    expect(readSitemap([loc(`${site}/caf%C3%A9/${id(1)}`), loc(`${site}/%E0%A4%A/${id(2)}`), loc(`https://evil.test/detail/x/${id(3)}`), loc(`${site}/x/short`)].join(""))).toEqual([{ id: id(1), slug: "café" }]);
    expect(words("Café – Ad-Block™ 2")).toEqual(["cafe", "ad", "blocktm", "2"]);
  });

  test("listing pages say which entries are themes and decode HTML entities safely", () => {
    const entry = (n: number, kind: number) => Object.assign(Array<unknown>(20).fill(null), { 0: id(n), 2: `Entry ${n}`, 3: 4, 4: 9, 7: n === 1 ? "https://www.eff.org/x" : "not a link", 12: kind, 14: 100 * n });
    const html = `<script>AF_initDataCallback({key: 'ds:0', hash: '1', data:${JSON.stringify([[entry(1, 1)], [entry(2, 2)]])}, sideChannel: {}});</script>`;
    expect(readListings(html).map((x) => [x.name, x.users, x.theme, x.site]).sort()).toEqual([["Entry 1", 100, false, "eff.org"], ["Entry 2", 200, true, null]]);

    const chrome = readChromeListing(
      `<h1>O&#x27;Reilly&apos;s Tool &#8212; Fast &AMP; Safe</h1><div>Offered by</div><div>&toString; &amp; Co &#0; &#xd800; &#99999999;</div>`,
      id(1),
    );
    expect(chrome.name).toBe("O'Reilly's Tool — Fast & Safe");
    expect(chrome.publisher).toBe("&toString; & Co &#0; &#xd800; &#99999999;");

    const edge = readEdgeListing({ name: "Edge Tool", lastUpdateDate: 1e20, activeInstallCount: Number.POSITIVE_INFINITY }, id(2));
    expect(edge).toMatchObject({ store: "edge", name: "Edge Tool" });
    expect(edge.updated).toBeUndefined();
    expect(edge.users).toBeUndefined();
  });
});

describe("search routes", () => {
  const allow = { limit: async () => ({ success: true }) };
  const env = (over: Partial<Env> = {}): Env => ({ PASSES: allow, LOOKUPS: allow, AREA: allow, EVERYONE: allow, POPULAR_SOURCE: "", TURNSTILE_SITEKEY: "site", TURNSTILE_SECRET: secret, ...over });
  const book = (names: Names, reading = 6): Book => ({
    find: async (q) => ({ found: names.search(q), toRead: names.search(q).filter((x) => !x.read).slice(0, reading).map((x) => x.id), building: false }),
    learn: async (pages) => pages.forEach((p) => names.learn(p.listed, 1, p.subject)),
    status: async () => ({ names: names.count(), building: false }),
    allow: async () => true,
  });
  const ask = async (path: string, over: { env?: Partial<Env>; book?: Book | null; pass?: boolean; init?: RequestInit } = {}) =>
    handle(new Request(`https://${HOST}${path}`, { ...over.init, headers: over.pass === false ? {} : { "X-Fossick-Pass": await issuePass({ secret, hostname: HOST, net: "unknown" }) } }), env(over.env), null, over.book ?? null);

  test("a search needs a pass, stays inside the limits, and only takes a sensible name", async () => {
    const upstream = vi.fn();
    vi.stubGlobal("fetch", upstream);
    const deny = { limit: async () => ({ success: false }) };
    expect((await ask("/api/search/edge?q=dark", { pass: false })).status).toBe(401);
    for (const limiter of ["LOOKUPS", "AREA", "EVERYONE"]) expect((await ask("/api/search/edge?q=dark", { env: { [limiter]: deny } })).status).toBe(429);
    for (const q of ["", "a", "%20%20", "!!!", "x".repeat(81)]) expect((await ask(`/api/search/edge?q=${q}`)).status, q).toBe(400);
    expect((await ask("/api/search/firefox?q=dark")).status).toBe(404);
    expect((await ask("/api/search/edge?q=dark", { init: { method: "POST" } })).status).toBe(405);
    expect((await ask("/api/search/chrome?q=dark")).status).toBe(404);
    // Past the day's allowance there is nothing to wait for, so the page must not keep trying.
    const spent = await ask("/api/search/chrome?q=dark", { book: { ...book(open()), allow: async () => false } });
    expect([spent.status, spent.headers.get("Retry-After")]).toEqual([429, null]);
    expect(upstream).not.toHaveBeenCalled();
  });

  test("Chrome pages are read before matches are shown, and only from the store", async () => {
    const names = open();
    names.add([1, 2].map((n) => ({ id: id(n), slug: "cookie-editor" })), 1);
    const entry = (n: number, name: string, users: number) => Object.assign(Array<unknown>(20).fill(null), { 0: id(n), 2: name, 12: 1, 14: users });
    const upstream = vi.fn(async (url: URL) => {
      const n = url.pathname.endsWith(id(1)) ? 1 : url.pathname.endsWith(id(2)) ? 2 : 3;
      return new Response(`<div>Offered by</div><div>Maker ${n}</div>AF_initDataCallback({key: 'ds:0', hash: '1', data:${JSON.stringify([entry(n, "Cookie-Editor", n === 3 ? 2_000_000 : n * 10), entry(3, "Cookie-Editor", 2_000_000)])}, sideChannel: {}});`);
    });
    vi.stubGlobal("fetch", upstream);
    const { results } = readResults(await (await ask("/api/search/chrome?q=cookie%20editor", { book: book(names) })).json())!;
    // The popular one was not in the list at all until a copy's page pointed to it.
    expect(results.map((x) => [x.id, x.publisher, x.users])).toEqual([[id(3), "Maker 3", 2_000_000], [id(2), "Maker 2", 20], [id(1), "Maker 1", 10]]);
    expect(new Set(upstream.mock.calls.map(([url]) => url.hostname))).toEqual(new Set(["chromewebstore.google.com"]));
    upstream.mockClear();
    await ask("/api/search/chrome?q=cookie%20editor", { book: book(names) });
    expect(upstream).not.toHaveBeenCalled();
  });

  test("a store that stops answering still leaves the names", async () => {
    const names = open();
    names.add([{ id: id(1), slug: "dark-reader" }], 1);
    vi.stubGlobal("fetch", vi.fn(async () => new Response("busy", { status: 429 })));
    const { results } = readResults(await (await ask("/api/search/chrome?q=dark", { book: book(names) })).json())!;
    expect(results).toEqual([{ store: "chrome", id: id(1), name: "dark reader", publisher: null, users: null, rating: null }]);
    expect(await readPages([id(1)])).toEqual([]);
  });

  test("Edge matches get their real user counts, and odd entries are dropped", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: URL) =>
      url.pathname.includes("getfilteredorderedsearch")
        ? Response.json({ extensionList: [{ crxId: id(1), name: "Dark Reader", developerName: "Maker", averageRating: 4.4, activeInstallCount: 0 }, { crxId: "../x", name: "Bad" }, { crxId: id(2), name: "Other", averageRating: 0 }, null] })
        : url.pathname.endsWith(id(1)) ? Response.json({ activeInstallCount: 1234 }) : new Response("", { status: 500 }),
    ));
    expect(await (await ask("/api/search/edge?q=dark%20reader")).json()).toEqual({
      results: [
        { store: "edge", id: id(1), name: "Dark Reader", publisher: "Maker", users: 1234, rating: 4.4 },
        { store: "edge", id: id(2), name: "Other", publisher: null, users: null, rating: null },
      ],
    });
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 400 })));
    expect((await ask("/api/search/edge?q=dark")).status).toBe(502);
  });

  test("anyone can see how large the list is", async () => {
    expect(await (await ask("/api/search", { pass: false, book: book(open()) })).json()).toEqual({ chrome: { names: 0, building: false } });
    expect(await (await ask("/api/search", { pass: false })).json()).toEqual({ chrome: null });
  });

  test("the page refuses results with an ID that isn't one", () => {
    expect(readResults({ results: [{ store: "chrome", id: "../../x", name: "x" }, { store: "firefox", id: "a-slug", name: "y" }] })?.results).toHaveLength(1);
    expect(readResults({ results: [{ store: "elsewhere", id: id(1), name: "x" }] })).toBeNull();
  });
});
