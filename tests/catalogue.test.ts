import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class {
    constructor(
      protected ctx: unknown,
      protected env: unknown,
    ) {}
  },
}));
const { Catalogue } = await import("../worker/catalogue");

const HOUR = 3600_000;
const id = (n: number) => n.toString(16).padStart(32, "0").replace(/./g, (c) => "abcdefghijklmnop"[Number.parseInt(c, 16)]!);
/** What each part of the pretend sitemap lists. A number is an HTTP error. */
let parts: (number[] | number)[];
let alarm: number | null;
let pages: string[];
let indexFetches: number;

function open() {
  const db = new DatabaseSync(":memory:");
  const kept = new Map<string, string>();
  const storage = {
    get: async (key: string) => (kept.has(key) ? JSON.parse(kept.get(key)!) : undefined),
    put: async (key: string, value: unknown) => void kept.set(key, JSON.stringify(value)),
    getAlarm: async () => alarm,
    setAlarm: async (at: number) => void (alarm = at),
    sql: { exec: (query: string, ...values: (string | number | null)[]) => ({ toArray: ((rows) => () => rows)(db.prepare(query).all(...values)) }) },
  };
  return new Catalogue({ storage, exports: {} } as never, { POPULAR_SOURCE: "https://data.test/x" } as never);
}
const found = async (c: InstanceType<typeof Catalogue>, name: string) => (await c.find(name)).found.map((x) => x.id);

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: Date.UTC(2026, 11, 23) });
  vi.spyOn(console, "error").mockImplementation(() => {});
  [alarm, pages, indexFetches] = [null, [], 0];
  vi.stubGlobal("fetch", vi.fn(async (input: URL | string) => {
    const url = new URL(input);
    if (url.hostname === "data.test") return Response.json({ items: [{ id: id(1), name: "Tool 1", users: 9_000_000 }] });
    if (url.pathname.startsWith("/detail/")) {
      pages.push(url.pathname.split("/").pop()!);
      return new Response("<html></html>");
    }
    const part = url.searchParams.get("shard");
    if (part === null) {
      indexFetches++;
      return new Response(parts.map((_, n) => `<loc>https://chromewebstore.google.com/sitemap?shard=${n}</loc>`).join(""));
    }
    const list = parts[Number(part)]!;
    return typeof list === "number" ? new Response("", { status: list }) : new Response(list.map((n) => `<loc>https://chromewebstore.google.com/detail/tool-${n}/${id(n)}</loc>`).join(""));
  }));
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test("the list fills, slows down, and then drops what the store removed", async () => {
  parts = [[1, 2, 3], [4, 5, 6], [7, 8, 9], [10, 11, 12]];
  const c = open();
  await c.wake();
  expect(alarm).toBe(Date.now());
  await c.alarm();
  expect(indexFetches).toBe(1);
  expect(await c.status()).toEqual({ names: 9, building: true });
  expect(alarm! - Date.now()).toBeLessThan(HOUR / 60);
  await c.alarm();
  expect(indexFetches).toBe(2);
  expect(await c.status()).toEqual({ names: 12, building: false });
  // The well-used extension had its page read once, and is not asked for again.
  expect(pages).toEqual([id(1)]);
  expect(alarm! - Date.now()).toBe(HOUR);

  parts = [[1, 2, 3], [4, 5, 6], [7, 8, 9], [10, 11]];
  for (let i = 0; i < 4; i++) {
    expect(await found(c, "tool 12")).toContain(id(12));
    vi.setSystemTime(alarm!);
    await c.alarm();
  }
  expect(await found(c, "tool 12")).not.toContain(id(12));
  expect(await c.status()).toEqual({ names: 11, building: false });
});

test("a part that can't be read is tried three times, then skipped without dropping anything", async () => {
  parts = [[1, 2, 3, 4, 5, 6, 7, 8, 9], [10]];
  const c = open();
  await c.alarm();
  expect(await c.status()).toEqual({ names: 10, building: false });
  parts = [[1, 2, 3, 4, 5, 6, 7, 8, 9], 500];
  for (let i = 0; i < 6; i++) {
    vi.setSystemTime(alarm!);
    await c.alarm();
    expect(alarm).toBeGreaterThan(Date.now());
  }
  expect(await found(c, "tool 10")).toContain(id(10));
  expect((await c.status()).names).toBe(10);
  // It moves on by itself: the next complete pass can drop things again.
  parts = [[1, 2, 3, 4, 5, 6, 7, 8, 9]];
  for (let i = 0; i < 3; i++) {
    vi.setSystemTime(alarm!);
    await c.alarm();
  }
  expect((await c.status()).names).toBe(9);
});
