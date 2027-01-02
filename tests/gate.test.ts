import { afterEach, describe, expect, test, vi } from "vitest";
import { area, checkPass, issuePass, visitorCode, network, PASS_SECONDS, solvedChallenge, TEST_SECRET } from "../worker/gate";
import { handle, type Env } from "../worker/handle";

const ID = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const HOST = "fossick.test";
const secret = "not-a-real-secret";
const allow = { limit: async () => ({ success: true }) };
const deny = { limit: async () => ({ success: false }) };
const env = (over: Partial<Env> = {}): Env => ({ PASSES: allow, LOOKUPS: allow, AREA: allow, EVERYONE: allow, POPULAR_SOURCE: "https://data.test/x", TURNSTILE_SITEKEY: "site", TURNSTILE_SECRET: secret, ...over });
const call = (path: string, init: RequestInit = {}, e = env()) => handle(new Request(`https://${HOST}${path}`, init), e);
const post = (body: unknown, e = env()) => {
  const text = JSON.stringify(body);
  return call("/api/pass", { method: "POST", body: text, headers: { "Content-Length": String(text.length), "CF-Connecting-IP": "203.0.113.5" } }, e);
};
const verdict = (result: object, status = 200) => vi.fn(async () => Response.json(result, { status }));

afterEach(() => vi.unstubAllGlobals());

test.each([
  ["203.0.113.5", "203.0.113.5"],
  ["::ffff:203.0.113.5", "203.0.113.5"],
  ["2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"],
  ["2001:0DB8:0001:0002::1", "2001:db8:1:2::/64"],
  ["2001:db8::1", "2001:db8:0:0::/64"],
  [null, "unknown"],
])("%s is limited as %s", (ip, expected) => expect(network(ip)).toBe(expected));

test("neighbouring networks share an area", () => {
  expect(area("2001:db8:1:2::1")).toBe("2001:db8:1::/48");
  expect(area("2001:db8:1:ff::1")).toBe(area("2001:db8:1:2::1"));
  expect(area("203.0.113.5")).toBe("203.0.113.0/24");
});

test("a visitor's code hides the address, and changes every day", async () => {
  const code = await visitorCode("203.0.113.5", secret, "2026-12-22");
  expect(code).toMatch(/^[0-9a-f]{24}$/);
  expect(await visitorCode("203.0.113.5", secret, "2026-12-22")).toBe(code);
  expect(await visitorCode("203.0.113.5", secret, "2026-12-23")).not.toBe(code);
  expect(await visitorCode("203.0.113.6", secret, "2026-12-22")).not.toBe(code);
});

describe("passes", () => {
  const now = Date.UTC(2026, 11, 22);
  const issue = () => issuePass({ secret, hostname: HOST, net: "203.0.113.5", now });
  const check = (pass: string | null, over: object = {}) => checkPass(pass, { secret, hostname: HOST, net: "203.0.113.5", now, ...over });

  test("a pass works until it expires", async () => {
    const pass = await issue();
    expect(await check(pass)).toBe(true);
    expect(await check(pass, { now: now + (PASS_SECONDS - 1) * 1000 })).toBe(true);
    expect(await check(pass, { now: now + PASS_SECONDS * 1000 })).toBe(false);
  });

  test("a pass is no use from another network, on another site or under another key", async () => {
    const pass = await issue();
    expect(await check(pass, { net: "198.51.100.1" })).toBe(false);
    expect(await check(pass, { hostname: "elsewhere.test" })).toBe(false);
    expect(await check(pass, { secret: "other" })).toBe(false);
    expect(await check(pass, { secret: "" })).toBe(false);
  });

  test("a changed or invented pass is refused", async () => {
    const pass = await issue();
    const [expires, signature] = pass.split(".") as [string, string];
    for (const bad of [null, "", "x", `${Number(expires) + 60}.${signature}`, `${expires}.${"0".repeat(64)}`, `${expires}.${signature}0`, `9999999999.${signature}`]) expect(await check(bad)).toBe(false);
  });
});

describe("bot check", () => {
  const solve = (token: unknown, over: object = {}) => solvedChallenge(token, { secret, hostname: HOST, ip: null, ...over });

  test("needs success, the right action and this hostname", async () => {
    vi.stubGlobal("fetch", verdict({ success: true, action: "lookup", hostname: HOST }));
    expect(await solve("token")).toBe(true);
    for (const bad of [{ success: false }, { success: "true", action: "lookup", hostname: HOST }, { success: true, action: "login", hostname: HOST }, { success: true, action: "lookup", hostname: "evil.test" }, { success: true }]) {
      vi.stubGlobal("fetch", verdict(bad));
      expect(await solve("token")).toBe(false);
    }
  });

  test("fails closed when Cloudflare can't be reached or answers badly", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("offline"))));
    expect(await solve("token")).toBe(false);
    vi.stubGlobal("fetch", verdict({ success: true, action: "lookup", hostname: HOST }, 500));
    expect(await solve("token")).toBe(false);
  });

  test("bad tokens and a missing secret never reach Cloudflare", async () => {
    const upstream = verdict({ success: true, action: "lookup", hostname: HOST });
    vi.stubGlobal("fetch", upstream);
    for (const token of [undefined, null, 5, "", "x".repeat(2049), { a: 1 }]) expect(await solve(token)).toBe(false);
    expect(await solve("token", { secret: "" })).toBe(false);
    expect(upstream).not.toHaveBeenCalled();
  });

  test("the public test key only counts on this computer", async () => {
    vi.stubGlobal("fetch", verdict({ success: true, hostname: "example.com" }));
    expect(await solve("token", { secret: TEST_SECRET, hostname: "localhost" })).toBe(true);
    expect(await solve("token", { secret: TEST_SECRET, hostname: "fossick.middler.io" })).toBe(false);
  });
});

describe("routes", () => {
  test("lookups without a pass get the sitekey and never reach a store", async () => {
    const upstream = vi.fn();
    vi.stubGlobal("fetch", upstream);
    for (const kind of ["package", "listing"]) {
      const response = await call(`/api/${kind}/chrome/${ID}`);
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ sitekey: "site" });
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  test("a solved check gives a pass that then works", async () => {
    vi.stubGlobal("fetch", verdict({ success: true, action: "lookup", hostname: HOST }));
    const { pass } = (await (await post({ token: "token" })).json()) as { pass: string };
    vi.stubGlobal("fetch", vi.fn(async () => new Response("Cr24", { headers: { "Content-Length": "4" } })));
    const headers = { "X-Fossick-Pass": pass, "CF-Connecting-IP": "203.0.113.5" };
    expect((await call(`/api/package/chrome/${ID}`, { headers })).status).toBe(200);
    expect((await call(`/api/package/chrome/${ID}`, { headers: { ...headers, "CF-Connecting-IP": "198.51.100.1" } })).status).toBe(401);
  });

  test("a failed check, a huge body and other websites get nothing", async () => {
    vi.stubGlobal("fetch", verdict({ success: false }));
    expect((await post({ token: "token" })).status).toBe(403);
    expect((await post({ token: "x".repeat(5000) })).status).toBe(413);
    expect((await call("/api/pass", { method: "POST", body: "{}" })).status).toBe(413);
    for (const badLength of ["NaN", "-1", "1e2", "10, 10"]) {
      expect((await call("/api/pass", { method: "POST", body: "{}", headers: { "Content-Length": badLength } })).status).toBe(413);
    }
    const lying = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(JSON.stringify({ token: "x".repeat(5000) })));
        c.close();
      },
    });
    expect((await call("/api/pass", { method: "POST", body: lying, duplex: "half", headers: { "Content-Length": "10" } } as RequestInit)).status).toBe(413);
    expect((await call("/api/pass")).status).toBe(405);
    expect((await call("/api/pass", { method: "POST", body: "{}", headers: { "Sec-Fetch-Site": "cross-site" } })).status).toBe(403);
    expect((await call("/api/pass", { method: "POST", body: "{}", headers: { Origin: "https://evil.test" } })).status).toBe(403);
    expect((await call("/api/pass", { method: "POST", body: "{}", headers: { Origin: "null" } })).status).toBe(403);
    vi.stubGlobal("fetch", verdict({ success: true, action: "lookup", hostname: HOST }));
    const okBody = JSON.stringify({ token: "token" });
    expect((await call("/api/pass", { method: "POST", body: okBody, headers: { Origin: `https://${HOST}`, "Content-Length": String(okBody.length) } })).status).toBe(200);
  });

  test("each limiter stops its own kind of request", async () => {
    vi.stubGlobal("fetch", vi.fn());
    const headers = { "X-Fossick-Pass": await issuePass({ secret, hostname: HOST, net: "unknown" }) };
    expect((await post({ token: "token" }, env({ PASSES: deny }))).status).toBe(429);
    expect((await call(`/api/package/chrome/${ID}`, { headers }, env({ LOOKUPS: deny }))).status).toBe(429);
    expect((await call(`/api/package/chrome/${ID}`, { headers }, env({ AREA: deny }))).status).toBe(429);
    const everyone = await call(`/api/package/chrome/${ID}`, { headers }, env({ EVERYONE: deny }));
    expect(everyone.status).toBe(429);
    expect(everyone.headers.get("Retry-After")).toBe("30");
  });

  test("daily results need no bot check, only take real IDs, and are rate limited", async () => {
    const upstream = vi.fn<(url: string) => Promise<Response>>(async () => new Response("{}"));
    vi.stubGlobal("fetch", upstream);
    expect((await call("/api/popular")).status).toBe(200);
    expect((await call(`/api/popular/${ID}`)).headers.get("Content-Type")).toBe("application/json");
    expect(upstream.mock.calls.map((c) => c[0])).toEqual(["https://data.test/x/index.json", `https://data.test/x/reports/${ID}.json`]);
    for (const path of ["/api/popular/../state", "/api/popular/short", `/api/popular/${ID}/x`]) expect((await call(path)).status).toBe(404);
    expect((await call("/api/popular", {}, env({ LOOKUPS: deny }))).status).toBe(429);
  });

  test("a store download with a missing, invalid or credentialed redirect is refused", async () => {
    const headers = { "X-Fossick-Pass": await issuePass({ secret, hostname: HOST, net: "unknown" }) };
    for (const bad of [null, "0", "-5", "abc", "12.5"]) {
      vi.stubGlobal("fetch", vi.fn(async () => new Response(new ReadableStream({ start: (c) => c.close() }), { headers: bad === null ? {} : { "Content-Length": bad } })));
      expect((await call(`/api/package/chrome/${ID}`, { headers })).status).toBe(502);
    }
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 302, headers: { Location: "https://user:pass@clients2.googleusercontent.com/x.crx" } })));
    expect((await call(`/api/package/chrome/${ID}`, { headers })).status).toBe(502);
  });
});
