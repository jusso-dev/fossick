/**
 * The back end. It does what a page can't: fetch packages from stores that don't let web pages read them, ask Claude for
 * a second opinion on published code, and look addresses up in threat intelligence sources. Packages pass through
 * untouched and are not kept. The main analysis still happens in the visitor's browser.
 *
 * Routes: POST /api/pass swaps a Turnstile token for a short-lived pass. GET /api/package and /api/listing need one.
 * GET /api/search/chrome and /api/search/edge find extensions by name, and need one too.
 * GET /api/search says how many Chrome names there are to search.
 * GET /api/popular serves the results of the daily check, which are public files made by a GitHub workflow.
 * GET /api/review shows a saved AI review. Fetching a Chrome package starts one if that version has none.
 * POST /api/addresses checks hosts and needs a pass.
 */
import { area, checkPass, issuePass, network, PASS_SECONDS, solvedChallenge, visitorCode } from "./gate";
import { CHECKS_EACH, DAILY_BUDGET, QUOTAS, REVIEWS_EACH } from "./budget";
import { checkAddresses, isPublicHost, MAX_HOSTS, type IntelKeys, type Wanted } from "./intel";
import type { Ledger, Review } from "./objects";
import { MAX_QUERY } from "../src/engine/search";
import { readChromeListing, readEdgeListing } from "./listing";
import { words } from "./names";
import { searchChrome, searchEdge, type Book } from "./search";

interface Limiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}
/** Present only where the AI key is set. A copy of this site without one simply has no AI or address checks. */
export interface Helpers {
  ledger: Pick<Ledger, "spent" | "take" | "knownAddresses" | "saveAddresses">;
  review(key: string): Pick<Review, "state" | "begin">;
}

export interface Env extends IntelKeys {
  ANTHROPIC_API_KEY?: string;
  /** Bot checks per network. */
  PASSES: Limiter;
  /** Packages and listings per network, counted separately. */
  LOOKUPS: Limiter;
  /** Lookups by a whole block of neighbouring addresses, so one large connection can't use up everyone's share. */
  AREA: Limiter;
  /** Lookups by everyone at one Cloudflare location, so a spread-out flood still has a ceiling. */
  EVERYONE: Limiter;
  /** Folder the daily check publishes to. */
  POPULAR_SOURCE: string;
  /** "on" where this copy keeps its own list of Chrome extension names. */
  NAMES?: string;
  TURNSTILE_SITEKEY: string;
  TURNSTILE_SECRET: string;
}

const MAX_PACKAGE = 200 * 1024 * 1024;

export const STORES = {
  chrome: {
    package: (id: string) => `https://clients2.google.com/service/update2/crx?response=redirect&prodversion=9999.0&acceptformat=crx3&x=id%3D${id}%26uc`,
    listing: (id: string) => `https://chromewebstore.google.com/detail/${id}?hl=en`,
    hosts: /^(clients2\.google\.com|clients2\.googleusercontent\.com|chromewebstore\.google\.com)$/,
  },
  edge: {
    package: (id: string) => `https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&x=id%3D${id}%26installsource%3Dondemand%26uc`,
    listing: (id: string) => `https://microsoftedge.microsoft.com/addons/getproductdetailsbycrxid/${id}?hl=en-US`,
    hosts: /^(edge\.microsoft\.com|microsoftedge\.microsoft\.com|[a-z0-9.-]+\.dl\.delivery\.mp\.microsoft\.com)$/,
  },
} as const;

const HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Content-Security-Policy": "default-src 'none'; sandbox",
};

const problem = (status: number, message: string, headers: Record<string, string> = {}, more: Record<string, string> = {}) =>
  Response.json({ error: message, ...more }, { status, headers: { ...HEADERS, "Cache-Control": "no-store", ...headers } });
const slowDown = () => problem(429, "Too many lookups in a short time. Wait a minute and try again.", { "Retry-After": "30" });

const MAX_PASS_BODY = 4096;
const MAX_ADDRESS_BODY = 20_000;

/** Reads a JSON request body bounded both by its stated Content-Length and by the bytes actually streamed. */
async function readJson(request: Request, limit: number): Promise<{ tooLarge: true } | { tooLarge: false; data: unknown }> {
  const raw = request.headers.get("Content-Length")?.trim() ?? "";
  if (!/^\d+$/.test(raw)) return { tooLarge: true };
  const declared = Number(raw);
  if (!Number.isSafeInteger(declared) || declared > limit) return { tooLarge: true };
  const body = request.body;
  if (!body) return { tooLarge: false, data: null };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return { tooLarge: true };
      }
      chunks.push(value);
    }
  } catch {
    return { tooLarge: false, data: null };
  }
  const merged = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    merged.set(chunk, at);
    at += chunk.byteLength;
  }
  try {
    return { tooLarge: false, data: JSON.parse(new TextDecoder().decode(merged)) as unknown };
  } catch {
    return { tooLarge: false, data: null };
  }
}

async function newPass(request: Request, env: Env, hostname: string): Promise<Response> {
  if (request.method !== "POST") return problem(405, "Only POST is supported.", { Allow: "POST" });
  const ip = request.headers.get("CF-Connecting-IP");
  const net = network(ip);
  if (!(await env.PASSES.limit({ key: net })).success) return slowDown();
  const parsed = await readJson(request, MAX_PASS_BODY);
  if (parsed.tooLarge) return problem(413, "That request is too large.");
  const body = parsed.data as { token?: unknown } | null;
  if (!(await solvedChallenge(body?.token, { secret: env.TURNSTILE_SECRET, hostname, ip }))) return problem(403, "The bot check did not pass. Try again.");
  return Response.json({ pass: await issuePass({ secret: env.TURNSTILE_SECRET, hostname, net }), seconds: PASS_SECONDS }, { headers: { ...HEADERS, "Cache-Control": "no-store" } });
}

/** Follows redirects by hand so a store can never send this Worker to a host that isn't on the list. */
export async function fetchFrom(url: string, hosts: RegExp, headers: Record<string, string> = {}, patience = 20_000): Promise<Response> {
  let next = new URL(url);
  for (let hop = 0; hop < 6; hop++) {
    // Microsoft's download servers only offer plain HTTP. That is safe here because the page only accepts a file signed by the store.
    const secure = next.protocol === "https:" || (next.protocol === "http:" && next.hostname.endsWith(".dl.delivery.mp.microsoft.com"));
    if (!secure || next.port || next.username || next.password || !hosts.test(next.hostname)) throw new Error("Unexpected redirect");
    // The timeout covers waiting for the store to answer, not the download itself, which can be large.
    const waiting = new AbortController();
    const timer = setTimeout(() => waiting.abort(), patience);
    const response = await fetch(next, { redirect: "manual", headers: { "Accept-Language": "en", ...headers }, signal: waiting.signal }).finally(() => clearTimeout(timer));
    const location = response.headers.get("Location");
    if (response.status < 300 || response.status > 399 || !location) return response;
    await response.body?.cancel();
    next = new URL(location, next);
  }
  throw new Error("Too many redirects");
}

async function popular(what: string | undefined, env: Env): Promise<Response> {
  try {
    const response = await fetch(`${env.POPULAR_SOURCE}/${!what ? "index" : what === "results" ? what : `reports/${what}`}.json`, { cf: { cacheTtl: 900, cacheEverything: true }, signal: AbortSignal.timeout(15_000) } as RequestInit);
    if (!response.ok || !response.body) {
      await response.body?.cancel();
      return problem(404, "There are no results for this yet.");
    }
    return new Response(response.body, { headers: { ...HEADERS, "Content-Type": "application/json", "Cache-Control": "public, max-age=900" } });
  } catch {
    return problem(502, "The daily results could not be loaded. Try again shortly.");
  }
}

/** Chrome's download address ends in the version, padded with zeros: ID_1_2_3_0.crx. */
const plain = (version: string) => version.replace(/(\.0+)+$/, "");
export const packageVersion = (url: string) => /_(\d+(?:_\d+){0,3})\.crx(?:\?|$)/.exec(url)?.[1]?.replaceAll("_", ".");

/**
 * The AI review is part of looking up a Chrome extension, and this is the only way a visitor's request leads to one.
 * There is no address for starting a review, so there is nothing to call directly.
 */
async function reviewScanned(id: string, version: string | undefined, env: Env, helpers: Helpers, net: string) {
  const review = helpers.review(`chrome:${id}`);
  const state = await review.state();
  if (state.status === "running" || (state.status === "failed" && Date.now() - state.at < 3600_000)) return;
  if (state.status === "done" && (!version || plain(state.review.version) === plain(version))) return;
  if (await helpers.ledger.take(`review ${await visitorCode(net, env.TURNSTILE_SECRET)}`, REVIEWS_EACH)) await review.begin({ id, limit: DAILY_BUDGET }, version);
}

async function addresses(request: Request, env: Env, helpers: Helpers | null, who: { hostname: string; net: string; ip: string | null }): Promise<Response> {
  if (!helpers) return problem(404, "Address checks are not available on this copy of Fossick.");
  if (!(await checkPass(request.headers.get("X-Fossick-Pass"), { secret: env.TURNSTILE_SECRET, hostname: who.hostname, net: who.net }))) return problem(401, "A quick bot check is needed first.", {}, { sitekey: env.TURNSTILE_SITEKEY });
  if (!(await env.AREA.limit({ key: area(who.ip) })).success) return slowDown();
  if (!(await env.EVERYONE.limit({ key: "all" })).success) return slowDown();
  const parsed = await readJson(request, MAX_ADDRESS_BODY);
  if (parsed.tooLarge) return problem(413, "That request is too large.");
  const body = parsed.data as { hosts?: unknown } | null;
  const wanted = new Map<string, Wanted>();
  for (const h of Array.isArray(body?.hosts) ? body.hosts.slice(0, 200) : []) {
    const host = typeof (h as Wanted | null)?.host === "string" ? (h as Wanted).host.toLowerCase() : "";
    if (isPublicHost(host) && wanted.size < MAX_HOSTS) wanted.set(host, { host, interest: Math.min(9, Math.max(0, Number((h as Wanted).interest) || 0)) });
  }
  if (!wanted.size) return problem(400, "There were no public addresses to check.");
  const known = await helpers.ledger.knownAddresses([...wanted.keys()]);
  for (const k of known) wanted.delete(k.host);
  if (wanted.size && !(await helpers.ledger.take(`addresses ${await visitorCode(who.net, env.TURNSTILE_SECRET)}`, CHECKS_EACH))) return problem(429, "That is a lot of address checks for one day. Try again tomorrow.");
  const fresh = await checkAddresses([...wanted.values()], env, async (service) => helpers.ledger.take(service, QUOTAS[service]));
  if (fresh.length) await helpers.ledger.saveAddresses(fresh);
  return Response.json({ results: [...known, ...fresh] }, { headers: { ...HEADERS, "Cache-Control": "no-store" } });
}

async function search(store: string, query: string, book: Book | null, visitor: string): Promise<Response> {
  const asked = query.replace(/\s+/g, " ").trim();
  if (asked.length < 2 || asked.length > MAX_QUERY || !words(asked).length) return problem(400, "Type at least two letters of the extension's name.");
  if (store === "chrome" && !book) return problem(404, "This copy of Fossick can't search the Chrome Web Store by name. Paste a store link or ID instead.");
  if (store === "chrome" && !(await book!.allow(visitor))) return problem(429, "That is a lot of searches for one day. Try again tomorrow, or paste a store link or ID.");
  try {
    return Response.json(store === "chrome" ? await searchChrome(asked, book!) : await searchEdge(asked), { headers: { ...HEADERS, "Cache-Control": "no-store" } });
  } catch (e) {
    console.error("search failed", store, e instanceof Error ? e.message : "error");
    return problem(502, "The search didn't work. Try again shortly.");
  }
}

/** The checks before anything that makes this server contact a store. Returns the refusal, if there is one. */
async function refuse(request: Request, env: Env, kind: string, hostname: string): Promise<Response | null> {
  if (request.method !== "GET") return problem(405, "Only GET is supported.", { Allow: "GET" });
  const ip = request.headers.get("CF-Connecting-IP");
  const net = network(ip);
  if (!(await env.LOOKUPS.limit({ key: `${kind} ${net}` })).success) return slowDown();
  if (!(await checkPass(request.headers.get("X-Fossick-Pass"), { secret: env.TURNSTILE_SECRET, hostname, net }))) {
    return problem(401, "A quick bot check is needed first.", {}, { sitekey: env.TURNSTILE_SITEKEY });
  }
  if (!(await env.AREA.limit({ key: area(ip) })).success) return slowDown();
  // Checked last, so only visitors who passed the bot check can use up the shared allowance.
  return (await env.EVERYONE.limit({ key: "all" })).success ? null : slowDown();
}

export async function handle(request: Request, env: Env, helpers: Helpers | null = null, book: Book | null = null): Promise<Response> {
  const url = new URL(request.url);
  const { pathname, hostname, searchParams } = url;
  // Other websites have no business using this as their download proxy.
  const site = request.headers.get("Sec-Fetch-Site");
  if (site && site !== "same-origin") return problem(403, "This address only serves the Fossick app.");
  const origin = request.headers.get("Origin");
  if (origin && origin !== url.origin) return problem(403, "This address only serves the Fossick app.");
  if (pathname === "/api/pass") return newPass(request, env, hostname);

  const daily = /^\/api\/popular(?:\/([a-p]{32}|results))?$/.exec(pathname);
  if (daily) {
    if (request.method !== "GET") return problem(405, "Only GET is supported.", { Allow: "GET" });
    if (!(await env.LOOKUPS.limit({ key: `popular ${network(request.headers.get("CF-Connecting-IP"))}` })).success) return slowDown();
    return popular(daily[1], env);
  }

  const opinion = /^\/api\/(?:review\/chrome\/([a-p]{32})|addresses)$/.exec(pathname);
  if (opinion) {
    const ip = request.headers.get("CF-Connecting-IP");
    const net = network(ip);
    const id = opinion[1];
    const method = id ? "GET" : "POST";
    if (request.method !== method) return problem(405, `Only ${method} is supported.`, { Allow: method });
    if (!(await env.LOOKUPS.limit({ key: `${id ? "review" : "addresses"} ${net}` })).success) return slowDown();
    if (!id) return addresses(request, env, helpers, { hostname, net, ip });
    return Response.json(helpers ? await helpers.review(`chrome:${id}`).state() : { status: "unavailable" }, { headers: { ...HEADERS, "Cache-Control": "no-store" } });
  }

  if (pathname === "/api/search") {
    if (request.method !== "GET") return problem(405, "Only GET is supported.", { Allow: "GET" });
    if (!(await env.LOOKUPS.limit({ key: `popular ${network(request.headers.get("CF-Connecting-IP"))}` })).success) return slowDown();
    return Response.json({ chrome: book ? await book.status() : null }, { headers: { ...HEADERS, "Cache-Control": "no-store" } });
  }
  const finding = /^\/api\/search\/(chrome|edge)$/.exec(pathname);
  if (finding) return (await refuse(request, env, "search", hostname)) ?? search(finding[1]!, searchParams.get("q") ?? "", book, await visitorCode(network(request.headers.get("CF-Connecting-IP")), env.TURNSTILE_SECRET));

  const route = /^\/api\/(package|listing)\/(chrome|edge)\/([a-p]{32})$/.exec(pathname);
  if (!route) return problem(404, "Not found.");
  const refused = await refuse(request, env, route[1]!, hostname);
  if (refused) return refused;

  const [, kind, storeName, id] = route as unknown as [string, "package" | "listing", keyof typeof STORES, string];
  const store = STORES[storeName];
  try {
    if (kind === "listing") {
      const response = await fetchFrom(store.listing(id), store.hosts);
      if (!response.ok) {
        await response.body?.cancel();
        return problem(404, "The store has no public listing for this ID.");
      }
      const listing = storeName === "chrome" ? readChromeListing(await response.text(), id) : readEdgeListing(await response.json(), id);
      return Response.json(listing, { headers: { ...HEADERS, "Cache-Control": "private, max-age=300" } });
    }

    const response = await fetchFrom(store.package(id), store.hosts);
    if (response.status === 204 || response.status === 404) {
      await response.body?.cancel();
      return problem(404, "The store has no public package for this ID. It may be removed, private or in another store.");
    }
    if (!response.ok || !response.body) {
      await response.body?.cancel();
      return problem(502, `The store answered with HTTP ${response.status}.`);
    }
    // Both stores always send a length. Without one there is no way to hold a download to the limit.
    const rawLength = response.headers.get("Content-Length")?.trim() ?? "";
    const length = /^\d+$/.test(rawLength) ? Number(rawLength) : 0;
    if (!Number.isSafeInteger(length) || length <= 0) {
      await response.body.cancel();
      return problem(502, "The store did not say how large the package is.");
    }
    if (length > MAX_PACKAGE) {
      await response.body.cancel();
      return problem(413, "This package is over 200 MB. Download it yourself and drop the file in.");
    }
    // Waited for, so the page finds the review under way when it looks. A problem here must never stop the download.
    if (helpers && storeName === "chrome") await reviewScanned(id, packageVersion(response.url), env, helpers, network(request.headers.get("CF-Connecting-IP"))).catch(() => undefined);
    return new Response(response.body, {
      headers: {
        ...HEADERS,
        // Not the CRX media type, which would make Chrome try to install it.
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename="${id}.crx"`,
        "Cache-Control": "private, no-store",
        "Content-Length": String(length),
      },
    });
  } catch {
    return problem(502, "The store could not be reached. Try again shortly.");
  }
}

