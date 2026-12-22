/**
 * The back end. It does what a page can't: fetch packages from stores that don't let web pages read them, ask Claude for
 * a second opinion on published code, and look addresses up in threat intelligence sources. Packages pass through
 * untouched and are not kept. The main analysis still happens in the visitor's browser.
 *
 * Routes: POST /api/pass swaps a Turnstile token for a short-lived pass. GET /api/package and /api/listing need one.
 * GET /api/popular serves the results of the daily check, which are public files made by a GitHub workflow.
 * GET /api/review shows a saved AI review and POST asks for one. POST /api/addresses checks hosts. Both posts need a pass.
 */
import { area, checkPass, issuePass, network, PASS_SECONDS, solvedChallenge, visitorCode } from "./gate";
import { CHECKS_EACH, DAILY_BUDGET, QUOTAS, REVIEWS_EACH } from "./budget";
import { checkAddresses, isPublicHost, MAX_HOSTS, type IntelKeys, type Wanted } from "./intel";
import type { Ledger, Review } from "./objects";
import { readChromeListing, readEdgeListing } from "./listing";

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

async function newPass(request: Request, env: Env, hostname: string): Promise<Response> {
  if (request.method !== "POST") return problem(405, "Only POST is supported.", { Allow: "POST" });
  const ip = request.headers.get("CF-Connecting-IP");
  const net = network(ip);
  if (!(await env.PASSES.limit({ key: net })).success) return slowDown();
  if (Number(request.headers.get("Content-Length") ?? Number.POSITIVE_INFINITY) > 4096) return problem(413, "That request is too large.");
  const body = (await request.json().catch(() => null)) as { token?: unknown } | null;
  if (!(await solvedChallenge(body?.token, { secret: env.TURNSTILE_SECRET, hostname, ip }))) return problem(403, "The bot check did not pass. Try again.");
  return Response.json({ pass: await issuePass({ secret: env.TURNSTILE_SECRET, hostname, net }), seconds: PASS_SECONDS }, { headers: { ...HEADERS, "Cache-Control": "no-store" } });
}

/** Follows redirects by hand so a store can never send this Worker to a host that isn't on the list. */
export async function fetchFrom(url: string, hosts: RegExp, headers: Record<string, string> = {}): Promise<Response> {
  let next = new URL(url);
  for (let hop = 0; hop < 6; hop++) {
    // Microsoft's download servers only offer plain HTTP. That is safe here because the page only accepts a file signed by the store.
    const secure = next.protocol === "https:" || (next.protocol === "http:" && next.hostname.endsWith(".dl.delivery.mp.microsoft.com"));
    if (!secure || next.port || !hosts.test(next.hostname)) throw new Error("Unexpected redirect");
    // The timeout covers waiting for the store to answer, not the download itself, which can be large.
    const waiting = new AbortController();
    const timer = setTimeout(() => waiting.abort(), 20_000);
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
    if (!response.ok || !response.body) return problem(404, "There are no results for this yet.");
    return new Response(response.body, { headers: { ...HEADERS, "Content-Type": "application/json", "Cache-Control": "public, max-age=900" } });
  } catch {
    return problem(502, "The daily results could not be loaded. Try again shortly.");
  }
}

async function aiReview(request: Request, env: Env, helpers: Helpers | null, store: "chrome" | "firefox", id: string, who: { hostname: string; net: string }): Promise<Response> {
  const reply = (body: object, status = 200) => Response.json(body, { status, headers: { ...HEADERS, "Cache-Control": "no-store" } });
  if (!helpers) return reply({ status: "unavailable" });
  const review = helpers.review(`${store}:${id}`);
  if (request.method === "GET") return reply(await review.state());
  const state = await review.state();
  if (state.status === "running") return reply(state);
  if (!(await checkPass(request.headers.get("X-Fossick-Pass"), { secret: env.TURNSTILE_SECRET, ...who }))) return problem(401, "A quick bot check is needed first.", {}, { sitekey: env.TURNSTILE_SITEKEY });
  const version = new URL(request.url).searchParams.get("version")?.slice(0, 60);
  if (state.status === "done" && (!version || state.review.version === version)) return reply(state);
  if (state.status === "failed" && Date.now() - state.at < 60_000) return reply(state);
  if (!(await helpers.ledger.take(`review ${await visitorCode(who.net, env.TURNSTILE_SECRET)}`, REVIEWS_EACH))) return problem(429, `You have started ${REVIEWS_EACH} AI reviews today, which is the limit for one person. Reviews that already exist can still be read.`);
  return reply(await review.begin({ store, id, limit: DAILY_BUDGET }, version));
}

async function addresses(request: Request, env: Env, helpers: Helpers | null, who: { hostname: string; net: string }): Promise<Response> {
  if (!helpers) return problem(404, "Address checks are not available on this copy of Fossick.");
  if (!(await checkPass(request.headers.get("X-Fossick-Pass"), { secret: env.TURNSTILE_SECRET, ...who }))) return problem(401, "A quick bot check is needed first.", {}, { sitekey: env.TURNSTILE_SITEKEY });
  if (Number(request.headers.get("Content-Length") ?? Number.POSITIVE_INFINITY) > 20_000) return problem(413, "That request is too large.");
  const body = (await request.json().catch(() => null)) as { hosts?: unknown } | null;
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

export async function handle(request: Request, env: Env, helpers: Helpers | null = null): Promise<Response> {
  const { pathname, hostname } = new URL(request.url);
  // Other websites have no business using this as their download proxy.
  const site = request.headers.get("Sec-Fetch-Site");
  if (site && site !== "same-origin") return problem(403, "This address only serves the Fossick app.");
  if (pathname === "/api/pass") return newPass(request, env, hostname);

  const daily = /^\/api\/popular(?:\/([a-p]{32}|results))?$/.exec(pathname);
  if (daily) {
    if (request.method !== "GET") return problem(405, "Only GET is supported.", { Allow: "GET" });
    if (!(await env.LOOKUPS.limit({ key: `popular ${network(request.headers.get("CF-Connecting-IP"))}` })).success) return slowDown();
    return popular(daily[1], env);
  }

  const opinion = /^\/api\/(?:review\/(?:(chrome)\/([a-p]{32})|(firefox)\/([\w@{}.+%-]{1,120}))|(addresses))$/.exec(pathname);
  if (opinion) {
    const net = network(request.headers.get("CF-Connecting-IP"));
    if (!["GET", "POST"].includes(request.method) || (opinion[5] && request.method !== "POST")) return problem(405, "That method is not supported.", { Allow: opinion[5] ? "POST" : "GET, POST" });
    if (!(await env.LOOKUPS.limit({ key: `${opinion[5] ?? `review ${request.method}`} ${net}` })).success) return slowDown();
    if (opinion[5]) return addresses(request, env, helpers, { hostname, net });
    const id = opinion[2] ?? decodeURIComponent(opinion[4]!);
    if (opinion[3] && !/^[\w@{}.+-]{1,100}$/.test(id)) return problem(404, "Not found.");
    return aiReview(request, env, helpers, (opinion[1] ?? opinion[3]) as "chrome" | "firefox", id, { hostname, net });
  }

  const route = /^\/api\/(package|listing)\/(chrome|edge)\/([a-p]{32})$/.exec(pathname);
  if (!route) return problem(404, "Not found.");
  if (request.method !== "GET") return problem(405, "Only GET is supported.", { Allow: "GET" });

  const ip = request.headers.get("CF-Connecting-IP");
  const net = network(ip);
  if (!(await env.LOOKUPS.limit({ key: `${route[1]} ${net}` })).success) return slowDown();
  if (!(await checkPass(request.headers.get("X-Fossick-Pass"), { secret: env.TURNSTILE_SECRET, hostname, net }))) {
    return problem(401, "A quick bot check is needed first.", {}, { sitekey: env.TURNSTILE_SITEKEY });
  }
  if (!(await env.AREA.limit({ key: area(ip) })).success) return slowDown();
  // Checked last, so only visitors who passed the bot check can use up the shared allowance.
  if (!(await env.EVERYONE.limit({ key: "all" })).success) return slowDown();

  const [, kind, storeName, id] = route as unknown as [string, "package" | "listing", keyof typeof STORES, string];
  const store = STORES[storeName];
  try {
    if (kind === "listing") {
      const response = await fetchFrom(store.listing(id), store.hosts);
      if (!response.ok) return problem(404, "The store has no public listing for this ID.");
      const listing = storeName === "chrome" ? readChromeListing(await response.text(), id) : readEdgeListing(await response.json(), id);
      return Response.json(listing, { headers: { ...HEADERS, "Cache-Control": "private, max-age=300" } });
    }

    const response = await fetchFrom(store.package(id), store.hosts);
    if (response.status === 204 || response.status === 404) return problem(404, "The store has no public package for this ID. It may be removed, private or in another store.");
    if (!response.ok || !response.body) return problem(502, `The store answered with HTTP ${response.status}.`);
    // Both stores always send a length. Without one there is no way to hold a download to the limit.
    const length = Number(response.headers.get("Content-Length") ?? 0);
    if (!length) {
      await response.body.cancel();
      return problem(502, "The store did not say how large the package is.");
    }
    if (length > MAX_PACKAGE) {
      await response.body.cancel();
      return problem(413, "This package is over 200 MB. Download it yourself and drop the file in.");
    }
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

