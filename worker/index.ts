/**
 * The back end. It exists for one reason: the Chrome and Edge stores don't let web pages read their downloads, so
 * something outside the page has to fetch them. It passes the package through untouched and keeps nothing. All analysis
 * happens in the visitor's browser, which also checks the store's signature on what it received.
 */
import { readChromeListing, readEdgeListing } from "./listing";

export interface Env {
  LOOKUPS: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

const MAX_PACKAGE = 200 * 1024 * 1024;

const STORES = {
  chrome: {
    package: (id: string) => `https://clients2.google.com/service/update2/crx?response=redirect&prodversion=9999.0&acceptformat=crx2,crx3&x=id%3D${id}%26uc`,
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

const problem = (status: number, message: string, extra: Record<string, string> = {}) => Response.json({ error: message }, { status, headers: { ...HEADERS, "Cache-Control": "no-store", ...extra } });

/** Follows redirects by hand so a store can never send this Worker to a host that isn't on the list. */
async function fetchFrom(url: string, hosts: RegExp): Promise<Response> {
  let next = new URL(url);
  for (let hop = 0; hop < 6; hop++) {
    if (!/^https?:$/.test(next.protocol) || next.port || !hosts.test(next.hostname)) throw new Error("Unexpected redirect");
    // The timeout covers waiting for the store to answer, not the download itself, which can be large.
    const waiting = new AbortController();
    const timer = setTimeout(() => waiting.abort(), 20_000);
    const response = await fetch(next, { redirect: "manual", headers: { "Accept-Language": "en" }, signal: waiting.signal }).finally(() => clearTimeout(timer));
    const location = response.headers.get("Location");
    if (response.status < 300 || response.status > 399 || !location) return response;
    await response.body?.cancel();
    next = new URL(location, next);
  }
  throw new Error("Too many redirects");
}

export async function handle(request: Request, env: Env): Promise<Response> {
  const route = /^\/api\/(package|listing)\/(chrome|edge)\/([a-p]{32})$/.exec(new URL(request.url).pathname);
  if (!route) return problem(404, "Not found.");
  if (request.method !== "GET") return problem(405, "Only GET is supported.", { Allow: "GET" });
  // Other websites have no business using this as their download proxy.
  const site = request.headers.get("Sec-Fetch-Site");
  if (site && site !== "same-origin") return problem(403, "This address only serves the Fossick app.");

  const { success } = await env.LOOKUPS.limit({ key: request.headers.get("CF-Connecting-IP") ?? "local" });
  if (!success) return problem(429, "Too many lookups in a short time. Wait a minute and try again.", { "Retry-After": "60" });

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
    const length = Number(response.headers.get("Content-Length") ?? 0);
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
        ...(length ? { "Content-Length": String(length) } : {}),
      },
    });
  } catch {
    return problem(502, "The store could not be reached. Try again shortly.");
  }
}

export default { fetch: handle };
