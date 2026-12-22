/**
 * Who may use the lookups. A visitor solves one Turnstile check and gets a pass: an expiry time signed together with
 * the site's hostname and the visitor's network. Nothing is stored, here or in a cookie. The page holds the pass in
 * memory and sends it with each lookup.
 */

/** Cloudflare's published test keys. They accept anyone, so they only count on this computer. */
export const TEST_SITEKEY = "1x00000000000000000000AA";
export const TEST_SECRET = "1x0000000000000000000000000000000AA";

export const ACTION = "lookup";
export const PASS_SECONDS = 15 * 60;
const LOCAL = new Set(["localhost", "127.0.0.1"]);
const encoder = new TextEncoder();

/** The first groups of an IPv6 address, written one way only, or null for IPv4. */
function prefix(ip: string, size: number): string | null {
  if (!ip.includes(":")) return null;
  const [head = "", tail] = ip.toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = tail === undefined ? left : [...left, ...Array<string>(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return `${groups.slice(0, size).map((g) => g.replace(/^0+(?=.)/, "")).join(":")}::/${size * 16}`;
}
const unmapped = (ip: string) => /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1] ?? ip;

/**
 * The key for passes and per-visitor limits. One IPv6 customer controls at least a /64, which is billions of
 * addresses, so limiting single IPv6 addresses would limit nobody.
 */
export function network(ip: string | null): string {
  if (!ip) return "unknown";
  return prefix(unmapped(ip), 4) ?? unmapped(ip);
}

/** A wider block. Many home connections get hundreds of /64s, all inside one /48. */
export function area(ip: string | null): string {
  if (!ip) return "unknown";
  return prefix(unmapped(ip), 3) ?? `${unmapped(ip).split(".").slice(0, 3).join(".")}.0/24`;
}

/** True only for a fresh Turnstile token made by this site for this purpose. Any doubt or failure is a no. */
export async function solvedChallenge(token: unknown, options: { secret: string; hostname: string; ip: string | null }): Promise<boolean> {
  const { secret, hostname, ip } = options;
  if (typeof token !== "string" || !token || token.length > 2048 || !secret) return false;
  const testing = secret === TEST_SECRET;
  if (testing && !LOCAL.has(hostname)) return false;
  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: new URLSearchParams({ secret, response: token, ...(ip ? { remoteip: ip } : {}) }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) return false;
    const result = (await response.json()) as { success?: unknown; action?: unknown; hostname?: unknown };
    // Test keys answer with a fixed hostname and no action.
    return result.success === true && (testing || (result.action === ACTION && result.hostname === hostname));
  } catch {
    return false;
  }
}

/** Stands in for a visitor when counting a daily allowance. It can't be turned back into an address, and changes daily. */
export async function visitorCode(net: string, secret: string, day = new Date().toISOString().slice(0, 10)): Promise<string> {
  const code = new Uint8Array(await crypto.subtle.sign("HMAC", await keyFrom(`visitor:${secret}`), encoder.encode(`${day}|${net}`)));
  return Array.from(code.subarray(0, 12), (b) => b.toString(16).padStart(2, "0")).join("");
}

const keyFrom = (secret: string) => crypto.subtle.importKey("raw", encoder.encode(`fossick-pass-v1:${secret}`), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
const message = (expires: number, hostname: string, net: string) => encoder.encode(`${expires}|${hostname}|${net}`);

export async function issuePass(options: { secret: string; hostname: string; net: string; now?: number }): Promise<string> {
  const expires = Math.floor((options.now ?? Date.now()) / 1000) + PASS_SECONDS;
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", await keyFrom(options.secret), message(expires, options.hostname, options.net)));
  return `${expires}.${Array.from(signature, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export async function checkPass(pass: string | null, options: { secret: string; hostname: string; net: string; now?: number }): Promise<boolean> {
  const m = /^(\d{10})\.([0-9a-f]{64})$/.exec(pass ?? "");
  if (!m || !options.secret) return false;
  const expires = Number(m[1]);
  const now = (options.now ?? Date.now()) / 1000;
  if (expires <= now || expires > now + PASS_SECONDS + 5) return false;
  const signature = Uint8Array.from(m[2]!.match(/../g)!, (h) => Number.parseInt(h, 16));
  return crypto.subtle.verify("HMAC", await keyFrom(options.secret), signature, message(expires, options.hostname, options.net));
}
