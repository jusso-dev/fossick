/** Match pattern classification: how much of the web a pattern reaches. */
import type { HostScope } from "./types";

/** Sites where reading the page exposes mail, money, code or identity. Suffix match on the registrable name. */
const SENSITIVE: [string, string][] = [
  ["accounts.google.com", "Google sign-in"],
  ["mail.google.com", "Gmail"],
  ["drive.google.com", "Google Drive"],
  ["docs.google.com", "Google Docs"],
  ["admin.google.com", "Google Workspace admin"],
  ["console.cloud.google.com", "Google Cloud"],
  ["google.com", "Google"],
  ["login.microsoftonline.com", "Microsoft sign-in"],
  ["login.live.com", "Microsoft sign-in"],
  ["outlook.office.com", "Outlook"],
  ["outlook.office365.com", "Outlook"],
  ["outlook.live.com", "Outlook"],
  ["office.com", "Microsoft 365"],
  ["sharepoint.com", "SharePoint"],
  ["portal.azure.com", "Azure"],
  ["aws.amazon.com", "AWS"],
  ["okta.com", "Okta"],
  ["github.com", "GitHub"],
  ["gitlab.com", "GitLab"],
  ["slack.com", "Slack"],
  ["facebook.com", "Facebook"],
  ["instagram.com", "Instagram"],
  ["linkedin.com", "LinkedIn"],
  ["web.whatsapp.com", "WhatsApp"],
  ["paypal.com", "PayPal"],
  ["stripe.com", "Stripe"],
  ["my.gov.au", "myGov"],
  ["chatgpt.com", "ChatGPT"],
  ["claude.ai", "Claude"],
];

/** Second-level suffixes that behave like a top-level domain, so *.com.au is wide, not one site. */
const TWO_PART = /^(com|co|net|org|gov|edu|ac|or|ne|go)\.[a-z]{2}$/;

export interface HostMatch {
  scope: HostScope;
  host: string;
  sensitive?: string;
}

const isLocal = (h: string) =>
  h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || /^(127|10)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(h) || h === "[::1]" || h === "0.0.0.0";

export function classifyHost(pattern: string): HostMatch {
  if (pattern === "<all_urls>") return { scope: "all", host: "every site" };
  const m = /^(\*|[a-z][a-z0-9+.-]*):\/\/([^/]*)(\/.*)?$/i.exec(pattern);
  if (!m) return { scope: "invalid", host: pattern };
  const scheme = m[1]!.toLowerCase();
  if (scheme === "file") return { scope: "file", host: "local files" };
  if (scheme === "chrome-extension" || scheme === "moz-extension") return { scope: "local", host: m[2]! };
  const host = m[2]!.toLowerCase().replace(/:(\d+|\*)$/, "").replace(/([^.*])\.$/, "$1");
  if (host === "*" || host === "") return { scope: "all", host: "every site" };
  const bare = host.replace(/^\*\./, "");
  if (bare !== host && (!bare.includes(".") || TWO_PART.test(bare)) && !isLocal(bare)) return { scope: "wide", host: `every .${bare} site` };
  // Firefox allows a trailing wildcard, such as *://www.google.*/*
  if (bare.endsWith(".*")) return { scope: "wide", host: bare };
  if (isLocal(bare)) return { scope: "local", host: bare };
  const sensitive = SENSITIVE.find(([d]) => bare === d || bare.endsWith(`.${d}`) || (host !== bare && d.endsWith(`.${bare}`)))?.[1];
  return { scope: "site", host, ...(sensitive ? { sensitive } : {}) };
}

/** True for strings in MV2 "permissions" that are host patterns rather than API names. */
export const looksLikeHost = (s: string) => s === "<all_urls>" || s.includes("://");

const ORDER: HostScope[] = ["all", "wide", "file", "site", "local", "invalid"];
export const widest = (scopes: HostScope[]): HostScope => ORDER.find((s) => scopes.includes(s)) ?? "local";
export const isBroad = (s: HostScope) => s === "all" || s === "wide";
