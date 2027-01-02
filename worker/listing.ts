/** Pulls a few public facts from store listings. Best effort: a missing field is left out, never guessed. */
import type { StoreListing } from "../src/engine/types";

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ndash: "–", mdash: "—" };
function decodeEntity(whole: string, name: string): string {
  const low = name.toLowerCase();
  if (Object.hasOwn(ENTITIES, low)) return ENTITIES[low]!;
  const m = /^#(?:x([0-9a-f]{1,6})|(\d{1,7}))$/i.exec(name);
  if (!m) return whole;
  const code = m[1] ? Number.parseInt(m[1], 16) : Number.parseInt(m[2]!, 10);
  if (!Number.isFinite(code) || code < 0x20 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return whole;
  return String.fromCodePoint(code);
}
const clean = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&(#?\w+);/g, decodeEntity)
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200);

/** The Chrome Web Store has no public API, so this reads labels from the page, using small slices to stay fast. */
export function readChromeListing(html: string, id: string): StoreListing {
  const after = (label: string) => {
    const at = html.indexOf(`>${label}</div>`);
    if (at < 0) return undefined;
    const value = /^<div[^>]*>([\s\S]*?)<\/div>/.exec(html.slice(at + label.length + 7, at + label.length + 700));
    return value ? clean(value[1]!) || undefined : undefined;
  };
  // Many listings leave out "Offered by". Those of registered traders often start with the company's name and a line break.
  const developer = () => {
    const at = html.indexOf(">Developer</div>");
    const name = at < 0 ? null : /^>Developer<\/div><div[^>]*><div[^>]*>([^<\n]+)<br/.exec(html.slice(at, at + 600))?.[1];
    return name ? clean(name) || undefined : undefined;
  };
  const users = html.indexOf(">users</span>");
  const rating = html.indexOf('aria-label="Average rating ');
  const heading = html.indexOf("<h1");
  const fields = {
    name: heading < 0 ? undefined : clean(/^<h1[^>]*>([\s\S]*?)<\/h1>/.exec(html.slice(heading, heading + 600))?.[1] ?? "") || undefined,
    publisher: after("Offered by") ?? developer(),
    updated: after("Updated"),
    users: users < 0 ? undefined : />([\d.,]+[KMB]?\+?)<\/span><span[^>]*$/.exec(html.slice(Math.max(0, users - 200), users))?.[1],
    rating: rating < 0 ? undefined : /rating ([\d.]+) out of 5/.exec(html.slice(rating, rating + 80))?.[1],
  };
  return { store: "chrome", url: `https://chromewebstore.google.com/detail/${id}`, ...defined(fields) };
}

export function readEdgeListing(json: unknown, id: string): StoreListing {
  const d = (typeof json === "object" && json !== null ? json : {}) as Record<string, unknown>;
  const text = (v: unknown) => (typeof v === "string" && v ? v.slice(0, 200) : undefined);
  const seconds = typeof d.lastUpdateDate === "number" ? d.lastUpdateDate * 1000 : typeof d.lastUpdateDate === "string" ? Date.parse(d.lastUpdateDate) : Number.NaN;
  const date = new Date(seconds);
  return {
    store: "edge",
    url: `https://microsoftedge.microsoft.com/addons/detail/${id}`,
    ...defined({
      name: text(d.name),
      publisher: text(d.developer),
      users: typeof d.activeInstallCount === "number" && Number.isFinite(d.activeInstallCount) ? d.activeInstallCount.toLocaleString("en-AU") : undefined,
      rating: typeof d.averageRating === "number" && Number.isFinite(d.averageRating) && d.averageRating > 0 ? d.averageRating.toFixed(1) : undefined,
      updated: Number.isNaN(date.getTime()) ? undefined : date.toISOString().slice(0, 10),
    }),
  };
}

function defined<T extends Record<string, string | undefined>>(fields: T): { [K in keyof T]?: string } {
  return Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined)) as { [K in keyof T]?: string };
}

export interface Listed {
  id: string;
  name: string;
  users: number;
  rating: number | null;
  /** How many people rated it. Breaks ties, because the store rounds user counts. */
  ratings: number;
  version: string;
  category: string;
  theme: boolean;
  /** The website its publisher has proved is theirs. */
  site: string | null;
}

function hostOf(url: unknown): string | null {
  try {
    return typeof url === "string" ? new URL(url).hostname.replace(/^www\./, "").slice(0, 200) || null : null;
  } catch {
    return null;
  }
}

/** Every extension described anywhere on a Chrome store page: the subject, and the related ones beside it. */
export function readListings(html: string): Listed[] {
  const found = new Map<string, Listed>();
  for (const m of html.matchAll(/AF_initDataCallback\(\{key: '[^']+', hash: '[^']*', data:([\s\S]*?), sideChannel: \{\}\}\);/g)) {
    let data: unknown;
    try {
      data = JSON.parse(m[1]!);
    } catch {
      continue;
    }
    const stack: unknown[] = [data];
    while (stack.length) {
      const a = stack.pop();
      if (!Array.isArray(a)) continue;
      if (typeof a[0] === "string" && /^[a-p]{32}$/.test(a[0]) && typeof a[2] === "string" && typeof a[14] === "number") {
        let version = "";
        try {
          version = String((JSON.parse(String(a[18])) as { version?: unknown }).version ?? "");
        } catch {
          // Some entries carry no manifest. The version is read from the package instead.
        }
        found.set(a[0], { id: a[0], name: a[2], users: a[14], rating: typeof a[3] === "number" ? a[3] : null, ratings: typeof a[4] === "number" ? a[4] : 0, version, category: Array.isArray(a[11]) ? String(a[11][0] ?? "") : "", theme: a[12] === 2, site: hostOf(a[7]) });
      }
      stack.push(...a);
    }
  }
  return [...found.values()];
}
