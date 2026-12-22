/** Pulls a few public facts from store listings. Best effort: a missing field is left out, never guessed. */
import type { StoreListing } from "../src/engine/types";

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", nbsp: " " };
const clean = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&(#?\w+);/g, (whole, name: string) => ENTITIES[name] ?? whole)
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
  const users = html.indexOf(">users</span>");
  const rating = html.indexOf('aria-label="Average rating ');
  const heading = html.indexOf("<h1");
  const fields = {
    name: heading < 0 ? undefined : clean(/^<h1[^>]*>([\s\S]*?)<\/h1>/.exec(html.slice(heading, heading + 600))?.[1] ?? "") || undefined,
    publisher: after("Offered by"),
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
  return {
    store: "edge",
    url: `https://microsoftedge.microsoft.com/addons/detail/${id}`,
    ...defined({
      name: text(d.name),
      publisher: text(d.developer),
      users: typeof d.activeInstallCount === "number" ? d.activeInstallCount.toLocaleString("en-AU") : undefined,
      rating: typeof d.averageRating === "number" && d.averageRating > 0 ? d.averageRating.toFixed(1) : undefined,
      updated: Number.isNaN(seconds) ? undefined : new Date(seconds).toISOString().slice(0, 10),
    }),
  };
}

function defined<T extends Record<string, string | undefined>>(fields: T): { [K in keyof T]?: string } {
  return Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined)) as { [K in keyof T]?: string };
}
