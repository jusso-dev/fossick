/** Fetches packages from the stores. Mozilla allows this straight from the page. Google and Microsoft go through /api. */
import type { Source } from "../engine/analyse";
import type { Target } from "../engine/lookup";
import { obj, str } from "../engine/manifest";
import type { StoreListing } from "../engine/types";

async function download(url: string, onBytes: (n: number) => void): Promise<Blob> {
  const response = await fetch(url, { credentials: "omit" });
  if (!response.ok) {
    const body = response.headers.get("Content-Type")?.includes("json") ? obj(await response.json()) : {};
    throw new Error(str(body.error) || `The download failed with HTTP ${response.status}.`);
  }
  if (!response.body) return response.blob();
  const reader = response.body.getReader();
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    onBytes((bytes += value.length));
  }
  return new Blob(parts);
}

async function fromFirefox(id: string, onBytes: (n: number) => void): Promise<Source> {
  const response = await fetch(`https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(id)}/?lang=en-US`, { credentials: "omit" });
  if (response.status === 404) throw new Error("Firefox Add-ons has no public listing for this add-on.");
  if (!response.ok) throw new Error(`Firefox Add-ons answered with HTTP ${response.status}.`);
  const addon = obj(await response.json());
  const file = obj(obj(addon.current_version).file);
  const url = str(file.url);
  if (!url.startsWith("https://addons.mozilla.org/")) throw new Error("Firefox Add-ons did not provide a download for this add-on.");
  const blob = await download(url, onBytes);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", await blob.arrayBuffer()));
  const hash = `sha256:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
  if (str(file.hash) && str(file.hash) !== hash) throw new Error("The download does not match the checksum Mozilla published for it.");
  const rating = obj(addon.ratings).average;
  const slug = str(addon.slug) || id;
  const listing: StoreListing = {
    store: "firefox",
    url: `https://addons.mozilla.org/firefox/addon/${encodeURIComponent(slug)}/`,
    ...(typeof addon.average_daily_users === "number" ? { users: addon.average_daily_users.toLocaleString("en-AU") } : {}),
    ...(typeof rating === "number" && rating > 0 ? { rating: rating.toFixed(1) } : {}),
    ...(str(addon.last_updated) ? { updated: str(addon.last_updated).slice(0, 10) } : {}),
    ...(Array.isArray(addon.authors) && str(obj(addon.authors[0]).name) ? { publisher: str(obj(addon.authors[0]).name) } : {}),
  };
  return { kind: "file", name: `${slug}.xpi`, blob, listing };
}

export async function fetchTarget({ store, id }: Target, onBytes: (n: number) => void): Promise<Source> {
  if (store === "firefox") return fromFirefox(id, onBytes);
  const listing = fetch(`/api/listing/${store}/${id}`)
    .then(async (r) => (r.ok ? ((await r.json()) as StoreListing) : null))
    .catch(() => null);
  const blob = await download(`/api/package/${store}/${id}`, onBytes);
  return { kind: "file", name: `${id}.crx`, blob, listing: await listing };
}
