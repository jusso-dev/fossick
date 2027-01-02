/** Fetches packages from the stores. Mozilla allows this straight from the page. Google and Microsoft go through /api. */
import type { Source } from "../engine/analyse";
import type { Target } from "../engine/lookup";
import { storeFetch } from "./gate";
import { obj, str } from "../engine/manifest";
import type { StoreListing } from "../engine/types";

type Progress = { onBytes: (n: number) => void; onNote: (text: string) => void };

async function download(response: Response, onBytes: (n: number) => void): Promise<Blob> {
  if (!response.ok) {
    const body = response.headers.get("Content-Type")?.includes("json") ? obj(await response.json().catch(() => null)) : {};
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

function isAmoUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && u.hostname === "addons.mozilla.org" && !u.username && !u.password;
  } catch {
    return false;
  }
}

async function fromFirefox(id: string, onBytes: (n: number) => void): Promise<Source> {
  const response = await fetch(`https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(id)}/?lang=en-US`, { credentials: "omit" });
  if (response.status === 404) throw new Error("Firefox Add-ons has no public listing for this add-on.");
  if (!response.ok) throw new Error(`Firefox Add-ons answered with HTTP ${response.status}.`);
  const addon = obj(await response.json().catch(() => null));
  const file = obj(obj(addon.current_version).file);
  const url = str(file.url);
  if (!isAmoUrl(url)) throw new Error("Firefox Add-ons did not provide a download for this add-on.");
  const blob = await download(await fetch(url, { credentials: "omit" }), onBytes);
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

export async function fetchTarget({ store, id }: Target, { onBytes, onNote }: Progress): Promise<Source> {
  if (store === "firefox") return fromFirefox(id, onBytes);
  const controller = new AbortController();
  const listing = storeFetch(`/api/listing/${store}/${id}`, () => {}, { signal: controller.signal })
    .then(async (r) => (r.ok ? ((await r.json().catch(() => null)) as StoreListing | null) : null))
    .catch(() => null);
  try {
    const blob = await download(await storeFetch(`/api/package/${store}/${id}`, onNote), onBytes);
    return { kind: "file", name: `${id}.crx`, blob, listing: await listing };
  } catch (e) {
    controller.abort();
    throw e;
  }
}
