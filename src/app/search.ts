/** Finds extensions by name. Mozilla answers the page directly. Chrome and Edge go through Fossick's server. */
import type { Store } from "../engine/lookup";
import { obj, str } from "../engine/manifest";
import { readResults, type Found, type SearchResults } from "../engine/search";
import { storeFetch } from "./gate";

export interface Search {
  name: string;
  store: Store;
  /** What is happening, while there are no results yet. */
  note: string;
  results: Found[] | null;
  building?: boolean | null;
  problem?: string;
}

async function searchFirefox(name: string): Promise<SearchResults> {
  const response = await fetch(`https://addons.mozilla.org/api/v5/addons/search/?type=extension&app=firefox&page_size=12&lang=en-US&q=${encodeURIComponent(name)}`, { credentials: "omit" });
  if (!response.ok) throw new Error(`Firefox Add-ons answered with HTTP ${response.status}.`);
  const body = await response.json().catch(() => null);
  if (!body || typeof body !== "object") throw new Error("Firefox Add-ons sent an unreadable response. Try again shortly.");
  const { results } = obj(body);
  return {
    results: (Array.isArray(results) ? results : []).map(obj).flatMap((x): Found[] => {
      // Names come as text, or as one per language.
      const title = str(x.name) || str(obj(x.name)["en-US"]) || str(Object.values(obj(x.name)).find((v) => str(v)));
      const id = str(x.slug) || str(x.guid);
      if (!id || !title) return [];
      const rating = obj(x.ratings).average;
      return [{ store: "firefox", id, name: title, publisher: Array.isArray(x.authors) ? str(obj(x.authors[0]).name) || null : null, users: typeof x.average_daily_users === "number" ? x.average_daily_users : null, rating: typeof rating === "number" && rating > 0 ? rating : null }];
    }),
  };
}

export async function searchStore(store: Store, name: string, onNote: (text: string) => void): Promise<SearchResults> {
  if (store === "firefox") return searchFirefox(name);
  const response = await storeFetch(`/api/search/${store}?q=${encodeURIComponent(name)}`, onNote);
  const body: unknown = await response.json().catch(() => null);
  const found = response.ok ? readResults(body) : null;
  if (!found) throw new Error(str(obj(body).error) || "The search didn't work. Try again shortly.");
  return found;
}
