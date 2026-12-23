/** What a search by name returns, whichever store it came from. */
import type { Store } from "./lookup";
import { fits, list, maybe, object, one } from "./shape";

export interface Found {
  store: Store;
  id: string;
  name: string;
  publisher?: string | null;
  users?: number | null;
  /** Out of five. */
  rating?: number | null;
}
export interface SearchResults {
  results: Found[];
  /** The list of names is still being gathered, so some extensions may be missing. */
  building?: boolean | null;
}

export const SEARCH_RESULTS = object({
  results: list(object({ store: one("chrome", "edge", "firefox"), id: "string", name: "string", publisher: maybe("string"), users: maybe("number"), rating: maybe("number") })),
  building: maybe("boolean"),
});
export const MAX_QUERY = 80;

/** Checked in the page as well, because an ID from here goes straight into a lookup. */
export function readResults(value: unknown): SearchResults | null {
  if (!fits(value, SEARCH_RESULTS)) return null;
  const found = value as SearchResults;
  return { ...found, results: found.results.filter((r) => r.store === "firefox" || /^[a-p]{32}$/.test(r.id)) };
}
