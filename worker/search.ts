/** Search by name. Chrome comes from this site's own list, Edge from the store's search. The page asks Mozilla itself. */
import type { Found, SearchResults } from "../src/engine/search";
import { fetchFrom, STORES } from "./handle";
import { readChromeListing, readEdgeListing, readListings, type Listed } from "./listing";
import type { Named } from "./names";

export interface Page {
  listed: Listed[];
  subject: { id: string; publisher: string | null };
}
export interface Book {
  /** Matches, and which of their pages are worth reading before showing them. */
  find(query: string): Promise<{ found: Named[]; toRead: string[]; building: boolean }>;
  learn(pages: Page[]): Promise<void>;
  /** Counts one search against a visitor's day, or refuses. */
  allow(visitor: string): Promise<boolean>;
  status(): Promise<{ names: number; building: boolean }>;
}

const SHOWN = 12;
/** How long to wait for a page that only adds detail to a match. */
const PATIENCE = 6_000;

/** One listing page: who publishes the extension, how many use it, and the same counts for related ones. */
export async function readPage(id: string): Promise<Page> {
  const response = await fetchFrom(STORES.chrome.listing(id), STORES.chrome.hosts, {}, PATIENCE);
  if (!response.ok) {
    await response.body?.cancel();
    if (response.status !== 404) throw new Error(`HTTP ${response.status}`);
    return { listed: [], subject: { id, publisher: null } };
  }
  const html = await response.text();
  return { listed: readListings(html), subject: { id, publisher: readChromeListing(html, id).publisher ?? null } };
}
export async function readPages(ids: string[]): Promise<Page[]> {
  return (await Promise.allSettled(ids.map(readPage))).flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
}

export async function searchChrome(query: string, book: Book): Promise<SearchResults> {
  let now = await book.find(query);
  // The first pages often name the popular extension that the copies are imitating, so a second look is worth it.
  for (let round = 0; round < 2 && now.toRead.length; round++) {
    const pages = await readPages(now.toRead);
    if (!pages.length) break;
    await book.learn(pages);
    now = await book.find(query);
  }
  return { results: now.found.slice(0, SHOWN).map(({ id, name, publisher, users, rating }): Found => ({ store: "chrome", id, name, publisher, users, rating })), building: now.building };
}

export async function searchEdge(query: string): Promise<SearchResults> {
  const url = `https://microsoftedge.microsoft.com/addons/v4/getfilteredorderedsearch?hl=en-US&gl=US&filteredCategories=Edge-Extensions&filteredAddon=1&filterFeaturedAddons=false&filteredRating=0&sortBy=Relevance&pgNo=1&Query=${encodeURIComponent(query)}`;
  // There is nothing to show without this answer, and it is sometimes slow, so it gets the usual longer wait.
  const response = await fetchFrom(url, STORES.edge.hosts);
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`HTTP ${response.status}`);
  }
  const { extensionList } = (await response.json()) as { extensionList?: unknown };
  const listed = (Array.isArray(extensionList) ? (extensionList as Record<string, unknown>[]) : []).filter((x) => typeof x?.crxId === "string" && /^[a-p]{32}$/.test(x.crxId) && typeof x.name === "string").slice(0, SHOWN);
  const results = await Promise.all(
    listed.map(async (x): Promise<Found> => {
      const id = x.crxId as string;
      const rating = typeof x.averageRating === "number" && x.averageRating > 0 ? x.averageRating : null;
      const found: Found = { store: "edge", id, name: (x.name as string).slice(0, 200), publisher: typeof x.developerName === "string" ? x.developerName.slice(0, 200) : null, users: null, rating };
      // The search always says zero users. The extension's own details have the real number.
      try {
        const details = await fetchFrom(STORES.edge.listing(id), STORES.edge.hosts, {}, PATIENCE);
        if (!details.ok) {
          await details.body?.cancel();
          return found;
        }
        const body: unknown = await details.json();
        const users = (body as { activeInstallCount?: unknown } | null)?.activeInstallCount;
        return { ...found, users: typeof users === "number" ? users : null, publisher: found.publisher ?? readEdgeListing(body, id).publisher ?? null };
      } catch {
        return found;
      }
    }),
  );
  return { results };
}
