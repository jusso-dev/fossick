/** Reads the public listing data that Chrome Web Store pages carry. Only pages its robots.txt allows are fetched. */
import { setTimeout as sleep } from "node:timers/promises";

export interface Listed {
  id: string;
  name: string;
  users: number;
  rating: number | null;
  /** How many people rated it. Breaks ties, because the store rounds user counts. */
  ratings: number;
  version: string;
  category: string;
}

const SITE = "https://chromewebstore.google.com";
export const CATEGORIES = [
  "productivity/communication", "productivity/developer", "productivity/education", "productivity/tools", "productivity/workflow",
  "lifestyle/art", "lifestyle/entertainment", "lifestyle/fun", "lifestyle/games", "lifestyle/household", "lifestyle/news", "lifestyle/shopping", "lifestyle/social", "lifestyle/travel", "lifestyle/well_being",
  "make_chrome_yours/accessibility", "make_chrome_yours/functionality", "make_chrome_yours/privacy",
].map((c) => `${SITE}/category/extensions/${c}?hl=en`).concat(`${SITE}/?hl=en`, `${SITE}/category/extensions?hl=en`);
export const detailUrl = (id: string) => `${SITE}/detail/${id}?hl=en`;

export async function get(url: string, tries = 3): Promise<Response> {
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetch(url, { headers: { "Accept-Language": "en", "User-Agent": "Mozilla/5.0 (compatible; FossickDailyCheck/1.0)" }, signal: AbortSignal.timeout(90_000) });
      if (response.status < 500 && response.status !== 429) return response;
      if (attempt === tries) return response;
    } catch (e) {
      if (attempt === tries) throw e;
    }
    await sleep(attempt * 4000);
  }
}

/** Every extension described anywhere on a store page: the subject, and the related ones beside it. */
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
        found.set(a[0], { id: a[0], name: a[2], users: a[14], rating: typeof a[3] === "number" ? a[3] : null, ratings: typeof a[4] === "number" ? a[4] : 0, version, category: Array.isArray(a[11]) ? String(a[11][0] ?? "") : "" });
      }
      stack.push(...a);
    }
  }
  return [...found.values()];
}

/** Runs a few jobs at once. Slow on purpose, to be a polite guest. */
export async function pool<T>(items: T[], size: number, job: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) await job(item);
  }));
}
