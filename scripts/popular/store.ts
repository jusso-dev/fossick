/** Reads the public listing data that Chrome Web Store pages carry. Only pages its robots.txt allows are fetched. */
import { setTimeout as sleep } from "node:timers/promises";

export { readListings, type Listed } from "../../worker/listing";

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

/** Runs a few jobs at once. Slow on purpose, to be a polite guest. */
export async function pool<T>(items: T[], size: number, job: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) await job(item);
  }));
}
