/**
 * Finds the most used extensions. The Chrome Web Store publishes user counts but no ranking, so this starts from every
 * category page and follows related extensions outward from the popular ones until nothing new turns up.
 * Extensions that arrive with other software are rarely linked from anywhere, so the saved list also acts as a set of
 * starting points and can be added to by hand.
 * Writes scripts/popular/candidates.json, which the daily check ranks by current user count.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { CATEGORIES, detailUrl, get, pool, readListings, type Listed } from "./store";

const FILE = new URL("./candidates.json", import.meta.url);
/** Follow extensions with at least this many users. The hundredth place sits well above it. */
const FOLLOW = Number(process.env.FOLLOW ?? 1_000_000);
const deadline = Date.now() + Number(process.env.SECONDS ?? 600) * 1000;

const known = new Map<string, Listed>();
const visited = new Set<string>();
if (existsSync(FILE)) for (const id of JSON.parse(readFileSync(FILE, "utf8")) as string[]) known.set(id, { id, name: "", users: FOLLOW, rating: null, ratings: 0, version: "", category: "", theme: false, site: null });

const read = async (url: string) => {
  try {
    const response = await get(url);
    if (response.ok) for (const item of readListings(await response.text())) known.set(item.id, item);
  } catch (e) {
    console.warn(`${url}: ${(e as Error).message}`);
  }
};
await pool(CATEGORIES, 4, read);
console.log(`${known.size} extensions on category pages`);
for (let round = 1; Date.now() < deadline; round++) {
  const next = [...known.values()].filter((x) => x.users >= FOLLOW && !visited.has(x.id)).sort((a, b) => b.users - a.users).slice(0, 60);
  if (!next.length) break;
  await pool(next, 6, async ({ id }) => {
    visited.add(id);
    await read(detailUrl(id));
  });
  console.log(`round ${round}: ${visited.size} read, ${known.size} known, ${[...known.values()].filter((x) => x.users >= FOLLOW).length} above the line`);
}
const popular = [...known.values()].filter((x) => x.users >= FOLLOW && x.name).sort((a, b) => b.users - a.users || b.ratings - a.ratings);
writeFileSync(FILE, JSON.stringify(popular.map((x) => x.id), null, 1) + "\n");
console.log(popular.slice(0, 100).map((x, i) => `${i + 1}\t${x.users}\t${x.name.slice(0, 50)}\t${x.version}`).join("\n"));
console.log(`${popular.length} candidates saved`);
