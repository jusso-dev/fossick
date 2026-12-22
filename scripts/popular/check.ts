/**
 * The daily check. Ranks the most used extensions by the store's own user counts, then analyses any whose version, or
 * whose rules here, changed since last time. Usage: tsx scripts/popular/check.ts <data folder>
 */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { TOOL } from "../../src/engine/analyse";
import { readResults, toJson, toResults } from "../../src/engine/format";
import { describeChange, readIndex, type PopularIndex, type PopularItem } from "../../src/engine/popular";
import type { Report, StoreListing } from "../../src/engine/types";
import { CATEGORIES, detailUrl, get, pool, readListings, type Listed } from "./store";

const run = promisify(execFile);
const root = new URL("../../", import.meta.url).pathname;
const out = process.argv[2] ?? "data";
const SIZE = Number(process.env.TOP ?? 100);
const MAX_BYTES = 200 * 1024 * 1024;
const today = new Date().toISOString();
mkdirSync(join(out, "reports"), { recursive: true });
/** The last saved report, or null when there isn't a usable one. */
const readReport = (path: string): Report | null => {
  try {
    return existsSync(path) ? (readResults(readFileSync(path, "utf8"))[0] ?? null) : null;
  } catch {
    return null;
  }
};
const json = (path: string): unknown => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : null);

/** Changes whenever the rules, the attack library or the vulnerability data change, which means scanning everything again. */
const engine = createHash("sha256");
for (const folder of ["src/engine", "src/data"]) for (const f of readdirSync(join(root, folder)).sort()) engine.update(f).update(readFileSync(join(root, folder, f)));
const rules = engine.digest("hex").slice(0, 16);
const sameRules = (json(join(out, "state.json")) as { rules?: string } | null)?.rules === rules;

// 1. Current user counts, for every candidate and anything popular seen along the way
const listed = new Map<string, Listed>();
const read = async (url: string) => {
  try {
    const response = await get(url);
    if (response.ok) for (const item of readListings(await response.text())) listed.set(item.id, item);
  } catch (e) {
    console.warn(`${url}: ${(e as Error).message}`);
  }
};
const candidates = new Set([...(json(join(root, "scripts/popular/candidates.json")) as string[]), ...((json(join(out, "candidates.json")) as string[] | null) ?? [])]);
await pool(CATEGORIES, 5, read);
await pool([...candidates].filter((id) => !listed.has(id)), 6, (id) => read(detailUrl(id)));
const ranked = [...listed.values()].sort((a, b) => b.users - a.users || b.ratings - a.ratings || a.id.localeCompare(b.id));
const top = ranked.slice(0, SIZE);
if (top.length < SIZE || top.filter((t) => candidates.has(t.id)).length < SIZE / 2) throw new Error(`Only ${listed.size} listings could be read, so nothing was changed.`);
writeFileSync(join(out, "candidates.json"), JSON.stringify(ranked.slice(0, SIZE * 4).map((r) => r.id), null, 1) + "\n");
console.log(`${listed.size} listings read. Number ${SIZE} has ${top.at(-1)!.users.toLocaleString("en-AU")} users.`);

// 2. Analyse what changed
const previous = readIndex(json(join(out, "index.json")));
const before = new Map(previous?.items.map((i) => [i.id, i]));
const temp = mkdtempSync(join(tmpdir(), "fossick-"));
const items: PopularItem[] = [];
const failed: PopularIndex["failed"] = [];

/** Keeps packages between runs while working on the rules, so the store isn't asked for them again. */
const cache = process.env.PACKAGE_CACHE;
if (cache) mkdirSync(cache, { recursive: true });

async function download(l: Listed, path: string) {
  const saved = cache && l.version ? join(cache, `${l.id}-${l.version}.crx`) : "";
  if (saved && existsSync(saved)) return copyFileSync(saved, path);
  const response = await get(`https://clients2.google.com/service/update2/crx?response=redirect&prodversion=9999.0&acceptformat=crx3&x=id%3D${l.id}%26uc`);
  if (response.status !== 200) throw new Error(`The store answered with HTTP ${response.status}`);
  if (Number(response.headers.get("Content-Length") ?? 0) > MAX_BYTES) throw new Error("The package is over 200 MB");
  writeFileSync(path, Buffer.from(await response.arrayBuffer()));
  if (saved) copyFileSync(path, saved);
}

async function scan(l: Listed): Promise<Report> {
  const path = join(temp, `${l.id}.crx`);
  await download(l, path);
  const listing: StoreListing = { store: "chrome", url: `https://chromewebstore.google.com/detail/${l.id}`, name: l.name, users: l.users.toLocaleString("en-AU"), ...(l.rating ? { rating: l.rating.toFixed(1) } : {}) };
  try {
    const { stdout } = await run(process.execPath, ["--max-old-space-size=3072", "--import", "tsx", join(root, "scripts/popular/scan-one.ts"), path, l.id, JSON.stringify(listing)], { cwd: root, timeout: 150_000, killSignal: "SIGKILL", maxBuffer: 128 * 1024 * 1024, env: { PATH: process.env.PATH ?? "", HOME: temp } });
    return JSON.parse(stdout) as Report;
  } catch (e) {
    const error = e as { killed?: boolean; stderr?: string; code?: unknown; signal?: string; message: string };
    // The full output goes to the log. Only a short reason is published.
    if (error.stderr) console.warn(error.stderr.slice(-1500));
    const reason = /Error: ([^\n]+)/.exec(error.stderr ?? "")?.[1] ?? `The analysis stopped (${error.signal ?? error.code ?? error.message.slice(0, 80)})`;
    throw new Error(error.killed ? "The analysis took too long" : reason, { cause: e });
  } finally {
    rmSync(path, { force: true });
  }
}

let scanned = 0;
await pool(top.map((l, i) => ({ l, rank: i + 1 })), 3, async ({ l, rank }) => {
  const old = before.get(l.id);
  const file = join(out, "reports", `${l.id}.json`);
  const oldReport = readReport(file);
  const common = { rank, id: l.id, name: l.name, users: l.users };
  if (old && oldReport && sameRules && l.version && old.version === l.version && !old.problem) {
    items.push({ ...old, ...common });
    return;
  }
  try {
    const report = await scan(l);
    scanned++;
    const updated = oldReport !== null && oldReport.identity.version !== report.identity.version;
    const change = updated ? describeChange(oldReport, report, today) : old?.change;
    writeFileSync(file, toJson([{ report }], TOOL));
    items.push({ ...common, version: report.identity.version, level: report.level, access: report.access.score, code: report.code.score, known: report.findings.some((f) => f.category === "known" && f.points > 0), scanned: today, ...(change ? { change } : {}) });
  } catch (e) {
    const problem = (e as Error).message.slice(0, 200);
    console.warn(`${l.name}: ${problem}`);
    if (old && oldReport) items.push({ ...old, ...common, problem });
    else failed.push({ ...common, problem });
  }
});
rmSync(temp, { recursive: true, force: true });
if (failed.length > SIZE / 4) throw new Error(`${failed.length} of ${SIZE} could not be checked, so the results were not saved.`);

// 3. Save, and drop reports for anything that has left the list
const keep = new Set(items.map((i) => `${i.id}.json`));
for (const f of readdirSync(join(out, "reports"))) if (!keep.has(f)) rmSync(join(out, "reports", f));
const index: PopularIndex = { schema: "fossick.popular/1", checked: today, items: items.sort((a, b) => a.rank - b.rank), failed: failed.sort((a, b) => a.rank - b.rank) };
if (!readIndex(index)) throw new Error("The results don't have the expected shape.");
writeFileSync(join(out, "index.json"), JSON.stringify(index));
// Everything in one file, in the same format the page exports, for anyone who wants to work with the data.
writeFileSync(join(out, "results.json"), JSON.stringify(toResults(index.items.flatMap((i) => { const report = readReport(join(out, "reports", `${i.id}.json`)); return report ? [{ report }] : []; }), TOOL)));
writeFileSync(join(out, "state.json"), JSON.stringify({ rules }));
console.log(`${items.length} in the list, ${scanned} analysed, ${items.length - scanned} unchanged, ${failed.length} failed.`);
