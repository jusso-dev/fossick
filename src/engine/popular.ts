/** The daily check of widely used extensions: the shape of its results, shared by the script, the Worker and the page. */
import { compare } from "./compare";
import { fits, list, maybe, object } from "./format";
import type { Level, Report } from "./types";

export interface PopularChange {
  date: string;
  from: string;
  permissions: string[];
  hosts: string[];
  addresses: number;
  access: number;
  code: number;
}
export interface PopularItem {
  rank: number;
  id: string;
  name: string;
  users: number;
  version: string;
  level: Level;
  access: number;
  code: number;
  /** Matches a documented attack. */
  known: boolean;
  scanned: string;
  change?: PopularChange;
  /** Why today's check of a new version failed. The results shown are then from the last good one. */
  problem?: string;
}
export interface PopularIndex {
  schema: "fossick.popular/1";
  checked: string;
  items: PopularItem[];
  /** In the top 100 but never successfully checked. */
  failed: { rank: number; id: string; name: string; users: number; problem: string }[];
}

const CHANGE = object({ date: "string", from: "string", permissions: list("string"), hosts: list("string"), addresses: "number", access: "number", code: "number" });
const ITEM = object({
  rank: "number", id: "string", name: "string", users: "number", version: "string", level: "string", access: "number", code: "number", known: "boolean", scanned: "string", problem: maybe("string"), change: maybe(CHANGE),
});

export function readIndex(value: unknown): PopularIndex | null {
  if (!fits(value, object({ schema: "string", checked: "string", items: list(ITEM), failed: list(object({ rank: "number", id: "string", name: "string", users: "number", problem: "string" })) }))) return null;
  const index = value as PopularIndex;
  return index.schema === "fossick.popular/1" && index.items.every((i) => /^[a-p]{32}$/.test(i.id)) ? index : null;
}

export function describeChange(before: Report, after: Report, date: string): PopularChange {
  const c = compare(before, after);
  return { date, from: before.identity.version, permissions: c.permissions.added, hosts: c.hosts.added, addresses: c.endpoints.added.length, access: c.access, code: c.code };
}

/** Published reports leave out bulk that the page can show without, so a hundred of them stay small. */
export function slim(r: Report): Report {
  return {
    ...r,
    identity: { ...r.identity, icon: r.identity.icon && r.identity.icon.length < 30_000 ? r.identity.icon : null },
    endpoints: [...r.endpoints.filter((e) => !e.listed), ...r.endpoints.filter((e) => e.listed).slice(0, 100)].slice(0, 600).map((e) => ({ ...e, urls: e.urls.slice(0, 5), files: e.files.slice(0, 3) })),
    findings: r.findings.map((f) =>
      // A public list shouldn't be a map to other people's keys.
      f.id === "secret" ? { ...f, detail: `${f.detail} Where it is has been left out of this public list.`, evidence: [] } : { ...f, evidence: f.evidence.slice(0, 10) },
    ),
    files: r.files.slice(0, 3000),
  };
}
