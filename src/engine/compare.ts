/** What changed between two versions. A new permission or outside address in an update is how most takeovers show up. */
import { rank } from "./score";
import type { Finding, Report } from "./types";

export interface Comparison {
  before: { name: string; version: string; analysedAt: string };
  sameExtension: boolean;
  access: number;
  code: number;
  permissions: { added: string[]; removed: string[] };
  hosts: { added: string[]; removed: string[] };
  endpoints: { added: string[]; removed: string[] };
  findings: { added: Finding[]; removed: Finding[] };
  files: { added: string[]; removed: string[]; changed: string[] };
}

function diff(before: string[], after: string[]) {
  const a = new Set(before);
  const b = new Set(after);
  return { added: [...b].filter((x) => !a.has(x)), removed: [...a].filter((x) => !b.has(x)) };
}

function diffAccess(before: { name: string; optional: boolean }[], after: { name: string; optional: boolean }[]) {
  const allBefore = new Set(before.map((x) => x.name));
  const allAfter = new Set(after.map((x) => x.name));
  const standingBefore = new Set(before.filter((x) => !x.optional).map((x) => x.name));
  const standingAfter = new Set(after.filter((x) => !x.optional).map((x) => x.name));
  const added = [...allAfter].filter((x) => !allBefore.has(x));
  const removed = [...allBefore].filter((x) => !allAfter.has(x));
  for (const x of standingAfter) {
    if (allBefore.has(x) && !standingBefore.has(x)) added.push(`${x} (now required)`);
  }
  for (const x of standingBefore) {
    if (allAfter.has(x) && !standingAfter.has(x)) removed.push(`${x} (now optional)`);
  }
  return { added, removed };
}

export function compare(before: Report, after: Report): Comparison {
  const oldFiles = new Map(before.files.map((f) => [f.path, f.sha256]));
  const files = diff(before.files.map((f) => f.path), after.files.map((f) => f.path));
  const oldIds = new Set(before.findings.map((f) => f.id));
  const newIds = new Set(after.findings.map((f) => f.id));
  const scored = (r: Report) => r.endpoints.filter((e) => !e.flags.includes("reference") && (!e.listed || e.flags.some((f) => ["raw-ip", "tunnel", "paste", "webhook"].includes(f)))).map((e) => e.host);
  const bySeverity = (a: Finding, b: Finding) => rank(a.severity) - rank(b.severity);
  return {
    before: { name: before.identity.name, version: before.identity.version, analysedAt: before.analysedAt },
    sameExtension: before.identity.id !== null && before.identity.id === after.identity.id,
    access: after.access.score - before.access.score,
    code: after.code.score - before.code.score,
    permissions: diffAccess(before.permissions, after.permissions),
    hosts: diffAccess(
      before.hosts.map((h) => ({ name: h.pattern, optional: h.from === "optional host permission" })),
      after.hosts.map((h) => ({ name: h.pattern, optional: h.from === "optional host permission" })),
    ),
    endpoints: diff(scored(before), scored(after)),
    findings: { added: after.findings.filter((f) => !oldIds.has(f.id)).sort(bySeverity), removed: before.findings.filter((f) => !newIds.has(f.id)).sort(bySeverity) },
    files: { ...files, changed: after.files.filter((f) => oldFiles.has(f.path) && oldFiles.get(f.path) !== f.sha256).map((f) => f.path) },
  };
}
