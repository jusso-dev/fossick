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
    permissions: diff(before.permissions.map((p) => p.name), after.permissions.map((p) => p.name)),
    hosts: diff(before.hosts.map((h) => h.pattern), after.hosts.map((h) => h.pattern)),
    endpoints: diff(scored(before), scored(after)),
    findings: { added: after.findings.filter((f) => !oldIds.has(f.id)).sort(bySeverity), removed: before.findings.filter((f) => !newIds.has(f.id)).sort(bySeverity) },
    files: { ...files, changed: after.files.filter((f) => oldFiles.has(f.path) && oldFiles.get(f.path) !== f.sha256).map((f) => f.path) },
  };
}
