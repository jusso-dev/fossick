/** Report exports, plus reading a saved report back in. */
import { isObject } from "./manifest";
import type { Report } from "./types";

export type Decision = "allow" | "block";

/** True when some code was skipped or only partly understood, so a low score means less than usual. */
export const isIncomplete = (r: Report) => r.coverage.skipped.length > 0 || r.coverage.textOnly.length > 0;

/** Spreadsheets run cells that start with these characters as formulas, and extension names are attacker controlled. */
const cell = (v: string | number) => {
  // Some regions split CSV on semicolons, which would let one cell start another.
  let s = String(v).replace(/[\r\n\t]+/g, " ").replace(/;/g, ",");
  if (/^[=+\-@\t]/.test(s)) s = `'${s}`;
  return /[",]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function toCsv(reports: Report[], decisions: Record<string, Decision> = {}, keyOf: (r: Report) => string = (r) => r.identity.id ?? ""): string {
  const head = ["Name", "ID", "Version", "Level", "Access score", "Code score", "Signature", "Check complete", "Manifest", "High and critical findings", "Permissions", "Decision", "SHA-256"];
  const rows = reports.map((r) => [
    r.identity.name,
    r.identity.id ?? "",
    r.identity.version,
    r.level,
    r.access.score,
    r.code.score,
    r.signature.status,
    isIncomplete(r) ? "no" : "yes",
    r.identity.manifestVersion,
    r.findings.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => f.title).join(" | "),
    r.permissions.map((p) => p.name).join(" "),
    decisions[keyOf(r)] ?? "",
    r.source.sha256 ?? "",
  ]);
  return [head, ...rows].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
}

const md = (s: string) => s.replace(/([\\`*_{}[\]<>|#])/g, "\\$1").replace(/\s+/g, " ");
const code = (s: string) => `\`${s.replace(/`/g, "'").replace(/\s+/g, " ")}\``;

export function toMarkdown(r: Report): string {
  const lines = [
    `# ${md(r.identity.name)} ${md(r.identity.version)}`,
    "",
    `- ID: ${code(r.identity.id ?? "unknown")}`,
    `- Access score: ${r.access.score} of 100 (${r.access.level})`,
    `- Code score: ${r.code.score} of 100 (${r.code.level})`,
    `- Signature: ${r.signature.summary}`,
    `- Manifest V${r.identity.manifestVersion}`,
    ...(r.source.sha256 ? [`- SHA-256: ${code(r.source.sha256)}`] : []),
    ...(r.listing ? [`- Store listing: ${r.listing.url}`] : []),
    `- Analysed: ${r.analysedAt} with ${r.tool}`,
    "",
    "A high score means the extension needs review. It is not proof of malice, and a low score is not proof of safety.",
    "",
    "## Findings",
    "",
  ];
  for (const f of r.findings) {
    lines.push(`### ${f.severity[0]!.toUpperCase()}${f.severity.slice(1)}: ${md(f.title)}${f.api ? ` (${code(f.api)})` : ""}`, "", md(f.detail), "");
    for (const e of f.evidence.slice(0, 5)) lines.push(`- ${code(e.path + (e.line ? `:${e.line}` : ""))} ${code(e.excerpt.slice(0, 200))}`);
    if (f.count > 5) lines.push(`- and ${f.count - 5} more`);
    if (f.evidence.length) lines.push("");
  }
  lines.push("## Permissions", "", "| Permission | Severity | What it allows |", "| --- | --- | --- |");
  for (const p of r.permissions) lines.push(`| ${code(p.name)}${p.optional ? " (optional)" : ""} | ${p.severity} | ${md(p.summary)} |`);
  const outside = r.endpoints.filter((e) => !e.listed && !e.flags.includes("reference"));
  if (outside.length) {
    lines.push("", "## Outside addresses", "");
    for (const e of outside) lines.push(`- ${code(e.host)}${e.flags.length ? ` (${e.flags.join(", ")})` : ""}`);
  }
  const { coverage: c } = r;
  lines.push("", "## Coverage", "", `Parsed ${c.parsed} of ${c.scripts} scripts. ${c.textOnly.length} read as text only, ${c.skipped.length} files skipped. Library data from ${c.libraryDataFrom}.`, "");
  return lines.join("\n");
}

/** Chrome and Edge IDs. Firefox IDs and packages without an ID can't go in this kind of policy. */
export const isStoreId = (id: string | null) => id !== null && /^[a-p]{32}$/.test(id);

/** Chrome and Edge policy. IDs are checked because they come from files, and "*" here would block everything. */
export function toPolicy(decisions: { id: string | null; decision: Decision }[]): string {
  const ids = (d: Decision) => [...new Set(decisions.filter((x) => x.decision === d && isStoreId(x.id)).map((x) => x.id!))].sort();
  const block = ids("block");
  return JSON.stringify({ ExtensionInstallBlocklist: block, ExtensionInstallAllowlist: ids("allow").filter((id) => !block.includes(id)) }, null, 2) + "\n";
}

/** Describes the parts of a report the page displays, so a damaged or crafted file is refused instead of crashing it. */
export type Shape = "string" | "number" | "boolean" | "string?" | "number?" | readonly [Shape] | { readonly [key: string]: Shape };
const severity: Shape = "string";
const axis: Shape = { score: "number", raw: "number", level: "string", parts: [{ category: "string", points: "number", share: "number", severity }] };
const REPORT: Shape = {
  tool: "string",
  analysedAt: "string",
  source: { name: "string", kind: "string", size: "number", sha256: "string?" },
  identity: { id: "string?", name: "string", version: "string", description: "string", author: "string", homepage: "string?", manifestVersion: "number", browser: "string", icon: "string?" },
  signature: { status: "string", summary: "string", signedBy: "string?" },
  access: axis,
  code: axis,
  level: "string",
  capabilities: ["string"],
  findings: [{ id: "string", axis: "string", category: "string", severity, points: "number", title: "string", api: "string?", attack: "string?", detail: "string", count: "number", evidence: [{ path: "string", line: "number?", column: "number?", offset: "number?", length: "number?", excerpt: "string" }] }],
  permissions: [{ name: "string", severity, summary: "string", optional: "boolean", known: "boolean" }],
  hosts: [{ pattern: "string", scope: "string", host: "string", sensitive: "string?", from: "string" }],
  csp: [{ scope: "string", raw: "string", declared: "boolean", directives: [{ name: "string", values: ["string"] }] }],
  endpoints: [{ host: "string", urls: ["string"], files: ["string"], called: "boolean", listed: "boolean", flags: ["string"] }],
  libraries: [{ name: "string", version: "string", path: "string", detectedBy: "string", vulnerabilities: [{ severity, summary: "string", ids: ["string"], links: ["string"], below: "string?" }] }],
  files: [{ path: "string", size: "number", sha256: "string" }],
  manifest: "string",
  coverage: { scripts: "number", parsed: "number", textOnly: ["string"], addressLists: ["string"], skipped: [{ path: "string", reason: "string" }], libraryDataFrom: "string" },
};
export function fits(value: unknown, shape: Shape): boolean {
  if (typeof shape === "string") return shape.endsWith("?") ? value === null || value === undefined || typeof value === shape.slice(0, -1) : typeof value === shape;
  if (Array.isArray(shape)) return Array.isArray(value) && value.every((v) => fits(v, shape[0] as Shape));
  return isObject(value) && Object.entries(shape).every(([key, inner]) => fits(value[key], inner));
}

/** Accepts only something shaped like a report. Text is rendered as text, and links are checked when shown. */
export function readSavedReport(text: string): Report {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error("This JSON file can't be read.");
  }
  if (!isObject(v) || v.schema !== "fossick.report/1") throw new Error("This JSON file is not a saved Fossick report.");
  const listing = { store: "string", url: "string", name: "string?", publisher: "string?", users: "string?", rating: "string?", updated: "string?" } as const;
  const links = (v.findings as { links?: unknown }[] | undefined) ?? [];
  if (!fits(v, REPORT) || (v.listing && !fits(v.listing, listing)) || !links.every((f) => f.links === undefined || fits(f.links, ["string"]))) throw new Error("This saved report is damaged or incomplete.");
  const report = v as unknown as Report;
  if (report.identity.icon && !/^data:image\/(png|jpeg|webp|gif|svg\+xml);base64,/.test(report.identity.icon)) report.identity.icon = null;
  return report;
}
