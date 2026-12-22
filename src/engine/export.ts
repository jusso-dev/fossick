/** Report exports, plus reading a saved report back in. */
import { isObject } from "./manifest";
import type { Report } from "./types";

export type Decision = "allow" | "block";

/** Spreadsheets run cells that start with these characters as formulas, and extension names are attacker controlled. */
const cell = (v: string | number) => {
  let s = String(v).replace(/[\r\n]+/g, " ");
  if (/^[=+\-@\t]/.test(s)) s = `'${s}`;
  return /[",]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function toCsv(reports: Report[], decisions: Record<string, Decision> = {}, keyOf: (r: Report) => string = (r) => r.identity.id ?? ""): string {
  const head = ["Name", "ID", "Version", "Level", "Access score", "Code score", "Signature", "Manifest", "High and critical findings", "Permissions", "Decision", "SHA-256"];
  const rows = reports.map((r) => [
    r.identity.name,
    r.identity.id ?? "",
    r.identity.version,
    r.level,
    r.access.score,
    r.code.score,
    r.signature.status,
    r.identity.manifestVersion,
    r.findings.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => f.title).join("; "),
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

const ARRAYS = ["capabilities", "findings", "permissions", "hosts", "contentScripts", "csp", "endpoints", "libraries", "files"] as const;

/** Accepts only something shaped like a report. Text is rendered as text, and links are checked when shown. */
export function readSavedReport(text: string): Report {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error("This JSON file can't be read.");
  }
  if (!isObject(v) || v.schema !== "fossick.report/1") throw new Error("This JSON file is not a saved Fossick report.");
  const parts = ["source", "identity", "signature", "access", "code", "coverage"].every((k) => isObject(v[k]));
  const lists = ARRAYS.every((k) => Array.isArray(v[k]) && (k === "capabilities" || (v[k] as unknown[]).every(isObject)));
  const nested =
    parts && lists &&
    (v.findings as { evidence?: unknown }[]).every((f) => Array.isArray(f.evidence)) &&
    (v.endpoints as { urls?: unknown; files?: unknown; flags?: unknown }[]).every((e) => Array.isArray(e.urls) && Array.isArray(e.files) && Array.isArray(e.flags)) &&
    (v.libraries as { vulnerabilities?: unknown }[]).every((l) => Array.isArray(l.vulnerabilities)) &&
    [v.access, v.code].every((a) => isObject(a) && Array.isArray(a.parts) && typeof a.score === "number");
  if (!nested) throw new Error("This saved report is damaged or incomplete.");
  const report = v as unknown as Report;
  if (report.identity.icon && !/^data:image\/(png|jpeg|webp|gif|svg\+xml);base64,/.test(report.identity.icon)) report.identity.icon = null;
  return report;
}
