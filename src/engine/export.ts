/** Exports for spreadsheets, tickets and browser policy. JSON has its own file, format.ts. */
import type { Report } from "./types";

export type Decision = "allow" | "block";

/** True when some code was skipped or only partly understood, so a low score means less than usual. */
export const isIncomplete = (r: Report) => r.coverage.skipped.length > 0 || r.coverage.textOnly.length > 0;

/** Spreadsheets run cells that start with these characters as formulas, and extension names are attacker controlled. */
const cell = (v: string | number) => {
  // Some regions split CSV on semicolons, which would let one cell start another.
  let s = String(v).replace(/[\r\n\t]+/g, " ").replace(/;/g, ",");
  if (/^\s*[=+\-@]/.test(s)) s = `'${s}`;
  return /[",]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function toCsv(reports: Report[], decisions: Record<string, Decision> = {}, keyOf: (r: Report, index: number) => string = (r) => r.identity.id ?? ""): string {
  const head = ["Name", "ID", "Version", "Level", "Access score", "Code score", "Signature", "Check complete", "Manifest", "High and critical findings", "Permissions", "Decision", "Scanned", "SHA-256"];
  const rows = reports.map((r, index) => [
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
    decisions[keyOf(r, index)] ?? "",
    r.analysedAt,
    r.source.sha256 ?? "",
  ]);
  return [head, ...rows].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
}

const md = (s: string) => s.replace(/([\\`*_{}[\]<>|#])/g, "\\$1").replace(/\s+/g, " ");
const code = (s: string) => `\`${s.replace(/`/g, "'").replace(/\s+/g, " ")}\``;
const safeUrl = (s: string) => (/^https?:\/\/[^\s<>]+$/i.test(s) ? s : null);

export function toMarkdown(r: Report): string {
  const listingUrl = r.listing ? safeUrl(r.listing.url) : null;
  const lines = [
    `# ${md(r.identity.name)} ${md(r.identity.version)}`,
    "",
    `- ID: ${code(r.identity.id ?? "unknown")}`,
    `- Access score: ${r.access.score} of 100 (${r.access.level})`,
    `- Code score: ${r.code.score} of 100 (${r.code.level})`,
    `- Signature: ${md(r.signature.summary)}`,
    `- Manifest V${r.identity.manifestVersion}`,
    ...(r.source.sha256 ? [`- SHA-256: ${code(r.source.sha256)}`] : []),
    ...(listingUrl ? [`- Store listing: ${listingUrl}`] : []),
    `- Analysed: ${md(r.analysedAt)} with ${md(r.tool)}`,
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
  for (const p of r.permissions) lines.push(`| ${code(p.name).replace(/\|/g, "\\|")}${p.optional ? " (optional)" : ""} | ${p.severity} | ${md(p.summary)} |`);
  const outside = r.endpoints.filter((e) => !e.listed && !e.flags.includes("reference"));
  if (outside.length) {
    lines.push("", "## Outside addresses", "");
    for (const e of outside) lines.push(`- ${code(e.host)}${e.flags.length ? ` (${e.flags.map(md).join(", ")})` : ""}`);
  }
  const { coverage: c } = r;
  lines.push("", "## Coverage", "", `Parsed ${c.parsed} of ${c.scripts} scripts. ${c.textOnly.length} read as text only, ${c.skipped.length} files skipped. Library data from ${md(c.libraryDataFrom)}.`, "");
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
