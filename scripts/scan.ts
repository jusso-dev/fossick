/** Command line version of the same engine: pnpm scan extension.crx [more files] [--json] */
import { openAsBlob } from "node:fs";
import { basename } from "node:path";
import { analyse, TOOL } from "../src/engine/analyse";
import { toJson } from "../src/engine/format";
import type { Report } from "../src/engine/types";

const args = process.argv.slice(2);
const json = args.includes("--json");
const paths = args.filter((a) => !a.startsWith("--"));
if (!paths.length) {
  console.error("Usage: pnpm scan <file.crx|.xpi|.zip> [more files] [--json]");
  process.exit(2);
}
const reports: { report: Report }[] = [];
for (const path of paths) {
  const report = await analyse({ kind: "file", name: basename(path), blob: await openAsBlob(path) });
  if (json) {
    reports.push({ report });
    continue;
  }
  const { identity: i, access, code, coverage: c } = report;
  console.log(`\n${i.name} ${i.version} (${i.id ?? "no ID"}), Manifest V${i.manifestVersion}\n${report.signature.summary}`);
  console.log(`Access ${access.score} ${access.level}, code ${code.score} ${code.level}. Parsed ${c.parsed} of ${c.scripts} scripts.`);
  for (const f of report.findings) console.log(`  ${f.severity.padEnd(8)} ${f.axis.padEnd(6)} ${f.title}${f.count > 1 ? ` (${f.count})` : ""}${f.evidence[0]?.line ? `  ${f.evidence[0].path}:${f.evidence[0].line}` : ""}`);
}
if (json) process.stdout.write(toJson(reports, TOOL));
