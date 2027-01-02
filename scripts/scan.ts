/** Command line version of the same engine: pnpm scan <file-or-folder> [more...] [--json] */
import { openAsBlob } from "node:fs";
import { readdir, stat } from "node:fs/promises";
import { basename, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { analyse, TOOL, type Source } from "../src/engine/analyse";
import { LIMITS } from "../src/engine/archive";
import { PackageError } from "../src/engine/crx";
import { toJson } from "../src/engine/format";
import type { Report } from "../src/engine/types";

export const USAGE = "Usage: pnpm scan <file.crx|.xpi|.zip|folder> [more...] [--json]";

export function parseScanArgs(argv: string[]): { json: boolean; help: boolean; paths: string[]; error?: string } {
  let json = false;
  let help = false;
  let stopFlags = false;
  const paths: string[] = [];
  for (const arg of argv) {
    if (!stopFlags && arg === "--") {
      stopFlags = true;
      continue;
    }
    if (!stopFlags && arg.startsWith("-")) {
      if (arg === "--json") json = true;
      else if (arg === "--help" || arg === "-h") help = true;
      else return { json, help, paths, error: `Unknown option: ${arg}` };
      continue;
    }
    paths.push(arg);
  }
  return { json, help, paths };
}

export async function loadTarget(targetPath: string): Promise<Source> {
  const resolved = resolve(targetPath);
  const info = await stat(resolved);
  if (!info.isDirectory()) return { kind: "file", name: basename(resolved), blob: await openAsBlob(resolved) };

  const files: { path: string; file: File }[] = [];
  const queue: { abs: string; rel: string }[] = [{ abs: resolved, rel: "" }];
  while (queue.length) {
    const dir = queue.pop()!;
    const entries = await readdir(dir.abs, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const abs = join(dir.abs, entry.name);
      const rel = dir.rel ? `${dir.rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        queue.push({ abs, rel });
      } else if (entry.isFile()) {
        if (files.length >= LIMITS.entries) throw new PackageError("The folder holds too many files.");
        files.push({ path: rel, file: (await openAsBlob(abs)) as unknown as File });
      }
    }
  }
  const parts = resolved.split(sep).filter(Boolean);
  const id = [...parts].reverse().find((p) => /^[a-p]{32}$/.test(p)) ?? null;
  return { kind: "folder", name: id ?? (basename(resolved) || "Folder"), id, files };
}

async function main(argv: string[]) {
  const parsed = parseScanArgs(argv);
  if (parsed.error) {
    console.error(`${parsed.error}\n${USAGE}`);
    process.exit(2);
  }
  if (parsed.help) {
    console.log(USAGE);
    return;
  }
  if (!parsed.paths.length) {
    console.error(USAGE);
    process.exit(2);
  }
  const reports: { report: Report }[] = [];
  let failed = false;
  for (const path of parsed.paths) {
    try {
      const report = await analyse(await loadTarget(path));
      if (parsed.json) {
        reports.push({ report });
        continue;
      }
      const { identity: i, access, code, coverage: c } = report;
      console.log(`\n${i.name} ${i.version} (${i.id ?? "no ID"}), Manifest V${i.manifestVersion}\n${report.signature.summary}`);
      console.log(`Access ${access.score} ${access.level}, code ${code.score} ${code.level}. Parsed ${c.parsed} of ${c.scripts} scripts.`);
      for (const f of report.findings) console.log(`  ${f.severity.padEnd(8)} ${f.axis.padEnd(6)} ${f.title}${f.count > 1 ? ` (${f.count})` : ""}${f.evidence[0]?.line ? `  ${f.evidence[0].path}:${f.evidence[0].line}` : ""}`);
    } catch (e) {
      failed = true;
      const message = e instanceof Error ? e.message : String(e);
      console.error(`${path}: ${message}`);
    }
  }
  if (parsed.json && reports.length) process.stdout.write(toJson(reports, TOOL));
  if (failed) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2));
}
