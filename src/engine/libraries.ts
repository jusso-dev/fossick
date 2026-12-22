/** Known-vulnerable library detection, using the RetireJS signature data (Apache-2.0, see NOTICE). */
import retire from "../data/retire.json";
import type { LibraryRow, Severity } from "./types";
import { toHex } from "./crx";
import { rank } from "./score";

interface RetireVulnerability {
  below?: string;
  atOrAbove?: string;
  excludes?: string[];
  severity: string;
  summary: string;
  ids: string[];
  links: string[];
}
interface RetireEntry {
  filename?: string[];
  filecontent?: string[];
  filecontentreplace?: string[];
  hashes?: Record<string, string>;
  vulnerabilities: RetireVulnerability[];
}
const data = retire as unknown as { fetched: string; libraries: Record<string, RetireEntry> };
export const LIBRARY_DATA_DATE = data.fetched;

const VERSION = "[0-9][0-9.a-z_\\\\-]+";
const compile = (source: string, anchor = false) => {
  const body = source.replace(/§§version§§/g, VERSION);
  return new RegExp(anchor ? `^${body}$` : body);
};

const matchers = Object.entries(data.libraries).map(([name, entry]) => ({
  name,
  entry,
  names: (entry.filename ?? []).map((s) => compile(s, true)),
  contents: (entry.filecontent ?? []).map((s) => compile(s)),
  replacements: (entry.filecontentreplace ?? []).flatMap((s) => {
    const m = /^\/(.*[^\\])\/([^/]+)\/$/.exec(s);
    return m ? [{ pattern: compile(m[1]!), template: m[2]! }] : [];
  }),
}));

const part = (s: string | undefined) => (s === undefined ? 0 : /^[0-9]+$/.test(s) ? Number.parseInt(s, 10) : s);

/** RetireJS version ordering: numbers compare as numbers, and a text part such as "beta" sorts below any number. */
export function atOrAbove(a: string, b: string): boolean {
  const x = a.split(/[.-]/);
  const y = b.split(/[.-]/);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const l = part(x[i]);
    const r = part(y[i]);
    if (typeof l !== typeof r) return typeof l === "number";
    if (l > r) return true;
    if (l < r) return false;
  }
  return true;
}

const severityOf = (s: string): Severity => (s === "critical" || s === "high" || s === "medium" || s === "low" ? s : "medium");

export async function findLibraries(path: string, bytes: Uint8Array<ArrayBuffer>, code: string): Promise<LibraryRow[]> {
  const base = path.split("/").pop()!;
  const sha1 = toHex(new Uint8Array(await crypto.subtle.digest("SHA-1", bytes)));
  const found = new Map<string, LibraryRow>();
  const add = (name: string, version: string | undefined, detectedBy: LibraryRow["detectedBy"], entry: RetireEntry) => {
    if (!version) return;
    const clean = version.replace(/([.-])min$/, "");
    // Some patterns are loose enough to match random text in minified code.
    if (!/^\d+\.\d+/.test(clean)) return;
    if (found.has(name)) return;
    const vulnerabilities = entry.vulnerabilities
      .filter((v) => !(v.below && atOrAbove(clean, v.below)) && !(v.atOrAbove && !atOrAbove(clean, v.atOrAbove)) && !v.excludes?.includes(clean))
      .map((v) => ({ severity: severityOf(v.severity), summary: v.summary, ids: v.ids, links: v.links, ...(v.below ? { below: v.below } : {}) }))
      .sort((a, b) => rank(a.severity) - rank(b.severity));
    found.set(name, { name, version: clean, path, detectedBy, vulnerabilities });
  };
  for (const { name, entry, names, contents, replacements } of matchers) {
    if (entry.hashes && Object.hasOwn(entry.hashes, sha1)) add(name, entry.hashes[sha1], "file hash", entry);
    for (const pattern of contents) add(name, pattern.exec(code)?.[1], "file content", entry);
    for (const { pattern, template } of replacements) {
      const m = pattern.exec(code);
      if (m) add(name, template.replace(/\$(\d)/g, (_, d: string) => m[Number(d)] ?? ""), "file content", entry);
    }
    for (const pattern of names) add(name, pattern.exec(base)?.[1], "file name", entry);
  }
  return [...found.values()];
}
