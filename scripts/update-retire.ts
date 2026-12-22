/** Refreshes src/data/retire.json from the RetireJS repository, keeping only the fields Fossick uses. */
import { writeFileSync } from "node:fs";

const SOURCE = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json";

interface Upstream {
  extractors?: { filename?: string[]; filecontent?: string[]; filecontentreplace?: string[]; hashes?: Record<string, string> };
  vulnerabilities?: { below?: string; atOrAbove?: string; excludes?: string[]; severity?: string; identifiers?: Record<string, unknown>; info?: string[] }[];
}

const response = await fetch(SOURCE);
if (!response.ok) throw new Error(`RetireJS data: HTTP ${response.status}`);
const upstream = (await response.json()) as Record<string, Upstream>;

const libraries: Record<string, unknown> = {};
for (const [name, { extractors = {}, vulnerabilities = [] }] of Object.entries(upstream)) {
  const { filename, filecontent, filecontentreplace, hashes } = extractors;
  if (name === "retire-example" || !vulnerabilities.length || !(filename || filecontent || filecontentreplace || hashes)) continue;
  // Fail here, not in someone's browser, if upstream adds a pattern JavaScript can't compile.
  for (const p of [...(filename ?? []), ...(filecontent ?? [])]) new RegExp(p.replace(/§§version§§/g, "[0-9]+"));
  libraries[name] = {
    filename,
    filecontent,
    filecontentreplace,
    hashes: hashes && Object.keys(hashes).length ? hashes : undefined,
    vulnerabilities: vulnerabilities.map((v) => {
      const id = v.identifiers ?? {};
      return {
        below: v.below,
        atOrAbove: v.atOrAbove,
        excludes: v.excludes,
        severity: v.severity ?? "medium",
        summary: typeof id.summary === "string" ? id.summary : "Known vulnerability",
        ids: [...((id.CVE as string[] | undefined) ?? []), ...(typeof id.githubID === "string" ? [id.githubID] : [])],
        links: (v.info ?? []).filter((l) => l.startsWith("https://")).slice(0, 3),
      };
    }),
  };
}
const out = { source: SOURCE, licence: "Apache-2.0, RetireJS contributors", fetched: new Date().toISOString().slice(0, 10), libraries };
writeFileSync(new URL("../src/data/retire.json", import.meta.url), JSON.stringify(out) + "\n");
console.log(`${Object.keys(libraries).length} libraries written`);
