/**
 * The one JSON format Fossick reads and writes: from the page, the command line and the daily check, for one extension
 * or many. The shape below does three jobs. It fills in exports so every field is always there, checks files that come
 * back in, and generates public/schema/results-1.json. Adding a field is fine within version 1. Renaming, removing or
 * changing the meaning of one needs a version 2.
 */
import { isObject } from "./manifest";
import type { Decision } from "./export";
import type { Report } from "./types";

export const FORMAT = "fossick.results/1";
export const SCHEMA_URL = "https://fossick.middler.io/schema/results-1.json";

export type Result = Report & { decision: Decision | null };
export interface Results {
  $schema: string;
  schema: typeof FORMAT;
  tool: string;
  exported: string;
  count: number;
  results: Result[];
}

type Primitive = "string" | "number" | "boolean";
export type Shape = Primitive | { one: readonly string[] } | { maybe: Shape } | { list: Shape; mayBeMissing?: true } | { fields: { [key: string]: Shape } };
export const object = (fields: { [key: string]: Shape }): Shape => ({ fields });
export const list = (of: Shape): Shape => ({ list: of });
export const maybe = (of: Shape): Shape => ({ maybe: of });
const one = (...values: string[]): Shape => ({ one: values });

const severity = one("critical", "high", "medium", "low", "info");
const level = one("very high", "high", "moderate", "low");
const scope = one("all", "wide", "site", "local", "file", "invalid");
const category = one("sites", "permissions", "combinations", "content-scripts", "policy", "surface", "known", "integrity", "remote-code", "obfuscation", "behaviour", "network", "libraries", "secrets");
const axis = object({ score: "number", level, raw: "number", parts: list(object({ category, severity, points: "number", share: "number" })) });

const RESULT = object({
  schema: one("fossick.report/1"),
  tool: "string",
  analysedAt: "string",
  identity: object({ id: maybe("string"), name: "string", version: "string", description: "string", author: "string", homepage: maybe("string"), manifestVersion: "number", browser: one("chromium", "firefox"), icon: maybe("string") }),
  level,
  access: axis,
  code: axis,
  decision: maybe(one("allow", "block")),
  signature: object({ status: one("store", "valid", "invalid", "unsigned", "not-checked"), signedBy: maybe("string"), summary: "string" }),
  source: object({ name: "string", kind: one("crx", "zip", "xpi", "folder"), size: "number", sha256: maybe("string") }),
  listing: maybe(object({ store: one("chrome", "edge", "firefox"), url: "string", name: maybe("string"), publisher: maybe("string"), users: maybe("string"), rating: maybe("string"), updated: maybe("string") })),
  capabilities: list("string"),
  findings: list(
    object({
      id: "string", axis: one("access", "code"), category, severity, points: "number", title: "string", detail: "string", api: maybe("string"), attack: maybe("string"), count: "number",
      evidence: list(object({ path: "string", line: maybe("number"), column: maybe("number"), offset: maybe("number"), length: maybe("number"), excerpt: "string" })),
      links: { list: "string", mayBeMissing: true },
    }),
  ),
  permissions: list(object({ name: "string", severity, summary: "string", optional: "boolean", known: "boolean", referenced: maybe("boolean") })),
  hosts: list(object({ pattern: "string", scope, host: "string", sensitive: maybe("string"), from: one("host permission", "optional host permission", "content script") })),
  contentScripts: list(object({ matches: list("string"), excludeMatches: list("string"), js: list("string"), css: list("string"), runAt: "string", allFrames: "boolean", world: "string", scope })),
  csp: list(object({ scope: one("extension pages", "sandboxed pages"), declared: "boolean", raw: "string", directives: list(object({ name: "string", values: list("string") })) })),
  endpoints: list(object({ host: "string", called: "boolean", listed: "boolean", flags: list("string"), urls: list("string"), files: list("string") })),
  libraries: list(object({ name: "string", version: "string", path: "string", detectedBy: one("file name", "file content", "file hash"), vulnerabilities: list(object({ severity, summary: "string", ids: list("string"), links: list("string"), below: maybe("string") })) })),
  files: list(object({ path: "string", size: "number", sha256: "string" })),
  manifest: "string",
  coverage: object({ scripts: "number", parsed: "number", textOnly: list("string"), addressLists: list("string"), skipped: list(object({ path: "string", reason: "string" })), libraryDataFrom: "string" }),
});

/** True when a value has this shape. Fields that may be null may also be missing, as in reports held in memory. */
export function fits(value: unknown, shape: Shape): boolean {
  if (typeof shape === "string") return typeof value === shape;
  if ("one" in shape) return typeof value === "string" && shape.one.includes(value);
  if ("maybe" in shape) return value === null || value === undefined || fits(value, shape.maybe);
  if ("list" in shape) return (shape.mayBeMissing && value === undefined) || (Array.isArray(value) && value.every((v) => fits(v, shape.list)));
  return isObject(value) && Object.entries(shape.fields).every(([key, inner]) => fits((value as Record<string, unknown>)[key], inner));
}

/** The same value with every field present and in a fixed order, so two exports can be compared line by line. */
function complete(value: unknown, shape: Shape): unknown {
  if (typeof shape === "string" || "one" in shape) return value;
  if ("maybe" in shape) return value === null || value === undefined ? null : complete(value, shape.maybe);
  if ("list" in shape) return ((value as unknown[] | undefined) ?? []).map((v) => complete(v, shape.list));
  return Object.fromEntries(Object.entries(shape.fields).map(([key, inner]) => [key, complete((value as Record<string, unknown>)[key], inner)]));
}

export function toResults(reports: { report: Report; decision?: Decision | null | undefined }[], tool: string, now = new Date()): Results {
  return {
    $schema: SCHEMA_URL,
    schema: FORMAT,
    tool,
    exported: now.toISOString(),
    count: reports.length,
    results: reports.map(({ report, decision }) => complete({ ...report, decision: decision ?? null }, RESULT) as Result),
  };
}
export const toJson = (...args: Parameters<typeof toResults>) => `${JSON.stringify(toResults(...args), null, 2)}\n`;

/** Reads a saved file. Text is shown as text and links are checked when shown, so the shape is all that needs checking. */
export function readResults(text: string): Result[] {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error("This JSON file can't be read.");
  }
  // A single bare report is what the first release saved.
  const found = isObject(v) && v.schema === FORMAT ? (v as { results?: unknown }).results : isObject(v) && v.schema === "fossick.report/1" ? [v] : null;
  if (!found) throw new Error("This JSON file was not saved by Fossick.");
  if (!Array.isArray(found) || !found.every((r) => fits(r, RESULT))) throw new Error("This saved file is damaged or incomplete.");
  return (found as unknown as Result[]).map((r) => {
    const icon = r.identity.icon && /^data:image\/(png|jpeg|webp|gif|svg\+xml);base64,/.test(r.identity.icon) ? r.identity.icon : null;
    return { ...r, decision: r.decision ?? null, identity: { ...r.identity, icon } };
  });
}

const ABOUT: Record<string, string> = {
  count: "How many results follow.",
  results: "One entry per extension and version. Always a list, even for a single extension.",
  "results.analysedAt": "When the package was scanned, in UTC.",
  "results.identity.id": "Null when nothing in the package says what its ID is. Only proven when signature.status is store or valid.",
  "results.level": "The overall answer: how much there is to review. Not a statement that something is wrong.",
  "results.access": "What the extension could do, now or after a bad update.",
  "results.code": "What the package contains that needs a closer look.",
  "results.access.score": "0 to 100.",
  "results.access.raw": "Points before the score curve.",
  "results.access.parts.share": "How much of the score this group accounts for.",
  "results.decision": "Allow or block, if the reviewer chose one.",
  "results.signature.status": "store: signed by the Chrome or Edge store. valid: signed, but by no known store. invalid: changed or damaged. unsigned: nothing to check. not-checked: a signature Fossick does not verify.",
  "results.findings.id": "Stable name of the rule. Some end in a colon and a detail, such as permission:cookies.",
  "results.findings.api": "The permission this is about.",
  "results.findings.attack": "Name of the documented attack this matches.",
  "results.findings.count": "All matches. Evidence holds only the first few.",
  "results.permissions.referenced": "Whether any script mentions the matching browser API. Null when that can't be judged.",
  "results.endpoints.called": "The address is passed straight to a network call.",
  "results.endpoints.listed": "Only seen in filter lists or page selectors, so not scored.",
  "results.coverage": "What was read, so gaps are visible.",
};

export function jsonSchema(): object {
  const convert = (shape: Shape, path: string): object => {
    const about = ABOUT[path] ? { description: ABOUT[path] } : {};
    if (typeof shape === "string") return { type: shape, ...about };
    if ("one" in shape) return { enum: shape.one, ...about };
    if ("maybe" in shape) {
      const inner = convert(shape.maybe, "") as { type?: string; enum?: string[] };
      return typeof shape.maybe === "string" ? { type: [shape.maybe, "null"], ...about } : inner.enum ? { enum: [...inner.enum, null], ...about } : { anyOf: [convert(shape.maybe, path), { type: "null" }], ...about };
    }
    if ("list" in shape) return { type: "array", items: convert(shape.list, path), ...about };
    const { fields } = shape;
    return { type: "object", ...about, required: Object.keys(fields), properties: Object.fromEntries(Object.entries(fields).map(([k, s]) => [k, convert(s, path ? `${path}.${k}` : k)])) };
  };
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: SCHEMA_URL,
    title: "Fossick results, version 1",
    ...convert(object({ schema: one(FORMAT), tool: "string", exported: "string", count: "number", results: list(RESULT) }), ""),
  };
}
