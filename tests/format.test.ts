import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { buildExample } from "../src/data/attack-examples";
import { analyse } from "../src/engine/analyse";
import { FORMAT, jsonSchema, readResults, toJson, toResults } from "../src/engine/format";
import { source } from "./build";

const small = () => analyse(source({ "manifest.json": { manifest_version: 3, name: "Small", version: "1" } }));
const rich = () => analyse({ kind: "file", name: "x.zip", blob: buildExample("fakegpt-2023")! });
const now = new Date("2026-12-22T00:00:00Z");

/** A small JSON Schema checker covering what jsonSchema() produces, to test the published file independently of fits(). */
type Schema = { type?: string | string[]; enum?: unknown[]; anyOf?: Schema[]; required?: string[]; properties?: Record<string, Schema>; items?: Schema };
function problems(value: unknown, schema: Schema, at = "$"): string[] {
  if (schema.anyOf) return schema.anyOf.some((s) => !problems(value, s, at).length) ? [] : [`${at}: matches nothing`];
  if (schema.enum) return schema.enum.includes(value) ? [] : [`${at}: ${String(value)}`];
  const type = value === null ? "null" : Array.isArray(value) ? "array" : typeof value;
  if (![schema.type].flat().includes(type)) return [`${at}: is ${type}`];
  if (type === "array") return (value as unknown[]).flatMap((v, i) => problems(v, schema.items!, `${at}[${i}]`));
  if (type !== "object") return [];
  const o = value as Record<string, unknown>;
  return [...(schema.required ?? []).filter((k) => !(k in o)).map((k) => `${at}.${k}: missing`), ...Object.entries(schema.properties ?? {}).flatMap(([k, s]) => (k in o ? problems(o[k], s, `${at}.${k}`) : []))];
}

describe("the JSON format", () => {
  test("one extension and many use the same envelope", async () => {
    const report = await small();
    for (const n of [0, 1, 3]) expect(toResults(Array(n).fill({ report }), "t", now)).toMatchObject({ schema: FORMAT, exported: "2026-12-22T00:00:00.000Z", count: n, results: Array(n).fill({ schema: "fossick.report/1" }) });
  });

  test("every field is present whether or not there is anything to say", async () => {
    const { results } = toResults([{ report: await small() }, { report: await rich(), decision: "block" }], "t", now);
    expect(Object.keys(results[0]!)).toEqual(Object.keys(results[1]!));
    expect([results[0]!.decision, results[1]!.decision, results[0]!.listing]).toEqual([null, "block", null]);
    const keys = Object.keys(results[1]!.findings[0]!);
    expect(keys).toEqual(expect.arrayContaining(["api", "attack", "evidence", "links"]));
    for (const f of results[1]!.findings) expect(Object.keys(f)).toEqual(keys);
  });

  test("exports pass the published schema, and the published file is up to date", async () => {
    const published = JSON.parse(readFileSync(new URL("../public/schema/results-1.json", import.meta.url), "utf8")) as Schema;
    expect(published, "run pnpm build:schema").toEqual(jsonSchema());
    expect(problems(JSON.parse(toJson([{ report: await small() }, { report: await rich(), decision: "allow" }], "t")), published)).toEqual([]);
    expect(problems({ schema: "other" }, published).length).toBeGreaterThan(0);
  });

  test("the same report always gives the same text", async () => {
    const report = await rich();
    expect(toJson([{ report }], "t", now)).toBe(toJson([{ report: structuredClone(report) }], "t", now));
  });

  test("exports can be opened again, along with files from the first release", async () => {
    const report = await rich();
    const [again] = readResults(toJson([{ report, decision: "block" }], "t"));
    expect(again).toMatchObject({ decision: "block", identity: { name: report.identity.name }, access: report.access });
    expect(toJson([{ report: again!, decision: "block" }], "t", now)).toBe(toJson([{ report, decision: "block" }], "t", now));
    expect(readResults(JSON.stringify(report))).toHaveLength(1);
  });

  test("other JSON and damaged files are refused", async () => {
    const report = await small();
    expect(() => readResults("{}")).toThrow(/not saved by Fossick/);
    expect(() => readResults("nope")).toThrow(/can't be read/);
    for (const change of [{ identity: { ...report.identity, name: { a: 1 } } }, { level: "fine" }, { findings: [{ title: {} }] }, { files: "x" }]) {
      expect(() => readResults(JSON.stringify({ schema: FORMAT, results: [{ ...report, ...change }] }))).toThrow(/damaged/);
    }
  });

  test("saved icons must be bounded, valid base64 image data URLs", async () => {
    const report = await small();
    const withIcon = (icon: string | null) => readResults(JSON.stringify({ schema: FORMAT, results: [{ ...report, identity: { ...report.identity, icon } }] }))[0]!.identity.icon;

    const valid = "data:image/png;base64,iVBORw0KGgo=";
    expect(withIcon(valid)).toBe(valid);
    expect(withIcon("data:image/png;base64," + "A".repeat(300_000))).toBeNull();
    expect(withIcon("data:image/svg+xml;base64,<svg onload=alert(1)>")).toBeNull();
    expect(withIcon("javascript:alert(1)")).toBeNull();
  });
});
