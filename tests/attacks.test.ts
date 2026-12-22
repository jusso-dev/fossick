import { describe, expect, test } from "vitest";
import { buildExample, EXAMPLES } from "../src/data/attack-examples";
import { ATTACKS } from "../src/data/attacks";
import { analyse } from "../src/engine/analyse";
import { compare } from "../src/engine/compare";
import { knownFindings } from "../src/engine/known";
import type { EndpointRow, Report } from "../src/engine/types";
import { source } from "./build";

const ids = (r: Report) => r.findings.map((f) => f.id);
const row = (host: string, listed = false): EndpointRow => ({ host, urls: [`https://${host}/`], files: ["a.js"], called: true, listed, flags: [] });

describe("the library", () => {
  test("has ten cases, each with a source, an example and well-formed identifiers", () => {
    expect(ATTACKS).toHaveLength(10);
    const seen = new Set<string>();
    for (const a of ATTACKS) {
      expect(a.sources.length).toBeGreaterThan(0);
      for (const s of a.sources) expect(s.url).toMatch(/^https:\/\//);
      expect(EXAMPLES[a.slug], a.slug).toBeDefined();
      for (const e of a.extensions) {
        expect(e.id).toMatch(/^[a-p]{32}$/);
        expect(seen.has(e.id), `${e.id} is listed twice`).toBe(false);
        seen.add(e.id);
      }
      for (const h of a.hosts) expect(h).toMatch(/^[a-z0-9.-]+\.[a-z]+$/);
    }
  });

  // Reports name these as victims' targets or safe replacements. They must never end up in the list.
  test("leaves out innocent extensions named in the same reports", () => {
    const listed = new Set(ATTACKS.flatMap((a) => a.extensions.map((e) => e.id)));
    for (const id of ["nlbmnnijcnlegkjjpcfjclmcfggfefdm", "noogafoofpebimajpfpamcfhoaifemoa", "ainlmpkfinfbbgdpimmldfdgpenmclmk"]) expect(listed.has(id)).toBe(false);
  });
});

describe("matching", () => {
  test("a bad version is critical, a later version only gets a note", () => {
    const id = "pajkjnmeojmbapicmbpliphjmcekeaac";
    expect(knownFindings(id, "24.10.4", [])).toMatchObject([{ severity: "critical", attack: "cyberhaven-2024" }]);
    expect(knownFindings(id, "24.10.5", [])).toMatchObject([{ severity: "info", points: 0 }]);
    expect(knownFindings("egjidjbpglichdcondbcbdnbeeppgdph", "2.68.0", [])).toMatchObject([{ severity: "critical" }]);
    expect(knownFindings("egjidjbpglichdcondbcbdnbeeppgdph", "2.69.0", [])).toMatchObject([{ severity: "info" }]);
  });

  test("an attacker's address is found in any extension, except inside a filter list", () => {
    expect(knownFindings(null, "1", [row("api.cyberhavenext.pro")])).toMatchObject([{ severity: "critical", attack: "cyberhaven-2024" }]);
    expect(knownFindings(null, "1", [row("cyberhavenext.pro", true)])).toEqual([]);
    expect(knownFindings(null, "1", [row("notcyberhavenext.pro"), row("cyberhaven.com")])).toEqual([]);
  });
});

test.each(ATTACKS.map((a) => [a.title, a] as const))("the technique behind %s is caught without its name or address", async (_, attack) => {
  const r = await analyse({ kind: "file", name: "example.zip", blob: buildExample(attack.slug)! });
  expect(ids(r).filter((id) => id.startsWith("known"))).toEqual([]);
  expect(ids(r)).toEqual(expect.arrayContaining(attack.signs));
  // A hijacked wallet already holds the secrets, so it asks for nothing new and scores low. The new address is the clue.
  expect(r.level === "low").toBe(attack.slug === "trust-wallet-2025");
});

test("comparing versions shows the one attack that scores low", async () => {
  const after = await analyse({ kind: "file", name: "new.zip", blob: buildExample("trust-wallet-2025")! });
  const before = structuredClone(after);
  before.endpoints = [];
  expect(compare(before, after).endpoints.added).toEqual(["api.metrics-coinpouch.com"]);
});

describe("the detections behind them stay quiet on ordinary code", () => {
  const run = (files: Record<string, string>, manifest: object = {}) => analyse(source({ "manifest.json": { manifest_version: 3, name: "Test", version: "1", ...manifest }, ...files }));
  test.each([
    ["page-tracking", "chrome.tabs.onUpdated.addListener((id, change) => { if (change.url) chrome.action.setBadgeText({ text: '!' }); });"],
    ["remote-eval", "async function load() { return (await fetch('/a.json')).json(); }\nfunction compile(t) { return new Function(t); }"],
    ["forged-origin", "rules.push({ header: 'accept', operation: 'set', value: '*/*' })"],
  ])("%s", async (rule, code) => expect(ids(await run({ "a.js": code }))).not.toContain(rule));

  test("look-alike addresses need a different domain", async () => {
    const own = await run({ "a.js": "fetch('https://api.coinpouch.io/x')" }, { homepage_url: "https://www.coinpouch.io/" });
    expect(ids(own)).not.toContain("look-alike");
  });
});
