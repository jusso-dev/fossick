import { describe, expect, test } from "vitest";
import { analyse, openPackage } from "../src/engine/analyse";
import { openZip } from "../src/engine/archive";
import { parseCrx, verifyCrx } from "../src/engine/crx";
import { parseLooseJson } from "../src/engine/manifest";
import { blob, crx, source, zip } from "./build";

const manifest = { manifest_version: 3, name: "Test", version: "1.0" };

describe("CRX signatures", () => {
  test("a signed package verifies and yields its ID", async () => {
    const { bytes, id } = await crx(zip({ "manifest.json": manifest }));
    const opened = await openPackage({ kind: "file", name: "a.crx", blob: blob(bytes) });
    expect(opened.signature.status).toBe("valid");
    expect(opened.id).toBe(id);
  });

  test("changing one byte of the contents fails the check and is critical", async () => {
    const { bytes } = await crx(zip({ "manifest.json": manifest, "a.js": "let a = 1;" }));
    // The last byte is the ZIP comment length. Use a byte inside a file name in the directory instead.
    bytes[bytes.length - 30] = bytes[bytes.length - 30]! ^ 1;
    const opened = await openPackage({ kind: "file", name: "a.crx", blob: blob(bytes) });
    expect(opened.signature.status).toBe("invalid");
  });

  test("excessive proofs and malformed ECDSA framing are rejected", async () => {
    const { bytes } = await crx(zip({ "manifest.json": manifest }));
    const parsed = parseCrx(bytes);
    const flooded = { ...parsed, proofs: Array.from({ length: 40 }, () => parsed.proofs[0]!) };
    expect((await verifyCrx(flooded)).signature).toMatchObject({ status: "invalid", summary: expect.stringContaining("too many signatures") });

    const ec = parsed.proofs.find((p) => p.algorithm === "ecdsa")!;
    const withTrailing = new Uint8Array([...ec.signature, 0x00]);
    const badDer = { ...parsed, proofs: parsed.proofs.map((p) => (p === ec ? { ...p, signature: withTrailing } : p)) };
    expect((await verifyCrx(badDer)).signature.status).toBe("invalid");
  });

  test("a plain ZIP is reported as unsigned", async () => {
    const report = await analyse(source({ "manifest.json": manifest }));
    expect(report.signature.status).toBe("unsigned");
    expect(report.identity.id).toBeNull();
  });
});

describe("archives", () => {
  test("rejects files that are not extensions", async () => {
    await expect(analyse({ kind: "file", name: "x", blob: new Blob(["hello, this is not a zip at all"]) })).rejects.toThrow(/not a ZIP/);
    await expect(analyse(source({ "readme.txt": "hi" }))).rejects.toThrow(/no manifest\.json/);
  });

  test("an entry can't expand past the size it declares", async () => {
    const bytes = zip({ "a.txt": "x".repeat(100_000) });
    // Rewrite the declared size in the central directory to 10 bytes.
    const view = new DataView(bytes.buffer);
    for (let i = 0; i < bytes.length - 4; i++) if (view.getUint32(i, true) === 0x02014b50) view.setUint32(i + 24, 10, true);
    expect((await openZip(bytes).read("a.txt")).length).toBeLessThanOrEqual(10);
  });

  test("flags duplicate names and paths that escape the package", () => {
    const bytes = zip({ "a.js": "1", "b.js": "2", "../evil.js": "3" });
    const text = new TextDecoder("latin1").decode(bytes);
    // Rename b.js to a.js in the central directory only.
    bytes[text.lastIndexOf("b.js")] = 97;
    const problems = openZip(bytes).oddities.map((o) => o.path);
    expect(problems).toContain("a.js");
    expect(problems).toContain("../evil.js");
  });
});

test("manifests may contain comments, trailing commas and a byte order mark", () => {
  expect(parseLooseJson('\uFEFF{ // note\n "a": "http://x/*y*/", /* b */ "c": [1, 2, ], }')).toEqual({ a: "http://x/*y*/", c: [1, 2] });
});

test("localised names are resolved", async () => {
  const report = await analyse(source({ "manifest.json": { ...manifest, name: "__MSG_appName__", default_locale: "en" }, "_locales/en/messages.json": { AppName: { message: "Real name" } } }));
  expect(report.identity.name).toBe("Real name");
});
