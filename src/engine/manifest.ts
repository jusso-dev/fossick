/** Manifest reading. The manifest is hostile input, so every lookup goes through a type check. */
import type { PackageFiles } from "./archive";
import { normalisePath } from "./archive";
import { PackageError } from "./crx";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

export const isObject = (v: unknown): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);
export const obj = (v: unknown): JsonObject => (isObject(v) ? v : {});
export const str = (v: unknown): string => (typeof v === "string" ? v : "");
export const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** Browsers accept comments in manifest.json. This removes them, and trailing commas, without touching strings. */
export function parseLooseJson(text: string): Json {
  const clean = text.replace(/^\uFEFF/, "");
  try {
    return JSON.parse(clean) as Json;
  } catch {
    let out = "";
    for (let i = 0; i < clean.length; i++) {
      const c = clean[i]!;
      if (c === '"') {
        let j = i + 1;
        while (j < clean.length && clean[j] !== '"') j += clean[j] === "\\" ? 2 : 1;
        out += clean.slice(i, j + 1);
        i = j;
      } else if (c === "/" && clean[i + 1] === "/") {
        while (i < clean.length && clean[i] !== "\n") i++;
        out += "\n";
      } else if (c === "/" && clean[i + 1] === "*") {
        const close = clean.indexOf("*/", i + 2);
        i = close < 0 ? clean.length : close + 1;
      } else if (c === ",") {
        const rest = /^(?:\s|\/\/[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/)*/.exec(clean.slice(i + 1, i + 5000))![0].length;
        const next = clean[i + 1 + rest];
        if (next !== "}" && next !== "]") out += c;
      } else out += c;
    }
    return JSON.parse(out) as Json;
  }
}

const decode = (b: Uint8Array) => new TextDecoder().decode(b);

export async function readManifest(files: PackageFiles): Promise<{ manifest: JsonObject; text: string; translate: (s: string) => string }> {
  if (!files.has("manifest.json")) throw new PackageError("There is no manifest.json at the top of this package, so it is not a browser extension.");
  if ((files.entries.find((e) => e.path === "manifest.json")?.size ?? 0) > 2 * 1024 * 1024) throw new PackageError("manifest.json is over 2 MB, which no real extension needs.");
  const text = decode(await files.read("manifest.json"));
  let manifest: Json;
  try {
    manifest = parseLooseJson(text);
  } catch (e) {
    throw new PackageError(`manifest.json is not valid JSON: ${(e as Error).message}`);
  }
  if (!isObject(manifest)) throw new PackageError("manifest.json does not hold an object.");

  const messages = new Map<string, string>();
  const locale = str(manifest.default_locale).trim();
  const exactLocales = new Map<string, (typeof files.entries)[number]>();
  const lowerLocales = new Map<string, (typeof files.entries)[number]>();
  for (const e of files.entries) {
    if (!/^_locales\/[^/]+\/messages\.json$/i.test(e.path)) continue;
    exactLocales.set(e.path, e);
    const low = e.path.toLowerCase();
    if (!lowerLocales.has(low)) lowerLocales.set(low, e);
  }
  const candidates = new Set<string>();
  if (/^[A-Za-z0-9_-]{1,32}$/.test(locale)) {
    candidates.add(locale);
    candidates.add(locale.replace(/-/g, "_"));
    candidates.add(locale.replace(/_/g, "-"));
    const base = locale.split(/[-_]/)[0];
    if (base) candidates.add(base);
  }
  candidates.add("en");
  candidates.add("en_US");
  for (const candidate of candidates) {
    const exact = `_locales/${candidate}/messages.json`;
    const entry = exactLocales.get(exact) ?? lowerLocales.get(exact.toLowerCase());
    if (messages.size || !entry || entry.size > 2 * 1024 * 1024) continue;
    try {
      const bytes = await files.read(entry.path);
      if (bytes.length > 2 * 1024 * 1024) continue;
      for (const [key, value] of Object.entries(obj(parseLooseJson(decode(bytes))))) {
        const message = str(obj(value).message);
        if (message) messages.set(key.toLowerCase(), message);
      }
    } catch {
      // A broken locale file only costs us the display name.
    }
  }
  const translate = (s: string) => s.replace(/__MSG_([A-Za-z0-9_@]+)__/g, (whole, key: string) => messages.get(key.toLowerCase()) ?? whole);
  return { manifest, text, translate };
}

const ICON_TYPES: Record<string, string> = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp", gif: "image/gif", svg: "image/svg+xml" };

export async function readIcon(files: PackageFiles, manifest: JsonObject): Promise<string | null> {
  const sizes = new Map(files.entries.map((e) => [e.path, e.size]));
  const icons = Object.entries(obj(manifest.icons))
    .map(([size, path]) => ({ size: Number.parseInt(size, 10) || 0, path: normalisePath(str(path)) }))
    .filter((i) => files.has(i.path) && (sizes.get(i.path) ?? 0) <= 200_000)
    .sort((a, b) => Math.abs(a.size - 128) - Math.abs(b.size - 128));
  for (const { path } of icons) {
    const type = ICON_TYPES[path.split(".").pop()?.toLowerCase() ?? ""];
    if (!type) continue;
    try {
      const data = await files.read(path);
      if (data.length > 200_000) continue;
      let binary = "";
      for (const byte of data) binary += String.fromCharCode(byte);
      return `data:${type};base64,${btoa(binary)}`;
    } catch {
      continue;
    }
  }
  return null;
}
