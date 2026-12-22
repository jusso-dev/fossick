/** Content Security Policy reading for extension pages. */
import type { CspRow } from "./types";
import { isObject, str, type JsonObject } from "./manifest";

export function parseCsp(raw: string): CspRow["directives"] {
  const seen = new Set<string>();
  const out: CspRow["directives"] = [];
  for (const part of raw.split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    const key = name?.toLowerCase();
    // Browsers keep the first copy of a directive and ignore the rest.
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push({ name: key, values });
  }
  return out;
}

const DEFAULT = "script-src 'self'; object-src 'self'";

export function readCsp(manifest: JsonObject): CspRow[] {
  const value = manifest.content_security_policy;
  const pages = typeof value === "string" ? value : isObject(value) ? str(value.extension_pages) : "";
  const sandbox = isObject(value) ? str(value.sandbox) : "";
  const rows: CspRow[] = [{ scope: "extension pages", raw: pages || DEFAULT, declared: pages !== "", directives: parseCsp(pages || DEFAULT) }];
  if (sandbox) rows.push({ scope: "sandboxed pages", raw: sandbox, declared: true, directives: parseCsp(sandbox) });
  return rows;
}

export interface ScriptPolicy {
  unsafeEval: boolean;
  unsafeInline: boolean;
  /** Sources outside the package that scripts may load from. */
  remote: string[];
  restrictsConnections: boolean;
}

export function scriptPolicy(row: CspRow): ScriptPolicy {
  const get = (name: string) => row.directives.find((d) => d.name === name)?.values;
  const scripts = (get("script-src") ?? get("default-src") ?? ["*"]).map((v) => (v.startsWith("'") ? v.toLowerCase() : v));
  const local = /^(https?:\/\/)?(localhost|127\.0\.0\.1)(:|\/|$)/i;
  return {
    unsafeEval: scripts.includes("'unsafe-eval'"),
    unsafeInline: scripts.includes("'unsafe-inline'"),
    remote: scripts.filter((v) => !v.startsWith("'") && !local.test(v) && !/^(chrome|moz)-extension:|^filesystem:$/.test(v)),
    restrictsConnections: (get("connect-src") ?? get("default-src")) !== undefined && !(get("connect-src") ?? get("default-src"))!.some((v) => v === "*" || v === "https:" || v === "http:"),
  };
}
