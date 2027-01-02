/** Content Security Policy reading for extension pages. */
import type { CspRow } from "./types";
import { isObject, obj, str, strings, type JsonObject } from "./manifest";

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
/** What sandboxed pages get when the manifest says nothing. Much looser than ordinary pages. */
const SANDBOX_DEFAULT = "sandbox allow-scripts allow-forms allow-popups allow-modals; script-src 'self' 'unsafe-inline' 'unsafe-eval'; child-src 'self'";

export function readCsp(manifest: JsonObject): CspRow[] {
  const value = manifest.content_security_policy;
  const pages = typeof value === "string" ? value : isObject(value) ? str(value.extension_pages) : "";
  const sandbox = isObject(value) ? str(value.sandbox) : "";
  const rows: CspRow[] = [{ scope: "extension pages", raw: pages || DEFAULT, declared: pages !== "", directives: parseCsp(pages || DEFAULT) }];
  if (sandbox || strings(obj(manifest.sandbox).pages).length) rows.push({ scope: "sandboxed pages", raw: sandbox || SANDBOX_DEFAULT, declared: sandbox !== "", directives: parseCsp(sandbox || SANDBOX_DEFAULT) });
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
  const norm = (values: string[]) => values.map((v) => (v.startsWith("'") ? v.toLowerCase() : v));
  const base = norm(get("script-src") ?? get("default-src") ?? ["*"]);
  const elem = get("script-src-elem") ? norm(get("script-src-elem")!) : base;
  const worker = get("worker-src") ? norm(get("worker-src")!) : [];
  const scripts = [...new Set([...base, ...elem])];
  const local = /^(https?:\/\/)?(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i;
  const connect = get("connect-src") ?? get("default-src");
  return {
    unsafeEval: base.includes("'unsafe-eval'"),
    unsafeInline: scripts.includes("'unsafe-inline'"),
    remote: [...new Set([...scripts, ...worker])].filter((v) => !v.startsWith("'") && !local.test(v) && !/^(chrome|moz)-extension:|^filesystem:$/i.test(v)),
    restrictsConnections: connect !== undefined && !connect.some((v) => /^(\*|https?:|wss?:)$/i.test(v)),
  };
}
