/** Runs every check over one package and builds the report. Pure input to output: no network, no page access. */
import { openFolder, openZip, normalisePath, type PackageFiles } from "./archive";
import { mergeScan, accessFindings, capabilities, codeFindings, type CodeFacts, type ManifestFacts } from "./rules";
import { isCrx, PackageError, parseCrx, sha256, toHex, verifyCrx } from "./crx";
import { readCsp } from "./csp";
import { assessUrl } from "./endpoints";
import { classifyHost, looksLikeHost, widest } from "./hosts";
import { findLibraries, LIBRARY_DATA_DATE } from "./libraries";
import { isObject, obj, parseLooseJson, readIcon, readManifest, str, strings, type JsonObject } from "./manifest";
import { apiNamesFor, lookupPermission } from "./permissions";
import { overallLevel, rank, scoreAxis } from "./score";
import { scanCode, scanHtml, type UrlHit } from "./code";
import type { Browser, ContentScriptRow, EndpointRow, Evidence, FileRow, HostRow, LibraryRow, PermissionRow, Report, Signature, StoreListing } from "./types";

export const TOOL = "Fossick 0.1.0";

export type Source =
  | { kind: "file"; name: string; blob: Blob; listing?: StoreListing | null }
  | { kind: "folder"; name: string; files: { path: string; file: File }[]; id: string | null };

export interface Opened {
  files: PackageFiles;
  kind: Report["source"]["kind"];
  size: number;
  sha256: string | null;
  signature: Signature;
  id: string | null;
}

export async function openPackage(source: Source): Promise<Opened> {
  if (source.kind === "folder") {
    return {
      files: openFolder(source.files),
      kind: "folder",
      size: source.files.reduce((n, f) => n + f.file.size, 0),
      sha256: null,
      signature: { status: "unsigned", summary: "Read from an unpacked folder, so there is no signature to check." },
      id: source.id,
    };
  }
  const bytes = new Uint8Array(await source.blob.arrayBuffer());
  const hash = toHex(await sha256(bytes));
  if (isCrx(bytes)) {
    const crx = parseCrx(bytes);
    const { signature, id } = await verifyCrx(crx);
    return { files: openZip(crx.archive), kind: "crx", size: bytes.length, sha256: hash, signature, id };
  }
  const files = openZip(bytes);
  const signedXpi = files.has("META-INF/mozilla.rsa") || files.has("META-INF/cose.sig");
  return {
    files,
    kind: signedXpi || /\.xpi$/i.test(source.name) ? "xpi" : "zip",
    size: bytes.length,
    sha256: hash,
    signature: signedXpi
      ? { status: "not-checked", summary: "Carries a Mozilla signature. Fossick does not verify Firefox signatures." }
      : { status: "unsigned", summary: "Plain archive with no signature, so nothing proves who built it." },
    id: null,
  };
}

const SCRIPT = /\.(m?js|cjs|jsx)$/i;
const PAGE = /\.html?$/i;
const EXECUTABLE = /\.(exe|dll|msi|scr|bat|cmd|ps1|vbs|dmg|pkg|app|dylib|so|deb|rpm|apk|jar)$/i;
/** If a file mentions none of these it can't make a request itself. */
const NETWORK_NAMES = ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "importScripts", "axios", "Request"];
const LIST_SIZE = 10;
const MAX_SCRIPT = 24 * 1024 * 1024;

/** Offsets to line numbers, built once per file. */
function lineFinder(text: string) {
  let starts: number[] | null = null;
  return (offset: number) => {
    if (!starts) {
      starts = [0];
      for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
    }
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (starts[mid]! <= offset) low = mid;
      else high = mid - 1;
    }
    return { line: low + 1, column: offset - starts[low]! + 1, start: starts[low]! };
  };
}

function evidenceFrom(path: string, text: string) {
  const find = lineFinder(text);
  return (offset: number, note?: string, length?: number): Evidence => {
    const { line, column, start } = find(offset);
    const lineEnd = text.indexOf("\n", offset);
    const from = Math.max(start, offset - 40);
    const to = Math.min(lineEnd < 0 ? text.length : lineEnd, offset + 140);
    const excerpt = note ?? `${from > start ? "…" : ""}${text.slice(from, to).trim()}${to < (lineEnd < 0 ? text.length : lineEnd) ? "…" : ""}`;
    return { path, line, column, offset, ...(length ? { length: Math.min(length, 600) } : {}), excerpt };
  };
}

function readContentScripts(manifest: JsonObject): ContentScriptRow[] {
  const rows = Array.isArray(manifest.content_scripts) ? manifest.content_scripts.filter(isObject) : [];
  return rows.map((c) => {
    const matches = strings(c.matches);
    return {
      matches,
      excludeMatches: strings(c.exclude_matches),
      js: strings(c.js).map(normalisePath),
      css: strings(c.css).map(normalisePath),
      runAt: str(c.run_at) || "document_idle",
      allFrames: c.all_frames === true,
      world: str(c.world) || "ISOLATED",
      scope: widest(matches.map((m) => classifyHost(m).scope)),
    };
  });
}

/** Static declarativeNetRequest rules that weaken or redirect sites. */
function readNetworkRules(text: string, path: string, facts: Pick<CodeFacts, "headerRules" | "redirectRules">) {
  let rules: unknown;
  try {
    rules = parseLooseJson(text);
  } catch {
    return;
  }
  if (!Array.isArray(rules)) return;
  for (const rule of rules) {
    const action = obj(obj(rule).action);
    const id = `Rule ${String(obj(rule).id ?? "?")}`;
    for (const header of Array.isArray(action.responseHeaders) ? action.responseHeaders : []) {
      const name = str(obj(header).header).toLowerCase();
      if (/^(content-security-policy|x-frame-options|cross-origin-(opener|embedder|resource)-policy)$/.test(name) && obj(header).operation !== "append") {
        facts.headerRules.push({ path, excerpt: `${id}: ${str(obj(header).operation)} ${name}` });
      }
    }
    const url = str(obj(action.redirect).url);
    if (/^https?:/i.test(url)) facts.redirectRules.push({ path, excerpt: `${id}: redirect to ${url.slice(0, 200)}` });
  }
}

export async function analyse(source: Source, options: { opened?: Opened; onProgress?: (done: number, total: number) => void; now?: Date } = {}): Promise<Report> {
  const now = options.now ?? new Date();
  const opened = options.opened ?? (await openPackage(source));
  const { files } = opened;
  const listing = source.kind === "file" ? (source.listing ?? null) : null;
  const { manifest, text: manifestText, translate } = await readManifest(files);
  const manifestVersion = typeof manifest.manifest_version === "number" ? manifest.manifest_version : 2;
  const gecko = obj(obj(manifest.browser_specific_settings ?? manifest.applications).gecko);
  const browser: Browser = opened.kind === "xpi" || (opened.kind !== "crx" && Object.keys(gecko).length > 0 && !manifest.update_url) ? "firefox" : "chromium";

  // Every script and page is read once. The rest are only hashed.
  const decoder = new TextDecoder();
  const fileRows: FileRow[] = [];
  const names = new Set<string>();
  const urls = new Map<string, UrlHit[]>();
  const flaggedUrls: CodeFacts["flaggedUrls"] = new Map();
  const noteUrls = (path: string, found: UrlHit[], evidence: (offset: number, note?: string, length?: number) => Evidence, listed: boolean) => {
    if (found.length) urls.set(path, found);
    for (const u of found) {
      for (const flag of assessUrl(u.url, u.host)) {
        // Webhooks count wherever they appear. Nobody puts one in a filter list by accident.
        if (flag === "reference" || ((listed || u.selector) && flag !== "webhook")) continue;
        const rows = flaggedUrls.get(flag) ?? new Map<string, Evidence>();
        if (!rows.has(u.host)) rows.set(u.host, evidence(u.offset, u.url, u.length));
        flaggedUrls.set(flag, rows);
      }
    }
  };
  const libraries: LibraryRow[] = [];
  const hits: CodeFacts["hits"] = new Map();
  const facts = { headerRules: [] as Evidence[], redirectRules: [] as Evidence[], remoteHtmlScripts: [] as Evidence[] };
  const coverage: Report["coverage"] = { scripts: 0, parsed: 0, textOnly: [], addressLists: [], skipped: [], libraryDataFrom: LIBRARY_DATA_DATE };
  const ruleFiles = new Set(
    (Array.isArray(obj(manifest.declarative_net_request).rule_resources) ? (obj(manifest.declarative_net_request).rule_resources as unknown[]) : []).map((r) => normalisePath(str(obj(r).path))),
  );

  let done = 0;
  for (const { path, size } of files.entries) {
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      bytes = await files.read(path);
    } catch (e) {
      coverage.skipped.push({ path, reason: (e as Error).message });
      continue;
    }
    fileRows.push({ path, size, sha256: toHex(await sha256(bytes)) });
    if (SCRIPT.test(path)) {
      coverage.scripts++;
      if (size > MAX_SCRIPT) coverage.skipped.push({ path, reason: "Script is over 24 MB" });
      else {
        const code = decoder.decode(bytes);
        const scan = scanCode(code);
        if (scan.parsed) coverage.parsed++;
        else coverage.textOnly.push(path);
        const evidence = evidenceFrom(path, code);
        mergeScan(hits, path, scan, evidence);
        for (const n of scan.names) names.add(n);
        const listed = new Set(scan.urls.map((u) => u.host)).size >= LIST_SIZE && !NETWORK_NAMES.some((n) => scan.names.has(n));
        if (listed) coverage.addressLists.push(path);
        noteUrls(path, scan.urls, evidence, listed);
        libraries.push(...(await findLibraries(path, bytes, code)));
      }
    } else if (PAGE.test(path) && size < 4 * 1024 * 1024) {
      const html = decoder.decode(bytes);
      const scan = scanHtml(html);
      const evidence = evidenceFrom(path, html);
      facts.remoteHtmlScripts.push(...scan.remoteScripts.map((s) => evidence(s.offset)));
      noteUrls(path, scan.urls, evidence, false);
    } else if (ruleFiles.has(path) && size < 64 * 1024 * 1024) readNetworkRules(decoder.decode(bytes), path, facts);
    options.onProgress?.(++done, files.entries.length);
  }

  // Manifest facts
  const manifestEvidence = evidenceFrom("manifest.json", manifestText);
  const at = (needle: string): Evidence[] => {
    const offset = manifestText.indexOf(needle);
    return offset < 0 ? [] : [manifestEvidence(offset, undefined, needle.length)];
  };
  const permissions = new Map<string, PermissionRow>();
  const addPermissions = (list: string[], optional: boolean) => {
    for (const name of list) {
      if (looksLikeHost(name) || permissions.has(name)) continue;
      const info = lookupPermission(name);
      const apis = apiNamesFor(name);
      permissions.set(name, {
        name,
        severity: info?.severity ?? "low",
        summary: info?.summary ?? "Fossick has no description for this permission. Check the browser's documentation.",
        optional,
        known: info !== undefined,
        referenced: apis && coverage.scripts > 0 ? apis.some((a) => names.has(a)) : null,
      });
    }
  };
  addPermissions(strings(manifest.permissions), false);
  addPermissions(strings(manifest.optional_permissions), true);

  const contentScripts = readContentScripts(manifest);
  const hosts = new Map<string, HostRow>();
  const addHosts = (list: string[], from: HostRow["from"]) => {
    for (const pattern of list) if (looksLikeHost(pattern) && !hosts.has(`${from} ${pattern}`)) hosts.set(`${from} ${pattern}`, { pattern, from, ...classifyHost(pattern) });
  };
  addHosts([...strings(manifest.host_permissions), ...strings(manifest.permissions)], "host permission");
  addHosts([...strings(manifest.optional_host_permissions), ...strings(manifest.optional_permissions)], "optional host permission");
  addHosts(contentScripts.flatMap((c) => c.matches), "content script");

  const manifestFacts: ManifestFacts = {
    manifest,
    manifestVersion,
    browser,
    permissions: [...permissions.values()].sort((a, b) => rank(a.severity) - rank(b.severity) || a.name.localeCompare(b.name)),
    hosts: [...hosts.values()],
    contentScripts,
    csp: readCsp(manifest),
    at,
  };

  // Outside addresses, grouped by host
  const endpoints = new Map<string, EndpointRow>();
  const lists = new Set(coverage.addressLists);
  for (const [path, found] of urls) {
    for (const u of found) {
      let row = endpoints.get(u.host);
      if (!row) endpoints.set(u.host, (row = { host: u.host, urls: [], files: [], called: false, listed: true, flags: [] }));
      if (row.urls.length < 12 && !row.urls.includes(u.url)) row.urls.push(u.url);
      if (row.files.length < 12 && !row.files.includes(path)) row.files.push(path);
      row.called ||= u.called;
      row.listed &&= u.selector || lists.has(path);
      for (const flag of assessUrl(u.url, u.host)) if (!row.flags.includes(flag)) row.flags.push(flag);
    }
  }
  const endpointRows = [...endpoints.values()].sort((a, b) => Number(a.listed) - Number(b.listed) || Number(a.flags.includes("reference")) - Number(b.flags.includes("reference")) || Number(b.called) - Number(a.called) || a.host.localeCompare(b.host));

  const findings = [
    ...accessFindings(manifestFacts),
    ...codeFindings(
      {
        hits,
        ...facts,
        executables: fileRows.map((f) => f.path).filter((p) => EXECUTABLE.test(p)),
        oddities: files.oddities,
        flaggedUrls,
        libraries,
        signature: opened.signature,
        listing,
        now,
      },
      manifestFacts,
    ),
  ].sort((a, b) => rank(a.severity) - rank(b.severity) || b.points - a.points);

  const access = scoreAxis(findings, "access");
  const code = scoreAxis(findings, "code");
  const homepage = str(manifest.homepage_url);
  const author = str(manifest.author) || str(obj(manifest.author).email) || str(obj(manifest.developer).name);
  return {
    schema: "fossick.report/1",
    tool: TOOL,
    analysedAt: now.toISOString(),
    source: { name: source.name, kind: opened.kind, size: opened.size, sha256: opened.sha256 },
    identity: {
      id: opened.id ?? (str(gecko.id) || null),
      name: translate(str(manifest.name)) || source.name,
      version: str(manifest.version) || "unknown",
      description: translate(str(manifest.description)),
      author: translate(author),
      homepage: /^https?:\/\//i.test(homepage) ? homepage : null,
      manifestVersion,
      browser,
      icon: await readIcon(files, manifest),
    },
    signature: opened.signature,
    listing,
    access,
    code,
    level: overallLevel(access, code, findings),
    capabilities: capabilities(manifestFacts),
    findings,
    permissions: manifestFacts.permissions,
    hosts: manifestFacts.hosts,
    contentScripts,
    csp: manifestFacts.csp,
    endpoints: endpointRows,
    libraries: libraries.sort((a, b) => b.vulnerabilities.length - a.vulnerabilities.length || a.name.localeCompare(b.name)),
    files: fileRows.sort((a, b) => a.path.localeCompare(b.path)),
    manifest: manifestText,
    coverage,
  };
}

export { PackageError };
