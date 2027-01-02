/** Runs every check over one package and builds the report. Pure input to output: no network, no page access. */
import { openFolder, openZip, normalisePath, type PackageFiles } from "./archive";
import { mergeScan, accessFindings, capabilities, codeFindings, type CodeFacts, type ManifestFacts } from "./rules";
import { idFromBytes, isCrx, PackageError, parseCrx, sha256, toHex, verifyCrx } from "./crx";
import { readCsp } from "./csp";
import { assessUrl } from "./endpoints";
import { classifyHost, looksLikeHost, widest } from "./hosts";
import { knownFindings, lookAlikes } from "./known";
import { findLibraries, LIBRARY_DATA_DATE } from "./libraries";
import { isObject, obj, parseLooseJson, readIcon, readManifest, str, strings, type JsonObject } from "./manifest";
import { apiNamesFor, lookupPermission } from "./permissions";
import { overallLevel, rank, scoreAxis } from "./score";
import { TOOL } from "./tool";
import { DIRECTION, hiddenInImage, scanCode, scanHtml, scanIfCode, type FileScan, type UrlHit } from "./code";
import type { Browser, ContentScriptRow, EndpointRow, Evidence, FileRow, HostRow, LibraryRow, PermissionRow, Report, Signature, StoreListing } from "./types";

export { TOOL };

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
      signature: { status: "unsigned", summary: "Read from an unpacked folder, so there is no signature to check and nothing proves the ID." },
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
      ? { status: "not-checked", summary: "Contains Mozilla signature files, but Fossick does not check them, so they prove nothing here." }
      : { status: "unsigned", summary: "Plain archive with no signature, so nothing proves who built it." },
    id: null,
  };
}

const SCRIPT = /\.(m?js|cjs|jsx)$/i;
const PAGE = /\.(s?html?|xhtml?|xht|svg|xml|xslt?|xbl)$/i;
const XML = /\.(xhtml?|xht|svg|xml|xslt?|xbl)$/i;
/** A script element, or an entity that could expand into one. Drawing tools write harmless entities for namespaces. */
const XML_SCRIPT = /<(?:[\w-]+:)?script\b|<!ENTITY\s+(?:%\s+)?[\w:.-]+\s+(?:"[^"]*(?:<|&lt;|&#)|'[^']*(?:<|&lt;|&#)|SYSTEM\b|PUBLIC\b)/i;
const IMAGE = /\.(png|jpe?g)$/i;
/** Source files that are code and say so. */
const SOURCE = /\.(tsx?|es6?|es|coffee|flow|jsm)$|\.m?js\.\w+$/i;
/** Known not to be code, so a mention by name means nothing. */
const DATA = /\.(json|css|map|md|png|jpe?g|gif|webp|ico|woff2?|ttf|otf|eot|wasm|mp[34]|ogg|wav|webm|pdf)$/i;
const EXECUTABLE = /\.(exe|dll|msi|scr|bat|cmd|ps1|vbs|dmg|pkg|app|dylib|so|deb|rpm|apk|jar)$/i;
/** If a file mentions none of these it can't make a request itself. */
const NETWORK_NAMES = ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "importScripts", "axios", "Request"];
const LIST_SIZE = 10;
const MAX_SCRIPT = 24 * 1024 * 1024;

/** Names come from the package, so characters that reorder, hide or break up text are removed before display. */
export const plain = (s: string, max = 200) => s.replace(/[\p{Cc}\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2069\uFEFF]/gu, " ").replace(/\s+/g, " ").trim().slice(0, max);

/** Installed and unpacked extensions can carry the public key their ID is made from. */
async function idFromKey(key: string): Promise<string | null> {
  if (!key) return null;
  try {
    return idFromBytes(await sha256(Uint8Array.from(atob(key.replace(/\s+/g, "")), (c) => c.charCodeAt(0))));
  } catch {
    return null;
  }
}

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
    return { path, line, column, offset, ...(length ? { length: Math.min(length, 600) } : {}), excerpt: excerpt.replace(new RegExp(DIRECTION, "g"), (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase()}]`) };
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
function readNetworkRules(text: string, path: string, facts: Pick<CodeFacts, "headerRules" | "redirectRules" | "forgedRules">) {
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
    for (const header of Array.isArray(action.requestHeaders) ? action.requestHeaders : []) {
      const name = str(obj(header).header).toLowerCase();
      if (/^(origin|referer)$/.test(name) && obj(header).operation !== "append") facts.forgedRules.push({ path, excerpt: `${id}: ${str(obj(header).operation)} ${name}` });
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
  const listedFlags: CodeFacts["listedFlags"] = new Map();
  const flaggedUrls: CodeFacts["flaggedUrls"] = new Map();
  const noteUrls = (path: string, found: UrlHit[], evidence: (offset: number, note?: string, length?: number) => Evidence, listed: boolean) => {
    if (found.length) urls.set(path, found);
    for (const u of found) {
      for (const flag of assessUrl(u.url, u.host)) {
        // Webhooks count wherever they appear. Nobody puts one in a filter list by accident.
        if (flag === "reference") continue;
        if ((listed || u.selector) && flag !== "webhook") {
          if (["raw-ip", "tunnel", "paste"].includes(flag) && !listedFlags.has(u.host)) listedFlags.set(u.host, evidence(u.offset, u.url, u.length));
          continue;
        }
        const rows = flaggedUrls.get(flag) ?? new Map<string, Evidence>();
        if (!rows.has(u.host)) rows.set(u.host, evidence(u.offset, u.url, u.length));
        flaggedUrls.set(flag, rows);
      }
    }
  };
  const libraries: LibraryRow[] = [];
  const hits: CodeFacts["hits"] = new Map();
  const images: CodeFacts["images"] = [];
  const facts = { headerRules: [] as Evidence[], forgedRules: [] as Evidence[], redirectRules: [] as Evidence[], remoteHtmlScripts: [] as Evidence[] };
  const coverage: Report["coverage"] = { scripts: 0, parsed: 0, textOnly: [], addressLists: [], skipped: [], libraryDataFrom: LIBRARY_DATA_DATE };
  const ruleFiles = new Set(
    (Array.isArray(obj(manifest.declarative_net_request).rule_resources) ? (obj(manifest.declarative_net_request).rule_resources as unknown[]) : []).map((r) => normalisePath(str(obj(r).path))),
  );

  // Pages go first: they name the scripts they load, and those are code whatever their file names say.
  const scriptPaths = new Set<string>();
  const scanned = new Set<string>();
  const loadedScripts: string[] = [];
  const missing: Evidence[] = [];
  const unread: Evidence[] = [];
  const xmlScripts: Evidence[] = [];
  const asked = new Set([...strings(manifest.permissions), ...strings(manifest.optional_permissions)]);
  const asksFor = (permission: string) => asked.has(permission) || (permission === "runtime" && asked.has("nativeMessaging")) || ["tabs", "runtime"].includes(permission);
  const lowerCase = new Map(files.entries.map((e) => [e.path.toLowerCase(), e.path]));
  const resolveFile = (ref: string, from?: string): string | undefined => {
    const clean = ref.replace(/[?#].*$/, "");
    if (!clean) return undefined;
    const relative =
      from && !clean.startsWith("/")
        ? (() => {
            try {
              const resolved = new URL(clean, new URL(encodeURI(from), "http://package/"));
              return resolved.hostname === "package" ? decodeURIComponent(resolved.pathname.slice(1)) : undefined;
            } catch {
              return undefined;
            }
          })()
        : undefined;
    const root = [clean.replace(/^(?:\.?\/)+/, ""), normalisePath(clean)];
    const candidates = clean.startsWith(".") && relative ? [relative, ...root] : [...root, ...(relative ? [relative] : [])];
    return candidates.map((p) => (files.has(p) ? p : lowerCase.get(p.toLowerCase()))).find(Boolean);
  };
  const addScript = (path: string, from = "manifest.json") => {
    const plainPath = path.replace(/[?#].*$/, "").replace(/^(?:\.?\/)+/, "");
    // Some disks ignore case, so a name that differs only in case still loads there.
    const found = resolveFile(path);
    if (found) scriptPaths.add(found);
    else if (missing.length < 50 && !/^_generated_/.test(plainPath)) missing.push({ path: from, excerpt: `Asks for ${plainPath.slice(0, 200)}` });
  };
  const queueLoaded = (refs: string[], from: string) => {
    for (const ref of refs) {
      const found = resolveFile(ref, from);
      if (found && !scanned.has(found)) loadedScripts.push(found);
    }
  };
  for (const c of readContentScripts(manifest)) for (const path of c.js) addScript(path);
  const background = obj(manifest.background);
  for (const path of [str(background.service_worker), ...strings(background.scripts), str(obj(manifest.user_scripts).api_script)]) if (path) addScript(path);
  const disguised: string[] = [];

  const scanScript = async (path: string, bytes: Uint8Array<ArrayBuffer>, scan?: FileScan) => {
    if (scanned.has(path)) return;
    scanned.add(path);
    coverage.scripts++;
    if (bytes.length > MAX_SCRIPT) {
      coverage.skipped.push({ path, reason: "Script is over 24 MB" });
      unread.push({ path, excerpt: "Over 24 MB" });
      return;
    }
    const code = decoder.decode(bytes);
    scan ??= scanCode(code);
    if (!SCRIPT.test(path) && !SOURCE.test(path)) disguised.push(path);
    if (scan.parsed) coverage.parsed++;
    else coverage.textOnly.push(path);
    const evidence = evidenceFrom(path, code);
    mergeScan(hits, path, scan, asksFor, evidence);
    for (const n of scan.names) names.add(n);
    queueLoaded(scan.scripts, path);
    const listed = new Set(scan.urls.map((u) => u.host)).size >= LIST_SIZE && !NETWORK_NAMES.some((n) => scan.names.has(n));
    if (listed) coverage.addressLists.push(path);
    noteUrls(path, scan.urls, evidence, listed);
    libraries.push(...(await findLibraries(path, bytes, code)));
  };
  const scanPage = (path: string, bytes: Uint8Array<ArrayBuffer>) => {
    const html = decoder.decode(bytes);
    const page = scanHtml(html, path);
    const evidence = evidenceFrom(path, html);
    facts.remoteHtmlScripts.push(...page.remoteScripts.map((s) => evidence(s.offset)));
    if (XML.test(path) && XML_SCRIPT.test(html)) xmlScripts.push(evidence(html.search(XML_SCRIPT)));
    for (const src of page.localScripts) addScript(src, path);
    const found = [...page.urls];
    for (const { code, offset } of page.inline) {
      const scan = scanCode(code);
      for (const h of scan.hits) h.offset += offset;
      mergeScan(hits, path, scan, asksFor, evidence);
      for (const n of scan.names) names.add(n);
      queueLoaded(scan.scripts, path);
      found.push(...scan.urls.map((u) => ({ ...u, offset: u.offset + offset })));
    }
    noteUrls(path, found, evidence, false);
  };

  let done = 0;
  const maybeCode: string[] = [];
  const maybeDataCode: string[] = [];
  for (const { path, size } of [...files.entries].sort((a, b) => Number(PAGE.test(b.path)) - Number(PAGE.test(a.path)))) {
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      bytes = await files.read(path);
    } catch (e) {
      coverage.skipped.push({ path, reason: (e as Error).message });
      continue;
    }
    fileRows.push({ path, size, sha256: toHex(await sha256(bytes)) });
    if (SCRIPT.test(path) || scriptPaths.has(path)) await scanScript(path, bytes);
    else if (PAGE.test(path)) {
      if (size < 4 * 1024 * 1024) scanPage(path, bytes);
      else coverage.skipped.push({ path, reason: "Page is over 4 MB" });
    } else if (ruleFiles.has(path) && size < 64 * 1024 * 1024) readNetworkRules(decoder.decode(bytes), path, facts);
    else {
      if (IMAGE.test(path)) {
        const found = hiddenInImage(bytes);
        if (found) images.push({ path, excerpt: found.text, likelyCode: found.likelyCode });
      }
      if (path !== "manifest.json" && size < MAX_SCRIPT && !bytes.subarray(0, 4096).includes(0)) {
        if (!DATA.test(path)) maybeCode.push(path);
        else maybeDataCode.push(path);
      }
    }
    options.onProgress?.(++done, files.entries.length);
  }
  const drainLoaded = async () => {
    while (loadedScripts.length) {
      const path = loadedScripts.shift()!;
      if (scanned.has(path)) continue;
      let bytes: Uint8Array<ArrayBuffer>;
      try {
        bytes = await files.read(path);
      } catch {
        continue;
      }
      await scanScript(path, bytes);
    }
  };
  await drainLoaded();
  // Text files that turn out to be JavaScript. Being mentioned by name, as in executeScript({ files: ["x.dat"] }), marks
  // them as disguised. Data-named files (such as .md, .css or .json) are checked too when a script mentions them.
  const isMentioned = (path: string) => names.has(path) || names.has(`./${path}`) || names.has(`/${path}`) || names.has(path.split("/").pop()!);
  for (const path of maybeCode) {
    if (scanned.has(path)) continue;
    const mentioned = isMentioned(path);
    const bytes = await files.read(path);
    const scan = scanIfCode(decoder.decode(bytes));
    if (!scan) continue;
    await scanScript(path, bytes, scan);
    if (!mentioned && disguised.at(-1) === path) disguised.pop();
  }
  for (const path of maybeDataCode) {
    if (scanned.has(path) || !isMentioned(path)) continue;
    const bytes = await files.read(path);
    const scan = scanIfCode(decoder.decode(bytes));
    if (!scan) continue;
    await scanScript(path, bytes, scan);
  }
  await drainLoaded();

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

  const provenId = opened.id ?? (str(gecko.id) || null);
  const findings = [
    ...knownFindings(opened.kind === "folder" || opened.kind === "zip" ? ((await idFromKey(str(manifest.key))) ?? provenId) : provenId, str(manifest.version), endpointRows),
    ...accessFindings(manifestFacts),
    ...codeFindings(
      {
        hits,
        ...facts,
        missing,
        images,
        lookAlikes: lookAlikes(manifest, translate(str(manifest.name)), endpointRows),
        unread,
        unparsed: coverage.textOnly,
        xmlScripts,
        listedFlags,
        disguised,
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
      id: (opened.kind === "folder" || opened.kind === "zip" ? str(manifest.key) && (await idFromKey(str(manifest.key))) : null) || opened.id || (opened.kind === "crx" ? null : plain(str(gecko.id))) || null,
      name: plain(translate(str(manifest.name))) || source.name,
      version: plain(str(manifest.version), 60) || "unknown",
      description: plain(translate(str(manifest.description)), 500),
      author: plain(translate(author)),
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
