/** Turns facts about a package into findings. Each rule says what it saw, why it matters and where. */
import type { FileScan, RuleId } from "./code";
import { scriptPolicy } from "./csp";
import { classifyHost, isBroad, widest } from "./hosts";
import { obj, str, strings, type JsonObject } from "./manifest";
import { POINTS, rank } from "./score";
import type { Axis, Browser, Category, ContentScriptRow, CspRow, EndpointFlag, Evidence, Finding, HostRow, LibraryRow, PermissionRow, Severity, Signature, StoreListing } from "./types";

export const MAX_EVIDENCE = 25;

type Extra = { evidence?: Evidence[]; count?: number; links?: string[]; points?: number; api?: string };

export function finding(id: string, axis: Axis, category: Category, severity: Severity, title: string, detail: string, extra: Extra = {}): Finding {
  const evidence = extra.evidence ?? [];
  return {
    id,
    axis,
    category,
    severity,
    points: extra.points ?? POINTS[severity],
    title,
    ...(extra.api ? { api: extra.api } : {}),
    detail,
    evidence: evidence.slice(0, MAX_EVIDENCE),
    count: extra.count ?? evidence.length,
    ...(extra.links?.length ? { links: extra.links } : {}),
  };
}

/** "Read and change cookies, including sign-in sessions." becomes "Can read and change cookies". */
export const effect = (summary: string) => `Can ${summary[0]!.toLowerCase()}${summary.slice(1).replace(/(?:\.$|:|, (?:including|such as|outside|which|but|using)\b| for the sites it can reach).*$/, "")}`;

/** "a", "a and b", "a, b and 3 more" */
export function list(items: string[], max = 4): string {
  const unique = [...new Set(items)];
  if (unique.length <= 1) return unique[0] ?? "";
  if (unique.length > max) return `${unique.slice(0, max).join(", ")} and ${unique.length - max} more`;
  return `${unique.slice(0, -1).join(", ")} and ${unique.at(-1)}`;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-AU")} ${n === 1 ? one : many}`;

export interface ManifestFacts {
  manifest: JsonObject;
  manifestVersion: number;
  browser: Browser;
  permissions: PermissionRow[];
  hosts: HostRow[];
  contentScripts: ContentScriptRow[];
  csp: CspRow[];
  /** Points at the line of manifest.json that holds a value. */
  at: (needle: string) => Evidence[];
}

const STORE_UPDATE = /^https:\/\/(clients2\.google\.com\/service\/update2\/crx|edge\.microsoft\.com\/extensionwebstorebase\/v1\/crx)\/?(?:$|[?#])/i;

const SENSITIVE_SCOPES: [RegExp, string][] = [
  [/^https:\/\/mail\.google\.com|\/auth\/gmail/, "Gmail"],
  [/\/auth\/drive(?!\.(file|appdata|appfolder))/, "Google Drive"],
  [/\/auth\/cloud-platform/, "Google Cloud"],
  [/\/auth\/(admin|contacts|calendar|spreadsheets|documents)/, "Google Workspace data"],
];

export function accessFindings(f: ManifestFacts): Finding[] {
  const out: Finding[] = [];
  const add = (...args: Parameters<typeof finding>) => out.push(finding(...args));
  const { manifest, at } = f;

  // Sites
  const direct = f.hosts.filter((h) => h.from === "host permission");
  const optional = f.hosts.filter((h) => h.from === "optional host permission");
  const reach = widest(direct.map((h) => h.scope));
  const broad = isBroad(reach);
  const scriptReach = widest(f.contentScripts.map((c) => c.scope));
  if (broad) {
    const wide = direct.filter((h) => isBroad(h.scope));
    add("sites-all", "access", "sites", "critical", reach === "all" ? "Can reach every site you visit" : `Can reach ${list(wide.map((h) => h.host))}`,
      "This is standing access. The extension can read and change pages, and send requests with your sign-in cookies, on any matching site without asking again. A hijacked update would inherit it.",
      { evidence: wide.slice(0, 4).flatMap((h) => at(h.pattern)) });
  } else if (optional.some((h) => isBroad(h.scope))) {
    add("sites-optional-all", "access", "sites", "high", "Can ask for access to every site later",
      "Access to every site is optional, so the browser prompts before granting it. Check what the extension does once a user accepts.",
      { evidence: optional.filter((h) => isBroad(h.scope)).slice(0, 2).flatMap((h) => at(h.pattern)) });
  }
  const named = direct.filter((h) => h.scope === "site");
  const sensitiveHosts = f.hosts.filter((h) => h.sensitive && h.from !== "optional host permission");
  const sensitive = [...new Set(sensitiveHosts.map((h) => h.sensitive!))];
  if (!broad && sensitive.length) {
    add("sites-sensitive", "access", "sites", "high", `Has access to ${list(sensitive)}`,
      "These sites hold mail, files, money, code or sign-in details. Confirm the extension needs them for what it says it does.",
      { evidence: sensitiveHosts.slice(0, 8).flatMap((h) => at(h.pattern)) });
  }
  const ordinary = named.filter((h) => !h.sensitive);
  if (!broad && ordinary.length) {
    const hosts = [...new Set(ordinary.map((h) => h.host.replace(/^\*\./, "")))];
    add("sites-named", "access", "sites", hosts.length > 20 ? "medium" : "low", `Has access to ${plural(hosts.length, "named site")}`, `Access is limited to ${list(hosts, 8)}.`,
      { evidence: ordinary.slice(0, 8).flatMap((h) => at(h.pattern)) });
  }
  const fileHosts = f.hosts.filter((h) => h.scope === "file");
  if (fileHosts.length) {
    add("sites-file", "access", "sites", "medium", "Asks for access to local files", "File access also needs a switch on the extension's settings page, which is off unless the user turns it on.", { evidence: fileHosts.slice(0, 4).flatMap((h) => at(h.pattern)) });
  }

  // Permissions
  // Grouped, so a manifest stuffed with invented names can't bury the real findings or stall the page.
  const unknown = f.permissions.filter((p) => !p.known);
  if (unknown.length) add("permission-unknown", "access", "permissions", "low", `Asks for ${plural(unknown.length, "permission")} Fossick does not know`, `Check the browser's documentation for ${list(unknown.map((p) => p.name))}.`, { evidence: unknown.slice(0, 8).flatMap((p) => at(`"${p.name}"`)), count: unknown.length });
  for (const p of f.permissions) {
    if (p.severity === "info" || !p.known) continue;
    const unused = p.referenced === false ? " Nothing in the package's scripts mentions this API, so it may not be needed." : "";
    add(`permission:${p.name}`, "access", "permissions", p.severity, `${effect(p.summary)}${p.optional ? ", if you agree later" : ""}`,
      `${p.summary}${p.optional ? " The browser asks before granting it." : ""}${unused}`,
      { evidence: at(`"${p.name}"`), points: p.optional ? POINTS[p.severity] / 2 : POINTS[p.severity], api: p.name });
  }
  const has = (name: string) => f.permissions.some((p) => p.name === name && !p.optional);

  // Combinations
  if (broad) {
    const combos: [boolean, string, string, string, string][] = [
      [has("cookies"), "combo-cookies", "Can copy signed-in sessions from any site", "Cookies plus every site means session cookies can be read and reused elsewhere, which bypasses passwords and most multi-factor sign-in.", '"cookies"'],
      [has("webRequest"), "combo-webrequest", "Can watch web traffic on every site", "webRequest plus every site exposes the addresses, headers and submitted form data of nearly all browsing.", '"webRequest"'],
      [has("scripting") || (f.manifestVersion < 3 && !f.contentScripts.some((c) => isBroad(c.scope))), "combo-scripting", "Can run code in any page on demand", "The extension can inject scripts into any open page at any time, not only the scripts listed in its manifest.", '"scripting"'],
      [has("nativeMessaging"), "combo-native", "Links web pages to a program on the computer", "Reaching every site and a local program gives web content a path out of the browser sandbox. Review the native program as well.", '"nativeMessaging"'],
    ];
    for (const [applies, id, title, detail, needle] of combos) if (applies) add(id, "access", "combinations", "high", title, detail, { evidence: at(needle) });
  }

  // Content scripts
  const wideScripts = f.contentScripts.filter((c) => isBroad(c.scope));
  if (wideScripts.length) {
    add("content-all", "access", "content-scripts", broad ? "medium" : "high", "Runs its own code on every page", "Content scripts load automatically on each matching page and can read what is shown and typed there.",
      { evidence: at('"content_scripts"') });
    if (wideScripts.some((c) => c.runAt === "document_start" && c.allFrames)) {
      add("content-early", "access", "content-scripts", "low", "Runs before the page loads, in every frame", "The scripts start first and also run inside embedded frames, such as payment and sign-in forms.", { evidence: at('"document_start"') });
    }
  }
  if (isBroad(scriptReach) && f.contentScripts.some((c) => c.world === "MAIN" && isBroad(c.scope))) {
    add("content-main", "access", "content-scripts", "medium", "Shares the page's own JavaScript environment", "Scripts in the MAIN world can replace built-in functions such as fetch, and see data the page handles.", { evidence: at('"MAIN"') });
  }

  // Policy
  if (f.manifestVersion < 3 && f.browser === "chromium") {
    add("mv2", "access", "policy", "medium", "Uses Manifest V2", "Chrome no longer runs Manifest V2 extensions. It also allows remotely hosted code and always-on background pages, which Manifest V3 removed.", { evidence: at('"manifest_version"') });
  }
  const pages = scriptPolicy(f.csp[0]!);
  const cspAt = at('"content_security_policy"');
  if (pages.unsafeEval) add("csp-eval", "access", "policy", "high", "Allows text to be run as code", "The content security policy includes 'unsafe-eval', so a string from anywhere, including a server, can become running code with the extension's full access.", { evidence: cspAt });
  if (pages.remote.length) {
    const open = pages.remote.some((r) => {
      const low = r.toLowerCase();
      return ["*", "http:", "https:", "data:", "blob:"].includes(low) || low.startsWith("http://");
    });
    add("csp-remote", "access", "policy", open ? "critical" : "high", "Allows scripts from outside the package", `The content security policy lets extension pages load scripts from ${list(pages.remote)}. That code can change at any time without a store update.`, { evidence: cspAt });
  }

  const hasSandbox = strings(obj(manifest.sandbox).pages).length > 0;
  const sandbox = hasSandbox && f.csp[1] ? scriptPolicy(f.csp[1]) : null;
  if (sandbox?.remote.length) add("csp-sandbox", "access", "policy", "high", "Sandboxed pages can load scripts from outside the package", `Pages listed under "sandbox" may load scripts from ${list(sandbox.remote)}. They can't call browser APIs themselves, but they can pass messages to the rest of the extension.`, { evidence: at('"sandbox"') });

  // Surface
  const update = str(manifest.update_url) || str(obj(obj(manifest.browser_specific_settings ?? manifest.applications).gecko).update_url);
  if (update && !STORE_UPDATE.test(update)) add("update-url", "access", "surface", "high", "Updates from outside the browser store", `New versions come from ${update}, so they skip store review.`, { evidence: at('"update_url"') });

  const connect = strings(obj(manifest.externally_connectable).matches);
  if (connect.length) {
    const wide = connect.some((m) => isBroad(classifyHost(m).scope));
    add("external-connect", "access", "surface", wide ? "high" : "low", wide ? "Any website can send it messages" : `${plural(connect.length, "website pattern")} can send it messages`,
      `Pages on ${list(connect)} can message the extension directly. A flaw on one of those sites could reach the extension's permissions.`, { evidence: at('"externally_connectable"') });
  }
  const exposed: { path: string; everywhere: boolean }[] = [];
  for (const item of Array.isArray(manifest.web_accessible_resources) ? manifest.web_accessible_resources : []) {
    if (typeof item === "string") exposed.push({ path: item, everywhere: true });
    else for (const path of strings(obj(item).resources)) exposed.push({ path, everywhere: strings(obj(item).matches).some((m) => isBroad(classifyHost(m).scope)) && obj(item).use_dynamic_url !== true });
  }
  const risky = exposed.filter((e) => e.everywhere && /\.html?$|\*$|\.m?js$/.test(e.path));
  if (risky.length) add("exposed-files", "access", "surface", "low", "Any website can load some of its files", `Pages can open ${list(risky.map((r) => r.path))}. That reveals the extension is installed, and framing an exposed page can trick users into clicking in it.`, { evidence: at('"web_accessible_resources"') });

  const settings = obj(manifest.chrome_settings_overrides);
  const taken = [["search_provider", "search engine"], ["homepage", "home page"], ["startup_pages", "startup pages"]]
    .filter(([k]) => {
      const v = settings[k!];
      return Array.isArray(v) ? v.length > 0 : Boolean(v);
    })
    .map(([, label]) => label!);
  if (taken.length) add("settings-override", "access", "surface", "high", `Replaces the ${list(taken)}`, "Search and home page changes are a common way for unwanted extensions to make money, and they expose every search typed in the address bar.", { evidence: at('"chrome_settings_overrides"') });
  if (obj(manifest.chrome_url_overrides).newtab) add("newtab", "access", "surface", "low", "Replaces the new tab page", "The extension controls what appears on each new tab.", { evidence: at('"chrome_url_overrides"') });
  if (manifest.devtools_page) add("devtools", "access", "surface", "low", "Adds a developer tools panel", "While developer tools are open, it can inspect the page being debugged.", { evidence: at('"devtools_page"') });
  const scopes = strings(obj(manifest.oauth2).scopes);
  const sensitiveScopes = SENSITIVE_SCOPES.filter(([re]) => scopes.some((s) => re.test(s))).map(([, label]) => label);
  if (sensitiveScopes.length) add("oauth", "access", "surface", "high", `Asks to sign in to ${list(sensitiveScopes)}`, `It requests OAuth scopes that reach account data: ${list(scopes, 6)}.`, { evidence: at('"oauth2"') });
  return out;
}

/** Plain sentences for the top of the report, most serious first. */
export function capabilities(f: ManifestFacts): string[] {
  const direct = f.hosts.filter((h) => h.from === "host permission");
  const reach = widest(direct.map((h) => h.scope));
  const out: string[] = [];
  if (isBroad(reach)) out.push("Read and change the pages you visit, on every site");
  else if (isBroad(widest(f.contentScripts.map((c) => c.scope)))) out.push("Run its own code on every page you visit");
  else {
    const sites = [...new Set(f.hosts.filter((h) => h.scope === "site" && h.from !== "optional host permission").map((h) => h.host.replace(/^\*\./, "")))];
    if (sites.length) out.push(`Read and change pages on ${list(sites, 3)}`);
  }
  for (const p of [...f.permissions].sort((a, b) => rank(a.severity) - rank(b.severity))) {
    if (p.optional || !p.known || rank(p.severity) > rank("medium")) continue;
    out.push(p.summary.replace(/\.$/, "").replace(/:.*$/, ""));
  }
  return out;
}

interface CodeRule {
  category: Category;
  severity: Severity;
  title: string;
  detail: string;
}

export const CODE_RULES: Record<RuleId, CodeRule> = {
  eval: { category: "remote-code", severity: "medium", title: "Runs text as code", detail: "eval or the Function constructor turns a string into running code. If that string can come from a server or a page, so can the behaviour." },
  "remote-eval": { category: "remote-code", severity: "critical", title: "Downloads text and runs it as code", detail: "The code fetches something and executes the result. Whoever controls that server decides what the extension does, at any time, without an update." },
  "string-timer": { category: "remote-code", severity: "low", title: "Passes text to a timer as code", detail: "setTimeout and setInterval run a string the same way eval does." },
  "remote-script": { category: "remote-code", severity: "critical", title: "Loads code from another server", detail: "Remotely hosted code can change after review, for some users only, without a new version. Chrome Web Store policy bans it in Manifest V3." },
  "inject-code-string": { category: "remote-code", severity: "medium", title: "Builds code as text and injects it into pages", detail: "tabs.executeScript is called with code assembled at run time instead of a file from the package. Check where the text comes from." },
  obfuscator: { category: "obfuscation", severity: "high", title: "Code is deliberately scrambled", detail: "Names such as _0x3f2a come from an obfuscator, not a normal build tool. The Chrome Web Store does not allow obfuscated code. Minified code is fine and does not trigger this." },
  packer: { category: "obfuscation", severity: "high", title: "Code is packed and unpacked with eval", detail: "The real code is stored as compressed text and only appears when it runs." },
  "hidden-url": { category: "obfuscation", severity: "high", title: "Web address hidden in encoded text", detail: "An address is stored as base64, which keeps it out of a simple search. There is rarely a good reason to do this." },
  "escaped-strings": { category: "obfuscation", severity: "medium", title: "Readable text stored as escape codes", detail: "Plain text has been written as \\x escapes, which hides it from a simple search." },
  "text-direction": { category: "obfuscation", severity: "low", title: "Hidden characters change how the code reads", detail: "Invisible text-direction characters can make code look different on screen from what runs. Text editors and language libraries include them for real reasons, so check where they appear." },
  "cookies-bulk": { category: "behaviour", severity: "medium", title: "Reads cookies in bulk", detail: "cookies.getAll can return every cookie the extension can reach, including session cookies. Check the filter it passes and where the result goes." },
  "debugger-attach": { category: "behaviour", severity: "high", title: "Attaches the debugger to tabs", detail: "The debugger protocol can read and change anything in a tab, including password fields and network responses." },
  "proxy-set": { category: "behaviour", severity: "medium", title: "Changes the browser's proxy", detail: "Traffic can be sent through a server chosen by the extension. Check which server and when." },
  "manage-extensions": { category: "behaviour", severity: "high", title: "Can switch off or remove other extensions", detail: "Malicious extensions use this to disable security tools." },
  "request-body": { category: "behaviour", severity: "medium", title: "Reads data submitted to websites", detail: "The requestBody option exposes form contents, which can include passwords and card numbers." },
  "request-headers": { category: "behaviour", severity: "low", title: "Reads or changes request headers", detail: "Headers can carry sign-in tokens." },
  "page-tracking": { category: "behaviour", severity: "high", title: "Reports the pages you visit to a server", detail: "A listener that hears about every page load passes the address on. Safe browsing tools do this openly. For most other extensions there is no good reason." },
  "forged-origin": { category: "behaviour", severity: "medium", title: "Disguises where its requests come from", detail: "It changes the Origin or Referer header, which sites use to refuse requests that don't come from their own pages. With a signed-in session, that lets it act as the person." },
  "history-read": { category: "behaviour", severity: "medium", title: "Reads browsing history", detail: "Check whether the results stay on the device." },
  "native-message": { category: "behaviour", severity: "medium", title: "Talks to a program on the computer", detail: "Find out which program this is and review it as well. Fossick can only see the extension's side." },
  "screen-capture": { category: "behaviour", severity: "medium", title: "Captures what is on screen", detail: "Screenshots or recordings of tabs can include anything visible. Check when it happens and where the image goes." },
  "clipboard-read": { category: "behaviour", severity: "medium", title: "Reads the clipboard", detail: "Copied text often includes passwords and tokens." },
  "key-listener": { category: "behaviour", severity: "low", title: "Listens for key presses", detail: "Most often used for keyboard shortcuts. It matters more in a script that runs on every page." },
  "password-field": { category: "behaviour", severity: "low", title: "Looks for password fields", detail: "Expected in a password manager. Worth a close look in anything else." },
  "strip-headers": { category: "behaviour", severity: "low", title: "Mentions browser security headers", detail: "The code refers to headers that stop sites being framed or running injected scripts. Check whether it removes them." },
  "html-sink": { category: "behaviour", severity: "low", title: "Writes HTML built at run time", detail: "If page or server content reaches innerHTML unfiltered, it can lead to script injection. Common in ordinary code, so treat this as a pointer for manual review." },
  "message-no-origin": { category: "behaviour", severity: "low", title: "Accepts window messages without an obvious origin check", detail: "Any page or frame can post a message. The handler doesn't appear to check who sent it." },
  "external-message": { category: "behaviour", severity: "low", title: "Accepts messages from other extensions or sites", detail: "Check that the handler confirms who is calling before it acts." },
  "dynamic-rules": { category: "behaviour", severity: "low", title: "Changes network rules while running", detail: "Rules added at run time are not visible in the package. They can block, redirect or change requests." },
  wasm: { category: "behaviour", severity: "info", title: "Runs WebAssembly", detail: "Compiled code is much harder to review than JavaScript, and Fossick does not analyse it." },
  secret: { category: "secrets", severity: "medium", title: "Contains what looks like a secret key", detail: "Anyone can unpack an extension, so any key inside it is public. This is usually a risk to the developer's own service. The value is hidden here." },
};

/** Browser APIs that don't exist for an extension unless it asks for one of these. */
const NEEDS: Partial<Record<RuleId, string[]>> = {
  "cookies-bulk": ["cookies"],
  "debugger-attach": ["debugger"],
  "proxy-set": ["proxy"],
  "manage-extensions": ["management"],
  "history-read": ["history"],
  "native-message": ["nativeMessaging"],
  "request-body": ["webRequest"],
  "request-headers": ["webRequest"],
  "dynamic-rules": ["declarativeNetRequest", "declarativeNetRequestWithHostAccess"],
};

export interface CodeFacts {
  /** live is false when every match is something Manifest V3 refuses to run. */
  hits: Map<RuleId, { evidence: Evidence[]; count: number; files: Set<string>; live: boolean }>;
  remoteHtmlScripts: Evidence[];
  headerRules: Evidence[];
  redirectRules: Evidence[];
  forgedRules: Evidence[];
  /** Scripts the manifest or a page asks for that aren't in the package. */
  missing: Evidence[];
  images: (Evidence & { likelyCode: boolean })[];
  /** Outside hosts that borrow the extension's own name. */
  lookAlikes: Evidence[];
  /** Scripts that were too big to read, and ones that would not parse. */
  unread: Evidence[];
  unparsed: string[];
  /** Pages in XML formats that contain script, which are only partly understood here. */
  xmlScripts: Evidence[];
  /** Flagged addresses that sit in what looks like a filter list. */
  listedFlags: Map<string, Evidence>;
  /** Scripts whose names say they are something else. */
  disguised: string[];
  executables: string[];
  oddities: { path: string; problem: string }[];
  /** Flag, then host, then the first place it was seen. */
  flaggedUrls: Map<EndpointFlag, Map<string, Evidence>>;
  libraries: LibraryRow[];
  signature: Signature;
  listing: StoreListing | null;
  now: Date;
}

export function codeFindings(c: CodeFacts, m: ManifestFacts): Finding[] {
  const out: Finding[] = [];
  const add = (...args: Parameters<typeof finding>) => out.push(finding(...args));
  const file = (path: string, excerpt: string): Evidence => ({ path, excerpt });

  if (c.signature.status === "invalid") add("signature", "code", "integrity", "critical", "Signature check failed", c.signature.summary);
  if (c.oddities.length) add("zip-odd", "code", "integrity", "high", "Package structure is unusual", "Normal build tools don't produce this. It can be used to show reviewers different files from the ones that run.", { evidence: c.oddities.map((o) => file(o.path, o.problem)) });
  if (c.signature.status === "not-checked" && m.browser === "chromium") add("crx2", "code", "integrity", "medium", "Uses the old CRX2 format", "Browsers stopped accepting CRX2 packages years ago, and its signature is not checked here, so nothing proves who built it.");
  if (c.unread.length) add("unread", "code", "integrity", "high", "Some code was too large to check", "Nothing in these files is covered by this report. Padding a script is a simple way to get past scanners.", { evidence: c.unread });
  if (c.unparsed.length) add("unparsed", "code", "integrity", "medium", "Some code could not be fully understood", "These scripts have syntax the parser rejects, so they were only checked in part. Read them yourself.", { evidence: c.unparsed.map((p) => file(p, "Checked in part")) });
  // Old page sources left in a package are common and harmless. A manifest pointing at nothing is not.
  if (c.missing.length) add("missing", "code", "integrity", c.missing.some((e) => e.path === "manifest.json") ? "medium" : "info", "Refers to scripts that aren't in the package", "Either the package is incomplete, or something about it is being read differently here than in a browser.", { evidence: c.missing });
  if (c.xmlScripts.length) add("xml-script", "code", "obfuscation", "medium", "An SVG or XML page contains script", "Opened as a page, these run code like any HTML page. Fossick only partly reads script in these formats, so check them yourself.", { evidence: c.xmlScripts });
  if (c.disguised.length) add("disguised", "code", "obfuscation", "high", "Script stored under a misleading file name", `${list(c.disguised)} ${c.disguised.length === 1 ? "is" : "are"} loaded as code but not named like it, which keeps code out of sight of reviewers and scanners.`, { evidence: c.disguised.map((p) => file(p, "Loaded as a script")) });
  const imageCode = c.images.filter((i) => i.likelyCode);
  if (c.images.length) add("image-payload", "code", "obfuscation", imageCode.length ? "high" : "low", imageCode.length ? "Code hidden inside an image" : "Extra text after the end of an image", imageCode.length ? "The file displays as a normal picture but also carries what looks like code or encoded data. Pictures have no use for it." : "The image has readable text after the picture ends. It is often left by an editing tool, but it is also a place to hide things.", { evidence: (imageCode.length ? imageCode : c.images).map(({ path, excerpt }) => ({ path, excerpt })) });
  if (c.lookAlikes.length) add("look-alike", "code", "network", "low", "Outside address that resembles the extension's own name", `Attackers register names like the developer's to blend in. Check that these belong to the developer: ${list(c.lookAlikes.map((e) => e.excerpt.replace(/^https?:\/\//, "").split("/")[0]!), 6)}.`, { evidence: c.lookAlikes });
  if (c.executables.length) add("executables", "code", "integrity", "high", "Contains programs that run outside the browser", `Found ${list(c.executables)}. An extension can't run these itself, so ask why they are included.`, { evidence: c.executables.map((p) => file(p, "Executable file")) });

  const pages = scriptPolicy(m.csp[0]!);
  const evalAllowed = pages.unsafeEval;
  const sandboxed = strings(obj(m.manifest.sandbox).pages).length > 0 && m.csp[1] ? scriptPolicy(m.csp[1]) : null;
  const wideScripts = new Set(m.contentScripts.filter((s) => isBroad(s.scope)).flatMap((s) => s.js));
  for (const [id, hit] of c.hits) {
    const rule = CODE_RULES[id];
    let { severity, detail } = rule;
    const inWideScript = [...hit.files].some((p) => wideScripts.has(p));
    const needs = NEEDS[id];
    if (needs && !m.permissions.some((p) => needs.includes(p.name))) {
      severity = "info";
      detail += " This extension doesn't ask for the permission this needs, so the code can't work here. It is probably part of a shared library.";
    }
    if (id === "remote-script" && !hit.live && m.manifestVersion >= 3 && !pages.remote.length && !sandboxed?.remote.length) {
      severity = "medium";
      detail = "It asks for a script from another server with importScripts or import(). Manifest V3 refuses to run that, so this is probably left over from a website version, but it doesn't belong in a reviewed package.";
    }
    if (id === "eval") {
      if (evalAllowed) severity = "high";
      else if (sandboxed?.unsafeEval) detail += " This extension has sandboxed pages, where it is allowed.";
      else if (m.manifestVersion >= 3) {
        severity = "low";
        detail += " This extension's policy blocks it on its own pages, so these are probably unused library fallbacks.";
      }
    }
    if (id === "remote-eval" && m.manifestVersion >= 3 && !evalAllowed && !sandboxed?.unsafeEval && !m.permissions.some((p) => p.name === "userScripts")) {
      severity = "high";
      detail += " Manifest V3 should block this on the extension's own pages, but the intent is clear.";
    }
    if (id === "password-field" && inWideScript) severity = "medium";
    if (id === "strip-headers" && !m.permissions.some((p) => /^(webRequest|declarativeNetRequest)/.test(p.name))) severity = "info";
    add(id, "code", rule.category, severity, rule.title, detail, { evidence: hit.evidence, count: hit.count });
  }
  if (c.remoteHtmlScripts.length) {
    const blocked = m.manifestVersion >= 3 && !sandboxed?.remote.length;
    add("remote-html-script", "code", "remote-code", blocked ? "medium" : "critical", "A page in the package loads a script from another server", blocked ? "Manifest V3 blocks this on extension pages, so it should not run, but it does not belong in a reviewed package." : "The script can change at any time without a store update.", { evidence: c.remoteHtmlScripts });
  }
  if (c.headerRules.length) add("rules-headers", "code", "behaviour", "high", "Network rules remove website security headers", "Built-in rules strip headers such as Content-Security-Policy or X-Frame-Options, which weakens every matching site's own protection.", { evidence: c.headerRules });
  if (c.forgedRules.length) add("rules-origin", "code", "behaviour", "medium", "Network rules disguise where requests come from", "Built-in rules change the Origin or Referer header, which sites use to refuse requests that don't come from their own pages.", { evidence: c.forgedRules });
  if (c.redirectRules.length) add("rules-redirect", "code", "network", "medium", "Network rules redirect requests to other sites", "Built-in rules send matching requests to an outside address.", { evidence: c.redirectRules });

  const network: [EndpointFlag, Severity, string, string][] = [
    ["webhook", "high", "Sends data to a chat webhook", "Webhook and bot addresses on Discord, Telegram or Slack accept data from anyone and are a common way to collect stolen information."],
    ["tunnel", "medium", "Uses a temporary tunnel or dynamic DNS address", "These addresses point at whatever machine the owner chooses. They are rarely seen in finished products."],
    ["raw-ip", "medium", "Contacts a bare IP address", "Real services use names with certificates. A bare address is harder to trace to an owner."],
    ["paste", "medium", "Refers to a paste or raw file host", "Content on these hosts can change at any time and is sometimes used to deliver settings or code."],
    ["session-recording", "medium", "Includes a session recording service", "These services record clicks, typing and page content. Check what is recorded, and whether it covers only the extension's own pages."],
    ["punycode", "medium", "Uses an internationalised domain name", "Look-alike characters can imitate a well-known domain."],
    ["insecure", "low", "Has unencrypted web addresses", "Anything loaded over http:// can be read or changed in transit. Some may be plain links."],
    ["analytics", "low", "Includes analytics or error reporting", "Usage data is likely sent to a third party."],
  ];
  for (const [flag, severity, title, detail] of network) {
    const rows = c.flaggedUrls.get(flag);
    if (rows) add(`network-${flag}`, "code", "network", severity, title, `${detail} Found: ${list([...rows.keys()], 6)}.`, { evidence: [...rows.values()] });
  }

  if (c.listedFlags.size) add("network-listed", "code", "network", "low", "Filter lists include bare IP, tunnel or paste addresses", `Normal in an ad blocker's lists of sites to block. In anything else, check that the code doesn't contact them. Found: ${list([...c.listedFlags.keys()], 6)}.`, { evidence: [...c.listedFlags.values()] });

  const vulnerable = new Map<string, LibraryRow>();
  for (const l of c.libraries) if (l.vulnerabilities.length && !vulnerable.has(`${l.name}@${l.version}`)) vulnerable.set(`${l.name}@${l.version}`, l);
  for (const [key, l] of vulnerable) {
    const worst = l.vulnerabilities[0]!.severity;
    add(`library:${key}`, "code", "libraries", worst === "critical" ? "high" : worst, `${l.name} ${l.version} has ${plural(l.vulnerabilities.length, "known vulnerability", "known vulnerabilities")}`,
      `${l.vulnerabilities[0]!.summary}. Whether it can be exploited here depends on how the library is used.`,
      { evidence: c.libraries.filter((x) => x.name === l.name && x.version === l.version).map((x) => file(x.path, `Found by ${x.detectedBy}`)), links: [...new Set(l.vulnerabilities.flatMap((v) => v.links))].slice(0, 5) });
  }

  const updated = c.listing?.updated ? new Date(c.listing.updated) : null;
  if (updated && !Number.isNaN(updated.getTime()) && c.now.getTime() - updated.getTime() > 2 * 365 * 864e5) {
    add("stale", "code", "integrity", "medium", "Not updated for more than two years", `The store listing says the last update was ${c.listing!.updated}. Abandoned extensions keep their access, go unpatched, and are sometimes sold.`);
  }
  return out;
}

export function mergeScan(into: CodeFacts["hits"], path: string, scan: FileScan, asksFor: (permission: string) => boolean, evidence: (offset: number, note?: string, length?: number) => Evidence) {
  for (const h of scan.hits) {
    if (h.onlyWith && !asksFor(h.onlyWith)) continue;
    let entry = into.get(h.rule);
    if (!entry) into.set(h.rule, (entry = { evidence: [], count: 0, files: new Set(), live: false }));
    entry.count++;
    entry.live ||= !h.blockedInV3;
    entry.files.add(path);
    if (entry.evidence.length < MAX_EVIDENCE) entry.evidence.push(evidence(h.offset, h.note, h.length));
  }
}
