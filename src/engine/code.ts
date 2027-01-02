/**
 * JavaScript scanning. Files are parsed with acorn and walked with an explicit stack, so deeply nested hostile code
 * can't overflow it. If a file won't parse, an error-tolerant parser and a set of text checks run instead, and the
 * report says so.
 */
import { parse, type Node } from "acorn";
import { parse as parseLoose } from "acorn-loose";
import { unzlibSync } from "fflate";
import { parse as parseHtml, type DefaultTreeAdapterMap } from "parse5";
import { ANALYTICS_HOSTS, assessHost, isRealHost } from "./endpoints";

export type RuleId =
  | "eval"
  | "remote-eval"
  | "string-timer"
  | "remote-script"
  | "inject-code-string"
  | "obfuscator"
  | "packer"
  | "hidden-url"
  | "escaped-strings"
  | "text-direction"
  | "cookies-bulk"
  | "debugger-attach"
  | "proxy-set"
  | "manage-extensions"
  | "request-body"
  | "request-headers"
  | "page-tracking"
  | "forged-origin"
  | "history-read"
  | "native-message"
  | "screen-capture"
  | "clipboard-read"
  | "key-listener"
  | "password-field"
  | "strip-headers"
  | "html-sink"
  | "message-no-origin"
  | "external-message"
  | "dynamic-rules"
  | "wasm"
  | "secret";

export interface CodeHit {
  rule: RuleId;
  offset: number;
  length?: number;
  /** Replaces the source excerpt when the source itself should not be repeated. */
  note?: string;
  /**
   * Set when the call looks like chrome.<api>.<method> but the object it is called on is unknown, as in bundled code.
   * It only counts if the extension asks for this permission.
   */
  onlyWith?: string;
  /** importScripts and import() of an outside address, which Manifest V3 refuses to run. */
  blockedInV3?: boolean;
}

export interface UrlHit {
  url: string;
  host: string;
  offset: number;
  length?: number;
  called: boolean;
  /** Part of a CSS selector such as [href^="https://…"], which matches links on a page and contacts nothing. */
  selector: boolean;
}

export interface FileScan {
  parsed: boolean;
  hits: CodeHit[];
  urls: UrlHit[];
  /** Every property name and identifier used, for the "permission never referenced" check. */
  names: Set<string>;
  /** Local script paths this code asks the browser to load or inject. */
  scripts: string[];
  /** Function calls seen, which tells code apart from text that happens to parse. */
  calls: number;
}

type AnyNode = Node & Record<string, unknown>;
const isNode = (v: unknown): v is AnyNode => typeof v === "object" && v !== null && typeof (v as { type?: unknown }).type === "string";

const GLOBALS = new Set(["window", "self", "globalThis", "top", "parent"]);
const NETWORK_CALLS = new Set(["fetch", "sendBeacon", "importScripts", "WebSocket", "EventSource", "axios", "Request"]);
const URL_PATTERN = /\b(?:https?|wss?):[\\/]+[^\s"'`<>\\)\]}|,;]+/gi;
/** What a browser would contact for this text. Handles userinfo, backslashes, number-only IPs, other scripts and so on. */
function parseAddress(text: string): { url: string; host: string } | null {
  try {
    const parsed = new URL(text.startsWith("//") ? `https:${text}` : text);
    if (!/^(https?|wss?):$/.test(parsed.protocol)) return null;
    const host = parsed.hostname.replace(/\.$/, "");
    if (!isRealHost(host)) return null;
    // Rebuilt from its parts so that later checks can't be fooled by how it was spelled.
    return { host, url: `${parsed.protocol}//${host}${parsed.port ? `:${parsed.port}` : ""}${parsed.pathname}${parsed.search}`.slice(0, 300) };
  } catch {
    return null;
  }
}

export const SECRET_PATTERNS: [RegExp, string][] = [
  // Crypto libraries contain the header line by itself. A key has a body.
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----(?:\\[nr]|\s)*[A-Za-z0-9+/]{40}/, "Private key"],
  [/\bAKIA[0-9A-Z]{16}\b/, "AWS access key ID"],
  [/\bgh[pousr]_[A-Za-z0-9]{36,}\b/, "GitHub token"],
  [/\bxox[abprs]-[A-Za-z0-9-]{20,}\b/, "Slack token"],
  [/\bsk_live_[A-Za-z0-9]{20,}\b/, "Stripe live secret key"],
  [/\bsk-(?:proj|ant)-[A-Za-z0-9_-]{24,}\b/, "AI provider API key"],
];

function flattenAdd(node: AnyNode): unknown[] {
  const out: unknown[] = [];
  const stack: unknown[] = [node];
  while (stack.length) {
    const cur = stack.pop();
    if (isNode(cur) && cur.type === "BinaryExpression" && cur.operator === "+") stack.push(cur.right, cur.left);
    else out.push(cur);
  }
  return out;
}

function foldPart(node: unknown, constants?: ReadonlyMap<string, string>, depth = 0): { value: string; complete: boolean } | null {
  if (!isNode(node) || depth > 40) return null;
  if (node.type === "Literal") return typeof node.value === "string" ? { value: node.value, complete: true } : null;
  if (node.type === "Identifier") {
    const value = constants?.get(node.name as string);
    return value === undefined ? null : { value, complete: true };
  }
  if (node.type === "TemplateLiteral") {
    const quasis = node.quasis as { value: { cooked?: string | null; raw: string } }[];
    const expressions = node.expressions as unknown[];
    let value = quasis[0]?.value.cooked ?? quasis[0]?.value.raw ?? "";
    for (let i = 0; i < expressions.length; i++) {
      const part = foldPart(expressions[i], constants, depth + 1);
      if (!part) return value ? { value, complete: false } : null;
      value += part.value;
      if (!part.complete) return { value, complete: false };
      value += quasis[i + 1]?.value.cooked ?? quasis[i + 1]?.value.raw ?? "";
    }
    return { value, complete: true };
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    let value = "";
    let any = false;
    for (const term of flattenAdd(node)) {
      const part = foldPart(term, constants, depth + 1);
      if (!part) return any ? { value, complete: false } : null;
      value += part.value;
      any = true;
      if (!part.complete) return { value, complete: false };
    }
    return any ? { value, complete: true } : null;
  }
  return null;
}

/** Joins literals, templates and "a" + "b", optionally resolving single-assignment string constants. */
function fold(node: unknown, constants?: ReadonlyMap<string, string>, exact = false): string | null {
  const res = foldPart(node, constants);
  if (!res || (exact && !res.complete)) return null;
  return res.value;
}

/** Parses a folded URL, refusing incomplete prefixes whose unknown suffix could still change the hostname. */
function foldAddress(node: unknown, constants?: ReadonlyMap<string, string>): { url: string; host: string } | null {
  const res = foldPart(node, constants);
  if (!res) return null;
  if (!res.complete && !/^(?:https?|wss?):\/\/[^/?#]+[/?#]/i.test(res.value)) return null;
  return parseAddress(res.value);
}

/** True when the value is fixed text with nothing mixed in. fold() alone also accepts a template with ${values}. */
function isConstant(node: unknown): boolean {
  if (!isNode(node)) return false;
  if (node.type === "Literal") return true;
  if (node.type === "TemplateLiteral") return (node.expressions as unknown[]).length === 0;
  return node.type === "BinaryExpression" && node.operator === "+" && isConstant(node.left) && isConstant(node.right);
}

/** ["chrome", "cookies", "getAll"] for chrome.cookies.getAll, window.chrome["cookies"].getAll and browser.cookies.getAll. */
function memberPath(node: unknown): string[] {
  const path: string[] = [];
  let n = node;
  while (isNode(n)) {
    if (n.type === "ChainExpression") n = n.expression;
    else if (n.type === "MemberExpression") {
      const prop = n.property as AnyNode;
      const name = n.computed ? fold(prop) : (prop.name as string | undefined);
      path.unshift(name ?? "?");
      n = n.object;
    } else if (n.type === "SequenceExpression") n = (n.expressions as AnyNode[]).at(-1);
    else if (n.type === "Identifier") {
      path.unshift(n.name as string);
      break;
    } else {
      path.unshift("?");
      break;
    }
  }
  while (path.length > 1 && GLOBALS.has(path[0]!)) path.shift();
  if (path[0] === "browser" || path[0] === "msBrowser") path[0] = "chrome";
  return path;
}

const API_RULES: [RegExp, RuleId][] = [
  [/^chrome\.cookies\.getAll$/, "cookies-bulk"],
  [/^chrome\.debugger\.(attach|sendCommand)$/, "debugger-attach"],
  [/^chrome\.proxy\.settings\.set$|^chrome\.proxy\.onRequest\.addListener$/, "proxy-set"],
  [/^chrome\.management\.(setEnabled|uninstall)$/, "manage-extensions"],
  [/^chrome\.history\.(search|getVisits)$/, "history-read"],
  [/^chrome\.runtime\.(connectNative|sendNativeMessage)$/, "native-message"],
  [/^chrome\.(tabs\.captureVisibleTab|tabs\.captureTab|desktopCapture\.chooseDesktopMedia|tabCapture\.\w+|pageCapture\.saveAsMHTML)$/, "screen-capture"],
  [/^navigator\.mediaDevices\.getDisplayMedia$/, "screen-capture"],
  [/^navigator\.clipboard\.(readText|read)$/, "clipboard-read"],
  [/^chrome\.webRequest\.(onBeforeSendHeaders|onSendHeaders|onHeadersReceived)\.addListener$/, "request-headers"],
  [/^chrome\.runtime\.(onMessageExternal|onConnectExternal)\.addListener$/, "external-message"],
  [/^chrome\.declarativeNetRequest\.(updateDynamicRules|updateSessionRules)$/, "dynamic-rules"],
  [/^WebAssembly\.(instantiate|instantiateStreaming|compile|compileStreaming)$/, "wasm"],
];

const DOWNLOADS = /\bfetch\s*\(|XMLHttpRequest|\baxios\b|\bresponseText\b/;
const SENDS = /\bfetch\s*\(|sendBeacon|XMLHttpRequest|\baxios\b|WebSocket/;
const VISITS = /(?:^|\.)(?:tabs\.(?:onUpdated|onActivated)|webNavigation\.on(?:Completed|Committed|BeforeNavigate|HistoryStateUpdated|DOMContentLoaded)|history\.onVisited)\.addListener$/;

const API_ENDINGS = new Set(["getAll", "attach", "sendCommand", "set", "addListener", "setEnabled", "uninstall", "search", "getVisits", "connectNative", "sendNativeMessage", "captureVisibleTab", "captureTab", "chooseDesktopMedia", "capture", "getMediaStreamId", "saveAsMHTML", "getDisplayMedia", "readText", "read", "updateDynamicRules", "updateSessionRules", "instantiate", "instantiateStreaming", "compile", "compileStreaming"]);

function hiddenUrl(value: string): string | null {
  if (value.length < 16 || value.length > 4096 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) return null;
  // Base64 of "http" and "ws" always starts one of these ways, which keeps ordinary identifiers out.
  if (!/^(aHR0c|d3M6|d3Nz)/.test(value)) return null;
  try {
    const text = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    return /^(https?|wss?):\/\/[\x21-\x7e]+$/.test(text) ? text : null;
  } catch {
    return null;
  }
}

function collectUrls(text: string, offset: number, called: boolean, urls: UrlHit[], length?: number) {
  for (const m of text.matchAll(URL_PATTERN)) {
    const address = parseAddress(m[0].replace(/[.:]+$/, ""));
    if (address) urls.push({ ...address, offset, ...(length ? { length } : {}), called, selector: /\[[\w-]+[\^*$~|]?=\\?["']?$/.test(text.slice(Math.max(0, m.index - 24), m.index)) });
  }
}

function checkString(value: string, node: AnyNode, scan: FileScan) {
  const at = { offset: node.start, length: node.end - node.start };
  if (value.length < 6) return;
  if (/(?:https?|wss?):[\\/]/i.test(value)) collectUrls(value, at.offset, false, scan.urls, at.length);
  const hidden = hiddenUrl(value);
  if (hidden) {
    scan.hits.push({ rule: "hidden-url", ...at, note: `Decodes to ${hidden.slice(0, 200)}` });
    collectUrls(hidden, at.offset, false, scan.urls, at.length);
  }
  if (value.length < 400 && /type\s*=\s*\\?["']?password\b/i.test(value)) scan.hits.push({ rule: "password-field", ...at });
  if (/^(content-security-policy|x-frame-options|cross-origin-(opener|embedder|resource)-policy)$/i.test(value)) scan.hits.push({ rule: "strip-headers", ...at });
  for (const [pattern, label] of SECRET_PATTERNS) if (pattern.test(value)) scan.hits.push({ rule: "secret", ...at, note: `${label} (value hidden)` });
}

/** Characters that reorder text on screen without changing what it means to a computer. */
export const DIRECTION = /[\u202A-\u202E\u2066-\u2069]/;

function textChecks(code: string, scan: FileScan) {
  const turned = DIRECTION.exec(code);
  if (turned) scan.hits.push({ rule: "text-direction", offset: turned.index, length: 1 });
  const names = new Map<string, number>();
  for (const m of code.matchAll(/\b_0x[0-9a-f]{4,}\b/g)) if (!names.has(m[0])) names.set(m[0], m.index);
  if (names.size >= 12) scan.hits.push({ rule: "obfuscator", offset: [...names.values()][0]! });
  // Long runs of \x68\x74 style escapes. Character tables in parsers use \u ranges, so those are left alone.
  const escaped = /(?:\\x[0-9a-fA-F]{2}){24,}/.exec(code);
  if (escaped) {
    const text = escaped[0].replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
    if (/^[\x20-\x7e\s]+$/.test(text)) scan.hits.push({ rule: "escaped-strings", offset: escaped.index, note: `Decodes to "${text.slice(0, 160)}"` });
  }
}

function fallback(code: string, scan: FileScan) {
  const simple: [RegExp, RuleId][] = [
    [/\beval\s*\((?!\s*["']this["']\s*\))/g, "eval"],
    [/\bnew\s+Function\s*\(/g, "eval"],
    [/\beval\(function\(p,a,c,k,e,[dr]\)/g, "packer"],
    [/\bimportScripts\s*\(\s*["'`]https?:/g, "remote-script"],
    [/\b(?:chrome|browser)\.cookies\.getAll\b/g, "cookies-bulk"],
    [/\b(?:chrome|browser)\.debugger\.attach\b/g, "debugger-attach"],
    [/\b(?:chrome|browser)\.management\.(?:setEnabled|uninstall)\b/g, "manage-extensions"],
    [/\bnavigator\.clipboard\.read/g, "clipboard-read"],
    [/\.innerHTML\s*=[^=]/g, "html-sink"],
  ];
  for (const [pattern, rule] of simple) for (const m of code.matchAll(pattern)) scan.hits.push({ rule, offset: m.index });
  collectUrls(code, 0, false, scan.urls);
  for (const m of code.matchAll(/[A-Za-z_$][\w$]*/g)) scan.names.add(m[0]);
}

const ACORN = { ecmaVersion: "latest", allowHashBang: true, allowReturnOutsideFunction: true } as const;

/**
 * The same text can mean different things as a module and as a classic script, because of <!-- comments and the word
 * "await". Which one a browser uses isn't always knowable here, so when both readings are possible, both are checked.
 */
function readings(code: string): AnyNode[] {
  const trees: AnyNode[] = [];
  for (const sourceType of ["script", "module"] as const) {
    if (trees.length && !/<!--|-->|\bawait\b/.test(code)) break;
    try {
      trees.push(parse(code, { ...ACORN, sourceType }) as unknown as AnyNode);
    } catch {
      continue;
    }
  }
  return trees;
}

/** The error-tolerant parser is slow, so it is kept for files a person could plausibly have written. */
const MAX_LOOSE = 1_000_000;

/** For files that may not be code at all: null unless they parse cleanly and do something. */
export function scanIfCode(text: string): FileScan | null {
  const trees = readings(text);
  if (!trees.length) return null;
  const scan = scanCode(text, trees);
  return scan.calls ? scan : null;
}

export function scanCode(code: string, trees = readings(code)): FileScan {
  const scan: FileScan = { parsed: false, hits: [], urls: [], names: new Set(), scripts: [], calls: 0 };
  textChecks(code, scan);
  scan.parsed = trees.length > 0;
  if (!scan.parsed) {
    fallback(code, scan);
    if (code.length <= MAX_LOOSE) {
      try {
        trees.push(parseLoose(code, ACORN) as unknown as AnyNode);
      } catch {
        // The text checks above are all there is.
      }
    }
  }
  for (const tree of trees) scanTree(tree, code, scan);
  if (trees.length > 1 || !scan.parsed) {
    const seen = new Set<string>();
    scan.hits = scan.hits.filter((h) => {
      const key = `${h.rule} ${h.offset}`;
      return !seen.has(key) && seen.add(key);
    });
    scan.scripts = [...new Set(scan.scripts)];
  }
  return scan;
}

function scanTree(tree: AnyNode, code: string, scan: FileScan) {
  const hit = (rule: RuleId, node: AnyNode, note?: string) => scan.hits.push({ rule, offset: node.start, length: node.end - node.start, ...(note ? { note } : {}) });
  /** Where each name was given a script element. Bundles reuse short names, so only nearby uses count. */
  const scriptElements = new Map<string, number[]>();
  const sources: { target: string; value: unknown; node: AnyNode }[] = [];
  const localScripts: unknown[] = [];
  const prop = (object: unknown, key: string): unknown =>
    isNode(object) && object.type === "ObjectExpression"
      ? (object.properties as AnyNode[]).find((p) => isNode(p.key) && (p.key.name ?? p.key.value) === key)?.value
      : undefined;
  const pushLocalList = (value: unknown) => {
    if (!isNode(value) || value.type !== "ArrayExpression") return;
    for (const item of value.elements as unknown[]) {
      if (isNode(item) && item.type === "ObjectExpression") {
        const file = prop(item, "file");
        if (file) localScripts.push(file);
      } else if (item) localScripts.push(item);
    }
  };
  /** Short names given to browser APIs and to fixed strings. A name given two meanings is not trusted for either. */
  const aliases = new Map<string, string[] | null>();
  const bindings = new Map<string, AnyNode>();
  const uninitDecls = new Set<string>();
  const poisoned = new Set<string>();
  const poisonPattern = (node: unknown) => {
    const pending: unknown[] = [node];
    while (pending.length) {
      const p = pending.pop();
      if (!isNode(p)) continue;
      if (p.type === "Identifier") poisoned.add(p.name as string);
      else if (p.type === "AssignmentPattern") pending.push(p.left);
      else if (p.type === "RestElement") pending.push(p.argument);
      else if (p.type === "ArrayPattern") pending.push(...(p.elements as unknown[]));
      else if (p.type === "ObjectPattern") {
        for (const prop of p.properties as AnyNode[]) pending.push(prop.type === "RestElement" ? prop.argument : prop.value);
      }
    }
  };
  const composed: AnyNode[] = [];
  const innerComposed = new Set<unknown>();
  const networkExprs = new Set<unknown>();
  const networkTargets: { node: AnyNode; value: AnyNode }[] = [];
  const remoteImports: { node: AnyNode; value: AnyNode }[] = [];
  const remoteImportScripts: { node: AnyNode; values: AnyNode[] }[] = [];
  const apiCalls: { path: string[]; node: AnyNode }[] = [];
  const functions = new Map<string, AnyNode[]>();
  const define = (name: string, node: AnyNode) => functions.set(name, [...(functions.get(name) ?? []), node]);
  /** The closest function with this name. Bundles reuse short names, so a distant match means nothing. */
  const nearest = (name: string, at: number) =>
    (functions.get(name) ?? []).filter((f) => name.length > 3 || Math.abs(f.start - at) < 3000).sort((a, b) => Math.abs(a.start - at) - Math.abs(b.start - at))[0];
  /** Functions and statements, to see whether a download and an eval sit together. */
  const blocks: AnyNode[] = [];
  const runsText: AnyNode[] = [];
  const alias = (name: unknown, path: string[]) => {
    if (typeof name === "string") aliases.set(name, aliases.has(name) && aliases.get(name)?.join(".") !== path.join(".") ? null : path);
  };
  const seenStrings = new Set<unknown>();
  const stack: AnyNode[] = [tree];

  while (stack.length) {
    const node = stack.pop()!;
    switch (node.type) {
      case "Identifier":
        scan.names.add(node.name as string);
        break;
      case "Literal":
        if (typeof node.value === "string") {
          if (node.value.length < 160) scan.names.add(node.value);
          if (!seenStrings.has(node)) checkString(node.value, node, scan);
        }
        break;
      case "TemplateElement": {
        const text = (node.value as { cooked?: string | null }).cooked;
        if (text) checkString(text, node, scan);
        break;
      }
      case "BinaryExpression":
        // Only the outermost "a" + "b" is collected; its flattened operands are folded after constants are resolved.
        if (node.operator === "+") {
          if (isNode(node.left) && (node.left.type === "TemplateLiteral" || (node.left.type === "BinaryExpression" && node.left.operator === "+"))) innerComposed.add(node.left);
          if (isNode(node.right) && (node.right.type === "TemplateLiteral" || (node.right.type === "BinaryExpression" && node.right.operator === "+"))) innerComposed.add(node.right);
          if (!innerComposed.has(node)) composed.push(node);
        }
        break;
      case "TemplateLiteral":
        if ((node.expressions as unknown[]).length > 0 && !innerComposed.has(node)) composed.push(node);
        break;
      case "ExpressionStatement":
        blocks.push(node);
        break;
      case "ArrowFunctionExpression":
      case "FunctionExpression":
        blocks.push(node);
        for (const p of node.params as unknown[]) poisonPattern(p);
        if (node.type === "FunctionExpression" && isNode(node.id)) poisoned.add(node.id.name as string);
        break;
      case "FunctionDeclaration":
        blocks.push(node);
        for (const p of node.params as unknown[]) poisonPattern(p);
        if (isNode(node.id)) {
          define(node.id.name as string, node);
          poisoned.add(node.id.name as string);
        }
        break;
      case "ClassDeclaration":
      case "ClassExpression":
        if (isNode(node.id)) poisoned.add(node.id.name as string);
        break;
      case "CatchClause":
        if (node.param) poisonPattern(node.param);
        break;
      case "ForInStatement":
      case "ForOfStatement":
        if (isNode(node.left)) {
          if (node.left.type === "VariableDeclaration") for (const d of node.left.declarations as AnyNode[]) poisonPattern(d.id);
          else poisonPattern(node.left);
        }
        break;
      case "UpdateExpression":
        if (isNode(node.argument) && node.argument.type === "Identifier") poisoned.add(node.argument.name as string);
        break;
      case "ImportSpecifier":
      case "ImportDefaultSpecifier":
      case "ImportNamespaceSpecifier":
        if (isNode(node.local)) poisoned.add(node.local.name as string);
        break;
      case "ObjectExpression": {
        const get = (key: string) => (node.properties as AnyNode[]).find((p) => isNode(p.key) && (p.key.name ?? p.key.value) === key)?.value;
        if (/^(origin|referer)$/i.test(fold(get("header")) ?? "") && /^(set|remove)$/.test(fold(get("operation")) ?? "")) hit("forged-origin", node);
        break;
      }
      case "ImportExpression": {
        const source = fold(node.source);
        if (foldAddress(node.source)) scan.hits.push({ rule: "remote-script", offset: node.start, length: node.end - node.start, blockedInV3: true });
        else {
          if (isNode(node.source)) remoteImports.push({ node, value: node.source });
          if (!node.options && (!source || !/\.(json|css)(?:[?#]|$)/i.test(source))) localScripts.push(node.source);
        }
        break;
      }
      case "VariableDeclarator":
      case "AssignmentExpression": {
        const target = node.type === "VariableDeclarator" ? node.id : node.left;
        const value = node.type === "VariableDeclarator" ? node.init : node.right;
        if (!isNode(target)) break;
        if (!isNode(value)) {
          if (target.type === "Identifier") {
            const name = target.name as string;
            if (bindings.has(name) || uninitDecls.has(name)) {
              bindings.delete(name);
              poisoned.add(name);
            } else uninitDecls.add(name);
          }
          break;
        }
        const from = value.type === "Identifier" || value.type === "MemberExpression" ? memberPath(value) : [];
        const fromApi = from[0] === "chrome";
        if (target.type === "Identifier") {
          const name = target.name as string;
          if (/Function/.test(value.type)) define(name, value);
          if (fromApi || aliases.has(name)) alias(name, from);
          if (node.type === "AssignmentExpression" && node.operator !== "=") {
            bindings.delete(name);
            poisoned.add(name);
          } else {
            if (node.type === "VariableDeclarator" && uninitDecls.has(name)) {
              bindings.delete(name);
              poisoned.add(name);
            } else if (!poisoned.has(name)) {
              const prev = bindings.get(name);
              if (!prev) bindings.set(name, value);
              else {
                const a = fold(prev, undefined, true);
                const b = fold(value, undefined, true);
                if (a === null || a !== b) {
                  bindings.delete(name);
                  poisoned.add(name);
                }
              }
            }
            if (value.type === "CallExpression" && /^createElement(NS)?$/.test(memberPath(value.callee).at(-1) ?? "")) {
              if ((value.arguments as unknown[]).some((x) => /^(?:\w+:)?script$/i.test(fold(x) ?? ""))) scriptElements.set(name, [...(scriptElements.get(name) ?? []), node.start]);
            }
          }
        } else if (target.type === "ObjectPattern" || target.type === "ArrayPattern") {
          poisonPattern(target);
          if (target.type === "ObjectPattern" && fromApi) {
            for (const p of target.properties as AnyNode[]) if (isNode(p.key) && isNode(p.value)) alias((p.value.type === "AssignmentPattern" ? (p.value.left as AnyNode) : p.value).name, [...from, String(p.key.name ?? p.key.value)]);
          }
        } else if (target.type === "MemberExpression") {
          const path = memberPath(target);
          const name = path.at(-1);
          if (name === "src") sources.push({ target: path.length === 2 ? path[0]! : "", value, node });
          if ((name === "innerHTML" || name === "outerHTML") && !isConstant(value)) hit("html-sink", node);
        }
        break;
      }
      case "NewExpression":
      case "CallExpression": {
        const path = memberPath(node.callee);
        const name = path.join(".");
        const last = path.at(-1)!;
        const args = node.arguments as AnyNode[];
        const first = fold(args[0]);
        scan.calls++;

        if (name === "eval" && node.type === "CallExpression" && args.length) {
          if (first !== "this") {
            const inner = args[0]!;
            if (inner.type === "CallExpression" && isNode(inner.callee) && inner.callee.type === "FunctionExpression" && (inner.callee.params as unknown[]).length >= 4) hit("packer", node);
            hit("eval", node);
            runsText.push(node);
          }
        } else if (name === "Function" && args.length) {
          // Function("return this") is how older bundles find the global object. It runs nothing of interest.
          if (!/^\s*(return this;?)?\s*$/.test(fold(args.at(-1)) ?? "?")) {
            hit("eval", node);
            runsText.push(node);
          }
        } else if ((name === "setTimeout" || name === "setInterval") && first) hit("string-timer", node);
        else if (last === "importScripts") {
          if (args.some((a) => foldAddress(a))) scan.hits.push({ rule: "remote-script", offset: node.start, length: node.end - node.start, blockedInV3: true });
          else if (args.length) remoteImportScripts.push({ node, values: args });
          for (const a of args) localScripts.push(a);
        } else if (name === "chrome.tabs.executeScript") {
          const details = args.find((a) => a.type === "ObjectExpression");
          const code = (details?.properties as AnyNode[] | undefined)?.find((p) => isNode(p.key) && (p.key.name === "code" || p.key.value === "code"));
          if (code && !isConstant(code.value)) hit("inject-code-string", node);
        } else if (last === "addEventListener" && first && /^key(down|press|up)$/.test(first)) hit("key-listener", node);
        else if (name === "addEventListener" && first === "message") {
          const handler = args[1];
          if (handler && /Function/.test(handler.type) && !/\borigin\b|\.source\b/.test(code.slice(handler.start, handler.end))) hit("message-no-origin", node);
        } else if (last === "execCommand" && first === "paste") hit("clipboard-read", node);
        else if (name === "document.write" || last === "insertAdjacentHTML") {
          if (!isConstant(args.at(-1))) hit("html-sink", node);
        }

        // Dynamic script loading calls: any file they name is code regardless of its extension.
        if ((name === "Worker" || name === "SharedWorker") && args[0]) localScripts.push(args[0]);
        else if (last === "executeScript") {
          const details = args.find((a) => a.type === "ObjectExpression");
          const file = prop(details, "file");
          if (file) localScripts.push(file);
          pushLocalList(prop(details, "files"));
        } else if (last === "registerContentScripts" || last === "updateContentScripts" || /(?:^|\.)(?:contentScripts|userScripts)\.(?:register|update)$/.test(name)) {
          const specs = args[0]?.type === "ArrayExpression" ? (args[0].elements as unknown[]) : [args[0]];
          for (const spec of specs) pushLocalList(prop(spec, "js"));
        }

        // fetch(...).then(eval), and chrome.userScripts, which runs text that was never in the package.
        if (args.some((x) => x.type === "Identifier" && x.name === "eval") || /(^|\.)userScripts\.(register|execute|update)$/.test(name)) runsText.push(node);
        if (path.length <= 1 || API_ENDINGS.has(last)) apiCalls.push({ path, node });
        if (last === "setAttribute" && first?.toLowerCase() === "src" && args[1]) sources.push({ target: path.length === 2 ? path[0]! : "", value: args[1], node });

        const networked = NETWORK_CALLS.has(last) || (last === "open" && args.length >= 2 && /^(get|post|put|patch|delete|head)$/i.test(first ?? ""));
        const target = networked ? args[last === "open" ? 1 : 0] : undefined;
        const address = target && foldAddress(target);
        if (address) {
          scan.urls.push({ ...address, offset: node.start, length: node.end - node.start, called: true, selector: false });
          if (target.type === "Literal") seenStrings.add(target);
        } else if (target) {
          networkTargets.push({ node, value: target });
          networkExprs.add(target);
        }
        break;
      }
    }
    for (const key in node) {
      if (key === "type" || key === "start" || key === "end") continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (let i = child.length - 1; i >= 0; i--) if (isNode(child[i])) stack.push(child[i] as AnyNode);
      } else if (isNode(child)) stack.push(child);
    }
  }

  const constants = new Map<string, string>();
  for (let pass = 0; pass < 3; pass++) {
    let added = false;
    for (const [name, expr] of bindings) {
      if (poisoned.has(name) || constants.has(name)) continue;
      const value = fold(expr, pass ? constants : undefined, true);
      if (value !== null && value.length <= 500) {
        constants.set(name, value);
        added = true;
      }
    }
    if (!added) break;
  }
  const collectComposed = (expr: AnyNode) => {
    const terms = expr.type === "BinaryExpression" ? flattenAdd(expr) : [expr];
    let value = "";
    const flush = (complete: boolean) => {
      if (value.length >= 8 && value.length < 500 && /(?:https?|wss?):\/\//i.test(value)) {
        const safe = complete ? value : value.replace(/(?:https?|wss?):\/\/[^/?#\s"'`<>\\)\]}|,;]+$/i, "");
        if (/(?:https?|wss?):\/\//i.test(safe)) collectUrls(safe, expr.start, false, scan.urls, expr.end - expr.start);
      }
      value = "";
    };
    for (const term of terms) {
      const part = foldPart(term, constants);
      if (!part) {
        flush(false);
        continue;
      }
      value += part.value;
      if (!part.complete) flush(false);
    }
    flush(true);
  };
  for (const expr of composed) {
    if (networkExprs.has(expr)) continue;
    collectComposed(expr);
  }
  for (const { node, value } of networkTargets) {
    const address = foldAddress(value, constants);
    if (address) scan.urls.push({ ...address, offset: node.start, length: node.end - node.start, called: true, selector: false });
  }
  for (const { node, value } of remoteImports) {
    if (foldAddress(value, constants)) scan.hits.push({ rule: "remote-script", offset: node.start, length: node.end - node.start, blockedInV3: true });
  }
  for (const { node, values } of remoteImportScripts) {
    if (values.some((a) => foldAddress(a, constants))) scan.hits.push({ rule: "remote-script", offset: node.start, length: node.end - node.start, blockedInV3: true });
  }

  for (const { path: written, node } of apiCalls) {
    const known = aliases.get(written[0]!);
    const path = known ? [...known, ...written.slice(1)] : written;
    const args = node.arguments as AnyNode[];
    const check = (name: string, onlyWith?: string) => {
      const add = (rule: RuleId) => scan.hits.push({ rule, offset: node.start, length: node.end - node.start, ...(onlyWith ? { onlyWith } : {}) });
      for (const [pattern, rule] of API_RULES) if (pattern.test(name)) add(rule);
      if (name === "chrome.webRequest.onBeforeRequest.addListener" && isNode(args[2]) && args[2].type === "ArrayExpression") {
        if ((args[2].elements as unknown[]).some((e) => fold(e) === "requestBody")) add("request-body");
      }
    };
    if (["chrome", "navigator", "WebAssembly"].includes(path[0]!)) check(path.join("."));
    // Bundlers turn chrome.cookies.getAll into things like n.default.cookies.getAll.
    else for (const size of [2, 3]) if (path.length > size) check(`chrome.${path.slice(-size).join(".")}`, path.at(-size));
  }
  // Text that is downloaded and run in the same few lines. Longer stretches would link unrelated code in a bundle.
  for (const node of runsText) {
    if (blocks.some((b) => b.start <= node.start && b.end >= node.end && b.end - b.start < 3000 && DOWNLOADS.test(code.slice(b.start, b.end)))) hit("remote-eval", node);
  }
  // Listeners that hear about every page and pass the address on, directly or through one named function.
  for (const { path: written, node } of apiCalls) {
    const known = aliases.get(written[0]!);
    if (!VISITS.test((known ? [...known, ...written.slice(1)] : written).join("."))) continue;
    let handler = (node.arguments as AnyNode[])[0];
    if (handler?.type === "Identifier") handler = nearest(handler.name as string, node.start);
    if (!handler || handler.end - handler.start > 6000) continue;
    const body = code.slice(handler.start, handler.end);
    // A helper only matters if it is handed the address.
    const helpers = [...body.matchAll(/([\w$]+)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)].flatMap((m) => (/url\b/i.test(m[2]!) ? (nearest(m[1]!, node.start) ?? []) : [])).filter((f) => f.end - f.start < 3000);
    if (/\burl\b/i.test(body) && (SENDS.test(body) || helpers.some((f) => SENDS.test(code.slice(f.start, f.end))))) hit("page-tracking", node);
  }
  for (const { target, value, node } of sources) {
    const nearScript = Boolean(scriptElements.get(target)?.some((at) => Math.abs(at - node.start) < 2500));
    const address = foldAddress(value, constants);
    if (!address || !/^http/.test(address.url)) {
      if (nearScript) localScripts.push(value);
      continue;
    }
    const { host } = address;
    const isElement = nearScript && !/\.(jpe?g|png|gif|webp|svg|ico|mp[34]|webm|css|woff2?|html?)([?#]|$)/i.test(address.url);
    if (isElement || /\.m?js([?#]|$)/i.test(address.url)) hit("remote-script", node, assessHost(host).includes("analytics") || ANALYTICS_HOSTS.has(host) ? `Analytics script from ${host}` : undefined);
  }
  for (const raw of localScripts) {
    let value = raw;
    if (isNode(value) && value.type === "CallExpression" && /(?:^|\.)(?:runtime|extension)\.getURL$/.test(memberPath(value.callee).join("."))) value = (value.arguments as unknown[])[0];
    const text = fold(value, constants);
    if (text && text.length < 400 && !/^(?:https?|wss?|data|blob|javascript|chrome-extension|moz-extension):/i.test(text) && !text.startsWith("//") && !scan.scripts.includes(text)) scan.scripts.push(text);
  }
}

/** Inflates a compressed PNG text payload up to 64 KB so a crafted chunk can't exhaust memory. */
function inflateChunk(data: Uint8Array): Uint8Array | null {
  try {
    return unzlibSync(data, { out: new Uint8Array(64 * 1024) });
  } catch {
    return null;
  }
}

/** Code or encoded text tucked inside an image, after the picture ends, in a PNG text chunk or a JPEG comment. */
export function hiddenInImage(b: Uint8Array): { offset: number; text: string; likelyCode: boolean } | null {
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const parts: { offset: number; data: Uint8Array; trailing: boolean }[] = [];
  if (b.length > 24 && view.getUint32(0) === 0x89504e47) {
    let p = 8;
    while (p + 12 <= b.length) {
      const size = view.getUint32(p);
      const type = view.getUint32(p + 4);
      if (p + 12 + size > b.length) break;
      const chunk = b.subarray(p + 8, p + 8 + size);
      // tEXt, iTXt and zTXt hold comments. A long one that reads as code is not a comment.
      if (type === 0x74455874) {
        const nul = chunk.indexOf(0);
        parts.push({ offset: p + 8 + (nul >= 0 ? nul + 1 : 0), data: nul >= 0 ? chunk.subarray(nul + 1) : chunk, trailing: false });
      } else if (type === 0x7a545874) {
        const nul = chunk.indexOf(0);
        if (nul >= 0 && chunk[nul + 1] === 0) {
          const decoded = inflateChunk(chunk.subarray(nul + 2));
          if (decoded) parts.push({ offset: p + 8 + nul + 2, data: decoded, trailing: false });
        }
      } else if (type === 0x69545874) {
        const nul1 = chunk.indexOf(0);
        const nul2 = nul1 >= 0 ? chunk.indexOf(0, nul1 + 3) : -1;
        const nul3 = nul2 >= 0 ? chunk.indexOf(0, nul2 + 1) : -1;
        if (nul3 >= 0) {
          const body = chunk.subarray(nul3 + 1);
          const decoded = chunk[nul1 + 1] === 1 && chunk[nul1 + 2] === 0 ? inflateChunk(body) : body;
          if (decoded) parts.push({ offset: p + 8 + nul3 + 1, data: decoded, trailing: false });
        }
      }
      p += 12 + size;
      if (type === 0x49454e44) break;
    }
    if (p < b.length) parts.push({ offset: p, data: b.subarray(p), trailing: true });
  } else if (b.length > 4 && b[0] === 0xff && b[1] === 0xd8) {
    // Walk JPEG segments forward so a decoy FF D9 at EOF can't hide trailing payloads and EXIF thumbnails are skipped cleanly.
    let p = 2;
    let eoi = -1;
    while (p + 1 < b.length) {
      if (b[p] !== 0xff) break;
      while (p < b.length && b[p] === 0xff) p++;
      if (p >= b.length) break;
      const marker = b[p++]!;
      if (marker === 0xd9) {
        eoi = p;
        break;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
      if (p + 2 > b.length) break;
      const size = view.getUint16(p);
      if (size < 2 || p + size > b.length) break;
      if (marker === 0xfe) parts.push({ offset: p + 2, data: b.subarray(p + 2, p + size), trailing: false });
      p += size;
      if (marker === 0xda) {
        while (p + 1 < b.length) {
          if (b[p] !== 0xff) {
            p++;
            continue;
          }
          let next = p + 1;
          while (next < b.length && b[next] === 0xff) next++;
          if (next >= b.length) {
            p = b.length;
            break;
          }
          const code = b[next]!;
          if (code === 0x00 || (code >= 0xd0 && code <= 0xd7)) {
            p = next + 1;
            continue;
          }
          p = next - 1;
          break;
        }
      }
    }
    if (eoi < 0) {
      for (let i = 2; i + 1 < b.length; i++) {
        if (b[i] === 0xff && b[i + 1] === 0xd9) {
          eoi = i + 2;
          break;
        }
      }
    }
    if (eoi > 0 && eoi < b.length) parts.push({ offset: eoi, data: b.subarray(eoi), trailing: true });
  } else return null;
  for (const { offset, data, trailing } of parts) {
    if (data.length < 64) continue;
    const text = String.fromCharCode(...data.subarray(0, 4000)).replace(/\0/g, "");
    if (text.length < 64) continue;
    const readable = text.replace(/[^\x20-\x7e\s]/g, "").length / text.length;
    const likelyCode = readable > 0.9 && (/\bfunction\b|=>|\beval\b|\batob\b|\bfetch\s*\(|\bchrome\.|\bbrowser\.|\bdocument\./.test(text) || /[A-Za-z0-9+/=]{200,}/.test(text));
    if (likelyCode || (trailing && readable > 0.9)) return { offset, text: text.slice(0, 160).replace(/\s+/g, " "), likelyCode };
  }
  return null;
}

export interface HtmlScan {
  remoteScripts: { url: string; offset: number }[];
  /** Script files inside the package that the page loads, whatever they are called. */
  localScripts: string[];
  inline: { code: string; offset: number }[];
  urls: UrlHit[];
}

/** Reads a page with the same parsing rules browsers use, so nothing can hide in odd comments, quotes or entities. */
export function scanHtml(html: string, path: string): HtmlScan {
  const out: HtmlScan = { remoteScripts: [], localScripts: [], inline: [], urls: [] };
  let base = new URL(encodeURI(path), "http://package/").href;
  let based = false;
  const scripts: { src: string; offset: number }[] = [];
  type AnyHtml = DefaultTreeAdapterMap["node"];
  const stack: AnyHtml[] = [parseHtml(html, { sourceCodeLocationInfo: true })];
  while (stack.length) {
    const node = stack.pop()!;
    if ("content" in node) stack.push(node.content);
    if ("childNodes" in node) for (let i = node.childNodes.length - 1; i >= 0; i--) stack.push(node.childNodes[i]!);
    if (!("tagName" in node)) continue;
    const offset = node.sourceCodeLocation?.startOffset ?? 0;
    const get = (name: string) => node.attrs.find((a) => a.name === name)?.value;
    for (const a of node.attrs) if (/(?:https?|wss?):[\\/]/i.test(a.value)) collectUrls(a.value, offset, false, out.urls);
    if (node.tagName === "base" && !based && get("href")) {
      based = true;
      try {
        base = new URL(get("href")!, base).href;
      } catch {
        // An unusable base is ignored, as browsers do.
      }
    }
    if (node.tagName !== "script") continue;
    const src = get("src") ?? get("href");
    const type = get("type")?.trim().toLowerCase();
    if (src !== undefined) scripts.push({ src, offset });
    else if (!type || type === "module" || /(java|ecma)script/.test(type)) {
      for (const child of node.childNodes) if (child.nodeName === "#text" && "value" in child && child.value.trim()) out.inline.push({ code: child.value, offset: child.sourceCodeLocation?.startOffset ?? offset });
    }
  }
  for (const { src, offset } of scripts) {
    try {
      const url = new URL(src, base);
      if (url.hostname === "package") out.localScripts.push(decodeURIComponent(url.pathname.slice(1)));
      else if (/^https?:$/.test(url.protocol)) out.remoteScripts.push({ url: url.href, offset });
    } catch {
      out.localScripts.push(src);
    }
  }
  return out;
}
