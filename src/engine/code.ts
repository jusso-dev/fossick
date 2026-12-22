/**
 * JavaScript scanning. Files are parsed with acorn and walked with an explicit stack, so deeply nested hostile code
 * can't overflow it. If a file won't parse, a smaller set of text checks runs instead and the report says so.
 */
import { parse, type Node } from "acorn";
import { ANALYTICS_HOSTS, assessHost, isRealHost } from "./endpoints";

export type RuleId =
  | "eval"
  | "string-timer"
  | "remote-script"
  | "inject-code-string"
  | "obfuscator"
  | "packer"
  | "hidden-url"
  | "escaped-strings"
  | "cookies-bulk"
  | "debugger-attach"
  | "proxy-set"
  | "manage-extensions"
  | "request-body"
  | "request-headers"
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
}

type AnyNode = Node & Record<string, unknown>;
const isNode = (v: unknown): v is AnyNode => typeof v === "object" && v !== null && typeof (v as { type?: unknown }).type === "string";

const GLOBALS = new Set(["window", "self", "globalThis", "top", "parent"]);
const NETWORK_CALLS = new Set(["fetch", "sendBeacon", "importScripts", "WebSocket", "EventSource", "axios", "Request"]);
const URL_PATTERN = /\b(?:https?|wss?):\/\/[^\s"'`<>\\)\]}|,;]+/gi;

export const SECRET_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, "Private key"],
  [/\bAKIA[0-9A-Z]{16}\b/, "AWS access key ID"],
  [/\bgh[pousr]_[A-Za-z0-9]{36,}\b/, "GitHub token"],
  [/\bxox[abprs]-[A-Za-z0-9-]{20,}\b/, "Slack token"],
  [/\bsk_live_[A-Za-z0-9]{20,}\b/, "Stripe live secret key"],
  [/\bsk-(?:proj|ant)-[A-Za-z0-9_-]{24,}\b/, "AI provider API key"],
];

/** Joins literals, plain templates and "a" + "b", which undoes the simplest way of hiding a string. */
function fold(node: unknown, depth = 0): string | null {
  if (!isNode(node) || depth > 40) return null;
  if (node.type === "Literal") return typeof node.value === "string" ? node.value : null;
  if (node.type === "TemplateLiteral") {
    const quasis = node.quasis as { value: { cooked?: string | null; raw: string } }[];
    // An unknown ${value} ends the string: what comes before it is still useful, for example a host name.
    return quasis[0]?.value.cooked ?? quasis[0]?.value.raw ?? null;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = fold(node.left, depth + 1);
    if (left === null) return null;
    return left + (fold(node.right, depth + 1) ?? "");
  }
  return null;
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
    const url = m[0].replace(/[.:]+$/, "");
    const host = /^[a-z]+:\/\/(?:[^/?#@]*@)?([^/?#:]+|\[[^\]]+\])/i.exec(url)?.[1]?.toLowerCase();
    if (host && isRealHost(host)) urls.push({ url: url.slice(0, 300), host, offset, ...(length ? { length } : {}), called, selector: /\[[\w-]+[\^*$~|]?=\\?["']?$/.test(text.slice(Math.max(0, m.index - 24), m.index)) });
  }
}

function checkString(value: string, node: AnyNode, scan: FileScan) {
  const at = { offset: node.start, length: node.end - node.start };
  if (value.length < 6) return;
  if (value.includes("://")) collectUrls(value, at.offset, false, scan.urls, at.length);
  const hidden = hiddenUrl(value);
  if (hidden) {
    scan.hits.push({ rule: "hidden-url", ...at, note: `Decodes to ${hidden.slice(0, 200)}` });
    collectUrls(hidden, at.offset, false, scan.urls, at.length);
  }
  if (value.length < 400 && /type\s*=\s*\\?["']?password\b/i.test(value)) scan.hits.push({ rule: "password-field", ...at });
  if (/^(content-security-policy|x-frame-options)$/i.test(value)) scan.hits.push({ rule: "strip-headers", ...at });
  for (const [pattern, label] of SECRET_PATTERNS) if (pattern.test(value)) scan.hits.push({ rule: "secret", ...at, note: `${label} (value hidden)` });
}

function textChecks(code: string, scan: FileScan) {
  const names = new Map<string, number>();
  for (const m of code.matchAll(/\b_0x[0-9a-f]{4,}\b/g)) if (!names.has(m[0])) names.set(m[0], m.index);
  if (names.size >= 12) scan.hits.push({ rule: "obfuscator", offset: [...names.values()][0]! });
  const packed = /eval\(function\(p,a,c,k,e,[dr]\)/.exec(code);
  if (packed) scan.hits.push({ rule: "packer", offset: packed.index });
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

function parseAny(code: string): AnyNode | null {
  for (const sourceType of ["module", "script"] as const) {
    try {
      return parse(code, { ecmaVersion: "latest", sourceType, allowHashBang: true, allowReturnOutsideFunction: true }) as unknown as AnyNode;
    } catch {
      continue;
    }
  }
  return null;
}

export function scanCode(code: string): FileScan {
  const scan: FileScan = { parsed: false, hits: [], urls: [], names: new Set() };
  textChecks(code, scan);
  const tree = parseAny(code);
  if (!tree) {
    fallback(code, scan);
    return scan;
  }
  scan.parsed = true;

  const hit = (rule: RuleId, node: AnyNode, note?: string) => scan.hits.push({ rule, offset: node.start, length: node.end - node.start, ...(note ? { note } : {}) });
  const scriptElements = new Set<string>();
  const sources: { target: string; value: string | null; node: AnyNode }[] = [];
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
          if (node.value.length < 64) scan.names.add(node.value);
          if (!seenStrings.has(node)) checkString(node.value, node, scan);
        }
        break;
      case "TemplateElement": {
        const text = (node.value as { cooked?: string | null }).cooked;
        if (text) checkString(text, node, scan);
        break;
      }
      case "BinaryExpression":
        // Only the outermost "a" + "b" is folded, and only when it hides a URL that the parts alone don't show.
        if (node.operator === "+" && isNode(node.right) && node.right.type === "Literal") {
          const whole = fold(node);
          if (whole && whole.length < 500 && /^(https?|wss?):\/\//.test(whole)) collectUrls(whole, node.start, false, scan.urls, node.end - node.start);
        }
        break;
      case "ImportExpression": {
        const source = fold(node.source);
        if (source && /^https?:/i.test(source)) hit("remote-script", node);
        break;
      }
      case "VariableDeclarator":
      case "AssignmentExpression": {
        const target = node.type === "VariableDeclarator" ? node.id : node.left;
        const value = node.type === "VariableDeclarator" ? node.init : node.right;
        if (!isNode(target) || !isNode(value)) break;
        if (target.type === "Identifier" && value.type === "CallExpression" && memberPath(value.callee).at(-1) === "createElement") {
          if (fold((value.arguments as unknown[])[0])?.toLowerCase() === "script") scriptElements.add(target.name as string);
        }
        if (target.type === "MemberExpression" && !target.computed) {
          const name = (target.property as AnyNode).name;
          if (name === "src" && isNode(target.object) && target.object.type === "Identifier") sources.push({ target: target.object.name as string, value: fold(value), node });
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

        if (name === "eval" && node.type === "CallExpression" && args.length) {
          if (first !== "this") hit("eval", node);
        } else if (name === "Function" && args.length) {
          // Function("return this") is how older bundles find the global object. It runs nothing of interest.
          if (!/^\s*(return this;?)?\s*$/.test(fold(args.at(-1)) ?? "?")) hit("eval", node);
        } else if ((name === "setTimeout" || name === "setInterval") && first) hit("string-timer", node);
        else if (name === "importScripts" && args.some((a) => /^https?:/i.test(fold(a) ?? ""))) hit("remote-script", node);
        else if (name === "chrome.tabs.executeScript") {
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

        if (path[0] === "chrome" || path[0] === "navigator" || path[0] === "WebAssembly") {
          for (const [pattern, rule] of API_RULES) if (pattern.test(name)) hit(rule, node);
          if (name === "chrome.webRequest.onBeforeRequest.addListener" && isNode(args[2]) && args[2].type === "ArrayExpression") {
            if ((args[2].elements as unknown[]).some((e) => fold(e) === "requestBody")) hit("request-body", node);
          }
        }

        const networked = NETWORK_CALLS.has(last) || (last === "open" && args.length >= 2 && /^(get|post|put|patch|delete|head)$/i.test(first ?? ""));
        if (networked) {
          const target = args[last === "open" ? 1 : 0];
          const url = fold(target);
          if (url?.includes("://")) {
            collectUrls(url, node.start, true, scan.urls, node.end - node.start);
            if (target?.type === "Literal") seenStrings.add(target);
          }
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

  for (const { target, value, node } of sources) {
    if (!value || !/^https?:\/\//i.test(value)) continue;
    const host = /^https?:\/\/([^/?#:]+)/i.exec(value)?.[1]?.toLowerCase() ?? "";
    if (scriptElements.has(target) || /\.m?js([?#]|$)/i.test(value)) hit("remote-script", node, assessHost(host).includes("analytics") || ANALYTICS_HOSTS.has(host) ? `Analytics script from ${host}` : undefined);
  }
  return scan;
}

/** Remote scripts and frames in HTML pages. Extension pages are small, so a pattern match is enough. */
export function scanHtml(html: string): { remoteScripts: { url: string; offset: number }[]; urls: UrlHit[] } {
  const remoteScripts: { url: string; offset: number }[] = [];
  const urls: UrlHit[] = [];
  const text = html.replace(/<!--[\s\S]*?-->/g, (c) => " ".repeat(c.length));
  for (const m of text.matchAll(/<script\b[^>]*?\bsrc\s*=\s*["']?((?:https?:)?\/\/[^"'\s>]+)/gi)) remoteScripts.push({ url: m[1]!, offset: m.index });
  collectUrls(text, 0, false, urls);
  return { remoteScripts, urls };
}
