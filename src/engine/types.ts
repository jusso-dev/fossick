/** Shared shapes. A Report is plain JSON so it can be saved, re-opened and compared later. */
import type { AddressCheck, AiReview } from "./opinion";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Score bands. Named differently from severities, because a high total and a critical finding are different things. */
export type Level = "very high" | "high" | "moderate" | "low";

/** "access" is what the extension could do. "code" is what is actually in the package. */
export type Axis = "access" | "code";

export type Category =
  | "sites"
  | "permissions"
  | "combinations"
  | "content-scripts"
  | "policy"
  | "surface"
  | "known"
  | "integrity"
  | "remote-code"
  | "obfuscation"
  | "behaviour"
  | "network"
  | "libraries"
  | "secrets";

export interface Evidence {
  path: string;
  line?: number;
  column?: number;
  offset?: number;
  /** Characters to highlight from the offset. */
  length?: number;
  excerpt: string;
}

export interface Finding {
  id: string;
  axis: Axis;
  category: Category;
  severity: Severity;
  /** Raw points before the score curve is applied. */
  points: number;
  title: string;
  /** The permission name, when the finding is about one. */
  api?: string;
  /** Slug in src/data/attacks.ts, when the finding matches a known attack. */
  attack?: string;
  detail: string;
  evidence: Evidence[];
  /** Total matches. May be larger than evidence.length, which is capped. */
  count: number;
  links?: string[];
}

export type Browser = "chromium" | "firefox";

export interface PermissionRow {
  name: string;
  severity: Severity;
  summary: string;
  optional: boolean;
  known: boolean;
  /** False when nothing in the package's scripts mentions the matching API. Null when it can't be judged. */
  referenced: boolean | null;
}

export type HostScope = "all" | "wide" | "site" | "local" | "file" | "invalid";

export interface HostRow {
  pattern: string;
  scope: HostScope;
  host: string;
  sensitive?: string;
  from: "host permission" | "optional host permission" | "content script";
}

export interface ContentScriptRow {
  matches: string[];
  excludeMatches: string[];
  js: string[];
  css: string[];
  runAt: string;
  allFrames: boolean;
  world: string;
  scope: HostScope;
}

export type EndpointFlag = "raw-ip" | "insecure" | "webhook" | "tunnel" | "paste" | "punycode" | "analytics" | "session-recording" | "reference";

export interface EndpointRow {
  host: string;
  urls: string[];
  files: string[];
  /** True when the address is passed straight to fetch, XHR, WebSocket and similar. */
  called: boolean;
  /** True when it only appears in files that are lists of addresses, such as ad-blocking filters. Shown, not scored. */
  listed: boolean;
  flags: EndpointFlag[];
}

export interface LibraryRow {
  name: string;
  version: string;
  path: string;
  detectedBy: "file name" | "file content" | "file hash";
  vulnerabilities: { severity: Severity; summary: string; ids: string[]; links: string[]; below?: string }[];
}

export interface FileRow {
  path: string;
  size: number;
  sha256: string;
}

export type SignatureStatus = "store" | "valid" | "invalid" | "unsigned" | "not-checked";

export interface Signature {
  status: SignatureStatus;
  summary: string;
  signedBy?: "Chrome Web Store" | "Microsoft Edge Add-ons";
}

export interface CspDirective {
  name: string;
  values: string[];
}

export interface CspRow {
  scope: "extension pages" | "sandboxed pages";
  raw: string;
  declared: boolean;
  directives: CspDirective[];
}

export interface StoreListing {
  store: "chrome" | "edge" | "firefox";
  url: string;
  name?: string;
  publisher?: string;
  users?: string;
  rating?: string;
  updated?: string;
}

export interface AxisScore {
  score: number;
  raw: number;
  level: Level;
  /** share is how much of the final score this group accounts for. Shares add up to the score. */
  parts: { category: Category; points: number; share: number; severity: Severity }[];
}

export interface Report {
  schema: "fossick.report/1";
  tool: string;
  analysedAt: string;
  source: { name: string; kind: "crx" | "zip" | "xpi" | "folder"; size: number; sha256: string | null };
  identity: {
    id: string | null;
    name: string;
    version: string;
    description: string;
    author: string;
    homepage: string | null;
    manifestVersion: number;
    browser: Browser;
    icon: string | null;
  };
  signature: Signature;
  listing: StoreListing | null;
  access: AxisScore;
  code: AxisScore;
  /** The higher of the two axis levels, raised to "very high" by a critical finding in the code, and to at least "moderate" by a high one. */
  level: Level;
  capabilities: string[];
  /** Second opinions from the server, when someone has asked for them. */
  review?: AiReview | null;
  addresses?: AddressCheck[];
  findings: Finding[];
  permissions: PermissionRow[];
  hosts: HostRow[];
  contentScripts: ContentScriptRow[];
  csp: CspRow[];
  endpoints: EndpointRow[];
  libraries: LibraryRow[];
  files: FileRow[];
  manifest: string;
  coverage: { scripts: number; parsed: number; textOnly: string[]; addressLists: string[]; skipped: { path: string; reason: string }[]; libraryDataFrom: string };
}
