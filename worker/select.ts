/** Chooses which code an AI review reads. Whole small files, and the interesting parts of large ones. */
import { hiddenInImage, scanHtml } from "../src/engine/code";
import { isObject, obj, parseLooseJson, str, strings } from "../src/engine/manifest";
import type { RemotePackage } from "./remote";

export interface Selection {
  name: string;
  version: string;
  excerpts: { path: string; from: number; text: string }[];
  /** For an honest "what was read" note. */
  scripts: number;
  filesRead: number;
  charsRead: number;
  charsTotal: number;
}

/** About 60,000 tokens, which keeps one review near 30 US cents. */
export const MAX_CHARS = 160_000;
const WHOLE = 24_000;
const PER_FILE = 48_000;
const AROUND = 500;

/** Places worth reading: browser APIs, network calls, code made from text, and ways of hiding things. */
const SIGNALS =
  /\b(?:chrome|browser)\.(?:cookies|webRequest|declarativeNetRequest|scripting|tabs\.(?:onUpdated|executeScript|captureVisibleTab|update)|history|management|debugger|proxy|userScripts|webNavigation|identity|runtime\.(?:onInstalled|onMessageExternal|setUninstallURL|connectNative|sendNativeMessage))|\bfetch\s*\(|XMLHttpRequest|sendBeacon|new WebSocket|importScripts\s*\(|\beval\s*\(|new Function\b|\batob\s*\(|fromCharCode|createElement\(\s*["'`]script|\.innerHTML\s*=|type=\\?["']?password|addEventListener\(\s*["'`](?:key|submit|paste)|clipboard|https?:\/\/(?!www\.w3\.org)|_0x[0-9a-f]{4}/g;
const VENDOR = /(^|[/._-])(jquery|react(-dom)?|vue|angular|lodash|underscore|bootstrap|moment|polyfills?|vendors?|d3|three|codemirror|monaco|pdf(\.worker)?|tesseract|ffmpeg|i18n|locales?)([._-]|\/|$)/i;

function excerptsOf(text: string, limit: number): { from: number; text: string }[] {
  if (text.length <= Math.min(WHOLE, limit)) return [{ from: 0, text }];
  // The opening usually shows what a file is. After that, whatever surrounds each signal.
  const windows: [number, number][] = [[0, 1500]];
  for (const m of text.matchAll(SIGNALS)) {
    const from = Math.max(0, m.index - AROUND);
    const to = Math.min(text.length, m.index + m[0].length + AROUND);
    const last = windows.at(-1)!;
    if (from <= last[1]) last[1] = Math.max(last[1], to);
    else windows.push([from, to]);
    if (windows.length > 4000) break;
  }
  // Too many to fit: take them evenly from the whole file, so padding the front with noise can't push the rest out.
  const total = windows.reduce((n, [a, b]) => n + b - a, 0);
  const step = Math.max(1, Math.ceil(total / limit));
  const out: { from: number; text: string }[] = [];
  let used = 0;
  for (let i = 0; i < windows.length; i += step) {
    const [from, to] = windows[i]!;
    const piece = text.slice(from, Math.min(to, from + limit - used));
    if (!piece) break;
    out.push({ from, text: piece });
    used += piece.length;
  }
  return out;
}

export async function selectCode(pack: RemotePackage): Promise<Selection> {
  const decoder = new TextDecoder();
  const sizes = new Map(pack.files.map((f) => [f.path, f.size]));
  const readText = async (path: string) => decoder.decode(await pack.read(path));
  const manifestText = await readText("manifest.json");
  const manifest = parseLooseJson(manifestText);
  if (!isObject(manifest)) throw new Error("The package has no usable manifest.");
  let name = str(manifest.name);
  const message = /^__MSG_([A-Za-z0-9_@]+)__$/.exec(name)?.[1];
  if (message) {
    const locale = str(manifest.default_locale).trim();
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
    const lowerPaths = new Map<string, string>();
    for (const f of pack.files) {
      if (!/^_locales\/[^/]+\/messages\.json$/i.test(f.path)) continue;
      const low = f.path.toLowerCase();
      if (!lowerPaths.has(low)) lowerPaths.set(low, f.path);
    }
    for (const candidate of candidates) {
      const exact = `_locales/${candidate}/messages.json`;
      const path = sizes.has(exact) ? exact : lowerPaths.get(exact.toLowerCase());
      if (!path || (sizes.get(path) ?? 0) > 2 * 1024 * 1024) continue;
      try {
        const entries = Object.entries(obj(parseLooseJson(await readText(path))));
        const translated = str(obj(entries.find(([k]) => k.toLowerCase() === message.toLowerCase())?.[1]).message);
        if (translated) {
          name = translated;
          break;
        }
      } catch {
        // A broken locale file only costs us the display name.
      }
    }
  }

  // Code that runs by itself comes first, then pages, then everything else.
  const order: string[] = [];
  const cleanPath = (path: string) => path.replace(/^(?:\.?\/)+/, "").replace(/[?#].*$/, "");
  const add = (path: string) => {
    const clean = cleanPath(path);
    if (sizes.has(clean) && !order.includes(clean)) order.push(clean);
  };
  const background = obj(manifest.background);
  add(str(background.service_worker));
  strings(background.scripts).forEach((p) => add(p));
  add(str(obj(manifest.user_scripts).api_script));
  for (const c of Array.isArray(manifest.content_scripts) ? manifest.content_scripts : []) strings(obj(c).js).forEach((p) => add(p));
  const pages = [
    str(background.page),
    str(obj(manifest.action ?? manifest.browser_action).default_popup),
    str(obj(manifest.page_action).default_popup),
    str(obj(manifest.side_panel).default_path),
    str(obj(manifest.sidebar_action).default_panel),
    str(manifest.devtools_page),
    str(obj(manifest.options_ui).page),
    str(manifest.options_page),
    ...Object.values(obj(manifest.chrome_url_overrides)).map(str),
    ...strings(obj(manifest.sandbox).pages),
  ].map(cleanPath);
  const excerpts: Selection["excerpts"] = [{ path: "manifest.json", from: 0, text: manifestText.replace(/"key"\s*:\s*"[^"]*",?/, "").slice(0, 12_000) }];
  for (const page of new Set(pages)) {
    if (!page || !sizes.has(page) || sizes.get(page)! > 300_000) continue;
    try {
      const html = scanHtml(await readText(page), page);
      html.localScripts.forEach(add);
      for (const s of html.inline.slice(0, 5)) excerpts.push({ path: page, from: s.offset, text: s.code.slice(0, 4000) });
    } catch {
      // One unreadable page must not stop the rest of the review.
    }
  }
  // Pictures the manifest uses as icons can carry code after the image ends.
  for (const icon of new Set(Object.values(obj(manifest.icons)).map((v) => cleanPath(str(v))))) {
    if (!icon || !sizes.has(icon) || sizes.get(icon)! > 2_000_000) continue;
    try {
      const hidden = hiddenInImage(await pack.read(icon));
      if (hidden) excerpts.push({ path: icon, from: hidden.offset, text: `(text found after the image ends) ${hidden.text}` });
    } catch {
      // Ignore corrupt icons and keep reviewing the code.
    }
  }
  const scripts = pack.files.filter((f) => /\.m?js$/i.test(f.path));
  const referenced = new Set(order);
  for (const f of scripts.filter((f) => !VENDOR.test(f.path)).sort((a, b) => b.size - a.size)) add(f.path);

  let used = excerpts.reduce((n, e) => n + e.text.length, 0);
  let filesRead = 0;
  let downloaded = 0;
  for (const path of order) {
    const left = MAX_CHARS - used;
    const size = sizes.get(path)!;
    if (left < 2000 || filesRead >= 40 || downloaded > 40_000_000) break;
    if (size > 12_000_000) continue;
    downloaded += size;
    let source: string;
    try {
      source = await readText(path);
    } catch {
      continue;
    }
    const pieces = excerptsOf(source, Math.min(left, referenced.has(path) ? PER_FILE : PER_FILE / 3));
    for (const piece of pieces) excerpts.push({ path, ...piece });
    used += pieces.reduce((n, p) => n + p.text.length, 0);
    filesRead++;
  }
  return { name: name.slice(0, 200) || "Unnamed", version: str(manifest.version).slice(0, 60), excerpts, scripts: scripts.length, filesRead, charsRead: used, charsTotal: scripts.reduce((n, f) => n + f.size, 0) };
}
