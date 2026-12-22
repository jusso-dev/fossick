/**
 * Reads single files out of a package in a store, without downloading the whole thing. A ZIP keeps its file list at the
 * end, so a few partial downloads are enough even for an 80 MB package.
 *
 * The code an AI review sees must come from here. If visitors could supply it, the review would be a free chat service,
 * and anyone could plant a false verdict for somebody else's extension.
 */
import { installedName } from "../src/engine/archive";
import { fetchFrom, STORES } from "./handle";

export type ReviewStore = "chrome" | "firefox";
export interface RemotePackage {
  bytes: number;
  files: { path: string; size: number }[];
  read(path: string): Promise<Uint8Array<ArrayBuffer>>;
}
const MOZILLA = /^addons\.mozilla\.org$/;
const MAX_FILE = 12 * 1024 * 1024;
const MAX_FILES = 60_000;

async function locate(store: ReviewStore, id: string): Promise<string> {
  if (store === "chrome") {
    const first = await fetch(STORES.chrome.package(id), { redirect: "manual" });
    const location = first.headers.get("Location");
    const url = location ? new URL(location) : null;
    if (!url || url.protocol !== "https:" || !STORES.chrome.hosts.test(url.hostname)) throw new Error("The store has no public package for this extension.");
    return url.href;
  }
  const response = await fetch(`https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(id)}/`, { signal: AbortSignal.timeout(15_000) });
  const addon = response.ok ? ((await response.json()) as { current_version?: { file?: { url?: unknown } } }) : null;
  const url = addon?.current_version?.file?.url;
  if (typeof url !== "string" || !url.startsWith("https://addons.mozilla.org/")) throw new Error("Firefox Add-ons has no public package for this add-on.");
  return url;
}

export async function openRemote(store: ReviewStore, id: string): Promise<RemotePackage> {
  const url = await locate(store, id);
  const hosts = store === "chrome" ? STORES.chrome.hosts : MOZILLA;
  const part = async (range: string) => {
    const response = await fetchFrom(url, hosts, { Range: `bytes=${range}` });
    if (response.status !== 206) {
      await response.body?.cancel();
      throw new Error("The store would not send part of the package.");
    }
    const total = Number(/\/(\d+)$/.exec(response.headers.get("Content-Range") ?? "")?.[1]);
    return { total, data: new Uint8Array(await response.arrayBuffer()) };
  };

  let { total, data: tail } = await part("-70000");
  let view = new DataView(tail.buffer);
  let end = tail.length - 22;
  while (end >= 0 && view.getUint32(end, true) !== 0x06054b50) end--;
  if (end < 0) throw new Error("The package has no readable file list.");
  const count = view.getUint16(end + 10, true);
  const size = view.getUint32(end + 12, true);
  if (count === 0xffff || count > MAX_FILES || size > 20 * 1024 * 1024) throw new Error("The package has too many files to review.");
  const directory = total - tail.length + end - size;
  // CRX packages have a header in front, so stored positions are measured from where the ZIP begins.
  const shift = directory - view.getUint32(end + 16, true);
  if (shift < 0) throw new Error("The package's file list is damaged.");
  if (size > end) ({ total, data: tail } = await part(`${directory}-${directory + size - 1}`));
  else tail = tail.slice(end - size, end);
  view = new DataView(tail.buffer);

  const index = new Map<string, { at: number; compressed: number; size: number; method: number }>();
  const decoder = new TextDecoder();
  for (let p = 0, n = 0; n < count; n++) {
    if (p + 46 > tail.length || view.getUint32(p, true) !== 0x02014b50) throw new Error("The package's file list is damaged.");
    const nameLength = view.getUint16(p + 28, true);
    const extra = view.getUint16(p + 30, true);
    const raw = tail.subarray(p + 46, p + 46 + nameLength);
    const path = installedName(decoder.decode(raw), raw, tail.subarray(p + 46 + nameLength, p + 46 + nameLength + extra));
    if (!path.endsWith("/")) index.set(path, { at: view.getUint32(p + 42, true) + shift, compressed: view.getUint32(p + 20, true), size: view.getUint32(p + 24, true), method: view.getUint16(p + 10, true) });
    p += 46 + nameLength + extra + view.getUint16(p + 32, true);
  }

  return {
    bytes: total,
    files: [...index].map(([path, e]) => ({ path, size: e.size })),
    read: async (path) => {
      const e = index.get(path);
      if (!e) throw new Error(`${path} is not in the package.`);
      if (e.size > MAX_FILE) throw new Error(`${path} is too large to review.`);
      if (!e.size) return new Uint8Array(0);
      // The local header repeats the name and may have its own extra field, so ask for a little more than needed.
      const { data } = await part(`${e.at}-${Math.min(total, e.at + 30 + path.length * 3 + 2048 + e.compressed) - 1}`);
      const local = new DataView(data.buffer);
      if (local.getUint32(0, true) !== 0x04034b50) throw new Error("Damaged file in the package.");
      const from = 30 + local.getUint16(26, true) + local.getUint16(28, true);
      const packed = data.subarray(from, from + e.compressed);
      if (e.method === 0) return packed.slice();
      if (e.method !== 8) throw new Error("Unsupported compression.");
      // Stops at the declared size, so a file built to expand without end can't use up memory.
      const out = new Uint8Array(e.size);
      let n = 0;
      const reader = new Blob([packed]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        out.set(value.subarray(0, Math.max(0, out.length - n)), n);
        n += value.length;
        if (n >= out.length) {
          await reader.cancel();
          break;
        }
      }
      return out;
    },
  };
}
