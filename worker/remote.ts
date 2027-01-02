/**
 * Reads single files out of a package in the Chrome Web Store, without downloading the whole thing. A ZIP keeps its file list at the
 * end, so a few partial downloads are enough even for an 80 MB package.
 *
 * The code an AI review sees must come from here. If visitors could supply it, the review would be a free chat service,
 * and anyone could plant a false verdict for somebody else's extension.
 */
import { installedName } from "../src/engine/archive";
import { fetchFrom, STORES } from "./handle";

export interface RemotePackage {
  bytes: number;
  files: { path: string; size: number }[];
  read(path: string): Promise<Uint8Array<ArrayBuffer>>;
}
const MAX_FILE = 12 * 1024 * 1024;
const MAX_FILES = 60_000;

async function locate(id: string): Promise<string> {
  const first = await fetch(STORES.chrome.package(id), { redirect: "manual", signal: AbortSignal.timeout(15_000) });
  await first.body?.cancel();
  const location = first.headers.get("Location");
  let url: URL | null = null;
  if (location) {
    try {
      url = new URL(location, STORES.chrome.package(id));
    } catch {
      // Malformed redirect URLs are refused below.
    }
  }
  if (!url || url.protocol !== "https:" || url.port || !STORES.chrome.hosts.test(url.hostname)) throw new Error("The store has no public package for this extension.");
  return url.href;
}

export async function openRemote(id: string): Promise<RemotePackage> {
  const url = await locate(id);
  const part = async (range: string) => {
    const response = await fetchFrom(url, STORES.chrome.hosts, { Range: `bytes=${range}` });
    if (response.status !== 206) {
      await response.body?.cancel();
      throw new Error("The store would not send part of the package.");
    }
    const total = Number(/\/(\d+)$/.exec(response.headers.get("Content-Range") ?? "")?.[1]);
    if (!Number.isSafeInteger(total) || total <= 0) {
      await response.body?.cancel();
      throw new Error("The store did not say how large the package is.");
    }
    return { total, data: new Uint8Array(await response.arrayBuffer()) };
  };

  let { total, data: tail } = await part("-70000");
  let view = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
  let end = -1;
  const floor = Math.max(0, tail.length - 22 - 65535);
  for (let i = tail.length - 22; i >= floor; i--) {
    if (view.getUint32(i, true) !== 0x06054b50) continue;
    if (end < 0) end = i;
    else if (view.getUint16(i + 20, true) === tail.length - i - 22) throw new Error("The package has more than one file list.");
  }
  if (end < 0) throw new Error("The package has no readable file list.");
  if (view.getUint16(end + 20, true) !== tail.length - end - 22) throw new Error("The package's file list is damaged.");
  const count = view.getUint16(end + 10, true);
  const size = view.getUint32(end + 12, true);
  if (count === 0xffff || count > MAX_FILES || size > 20 * 1024 * 1024) throw new Error("The package has too many files to review.");
  const directory = total - tail.length + end - size;
  // CRX packages have a header in front, so stored positions are measured from where the ZIP begins.
  const shift = directory - view.getUint32(end + 16, true);
  if (directory < 0 || shift < 0) throw new Error("The package's file list is damaged.");
  if (size > end) ({ total, data: tail } = await part(`${directory}-${directory + size - 1}`));
  else tail = tail.slice(end - size, end);
  view = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);

  const index = new Map<string, { at: number; compressed: number; size: number; method: number }>();
  const decoder = new TextDecoder();
  for (let p = 0, n = 0; n < count; n++) {
    if (p + 46 > tail.length || view.getUint32(p, true) !== 0x02014b50) throw new Error("The package's file list is damaged.");
    const nameLength = view.getUint16(p + 28, true);
    const extra = view.getUint16(p + 30, true);
    const comment = view.getUint16(p + 32, true);
    if (p + 46 + nameLength + extra + comment > tail.length) throw new Error("The package's file list is damaged.");
    const raw = tail.subarray(p + 46, p + 46 + nameLength);
    const path = installedName(decoder.decode(raw), raw, tail.subarray(p + 46 + nameLength, p + 46 + nameLength + extra));
    if (!path.endsWith("/")) index.set(path, { at: view.getUint32(p + 42, true) + shift, compressed: view.getUint32(p + 20, true), size: view.getUint32(p + 24, true), method: view.getUint16(p + 10, true) });
    p += 46 + nameLength + extra + comment;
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
      if (data.length < 30) throw new Error("Damaged file in the package.");
      const local = new DataView(data.buffer, data.byteOffset, data.byteLength);
      if (local.getUint32(0, true) !== 0x04034b50) throw new Error("Damaged file in the package.");
      const from = 30 + local.getUint16(26, true) + local.getUint16(28, true);
      let packed: Uint8Array<ArrayBuffer>;
      if (from + e.compressed <= data.length) packed = data.subarray(from, from + e.compressed);
      else {
        if (e.at + from + e.compressed > total) throw new Error("Damaged file in the package.");
        packed = (await part(`${e.at + from}-${e.at + from + e.compressed - 1}`)).data;
      }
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
      return out.subarray(0, Math.min(n, out.length));
    },
  };
}
