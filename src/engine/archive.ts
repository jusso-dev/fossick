/** ZIP and folder access. Entries are listed up front and inflated one at a time, with hard size limits. */
import { inflateSync } from "fflate";
import { PackageError } from "./crx";

type Bytes = Uint8Array<ArrayBuffer>;

export const LIMITS = { entries: 60_000, file: 256 * 1024 * 1024, total: 1536 * 1024 * 1024 };

export interface PackageFiles {
  entries: { path: string; size: number }[];
  /** Oddities worth reporting, such as two entries with one name. */
  oddities: { path: string; problem: string }[];
  has(path: string): boolean;
  read(path: string): Promise<Bytes>;
}

interface ZipEntry {
  path: string;
  storedName: string;
  crc: number;
  size: number;
  compressed: number;
  method: number;
  encrypted: boolean;
  offset: number;
}

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});
export function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * ZIP field 0x7075 gives an entry a second name, and Chrome installs the file under that one. It exists for names that
 * aren't plain ASCII. Two different ASCII names can only be there to show reviewers one file and run another.
 */
export function installedName(name: string, raw: Uint8Array, extra: Uint8Array): string {
  const view = new DataView(extra.buffer, extra.byteOffset, extra.byteLength);
  for (let i = 0; i + 4 <= extra.length; ) {
    const size = view.getUint16(i + 2, true);
    if (view.getUint16(i, true) === 0x7075 && size > 5 && i + 4 + size <= extra.length) {
      const other = new TextDecoder().decode(extra.subarray(i + 9, i + 4 + size));
      if (other !== name && raw.every((b) => b < 0x80)) {
        throw new PackageError(`This package gives one file two names, "${name}" and "${other}", so a browser would install something different from what reviewers see. Treat it as hostile.`);
      }
      return other;
    }
    i += 4 + size;
  }
  return name;
}

export const normalisePath = (p: string) => p.replace(/^\.?\/+/, "").replace(/[?#].*$/, "");

export function openZip(b: Bytes): PackageFiles {
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let end = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65535); i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new PackageError("This is not a ZIP-based extension package, or the download is incomplete.");

  const count = view.getUint16(end + 10, true);
  const directorySize = view.getUint32(end + 12, true);
  const declaredStart = view.getUint32(end + 16, true);
  if (count === 0xffff || declaredStart === 0xffffffff) throw new PackageError("ZIP64 packages are not supported. Chrome refuses them too.");
  if (count > LIMITS.entries) throw new PackageError(`The package lists ${count.toLocaleString("en-AU")} files, which is over the limit.`);

  // Offsets are relative to the start of the ZIP, which may not be the start of the file.
  const start = end - directorySize;
  const shift = start - declaredStart;
  if (start < 0 || shift < 0) throw new PackageError("The ZIP directory is damaged.");

  const decoder = new TextDecoder();
  const index = new Map<string, ZipEntry>();
  const oddities: PackageFiles["oddities"] = [];
  let total = 0;
  let p = start;
  for (let n = 0; n < count; n++) {
    if (p + 46 > end || view.getUint32(p, true) !== 0x02014b50) throw new PackageError("The ZIP directory is damaged.");
    const nameLength = view.getUint16(p + 28, true);
    const rawName = b.subarray(p + 46, p + 46 + nameLength);
    const storedName = decoder.decode(rawName);
    const path = installedName(storedName, rawName, b.subarray(p + 46 + nameLength, p + 46 + nameLength + view.getUint16(p + 30, true)));
    const entry: ZipEntry = {
      path,
      storedName,
      crc: view.getUint32(p + 16, true),
      size: view.getUint32(p + 24, true),
      compressed: view.getUint32(p + 20, true),
      method: view.getUint16(p + 10, true),
      encrypted: (view.getUint16(p + 8, true) & 1) === 1,
      offset: view.getUint32(p + 42, true) + shift,
    };
    p += 46 + nameLength + view.getUint16(p + 30, true) + view.getUint16(p + 32, true);
    if (path.endsWith("/")) continue;
    if (/(^|[\\/])\.\.([\\/]|$)|^[\\/]|\0/.test(path)) oddities.push({ path, problem: "The path points outside the package." });
    if (index.has(path)) oddities.push({ path, problem: "Two entries share this name, so different tools may read different contents." });
    total += entry.size;
    if (total > LIMITS.total) throw new PackageError("The package unpacks to more than 1.5 GB, which is over the limit.");
    index.set(path, entry);
  }

  if (p !== end) oddities.push({ path: "(archive)", problem: "The file list holds more records than it says it does." });

  // Contents that don't match the archive's own description may be shown differently here and in a browser.
  const mismatched = new Set<string>();
  const mismatch = (path: string, problem: string) => {
    if (mismatched.has(path)) return;
    mismatched.add(path);
    oddities.push({ path, problem });
  };

  return {
    entries: [...index.values()].map(({ path, size }) => ({ path, size })),
    oddities,
    has: (path) => index.has(path),
    // Async so both kinds of package share one interface, and so a bad entry rejects rather than throws.
    read: async (path) => {
      const entry = index.get(path);
      if (!entry) throw new PackageError(`${path} is not in the package.`);
      if (entry.encrypted) throw new PackageError("Encrypted ZIP entry.");
      if (entry.size > LIMITS.file) throw new PackageError("File is over the 256 MB limit.");
      const o = entry.offset;
      if (o + 30 > b.length || view.getUint32(o, true) !== 0x04034b50) throw new PackageError("Damaged ZIP entry.");
      const from = o + 30 + view.getUint16(o + 26, true) + view.getUint16(o + 28, true);
      if (decoder.decode(b.subarray(o + 30, o + 30 + view.getUint16(o + 26, true))) !== entry.storedName) mismatch(path, "The file is listed under one name and stored under another.");
      const data = b.subarray(from, from + entry.compressed);
      if (entry.method !== 0 && entry.method !== 8) throw new PackageError(`Unsupported ZIP compression method ${entry.method}.`);
      // The output buffer is fixed at the declared size, so a lying entry can't expand past the limit.
      const contents = entry.method === 0 ? data : (inflateSync(data, { out: new Uint8Array(entry.size) }) as Bytes);
      if (contents.length !== entry.size || crc32(contents) !== entry.crc) mismatch(path, "The contents don't match the archive's own size or checksum, so part of this file may be missing from this report.");
      return contents;
    },
  };
}

export function openFolder(files: { path: string; file: File }[]): PackageFiles {
  const index = new Map(files.map((f) => [f.path, f.file]));
  if (index.size > LIMITS.entries) throw new PackageError("The folder holds too many files.");
  return {
    entries: files.map((f) => ({ path: f.path, size: f.file.size })),
    oddities: [],
    has: (path) => index.has(path),
    read: async (path) => {
      const file = index.get(path);
      if (!file) throw new PackageError(`${path} is not in the folder.`);
      if (file.size > LIMITS.file) throw new PackageError("File is over the 256 MB limit.");
      return new Uint8Array(await file.arrayBuffer());
    },
  };
}
