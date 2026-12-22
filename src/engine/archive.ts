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
  size: number;
  compressed: number;
  method: number;
  encrypted: boolean;
  offset: number;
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
    const path = decoder.decode(b.subarray(p + 46, p + 46 + nameLength));
    const entry: ZipEntry = {
      path,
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
      const data = b.subarray(from, from + entry.compressed);
      if (entry.method === 0) return data;
      if (entry.method !== 8) throw new PackageError(`Unsupported ZIP compression method ${entry.method}.`);
      // The output buffer is fixed at the declared size, so a lying entry can't expand past the limit.
      return inflateSync(data, { out: new Uint8Array(entry.size) }) as Bytes;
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
