/** Turns dropped or chosen files into things to analyse. Folders are searched for every extension inside them. */
import type { Source } from "../engine/analyse";
import { isObject, parseLooseJson } from "../engine/manifest";

export interface Picked {
  path: string;
  file: File;
}

export async function filesFromDrop(items: DataTransferItemList): Promise<Picked[]> {
  // Entries must be taken before the first await, because the browser clears the list afterwards.
  const entries = Array.from(items, (i) => i.webkitGetAsEntry()).filter((e): e is FileSystemEntry => e !== null);
  const out: Picked[] = [];
  const pending = [...entries];
  while (pending.length) {
    const entry = pending.pop()!;
    if (entry.isFile) {
      const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
      out.push({ path: entry.fullPath.replace(/^\//, ""), file });
    } else {
      const reader = (entry as FileSystemDirectoryEntry).createReader();
      // Each call returns at most 100 entries, and an empty list means the end.
      for (;;) {
        const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch.length) break;
        pending.push(...batch);
      }
    }
  }
  return out;
}

export const filesFromInput = (list: FileList): Picked[] => Array.from(list, (file) => ({ path: file.webkitRelativePath || file.name, file }));

export async function sortPicked(picked: Picked[]): Promise<{ sources: Source[]; saved: File[]; ignored: number }> {
  const sources: Source[] = [];
  const saved: File[] = [];
  const roots: string[] = [];
  // Shallowest first, so a manifest.json deeper inside an extension doesn't count as another one.
  const manifests = picked.filter((p) => p.path === "manifest.json" || p.path.endsWith("/manifest.json")).sort((a, b) => a.path.split("/").length - b.path.split("/").length);
  for (const { path, file } of manifests) {
    const root = path.slice(0, -"manifest.json".length);
    if (roots.some((r) => root.startsWith(r)) || file.size > 4 * 1024 * 1024) continue;
    try {
      const json = parseLooseJson(await file.text());
      if (isObject(json) && typeof json.manifest_version === "number") roots.push(root);
    } catch {
      continue;
    }
  }
  const byRoot = new Map(roots.map((r) => [r, [] as Picked[]]));
  let ignored = 0;
  for (const p of picked) {
    const root = roots.find((r) => p.path.startsWith(r));
    if (root !== undefined) byRoot.get(root)!.push(p);
    else if (/\.(crx|xpi|zip)$/i.test(p.path)) sources.push({ kind: "file", name: p.file.name, blob: p.file });
    else if (/\.json$/i.test(p.path) && picked.length < 50) saved.push(p.file);
    else ignored++;
  }
  for (const [root, files] of byRoot) {
    const folders = root.split("/").filter(Boolean);
    // Chrome keeps installed extensions in <profile>/Extensions/<id>/<version>/
    const id = [...folders].reverse().find((f) => /^[a-p]{32}$/.test(f)) ?? null;
    sources.push({ kind: "folder", name: id ?? folders.at(-1) ?? "Folder", id, files: files.map((f) => ({ path: f.path.slice(root.length), file: f.file })) });
  }
  return { sources, saved, ignored };
}
