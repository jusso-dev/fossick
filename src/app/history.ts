/** The visitor's own recent scans, kept in this browser and nowhere else, so they can be reopened and compared later. */
import type { Target } from "../engine/lookup";
import { slim } from "../engine/popular";
import type { Report } from "../engine/types";

export interface PastScan {
  key: string;
  scanned: string;
  report: Report;
  target?: Target;
}
const KEEP = 30;

function store<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("fossick", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("scans", { keyPath: "key" });
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      const transaction = db.transaction("scans", mode);
      const request = run(transaction.objectStore("scans"));
      transaction.oncomplete = () => {
        db.close();
        resolve(request.result);
      };
      transaction.onerror = transaction.onabort = () => {
        db.close();
        reject(transaction.error);
      };
    };
  });
}

/** Newest first. Empty when the browser blocks storage, as some private windows do. */
export async function pastScans(): Promise<PastScan[]> {
  try {
    return ((await store("readonly", (s) => s.getAll())) as PastScan[]).sort((a, b) => b.scanned.localeCompare(a.scanned));
  } catch {
    return [];
  }
}

export async function rememberScan(report: Report, target?: Target): Promise<void> {
  // One entry per version, so scanning it again moves it to the top with a new date.
  const key = `${report.identity.id ?? report.source.sha256 ?? report.source.name}@${report.identity.version}`;
  try {
    await store("readwrite", (s) => s.put({ key, scanned: report.analysedAt, report: slim(report), ...(target ? { target } : {}) } satisfies PastScan));
    for (const old of (await pastScans()).slice(KEEP)) await store("readwrite", (s) => s.delete(old.key));
  } catch {
    // Not being able to remember a scan shouldn't get in the way of showing it.
  }
}

export const forgetScans = () => store("readwrite", (s) => s.clear()).catch(() => undefined);
