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

function runTransaction<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore, done: (value: T) => void) => void): Promise<T> {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("fossick", 1);
    opening.onupgradeneeded = () => {
      if (!opening.result.objectStoreNames.contains("scans")) opening.result.createObjectStore("scans", { keyPath: "key" });
    };
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      let result: T;
      try {
        const transaction = db.transaction("scans", mode);
        transaction.oncomplete = () => {
          db.close();
          resolve(result);
        };
        transaction.onerror = transaction.onabort = () => {
          db.close();
          reject(transaction.error);
        };
        run(transaction.objectStore("scans"), (value) => {
          result = value;
        });
      } catch (e) {
        db.close();
        reject(e);
      }
    };
  });
}

/** Newest first. Empty when the browser blocks storage, as some private windows do. */
export async function pastScans(): Promise<PastScan[]> {
  try {
    const rows = await runTransaction<PastScan[]>("readonly", (s, done) => {
      const request = s.getAll();
      request.onsuccess = () => done(request.result as PastScan[]);
    });
    return rows.sort((a, b) => b.scanned.localeCompare(a.scanned));
  } catch {
    return [];
  }
}

export async function rememberScan(report: Report, target?: Target): Promise<void> {
  // One entry per version, so scanning it again moves it to the top with a new date.
  const key = `${report.identity.id ?? report.source.sha256 ?? report.source.name}@${report.identity.version}`;
  try {
    await runTransaction<void>("readwrite", (s) => {
      s.put({ key, scanned: report.analysedAt, report: slim(report), ...(target ? { target } : {}) } satisfies PastScan);
      const all = s.getAll();
      all.onsuccess = () => {
        const rows = (all.result as PastScan[]).sort((a, b) => b.scanned.localeCompare(a.scanned));
        for (const old of rows.slice(KEEP)) s.delete(old.key);
      };
    });
  } catch {
    // Not being able to remember a scan shouldn't get in the way of showing it.
  }
}

export const forgetScans = () => runTransaction<void>("readwrite", (s) => void s.clear()).catch(() => undefined);
