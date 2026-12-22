/** Runs the engine off the main thread, one package at a time. */
import { analyse, openPackage, type Opened, type Source } from "../engine/analyse";
import type { Report } from "../engine/types";

export type ToWorker = { type: "analyse"; key: string; source: Source } | { type: "read"; request: number; key: string; source: Source; path: string };
export type FromWorker =
  | { type: "progress"; key: string; done: number; total: number }
  | { type: "done"; key: string; report: Report }
  | { type: "failed"; key: string; message: string }
  | { type: "text"; request: number; text: string | null; message: string };

const post = (message: FromWorker) => postMessage(message);
/** Only the last few packages stay open, so a long list doesn't hold every archive in memory. */
const open = new Map<string, Opened>();
const remember = (key: string, opened: Opened) => {
  open.delete(key);
  open.set(key, opened);
  if (open.size > 3) open.delete(open.keys().next().value!);
};

onmessage = async ({ data }: MessageEvent<ToWorker>) => {
  if (data.type === "analyse") {
    try {
      const opened = await openPackage(data.source);
      remember(data.key, opened);
      let last = 0;
      const report = await analyse(data.source, {
        opened,
        onProgress: (done, total) => {
          const now = Date.now();
          if (now - last < 80 && done !== total) return;
          last = now;
          post({ type: "progress", key: data.key, done, total });
        },
      });
      post({ type: "done", key: data.key, report });
    } catch (e) {
      post({ type: "failed", key: data.key, message: e instanceof Error ? e.message : "This package could not be read." });
    }
    return;
  }
  try {
    const opened = open.get(data.key) ?? (await openPackage(data.source));
    remember(data.key, opened);
    const bytes = await opened.files.read(data.path);
    if (bytes.subarray(0, 4096).includes(0)) post({ type: "text", request: data.request, text: null, message: "This is a binary file, so there is no text to show." });
    else post({ type: "text", request: data.request, text: new TextDecoder().decode(bytes), message: "" });
  } catch (e) {
    post({ type: "text", request: data.request, text: null, message: (e as Error).message });
  }
};
