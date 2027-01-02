/** Main-thread side of the analysis worker: a queue, a watchdog and file reads. */
import type { Source } from "../engine/analyse";
import type { Report } from "../engine/types";
import type { FromWorker, ToWorker } from "./analysis.worker";

/** A package crafted to hang a parser or a pattern match gets this long without progress before the worker is replaced. */
const STALL_MS = 60_000;
/** And this long in total, so a package can't string the analysis along with tiny steps. */
const TOTAL_MS = 5 * 60_000;

interface Job {
  key: string;
  source: Source;
  onProgress: (done: number, total: number) => void;
  resolve: (report: Report) => void;
  reject: (error: Error) => void;
}

let worker: Worker | null = null;
let current: Job | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;
let started = 0;
let nextRequest = 0;
const queue: Job[] = [];
export type FileText = Omit<Extract<FromWorker, { type: "text" }>, "type" | "request">;
const reads = new Map<number, { done: (result: FileText) => void; timer: ReturnType<typeof setTimeout> }>();
const unreadable = (message: string): FileText => ({ text: null, message, firstLine: 1, firstColumn: 0, clipped: false });

function send(message: ToWorker) {
  if (!worker) {
    worker = new Worker(new URL("./analysis.worker.ts", import.meta.url), { type: "module" });
    const fail = () => replaceWorker("The analysis stopped unexpectedly. Reload the page and try again.");
    worker.onmessage = receive;
    worker.onerror = fail;
    worker.onmessageerror = fail;
  }
  worker.postMessage(message);
}

function replaceWorker(message: string) {
  worker?.terminate();
  worker = null;
  for (const { done, timer } of reads.values()) {
    clearTimeout(timer);
    done(unreadable(message));
  }
  reads.clear();
  const job = current;
  current = null;
  job?.reject(new Error(message));
  next();
}

function watch() {
  clearTimeout(timer);
  timer = setTimeout(() => replaceWorker("The analysis made no progress for a minute and was stopped. The package may be built to stall tools like this one."), STALL_MS);
}

function next() {
  clearTimeout(timer);
  if (current) return;
  current = queue.shift() ?? null;
  if (!current) return;
  started = Date.now();
  watch();
  send({ type: "analyse", key: current.key, source: current.source });
}

function receive({ data }: MessageEvent<FromWorker>) {
  if (data.type === "text") {
    const read = reads.get(data.request);
    clearTimeout(read?.timer);
    read?.done(data);
    reads.delete(data.request);
    return;
  }
  if (!current || data.key !== current.key) return;
  if (data.type === "progress") {
    if (Date.now() - started > TOTAL_MS) return replaceWorker("The analysis took longer than five minutes and was stopped.");
    watch();
    current.onProgress(data.done, data.total);
    return;
  }
  const job = current;
  current = null;
  if (data.type === "done") job.resolve(data.report);
  else job.reject(new Error(data.message));
  next();
}

export function analyseInWorker(key: string, source: Source, onProgress: Job["onProgress"]): Promise<Report> {
  return new Promise((resolve, reject) => {
    queue.push({ key, source, onProgress, resolve, reject });
    next();
  });
}

export function readFile(key: string, source: Source, path: string, offset: number): Promise<FileText> {
  return new Promise((resolve) => {
    const request = nextRequest++;
    // An analysis in progress has its own time limit, so this only starts to matter once the worker is free.
    const timer = setTimeout(() => {
      if (current) {
        reads.delete(request);
        resolve(unreadable("Another extension is still being analysed. Try again when it finishes."));
      } else replaceWorker("This file took too long to open.");
    }, STALL_MS / 2);
    reads.set(request, { done: resolve, timer });
    send({ type: "read", request, key, source, path, offset });
  });
}
