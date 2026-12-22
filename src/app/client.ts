/** Main-thread side of the analysis worker: a queue, a watchdog and file reads. */
import type { Source } from "../engine/analyse";
import type { Report } from "../engine/types";
import type { FromWorker, ToWorker } from "./analysis.worker";

/** A package crafted to hang a parser or a pattern match gets this long without progress before the worker is replaced. */
const STALL_MS = 60_000;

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
let nextRequest = 0;
const queue: Job[] = [];
const reads = new Map<number, (result: { text: string | null; message: string }) => void>();

function send(message: ToWorker) {
  if (!worker) {
    worker = new Worker(new URL("./analysis.worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = receive;
    worker.onerror = () => replaceWorker("The analysis stopped unexpectedly. Reload the page and try again.");
  }
  worker.postMessage(message);
}

function replaceWorker(message: string) {
  worker?.terminate();
  worker = null;
  for (const done of reads.values()) done({ text: null, message });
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
  watch();
  send({ type: "analyse", key: current.key, source: current.source });
}

function receive({ data }: MessageEvent<FromWorker>) {
  if (data.type === "text") {
    reads.get(data.request)?.({ text: data.text, message: data.message });
    reads.delete(data.request);
    return;
  }
  if (!current || data.key !== current.key) return;
  if (data.type === "progress") {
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

export function readFile(key: string, source: Source, path: string): Promise<{ text: string | null; message: string }> {
  return new Promise((resolve) => {
    const request = nextRequest++;
    reads.set(request, resolve);
    send({ type: "read", request, key, source, path });
  });
}
