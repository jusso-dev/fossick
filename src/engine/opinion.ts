/** Shapes of the two server-side checks, shared by the Worker, the page and the export format. */
import { list, maybe, object, one } from "./shape";

export const VERDICTS = ["no concerns", "needs review", "suspicious", "malicious"] as const;
export type Verdict = (typeof VERDICTS)[number];

export interface AiReview {
  verdict: Verdict;
  confidence: "low" | "medium" | "high";
  summary: string;
  /** Whether the code fits what the extension says it is for. */
  purpose: string;
  concerns: { title: string; severity: "high" | "medium" | "low"; path: string; quote: string; why: string }[];
  /** The package contains text that tries to steer an AI reviewer. */
  manipulation: boolean;
  version: string;
  model: string;
  reviewed: string;
  coverage: { scripts: number; filesRead: number; charsRead: number; charsTotal: number };
}

export interface AddressCheck {
  host: string;
  verdict: "malicious" | "suspicious" | "clean" | "unknown";
  ip: string | null;
  hits: { source: string; detail: string; link: string | null }[];
  /** Facts that help, but say nothing good or bad by themselves. */
  notes: string[];
  checked: string;
}

export const AI_REVIEW = object({
  verdict: one(...VERDICTS), confidence: one("low", "medium", "high"), summary: "string", purpose: "string",
  concerns: list(object({ title: "string", severity: one("high", "medium", "low"), path: "string", quote: "string", why: "string" })),
  manipulation: "boolean", version: "string", model: "string", reviewed: "string",
  coverage: object({ scripts: "number", filesRead: "number", charsRead: "number", charsTotal: "number" }),
});
export const ADDRESS_CHECK = object({
  host: "string", verdict: one("malicious", "suspicious", "clean", "unknown"), ip: maybe("string"),
  hits: list(object({ source: "string", detail: "string", link: maybe("string") })), notes: list("string"), checked: "string",
});
