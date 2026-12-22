/**
 * Scoring. Every finding carries raw points set by its severity. Points on each axis are added up, then put through
 * 100 * (1 - e^(-raw/100)), so each extra point moves the score less than the one before. The 100 was set by scoring
 * the 100 most used Chrome extensions, so that the bands separate real extensions instead of putting most in the top one.
 */
import type { Axis, AxisScore, Category, Finding, Level, Severity } from "./types";

export const POINTS: Record<Severity, number> = { critical: 45, high: 20, medium: 8, low: 2, info: 0 };
export const CURVE = 100;
export const LEVELS: { from: number; level: Level }[] = [
  { from: 75, level: "very high" },
  { from: 50, level: "high" },
  { from: 25, level: "moderate" },
  { from: 0, level: "low" },
];
export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const rank = (s: Severity) => SEVERITY_ORDER.indexOf(s);
export const worse = <T extends Severity>(a: T, b: T): T => (rank(a) <= rank(b) ? a : b);
export const levelRank = (l: Level) => LEVELS.findIndex((x) => x.level === l);
export const levelFor = (score: number): Level => LEVELS.find((l) => score >= l.from)!.level;

export function scoreAxis(findings: Finding[], axis: Axis): AxisScore {
  const parts = new Map<Category, { points: number; severity: Severity }>();
  for (const f of findings) {
    if (f.axis !== axis || f.points === 0) continue;
    const part = parts.get(f.category);
    parts.set(f.category, { points: (part?.points ?? 0) + f.points, severity: part ? worse(part.severity, f.severity) : f.severity });
  }
  const raw = [...parts.values()].reduce((sum, p) => sum + p.points, 0);
  const score = Math.round(100 * (1 - Math.exp(-raw / CURVE)));
  return {
    score,
    raw,
    level: levelFor(score),
    parts: shares([...parts].map(([category, p]) => ({ category, ...p })).sort((a, b) => rank(a.severity) - rank(b.severity) || b.points - a.points), score),
  };
}

/** Splits the score between groups in proportion to points, in whole numbers that still add up to it. */
function shares<T extends { points: number }>(parts: T[], score: number): (T & { share: number })[] {
  const total = parts.reduce((n, p) => n + p.points, 0);
  const exact = parts.map((p) => (p.points / total) * score);
  const out = exact.map(Math.floor);
  const byRemainder = exact.map((x, i) => [x % 1, i] as const).sort((a, b) => b[0] - a[0]);
  for (let left = score - out.reduce((n, x) => n + x, 0), i = 0; left > 0; left--, i++) out[byRemainder[i]![1]]!++;
  return parts.map((p, i) => ({ ...p, share: out[i]! }));
}

export function overallLevel(access: AxisScore, code: AxisScore, findings: Finding[]): Level {
  // What the code was seen doing is evidence, not just reach, so one serious finding is never averaged away.
  const evidence = (severity: Severity) => findings.some((f) => f.axis === "code" && f.severity === severity);
  if (evidence("critical")) return "very high";
  const level = levelRank(access.level) <= levelRank(code.level) ? access.level : code.level;
  return level === "low" && evidence("high") ? "moderate" : level;
}
