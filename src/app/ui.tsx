import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Category, Level, Severity } from "../engine/types";
import type { Item } from "./state";

export const CATEGORY_LABEL: Record<Category, string> = {
  sites: "Site access",
  permissions: "Permissions",
  combinations: "Dangerous pairs",
  "content-scripts": "Page scripts",
  policy: "Policy",
  surface: "Entry points",
  known: "Known attack",
  integrity: "Package",
  "remote-code": "Code loading",
  obfuscation: "Hidden code",
  behaviour: "Behaviour",
  network: "Network",
  libraries: "Libraries",
  secrets: "Secrets",
};
export const SEVERITY_LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export const LEVEL_LABEL: Record<Level, string> = { "very high": "Very high", high: "High", moderate: "Moderate", low: "Low" };
const LEVEL_STEPS: Level[] = ["low", "moderate", "high", "very high"];
/** A plain four-step meter. Red and orange are kept for findings, because a high level is a reason to read, not a fault. */
export function LevelMark({ level }: { level: Level }) {
  const filled = LEVEL_STEPS.indexOf(level);
  return (
    <svg className="mark mark-level" viewBox="0 0 16 16" aria-hidden="true">
      {LEVEL_STEPS.map((step, i) => (
        <rect key={step} className={i <= filled ? undefined : "off"} x={i * 4.25} y={11 - i * 3} width="3" height={5 + i * 3} rx="0.75" />
      ))}
    </svg>
  );
}
export const LevelTag = ({ level }: { level: Level }) => (
  <span className="severity">
    <LevelMark level={level} />
    {LEVEL_LABEL[level]}
  </span>
);

/** Shape as well as colour, so severity survives greyscale and colour blindness. */
export function SeverityMark({ severity }: { severity: Severity }) {
  const shapes: Record<Severity, ReactNode> = {
    critical: <path d="M4.7 1h6.6L15 4.7v6.6L11.3 15H4.7L1 11.3V4.7z" />,
    high: <path d="M8 1.5 15.2 14H.8z" />,
    medium: <path d="M8 .8 15.2 8 8 15.2.8 8z" />,
    low: <circle cx="8" cy="8" r="6" />,
    info: <circle cx="8" cy="8" r="5" fill="none" stroke="currentColor" strokeWidth="2" />,
  };
  return (
    <svg className={`mark mark-${severity}`} viewBox="0 0 16 16" aria-hidden="true">
      {shapes[severity]}
    </svg>
  );
}

export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span className="severity">
      <SeverityMark severity={severity} />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

export const STORE_NAME = { chrome: "Chrome Web Store", edge: "Edge Add-ons", firefox: "Firefox Add-ons" } as const;

/** Until a lookup finishes, the store ID is the only name there is. */
export const isId = (item: Item) => item.label === item.target?.id;
export const ItemLabel = ({ item }: { item: Item }) => (isId(item) ? <code>{item.label}</code> : <>{item.label}</>);

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 1600);
  };
  return (
    <button type="button" className="button button-quiet" onClick={copy}>
      <span aria-live="polite">{state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}</span>
    </button>
  );
}

export function save(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Links from packages and saved reports are untrusted, so anything but http(s) is shown as plain text. */
export function OutLink({ href, children }: { href: string; children?: ReactNode }) {
  if (!/^https?:\/\//i.test(href)) return <>{children ?? href}</>;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer nofollow">
      {children ?? href}
    </a>
  );
}

/** "22 Dec 2026", with the time on its own line when it helps. Unreadable dates show as nothing. */
export function ScanDate({ iso, time = false }: { iso: string; time?: boolean }) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return (
    <time dateTime={iso} className="date">
      {date.toLocaleDateString("en-AU", { day: "numeric", month: "short", year: "numeric" })}
      {time && <small>{date.toLocaleTimeString("en-AU", { hour: "numeric", minute: "2-digit" })}</small>}
    </time>
  );
}

export const formatBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-AU")} ${n === 1 ? one : many}`;
export const fileName = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || "extension";
