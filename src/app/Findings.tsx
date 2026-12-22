import { useState } from "react";
import { SEVERITY_ORDER } from "../engine/score";
import type { Axis, Evidence, Finding } from "../engine/types";
import { CATEGORY_LABEL, OutLink, plural, SEVERITY_LABEL, SeverityMark } from "./ui";

export type Open = ((at: Evidence, why?: string) => void) | undefined;

function EvidenceRow({ e, why, onOpen }: { e: Evidence; why: string; onOpen: Open }) {
  const where = `${e.path}${e.line ? `:${e.line}` : ""}`;
  return (
    <li>
      {onOpen ? (
        <button type="button" className="link where" onClick={() => onOpen(e, why)}>
          {where}
        </button>
      ) : (
        <span className="where">{where}</span>
      )}
      <code>{e.excerpt}</code>
    </li>
  );
}

export function FindingRow({ f, id, onOpen }: { f: Finding; id?: string; onOpen: Open }) {
  return (
    <details className="finding" id={id}>
      <summary>
        <SeverityMark severity={f.severity} />
        <span className="finding-title">
          {f.title} {f.api && <code>{f.api}</code>}
        </span>
        <span className="finding-group">
          {CATEGORY_LABEL[f.category]}
          {f.count > 1 ? `, ${plural(f.count, "place")}` : ""}
        </span>
      </summary>
      <div className="finding-body">
        <p>{f.detail}</p>
        {f.evidence.length > 0 && (
          <ul className="evidence">
            {f.evidence.map((e, i) => (
              <EvidenceRow key={i} e={e} why={f.title} onOpen={onOpen} />
            ))}
          </ul>
        )}
        {f.count > f.evidence.length && f.evidence.length > 0 && <p className="help">Showing the first {f.evidence.length}.</p>}
        {f.links && (
          <p className="links">
            {f.links.map((l) => (
              <OutLink key={l} href={l} />
            ))}
          </p>
        )}
      </div>
    </details>
  );
}

export function Findings({ findings, onOpen }: { findings: Finding[]; onOpen: Open }) {
  const [axis, setAxis] = useState<Axis | "both">("both");
  const shown = findings.filter((f) => axis === "both" || f.axis === axis);
  return (
    <>
      <fieldset className="filter">
        <legend className="hidden">Show findings about</legend>
        {(
          [
            ["both", "Everything"],
            ["access", "Access"],
            ["code", "Code"],
          ] as const
        ).map(([value, label]) => (
          <label key={value}>
            <input type="radio" name="axis" checked={axis === value} onChange={() => setAxis(value)} />
            <span>{label}</span>
          </label>
        ))}
      </fieldset>
      {!shown.length && <p className="notice">No findings here.</p>}
      {SEVERITY_ORDER.map((severity) => {
        const group = shown.filter((f) => f.severity === severity);
        return group.length ? (
          <section key={severity} className="finding-section">
            <h3>
              {SEVERITY_LABEL[severity]} <span className="count">{group.length}</span>
            </h3>
            {group.map((f) => (
              <FindingRow key={f.id} f={f} id={`finding-${f.id}`} onOpen={onOpen} />
            ))}
          </section>
        ) : null;
      })}
    </>
  );
}
