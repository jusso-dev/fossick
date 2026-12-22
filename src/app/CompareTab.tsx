import { useMemo, useState } from "react";
import { compare } from "../engine/compare";
import type { Report } from "../engine/types";
import { FindingRow, type Open } from "./Findings";
import type { DoneItem } from "./ReportView";
import { plural } from "./ui";

const LIMIT = 60;

function Change({ title, added, removed, changed = [] }: { title: string; added: string[]; removed: string[]; changed?: string[] }) {
  const rows = [...added.map((v) => ["Added", v] as const), ...changed.map((v) => ["Changed", v] as const), ...removed.map((v) => ["Removed", v] as const)];
  return (
    <section>
      <h3>{title}</h3>
      {rows.length ? (
        <ul className="changes">
          {rows.slice(0, LIMIT).map(([kind, value]) => (
            <li key={kind + value} className={`change-${kind.toLowerCase()}`}>
              <span>{kind}</span>
              <code>{value}</code>
            </li>
          ))}
          {rows.length > LIMIT && <li className="help">and {(rows.length - LIMIT).toLocaleString("en-AU")} more</li>}
        </ul>
      ) : (
        <p className="help">No change.</p>
      )}
    </section>
  );
}

const shift = (n: number) => (n === 0 ? "is unchanged" : n > 0 ? `went up by ${n}` : `went down by ${-n}`);

export function CompareTab({ report, others, preferred, onOpen }: { report: Report; others: DoneItem[]; preferred: string | undefined; onOpen: Open }) {
  const [chosen, setChosen] = useState(preferred ?? others[0]?.key);
  const baseline = others.find((o) => o.key === chosen) ?? others[0];
  const c = useMemo(() => (baseline ? compare(baseline.report, report) : null), [baseline, report]);
  if (!baseline || !c) return <p className="notice">Add another version to compare against.</p>;
  const different = !c.sameExtension && c.before.name !== report.identity.name;
  return (
    <>
      <label className="search">
        Compare with
        <select value={baseline.key} onChange={(e) => setChosen(e.target.value)}>
          {others.map((o) => (
            <option key={o.key} value={o.key}>
              {o.report.identity.name} {o.report.identity.version}
            </option>
          ))}
        </select>
      </label>
      {different && <p className="notice">These look like two different extensions, so most of this will be noise.</p>}
      <p className="lede">
        From version {c.before.version} to {report.identity.version}, the access score {shift(c.access)} and the code score {shift(c.code)}.
      </p>
      <div className="change-grid">
        <Change title="Permissions" {...c.permissions} />
        <Change title="Site access" {...c.hosts} />
        <Change title="Outside addresses" {...c.endpoints} />
        <Change title="Files" {...c.files} />
      </div>
      <section>
        <h3>
          New findings <span className="count">{c.findings.added.length}</span>
        </h3>
        {c.findings.added.length ? c.findings.added.map((f) => <FindingRow key={f.id} f={f} onOpen={onOpen} />) : <p className="help">Nothing new.</p>}
        {c.findings.removed.length > 0 && <p className="help">{plural(c.findings.removed.length, "earlier finding no longer applies", "earlier findings no longer apply")}.</p>}
      </section>
    </>
  );
}
