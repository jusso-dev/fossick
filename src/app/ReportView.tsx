import { useCallback, useId, useState, type Dispatch, type KeyboardEvent } from "react";
import { toMarkdown } from "../engine/export";
import { toJson } from "../engine/format";
import { TOOL } from "../engine/tool";
import type { AddressCheck, AiReview } from "../engine/opinion";
import type { Evidence, Report } from "../engine/types";
import { CompareTab } from "./CompareTab";
import { Core } from "./Core";
import { Findings } from "./Findings";
import { AddressOpinion, AiOpinion } from "./Opinions";
import { SourceViewer } from "./SourceViewer";
import type { Action, Item } from "./state";
import { FilesTab, LibrariesTab, ManifestTab, NetworkTab, PermissionsTab } from "./Tabs";
import { fileName, formatBytes, LevelMark, OutLink, plural, save, SeverityMark } from "./ui";

const HEADLINE = {
  "very high": "Review this closely before you allow it",
  high: "Review this before you allow it",
  moderate: "Worth a look before you allow it",
  low: "Nothing serious found in this version",
};
const STORE = { chrome: "Chrome Web Store", edge: "Edge Add-ons", firefox: "Firefox Add-ons" };

type TabId = "findings" | "permissions" | "network" | "libraries" | "files" | "manifest" | "compare";
export type DoneItem = Item & { report: Report };

export function ReportView({ item, others, dispatch, onAnalyse }: { item: DoneItem; others: Item[]; dispatch: Dispatch<Action>; onAnalyse: (() => void) | undefined }) {
  const r = item.report;
  const base = useId();
  // An older copy of the same extension is the comparison people want, so it is offered first.
  const related = others.filter((o): o is DoneItem => o.report !== undefined && o.report.identity.name === r.identity.name && o.report.identity.version !== r.identity.version);
  const [tab, setTab] = useState<TabId>("findings");
  const activeTab: TabId = tab === "compare" && !others.length ? "findings" : tab;
  const [viewing, setViewing] = useState<{ at: Evidence; why?: string } | null>(null);
  const open = item.source ? (at: Evidence, why?: string) => setViewing({ at, ...(why ? { why } : {}) }) : undefined;
  const contacted = r.endpoints.filter((e) => !e.listed && !e.flags.includes("reference")).length;
  const tabs: [TabId, string, number | null][] = [
    ["findings", "Findings", r.findings.length],
    ["permissions", "Permissions", r.permissions.length],
    ["network", "Network", contacted],
    ["libraries", "Libraries", r.libraries.length],
    ["files", "Files", r.files.length],
    ["manifest", "Manifest", null],
    ...(others.length ? [["compare", "Compare", null] as [TabId, string, null]] : []),
  ];
  /** Buttons in the summary jump to a tab further down, so move the reader there too. */
  const goTo = (id: TabId, finding?: string) => {
    setTab(id);
    requestAnimationFrame(() => {
      const row = finding ? document.getElementById(`finding-${finding}`) : null;
      if (row instanceof HTMLDetailsElement) {
        row.open = true;
        row.querySelector("summary")?.focus({ preventScroll: true });
        row.scrollIntoView({ block: "center" });
      } else {
        document.getElementById(`${base}-${id}`)?.focus({ preventScroll: true });
        document.getElementById(`${base}-tabs`)?.scrollIntoView();
      }
    });
  };
  const evidence = r.findings.filter((f) => f.axis === "code" && (f.severity === "critical" || f.severity === "high" || f.severity === "medium")).slice(0, 3);
  const onKey = (e: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    const at = tabs.findIndex(([id]) => id === activeTab);
    const next = e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : step ? (at + step + tabs.length) % tabs.length : -1;
    if (next < 0) return;
    e.preventDefault();
    setTab(tabs[next]![0]);
    document.getElementById(`${base}-${tabs[next]![0]}`)?.focus();
  };
  const name = `fossick-${fileName(r.identity.name)}-${fileName(r.identity.version)}`;
  const { coverage: c } = r;
  // Second opinions are kept on the report, so they are saved and exported with it.
  const onReview = useCallback((review: AiReview) => dispatch({ type: "opinion", key: item.key, opinion: { review } }), [dispatch, item.key]);
  const onAddresses = useCallback((addresses: AddressCheck[]) => dispatch({ type: "opinion", key: item.key, opinion: { addresses } }), [dispatch, item.key]);
  const reported = r.addresses?.filter((a) => a.verdict === "malicious") ?? [];
  const accused = r.review && (r.review.verdict === "malicious" || r.review.verdict === "suspicious") ? r.review : null;
  const gaps = [
    c.textOnly.length ? `${plural(c.textOnly.length, "script")} could only be read as text` : "",
    c.skipped.length ? `${plural(c.skipped.length, "file")} could not be read` : "",
    c.addressLists.length ? `${plural(c.addressLists.length, "file")} look like address lists, so their addresses are shown but not scored` : "",
  ].filter(Boolean);

  const unread = c.textOnly.length + c.skipped.length;
  const headline = r.signature.status === "invalid" ? "Signature check failed. Don't trust this file" : r.level === "low" && unread ? `Incomplete check: ${plural(unread, "file")} could not be fully read` : HEADLINE[r.level];

  return (
    <article className="report">
      <header className="report-head">
        {r.identity.icon ? <img src={r.identity.icon} alt="" width="56" height="56" /> : <span className="no-icon" aria-hidden="true" />}
        <div>
          <h1>{r.identity.name}</h1>
          <p>
            Version {r.identity.version}
            {r.listing?.publisher ? `, by ${r.listing.publisher}` : r.identity.author ? `, by ${r.identity.author}` : ""}
          </p>
        </div>
        <div className="row">
          <button type="button" className="button" onClick={() => save(`${name}.md`, toMarkdown(r), "text/markdown")}>
            Save as Markdown
          </button>
          <button type="button" className="button" title="Can be opened again in Fossick" onClick={() => save(`${name}.json`, toJson([{ report: r, decision: item.decision }], TOOL), "application/json")}>
            Save as JSON
          </button>
          <button type="button" className="button button-quiet" onClick={() => dispatch({ type: "remove", key: item.key })}>
            Remove
          </button>
        </div>
      </header>

      {(item.daily || item.past) && (
        <div className="notice daily" role="note">
          <p>
            {item.daily ? "From Fossick's daily check, scanned on " : "You scanned this on "}
            {new Date(r.analysedAt).toLocaleDateString("en-AU", { day: "numeric", month: "long", year: "numeric" })}. {onAnalyse ? "Analyse it here to use the newest version and read its source." : "Add the file again to read its source."}
          </p>
          {onAnalyse && (
            <button type="button" className="button" onClick={onAnalyse}>
              Analyse it now
            </button>
          )}
        </div>
      )}
      {!item.source && !item.daily && !item.past && (
        <p className="notice" role="note">
          Opened from a saved file. Anyone can edit a saved report, including its scores and signature result, so analyse the package again before you rely on it.
        </p>
      )}

      <div className="summary">
        <section className="verdict">
          <h2>
            <LevelMark level={r.level} />
            {headline}
          </h2>
          {accused && (
            <p className="notice">
              <strong>The AI review says the code looks {accused.verdict}.</strong> Read its reasons below.
            </p>
          )}
          {reported.length > 0 && (
            <p className="notice">
              <strong>{reported.length === 1 ? "An address" : `${reported.length} addresses`} in this code {reported.length === 1 ? "is" : "are"} reported as malicious.</strong> See the address check below.
            </p>
          )}
          <div className="verdict-columns">
          {evidence.length > 0 && (
            <div>
              <h3>Found in the code</h3>
              <ul className="found">
                {evidence.map((f) => (
                  <li key={f.id}>
                    <SeverityMark severity={f.severity} />
                    <button type="button" className="link" onClick={() => goTo("findings", f.id)}>
                      {f.title}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {r.capabilities.length > 0 ? (
            <div>
              <h3>What it can do</h3>
              <ul>
                {r.capabilities.slice(0, 4).map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
              {r.capabilities.length > 4 && (
                <button type="button" className="link" onClick={() => goTo("permissions")}>
                  See {r.capabilities.length - 4} more in permissions
                </button>
              )}
            </div>
          ) : (
            <p>It asks for no access that stands out.</p>
          )}
          </div>
          {related.length > 0 && (
            <p>
              <button type="button" className="button" onClick={() => goTo("compare")}>
                Compare with version {related[0]!.report.identity.version}
              </button>
            </p>
          )}
        </section>
        <Core title="Access" question="What it could do, now or after a bad update" score={r.access} />
        <Core title="Code" question="What the package contains that needs a closer look" score={r.code} />
      </div>

      <div className="opinions">
        {item.target?.store === "chrome" && <AiOpinion target={item.target} version={r.identity.version} saved={r.review ?? undefined} onReview={onReview} onOpen={open} />}
        <AddressOpinion report={r} onAddresses={onAddresses} />
      </div>

      <dl className="facts">
        <div className={`fact-signature signature-${r.signature.status}`}>
          <dt>Signature</dt>
          <dd>{r.signature.summary}</dd>
        </div>
        <div>
          <dt>ID</dt>
          <dd>
            {r.identity.id ? <code>{r.identity.id}</code> : "Not in this package"}
          </dd>
        </div>
        <div>
          <dt>Package</dt>
          <dd>
            Manifest V{r.identity.manifestVersion}, {formatBytes(r.source.size)}, {plural(r.files.length, "file")}
          </dd>
        </div>
        {r.listing && (
          <div>
            <dt>Listing</dt>
            <dd>
              <OutLink href={r.listing.url}>{STORE[r.listing.store] ?? "Store"}</OutLink>
              {[r.listing.users && `${r.listing.users} users`, r.listing.rating && `rated ${r.listing.rating}`, r.listing.updated && `updated ${r.listing.updated}`].filter(Boolean).map((t) => `, ${t}`)}
            </dd>
          </div>
        )}
        {r.source.sha256 && (
          <div>
            <dt>SHA-256</dt>
            <dd>
              <code>{r.source.sha256}</code>
            </dd>
          </div>
        )}
        <div>
          <dt>Coverage</dt>
          <dd>
            Parsed {c.parsed} of {plural(c.scripts, "script")}
            {gaps.length ? `. ${gaps.join(". ")}` : ""}.
          </dd>
        </div>
      </dl>

      <div className="tabs" id={`${base}-tabs`} role="tablist" aria-label="Report sections" onKeyDown={onKey}>
        {tabs.map(([id, label, count]) => (
          <button key={id} type="button" role="tab" id={`${base}-${id}`} aria-selected={activeTab === id} aria-controls={`${base}-panel`} tabIndex={activeTab === id ? 0 : -1} onClick={() => setTab(id)}>
            {label}
            {count !== null && <span className="count">{count.toLocaleString("en-AU")}</span>}
          </button>
        ))}
      </div>
      <div id={`${base}-panel`} role="tabpanel" aria-labelledby={`${base}-${activeTab}`} tabIndex={0} className="panel">
        {activeTab === "findings" && <Findings findings={r.findings} onOpen={open} />}
        {activeTab === "permissions" && <PermissionsTab report={r} />}
        {activeTab === "network" && <NetworkTab report={r} onOpen={open} />}
        {activeTab === "libraries" && <LibrariesTab report={r} onOpen={open} />}
        {activeTab === "files" && <FilesTab report={r} onOpen={open} />}
        {activeTab === "manifest" && <ManifestTab report={r} />}
        {activeTab === "compare" && <CompareTab report={r} others={others.filter((o): o is DoneItem => o.report !== undefined)} preferred={related[0]?.key} onOpen={open} />}
      </div>
      {viewing && item.source && <SourceViewer itemKey={item.key} source={item.source} at={viewing.at} why={viewing.why} onClose={() => setViewing(null)} />}
    </article>
  );
}
