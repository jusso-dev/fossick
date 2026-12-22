import { useCallback, useEffect, useState } from "react";
import { fits, list } from "../engine/shape";
import { ADDRESS_CHECK, AI_REVIEW, type AddressCheck, type AiReview, type Verdict } from "../engine/opinion";
import type { EndpointFlag, Evidence, Report } from "../engine/types";
import type { Target } from "../engine/lookup";
import { storeFetch } from "./gate";
import { OutLink, plural, ScanDate, SeverityMark } from "./ui";

type State = { status: "loading" | "none" | "unavailable" } | { status: "running" } | { status: "failed"; message: string } | { status: "done"; review: AiReview };

const VERDICT: Record<Verdict, { title: string; mark: "critical" | "high" | "medium" | "info" }> = {
  malicious: { title: "The code looks malicious", mark: "critical" },
  suspicious: { title: "The code looks suspicious", mark: "high" },
  "needs review": { title: "Some of this needs a person to check it", mark: "medium" },
  "no concerns": { title: "No concerns in the code it read", mark: "info" },
};

function readState(value: unknown): State {
  const v = value as { status?: unknown; message?: unknown; review?: unknown } | null;
  if (v?.status === "done" && fits(v.review, AI_REVIEW)) return { status: "done", review: v.review as AiReview };
  if (v?.status === "failed") return { status: "failed", message: String(v.message ?? "").slice(0, 300) };
  if (v?.status === "running" || v?.status === "none") return { status: v.status };
  return { status: "unavailable" };
}

export function AiOpinion({ target, version, saved, onReview, onOpen }: { target: Target; version: string; saved: AiReview | undefined; onReview: (review: AiReview) => void; onOpen: ((at: Evidence, why?: string) => void) | undefined }) {
  const [state, setState] = useState<State>(saved ? { status: "done", review: saved } : { status: "loading" });
  const [note, setNote] = useState("");
  const path = `/api/review/${target.store}/${encodeURIComponent(target.id)}`;
  const show = useCallback(
    (next: State) => {
      setState(next);
      if (next.status === "done") onReview(next.review);
    },
    [onReview],
  );

  // Reading a saved review is free. While one is being written, look again every few seconds.
  const waiting = state.status === "loading" || state.status === "running";
  useEffect(() => {
    if (!waiting) return;
    let live = true;
    const look = () =>
      fetch(path, { credentials: "omit" })
        .then((r) => r.json())
        .then((v) => live && show(readState(v)))
        .catch(() => live && setState((s) => (s.status === "loading" ? { status: "unavailable" } : s)));
    if (state.status === "loading") void look();
    const timer = setInterval(look, 4000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [waiting, state.status, path, show]);

  const start = async () => {
    setNote("Starting");
    try {
      const response = await storeFetch(`${path}?version=${encodeURIComponent(version)}`, setNote, { method: "POST" });
      const body = (await response.json()) as { error?: unknown };
      if (response.ok) show(readState(body));
      setNote(response.ok ? "" : String(body.error ?? "The review could not be started."));
    } catch (e) {
      setNote((e as Error).message);
    }
  };

  if (state.status === "unavailable" || state.status === "loading") return null;
  const review = state.status === "done" ? state.review : null;
  const outdated = review && review.version !== version;
  return (
    <section className="opinion" aria-labelledby="ai-title" aria-busy={state.status === "running"}>
      <h2 id="ai-title">AI review</h2>
      {review && (
        <>
          <p className="opinion-verdict">
            <SeverityMark severity={VERDICT[review.verdict].mark} />
            <strong>{VERDICT[review.verdict].title}</strong>
            <span>{review.confidence[0]!.toUpperCase() + review.confidence.slice(1)} confidence</span>
          </p>
          <p>{review.summary}</p>
          <p>{review.purpose}</p>
          {review.manipulation && (
            <p className="notice">
              <strong>This package contains text written to influence an AI reviewer.</strong> Honest extensions have no reason to do that.
            </p>
          )}
          {review.concerns.length > 0 && (
            <ul className="concerns">
              {review.concerns.map((c) => (
                <li key={c.path + c.quote}>
                  <SeverityMark severity={c.severity} />
                  <div>
                    <strong>{c.title}</strong>
                    <p>{c.why}</p>
                    <p>
                      {onOpen ? (
                        <button type="button" className="link where" onClick={() => onOpen({ path: c.path, excerpt: "" }, c.title)}>
                          {c.path}
                        </button>
                      ) : (
                        <span className="where">{c.path}</span>
                      )}
                    </p>
                    <code>{c.quote}</code>
                  </div>
                </li>
              ))}
            </ul>
          )}
          <p className="help">
            {outdated ? `This covers version ${review.version}, not ${version}. ` : ""}
            Written by {review.model} on <ScanDate iso={review.reviewed} />, from {review.coverage.filesRead} of {plural(review.coverage.scripts, "script")}. It read the important parts, not every line, and it can be wrong. Quotes are checked against the package. It doesn't change the scores above.
          </p>
        </>
      )}
      {state.status === "running" && <p role="status">Claude is reading the code. This usually takes less than a minute, and it carries on if you leave the page.</p>}
      {state.status === "failed" && <p role="status">{state.message}</p>}
      {(state.status === "none" || state.status === "failed" || outdated) && (
        <>
          {!review && state.status === "none" && <p>Ask Claude to read this extension's code and explain what it does in plain English. Fossick's server fetches the public package from the store and sends parts of it to Anthropic.</p>}
          <div className="row">
            <button type="button" className="button" onClick={start} disabled={note !== "" && !/\.$/.test(note)}>
              {state.status === "failed" ? "Try again" : outdated ? `Review version ${version}` : "Review the code with AI"}
            </button>
            <span className="help" role="status">
              {note}
            </span>
          </div>
        </>
      )}
    </section>
  );
}

const INTEREST: Partial<Record<EndpointFlag, number>> = { "raw-ip": 5, tunnel: 5, punycode: 4, webhook: 3, insecure: 1, paste: 1 };
const RANK = { malicious: 0, suspicious: 1, unknown: 2, clean: 3 };
const RESULT = { malicious: "Reported as malicious", suspicious: "Some reports", unknown: "Couldn't be found", clean: "Nothing reported" };

export function AddressOpinion({ report, onAddresses }: { report: Report; onAddresses: (checks: AddressCheck[]) => void }) {
  const [note, setNote] = useState("");
  const hosts = report.endpoints.filter((e) => !e.listed && !e.flags.includes("reference"));
  // Exports always carry the list, so an empty one means nobody has asked yet, not that nothing was found.
  const checks = report.addresses?.length ? report.addresses : undefined;
  if (!hosts.length) return null;

  const check = async () => {
    setNote("Looking them up");
    try {
      const alike = new Set(report.findings.find((f) => f.id === "look-alike")?.evidence.map((e) => e.excerpt.replace(/^\w+:\/\//, "").split(/[/:]/)[0]));
      const wanted = hosts.map((e) => ({ host: e.host, interest: e.flags.reduce((n, f) => n + (INTEREST[f] ?? 0), 0) + (e.called ? 2 : 0) + (alike.has(e.host) ? 3 : 0) }));
      const response = await storeFetch("/api/addresses", setNote, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hosts: wanted.sort((a, b) => b.interest - a.interest).slice(0, 40) }) });
      const body = (await response.json()) as { results?: unknown; error?: unknown };
      if (!response.ok || !fits(body.results, list(ADDRESS_CHECK))) throw new Error(String(body.error ?? "The lookup didn't work. Try again shortly."));
      onAddresses((body.results as AddressCheck[]).sort((a, b) => RANK[a.verdict] - RANK[b.verdict] || a.host.localeCompare(b.host)));
      setNote("");
    } catch (e) {
      setNote((e as Error).message);
    }
  };

  const bad = checks?.filter((c) => c.hits.length) ?? [];
  const rest = checks?.filter((c) => !c.hits.length) ?? [];
  const table = (rows: AddressCheck[]) => (
    <div className="scroll" tabIndex={0} role="region" aria-label="Address check results">
      <table>
        <thead>
          <tr>
            <th scope="col">Address</th>
            <th scope="col">Result</th>
            <th scope="col">Details</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <tr key={c.host}>
              <th scope="row">
                <code>{c.host}</code>
                {c.ip && c.ip !== c.host && <small>{c.ip}</small>}
              </th>
              <td>{RESULT[c.verdict]}</td>
              <td>
                {c.hits.map((h) => (
                  <p key={h.source + h.detail}>
                    {h.detail}. {h.link ? <OutLink href={h.link}>{h.source}</OutLink> : h.source}
                  </p>
                ))}
                {c.notes.map((n) => (
                  <small key={n}>{n}</small>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
  return (
    <section className="opinion" aria-labelledby="address-title">
      <h2 id="address-title">Address check</h2>
      {checks ? (
        <>
          <p>
            {bad.length ? `${plural(bad.length, "address has", "addresses have")} been reported by threat intelligence sources.` : `None of the ${plural(checks.length, "address", "addresses")} checked ${checks.length === 1 ? "has" : "have"} been reported. New attack sites often aren't listed yet, so this doesn't clear them.`}
          </p>
          {bad.length > 0 && table(bad)}
          {rest.length > 0 && (
            <details>
              <summary>{plural(rest.length, "address", "addresses")} with nothing reported</summary>
              {table(rest)}
            </details>
          )}
          <p className="help">
            Checked on <ScanDate iso={checks[0]?.checked ?? ""} /> with Cloudflare security DNS, OpenPhish, Feodo Tracker, Spamhaus DROP and IPsum. The most notable addresses are also checked with VirusTotal, AbuseIPDB and Shodan.
          </p>
        </>
      ) : (
        <>
          <p>Look up the {plural(hosts.length, "outside address", "outside addresses")} in this code for reports of malware, phishing and abuse. This sends the addresses to Fossick's server and those services, never the package.</p>
          <div className="row">
            <button type="button" className="button" onClick={check} disabled={note !== "" && !/\.$/.test(note)}>
              Check {plural(Math.min(40, hosts.length), "address", "addresses")}
            </button>
            <span className="help" role="status">
              {note}
            </span>
          </div>
        </>
      )}
    </section>
  );
}
