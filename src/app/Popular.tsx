import { useEffect, useMemo, useState } from "react";
import { readResults, toJson } from "../engine/format";
import { readIndex, type PopularIndex, type PopularItem } from "../engine/popular";
import { levelRank } from "../engine/score";
import type { Report } from "../engine/types";
import { LevelTag, plural, save, ScanDate } from "./ui";

type Sort = "users" | "level" | "changed";
const FIRST = 10;
const day = (iso: string) => new Date(iso).toLocaleDateString("en-AU", { day: "numeric", month: "long", year: "numeric" });
const millions = (n: number) => (n >= 1e6 ? `${(n / 1e6).toLocaleString("en-AU", { maximumFractionDigits: 1 })}M` : n.toLocaleString("en-AU"));

/** What an update added, in a few words. New access matters more than a moved score. */
function changeText({ change: c }: PopularItem): string {
  if (!c) return "";
  const added = [c.permissions.length ? plural(c.permissions.length, "new permission") : "", c.hosts.length ? plural(c.hosts.length, "new site pattern") : "", c.addresses ? plural(c.addresses, "new address", "new addresses") : ""].filter(Boolean);
  return `Updated ${day(c.date)}${added.length ? `: ${added.join(", ")}` : ", no new access"}`;
}

export async function fetchDailyReport(id: string): Promise<Report> {
  const response = await fetch(`/api/popular/${id}`, { credentials: "omit" });
  if (!response.ok) throw new Error("This report could not be loaded. Try again shortly.");
  const [report] = readResults(await response.text());
  if (!report) throw new Error("This report is empty.");
  return report;
}

export function Popular({ onOpen }: { onOpen: (item: PopularItem) => void }) {
  const [index, setIndex] = useState<PopularIndex | null>(null);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<Sort>("users");
  const [all, setAll] = useState(false);
  const [saving, setSaving] = useState("");
  useEffect(() => {
    let live = true;
    fetch("/api/popular", { credentials: "omit" })
      .then((r) => (r.ok ? r.json() : null))
      .then((v) => live && setIndex(readIndex(v)))
      .catch(() => {
        // The rest of the page works without this list, so it is simply left out.
      });
    return () => {
      live = false;
    };
  }, []);

  const found = useMemo(() => {
    const q = query.trim().toLowerCase();
    const id = /[a-p]{32}/.exec(q)?.[0];
    const rows = (index?.items ?? []).filter((i) => !q || i.name.toLowerCase().includes(q) || i.id === id);
    if (sort === "level") rows.sort((a, b) => levelRank(a.level) - levelRank(b.level) || b.access + b.code - a.access - a.code);
    if (sort === "changed") rows.sort((a, b) => (b.change?.date ?? "").localeCompare(a.change?.date ?? "") || a.rank - b.rank);
    return rows;
  }, [index, query, sort]);
  if (!index) return null;

  const saveAll = async () => {
    setSaving("Preparing");
    try {
      const response = await fetch("/api/popular/results", { credentials: "omit" });
      if (!response.ok) throw new Error();
      // Checked, then written out again, so the file is laid out like every other export.
      save(`fossick-top-${index.items.length}-${index.checked.slice(0, 10)}.json`, toJson(readResults(await response.text()).map((report) => ({ report })), "Fossick daily check"), "application/json");
      setSaving("");
    } catch {
      setSaving("The file could not be loaded. Try again shortly.");
    }
  };
  const rows = all || query ? found : found.slice(0, FIRST);
  return (
    <section className="listing" aria-labelledby="popular-title">
      <h2 id="popular-title">The {index.items.length + index.failed.length} most used Chrome extensions</h2>
      <p>
        Checked for new versions every day, last on {day(index.checked)}. A high level means there is more to review, not that something is wrong. Popular tools such as ad blockers and password managers need a lot of access to do their job.
      </p>
      <div className="tools">
        <label className="search">
          Search
          <input type="search" value={query} placeholder="Name or ID" spellCheck={false} onChange={(e) => setQuery(e.target.value)} />
        </label>
        <label className="search">
          Order by
          <select value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
            <option value="users">Most used</option>
            <option value="level">Most to review</option>
            <option value="changed">Latest update</option>
          </select>
        </label>
      </div>
      <p className="hidden" role="status">
        {query ? `${plural(found.length, "match", "matches")}` : ""}
      </p>
      {rows.length ? (
        <div className="scroll" tabIndex={0} role="region" aria-label="Most used extensions">
          <table className="scans">
            <thead>
              <tr>
                <th scope="col" className="number rank">
                  Rank
                </th>
                <th scope="col">Extension</th>
                <th scope="col" className="number wide">
                  Users
                </th>
                <th scope="col" className="level">
                  Level
                </th>
                <th scope="col" className="number wide">
                  Access
                </th>
                <th scope="col" className="number wide">
                  Code
                </th>
                <th scope="col" className="when">
                  Scanned
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((i) => (
                <tr key={i.id}>
                  <td className="number rank">{i.rank}</td>
                  <th scope="row">
                    <button type="button" className="link" onClick={() => onOpen(i)}>
                      {i.name}
                    </button>
                    <small>
                      {i.known && <strong>Matches a known attack. </strong>}
                      Version {i.version}
                      {i.change && `. ${changeText(i)}`}
                      {i.problem && ". The newest version could not be checked"}
                    </small>
                  </th>
                  <td className="number wide">{millions(i.users)}</td>
                  <td>
                    <LevelTag level={i.level} />
                  </td>
                  <td className="number wide">{i.access}</td>
                  <td className="number wide">{i.code}</td>
                  <td className="when">
                    <ScanDate iso={i.scanned} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="notice">Not in this list. Paste its store link or ID at the top of the page to analyse it now.</p>
      )}
      <div className="row">
        {!query && found.length > FIRST && (
          <button type="button" className="button" onClick={() => setAll(!all)} aria-expanded={all}>
            {all ? "Show fewer" : `Show all ${found.length}`}
          </button>
        )}
        <button type="button" className="button" onClick={saveAll} disabled={saving === "Preparing"}>
          Save all as JSON
        </button>
        <span className="help" role="status">
          {saving}
        </span>
      </div>
      <p className="help">
        The Chrome Web Store doesn't publish a ranking. This one is built from the user counts on its public listings, which are rounded, so nearby places are close to a tie.
        {index.failed.length > 0 && ` ${plural(index.failed.length, "extension")} could not be checked: ${index.failed.map((f) => f.name).join(", ")}.`}
      </p>
    </section>
  );
}
