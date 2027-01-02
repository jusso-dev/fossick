import { useState, type Dispatch } from "react";
import { isIncomplete, isStoreId, toCsv, toPolicy, type Decision } from "../engine/export";
import { toJson } from "../engine/format";
import { TOOL } from "../engine/tool";
import { levelRank } from "../engine/score";
import type { Report } from "../engine/types";
import type { Action, Item } from "./state";
import { BotCheck } from "./BotCheck";
import { ItemLabel, LevelTag, plural, save } from "./ui";

type Sort = "level" | "name" | "access" | "code";
const isDone = (i: Item): i is Item & { report: Report } => i.report !== undefined;

export function Fleet({ items, onOpen, dispatch }: { items: Item[]; onOpen: (key: string) => void; dispatch: Dispatch<Action> }) {
  const [sort, setSort] = useState<Sort>("level");
  const done = items.filter(isDone).sort((a, b) => {
    const [x, y] = [a.report, b.report];
    if (sort === "name") return x.identity.name.localeCompare(y.identity.name);
    if (sort === "level") return levelRank(x.level) - levelRank(y.level) || y.access.score + y.code.score - x.access.score - x.code.score;
    return y[sort].score - x[sort].score;
  });
  const rest = items.filter((i) => !isDone(i));
  const working = rest.filter((i) => i.status !== "failed").length;
  const decided = done.filter((i) => i.decision && isStoreId(i.report.identity.id));
  const policySize = new Set(decided.map((i) => i.report.identity.id)).size;
  const column = (key: Sort, label: string, number = false) => (
    <th scope="col" className={number ? "number" : undefined} aria-sort={sort === key ? (key === "name" ? "ascending" : "descending") : undefined}>
      <button type="button" onClick={() => setSort(key)}>
        {label}
      </button>
    </th>
  );
  return (
    <section className="fleet">
      <header>
        <h1>All extensions</h1>
        <p role="status">{working ? `${done.length} of ${items.length} analysed` : `${plural(done.length, "extension")} analysed`}</p>
        {done.length > 0 && (
          <>
            <div className="row">
              <button type="button" className="button" onClick={() => save("fossick-extensions.json", toJson(done, TOOL), "application/json")}>
                Save as JSON
              </button>
              <button
                type="button"
                className="button"
                onClick={() =>
                  save(
                    "fossick-extensions.csv",
                    toCsv(
                      done.map((i) => i.report),
                      Object.fromEntries(done.flatMap((i) => (i.decision ? [[i.key, i.decision]] : []))),
                      (_, index) => done[index]!.key,
                    ),
                    "text/csv",
                  )
                }
              >
                Save as CSV
              </button>
              <button type="button" className="button" disabled={!decided.length} onClick={() => save("fossick-policy.json", toPolicy(decided.map((i) => ({ id: i.report.identity.id, decision: i.decision! }))), "application/json")}>
                Save browser policy{policySize ? ` (${policySize})` : ""}
              </button>
            </div>
            <p className="help">Mark extensions as allowed or blocked to save them as ExtensionInstallAllowlist and ExtensionInstallBlocklist for Chrome or Edge. An allowlist only has an effect when your blocklist also contains *.</p>
          </>
        )}
      </header>
      <BotCheck />
      {done.length > 0 && (
        <div className="scroll" tabIndex={0} role="region" aria-label="Extensions table">
          <table className="fleet-table">
            <thead>
              <tr>
                {column("name", "Extension")}
                {column("level", "Level")}
                {column("access", "Access", true)}
                {column("code", "Code", true)}
                <th scope="col">Most serious finding</th>
                <th scope="col">Decision</th>
              </tr>
            </thead>
            <tbody>
              {done.map((i) => (
                <tr key={i.key}>
                  <th scope="row">
                    <button type="button" className="link" onClick={() => onOpen(i.key)}>
                      {i.report.identity.name}
                    </button>
                    <small>{i.report.identity.version}</small>
                  </th>
                  <td>
                    <LevelTag level={i.report.level} />
                    {isIncomplete(i.report) && <small>Incomplete check</small>}
                  </td>
                  <td className="number">{i.report.access.score}</td>
                  <td className="number">{i.report.code.score}</td>
                  <td>{i.report.findings[0] && i.report.findings[0].severity !== "info" ? i.report.findings[0].title : "None"}</td>
                  <td>
                    {!isStoreId(i.report.identity.id) ? (
                      <small>{i.report.identity.browser === "firefox" ? "Firefox uses a different policy" : "No store ID, so it can't go in a policy"}</small>
                    ) : (
                    <select aria-label={`Decision for ${i.report.identity.name}`} value={i.decision ?? "none"} onChange={(e) => dispatch({ type: "decide", key: i.key, decision: e.target.value === "none" ? undefined : (e.target.value as Decision) })}>
                      <option value="none">Undecided</option>
                      <option value="allow">Allow</option>
                      <option value="block">Block</option>
                    </select>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rest.length > 0 && (
        <ul className="queue">
          {rest.map((i) => (
            <li key={i.key}>
              <span className={`dot dot-${i.status}`} aria-hidden="true" />
              <span className="queue-name">
                <ItemLabel item={i} />
              </span>
              <span>{i.progress}</span>
              {i.status === "failed" && (
                <button type="button" className="button button-quiet" onClick={() => dispatch({ type: "remove", key: i.key })}>
                  Remove
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
