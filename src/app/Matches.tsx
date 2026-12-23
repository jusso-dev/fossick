import { useEffect, useRef } from "react";
import type { Target } from "../engine/lookup";
import type { Search } from "./search";
import { plural, STORE_NAME } from "./ui";

/** Extensions found by name. Copies share names, so the publisher and user count sit right beside each one. */
export function Matches({ search: { name, store, note, results, building, problem }, onOpen }: { search: Search; onOpen: (target: Target) => void }) {
  const title = useRef<HTMLHeadingElement>(null);
  const shown = useRef(results);
  useEffect(() => {
    // On a phone the matches start below the fold. Results that were already here on arrival don't move the page.
    if (results && results !== shown.current) title.current?.scrollIntoView({ block: "nearest" });
    shown.current = results;
  }, [results]);
  const where = `${store === "chrome" ? "the " : ""}${STORE_NAME[store]}`;
  return (
    <section className="listing matches" aria-labelledby="matches-title" aria-busy={!results && !problem}>
      <h2 id="matches-title" ref={title}>
        {!results ? "Search for" : results.length ? "Matches for" : "No matches for"} “{name}”
      </h2>
      <p role="status">
        {problem ?? (results ? (results.length ? `${plural(results.length, "extension")} in ${where}. Names are often copied, so check the publisher and the number of users.` : `Nothing in ${where} matches that name${building ? " yet" : ""}. Check the spelling, try another store, or paste the link or ID.`) : `${note}…`)}
      </p>
      {results && results.length > 0 && (
        <ul>
          {results.map((x) => (
            <li key={x.id}>
              <div>
                <strong>{x.name}</strong>
                <p>{[x.publisher ?? "No publisher given", typeof x.users === "number" ? plural(x.users, "user") : "", x.rating ? `rated ${x.rating.toFixed(1)} out of 5` : ""].filter(Boolean).join(", ")}</p>
              </div>
              <code>{x.id}</code>
              <button type="button" className="button" aria-label={`Analyse ${x.name}`} onClick={() => onOpen(x)}>
                Analyse
              </button>
            </li>
          ))}
        </ul>
      )}
      {results && building && <p className="help">Fossick is still putting together its list of Chrome extensions, so some may be missing for now.</p>}
    </section>
  );
}
