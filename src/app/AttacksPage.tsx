import { useEffect } from "react";
import { ATTACKS, type Attack } from "../data/attacks";
import { CODE_RULES } from "../engine/rules";
import { OutLink, plural } from "./ui";

/** Titles for signs that aren't in the code rule table. */
const SIGNS: Record<string, string> = {
  "sites-all": "Can reach every site you visit",
  "content-all": "Runs its own code on every page",
  "permission:tabs": "Can see the address and title of every open tab",
  "combo-webrequest": "Can watch web traffic on every site",
  "combo-cookies": "Can copy signed-in sessions from any site",
  "image-payload": "Code hidden inside an image",
  "look-alike": "Outside address that resembles the extension's own name",
};
const month = (date: string) => new Date(`${date}-01T00:00:00Z`).toLocaleDateString("en-AU", { month: "long", year: "numeric", timeZone: "UTC" });
/** Written so that nobody opens or auto-links an attacker's address by accident. */
const defang = (host: string) => host.replace(/\./g, "[.]");
const versions = (v: Attack["extensions"][number]["versions"]) => (v === "all" ? "All versions" : v === "unknown" ? "Not stated" : v.join(", "));

export function AttacksPage({ onExample }: { onExample: (slug: string) => void }) {
  useEffect(() => {
    const slug = /^#\/attacks\/([\w-]+)$/.exec(location.hash)?.[1];
    if (slug) document.getElementById(`attack-${slug}`)?.scrollIntoView();
  }, []);
  return (
    <div className="attacks">
      <section className="intro">
        <h1>Ten attacks that came through extensions</h1>
        <p>
          Real cases from published reports. Fossick checks every package against their IDs, versions and addresses. More usefully, each one shows a technique you can learn to spot in an extension nobody has reported yet.
        </p>
      </section>
      {[...ATTACKS].reverse().map((a) => (
        <article key={a.slug} id={`attack-${a.slug}`} className="attack">
          <header>
            <h2>{a.title}</h2>
            <p>
              {month(a.date)}, {a.route.toLowerCase()}
            </p>
          </header>
          <div>
            <p>{a.what}</p>
            <p className="lesson">
              <strong>What to take from it.</strong> {a.lesson}
            </p>
            <h3>What gives it away</h3>
            <ul className="signs">
              {a.signs.map((s) => (
                <li key={s}>{SIGNS[s] ?? CODE_RULES[s as keyof typeof CODE_RULES]?.title ?? s}</li>
              ))}
            </ul>
            <div className="row">
              <button type="button" className="button" onClick={() => onExample(a.slug)}>
                Open an example report
              </button>
              <span className="help">A harmless replica, made for this page</span>
            </div>
            <details>
              <summary>
                {plural(a.extensions.length, "extension")} and {plural(a.hosts.length, "address", "addresses")}
              </summary>
              <div className="scroll" tabIndex={0} role="region" aria-label={`Identifiers for ${a.title}`}>
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Extension ID</th>
                      <th scope="col">Name</th>
                      <th scope="col">Bad versions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {a.extensions.map((e) => (
                      <tr key={e.id}>
                        <th scope="row">
                          <code>{e.id}</code>
                        </th>
                        <td>{e.name ?? "Not stated"}</td>
                        <td>{versions(e.versions)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="hosts">
                {a.hosts.map((h) => (
                  <code key={h}>{defang(h)}</code>
                ))}
              </p>
            </details>
            <p className="help">
              Sources:{" "}
              {a.sources.map((s, i) => (
                <span key={s.url}>
                  {i > 0 && ", "}
                  <OutLink href={s.url}>{s.name}</OutLink>
                </span>
              ))}
            </p>
          </div>
        </article>
      ))}
      <p className="help">Extension names belong to their owners. Several of these were honest products whose accounts were stolen, and their later versions are fine.</p>
    </div>
  );
}
