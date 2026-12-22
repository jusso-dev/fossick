import { useState } from "react";
import type { Open } from "./Findings";
import type { EndpointFlag, EndpointRow, HostScope, Report } from "../engine/types";
import { CopyButton, formatBytes, OutLink, plural, SeverityTag } from "./ui";

/** Enough for any real extension. Stops a crafted one from freezing the page. */
const ROWS = 500;
const Rest = ({ total }: { total: number }) => (total > ROWS ? <p className="help">Showing the first {ROWS} of {total.toLocaleString("en-AU")}. The saved report has them all.</p> : null);

const SCOPE: Record<HostScope, string> = { all: "Every site", wide: "Whole domain ending", site: "Named site", local: "Local address", file: "Local files", invalid: "Not a valid pattern" };
const FLAG: Record<EndpointFlag, string> = {
  "raw-ip": "Bare IP address",
  insecure: "Unencrypted",
  webhook: "Chat webhook",
  tunnel: "Tunnel or dynamic DNS",
  paste: "Paste or raw file host",
  punycode: "Internationalised name",
  analytics: "Analytics",
  "session-recording": "Session recording",
  reference: "Reference link",
};

export function PermissionsTab({ report: r }: { report: Report }) {
  return (
    <>
      <h3>Permissions</h3>
      {r.permissions.length ? (
        <div className="scroll" tabIndex={0} role="region" aria-label="Permissions table">
          <table>
            <thead>
              <tr>
                <th scope="col">Permission</th>
                <th scope="col">Severity</th>
                <th scope="col">What it allows</th>
                <th scope="col">Seen in code</th>
              </tr>
            </thead>
            <tbody>
              {r.permissions.slice(0, ROWS).map((p) => (
                <tr key={p.name}>
                  <th scope="row">
                    <code>{p.name}</code>
                    {p.optional && <small>Optional</small>}
                  </th>
                  <td>
                    <SeverityTag severity={p.severity} />
                  </td>
                  <td>{p.summary}</td>
                  <td>{p.referenced === null ? "Can't tell" : p.referenced ? "Yes" : "No mention"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="notice">This extension asks for no permissions.</p>
      )}
      <Rest total={r.permissions.length} />
      <h3>Site access</h3>
      {r.hosts.length ? (
        <div className="scroll" tabIndex={0} role="region" aria-label="Site access table">
          <table>
            <thead>
              <tr>
                <th scope="col">Pattern</th>
                <th scope="col">Reach</th>
                <th scope="col">Granted by</th>
              </tr>
            </thead>
            <tbody>
              {r.hosts.slice(0, ROWS).map((h) => (
                <tr key={h.from + h.pattern}>
                  <th scope="row">
                    <code>{h.pattern}</code>
                  </th>
                  <td>
                    {SCOPE[h.scope] ?? h.scope}
                    {h.sensitive ? `, ${h.sensitive}` : ""}
                  </td>
                  <td>{h.from[0]?.toUpperCase() + h.from.slice(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="notice">This extension asks for no standing access to sites.</p>
      )}
      <Rest total={r.hosts.length} />
      <h3>Content security policy</h3>
      {r.csp.map((c) => (
        <div key={c.scope} className="csp">
          <p>
            {c.scope[0]!.toUpperCase() + c.scope.slice(1)}
            {c.declared ? "" : " (browser default, none declared)"}
          </p>
          <pre>{c.directives.map((d) => `${d.name} ${d.values.join(" ")}`).join("\n")}</pre>
        </div>
      ))}
    </>
  );
}

function Hosts({ rows, onOpen }: { rows: EndpointRow[]; onOpen: Open }) {
  return (
    <div className="scroll" tabIndex={0} role="region" aria-label="Addresses table">
      <table>
        <thead>
          <tr>
            <th scope="col">Host</th>
            <th scope="col">Notes</th>
            <th scope="col">Found in</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e) => (
            <tr key={e.host}>
              <th scope="row">
                <details>
                  <summary>
                    <code>{e.host}</code>
                  </summary>
                  <ul className="urls">
                    {e.urls.map((u) => (
                      <li key={u}>
                        <code>{u}</code>
                      </li>
                    ))}
                  </ul>
                </details>
              </th>
              <td>{[e.called ? "Called directly" : "", ...e.flags.map((f) => FLAG[f] ?? f)].filter(Boolean).join(", ") || "Mentioned"}</td>
              <td>
                {onOpen ? (
                  <button type="button" className="link where" onClick={() => onOpen({ path: e.files[0]!, excerpt: "" })}>
                    {e.files[0]}
                  </button>
                ) : (
                  <span className="where">{e.files[0]}</span>
                )}
                {e.files.length > 1 && <small>and {e.files.length - 1} more</small>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function NetworkTab({ report: r, onOpen }: { report: Report; onOpen: Open }) {
  const main = r.endpoints.filter((e) => !e.listed && !e.flags.includes("reference"));
  const reference = r.endpoints.filter((e) => !e.listed && e.flags.includes("reference"));
  const listed = r.endpoints.filter((e) => e.listed);
  return (
    <>
      <p className="lede">Addresses written in the package's code. An address built while the extension runs, or sent by a server, won't appear here. Addresses are shown as text so you don't open one by accident.</p>
      {main.length ? <Hosts rows={main.slice(0, ROWS)} onOpen={onOpen} /> : <p className="notice">No outside addresses found in the code.</p>}
      <Rest total={main.length} />
      {reference.length > 0 && (
        <details className="more">
          <summary>{plural(reference.length, "reference link")}, such as documentation and XML namespaces</summary>
          <Hosts rows={reference.slice(0, ROWS)} onOpen={onOpen} />
        </details>
      )}
      {listed.length > 0 && (
        <details className="more">
          <summary>{plural(listed.length, "address", "addresses")} from filter lists and page selectors, not scored</summary>
          <Hosts rows={listed.slice(0, ROWS)} onOpen={onOpen} />
          <Rest total={listed.length} />
        </details>
      )}
    </>
  );
}

export function LibrariesTab({ report: r, onOpen }: { report: Report; onOpen: Open }) {
  if (!r.libraries.length) return <p className="notice">No libraries were recognised. Bundled and minified code often hides them, so this doesn't mean there are none.</p>;
  return (
    <>
      {r.libraries.slice(0, ROWS).map((l) => (
        <section key={`${l.path}${l.name}`} className="library">
          <h3>
            {l.name} {l.version}
          </h3>
          <p>
            {onOpen ? (
              <button type="button" className="link where" onClick={() => onOpen({ path: l.path, excerpt: "" })}>
                {l.path}
              </button>
            ) : (
              <span className="where">{l.path}</span>
            )}{" "}
            <span className="help">Found by {l.detectedBy}</span>
          </p>
          {l.vulnerabilities.length ? (
            <ul className="vulnerabilities">
              {l.vulnerabilities.map((v, i) => (
                <li key={i}>
                  <SeverityTag severity={v.severity} />
                  <span>
                    {v.summary}
                    <small>
                      {v.ids.join(", ")}
                      {v.below ? `${v.ids.length ? ". " : ""}Fixed in ${v.below}` : ""}
                      {v.links[0] && (
                        <>
                          {". "}
                          <OutLink href={v.links[0]}>Details</OutLink>
                        </>
                      )}
                    </small>
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="help">No known vulnerabilities in this version.</p>
          )}
        </section>
      ))}
      <p className="help">RetireJS data from {r.coverage.libraryDataFrom}.</p>
    </>
  );
}

export function FilesTab({ report: r, onOpen }: { report: Report; onOpen: Open }) {
  const [query, setQuery] = useState("");
  const rows = r.files.filter((f) => f.path.toLowerCase().includes(query.toLowerCase()));
  const shown = rows.slice(0, 400);
  return (
    <>
      <label className="search">
        Filter by path
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} spellCheck={false} />
      </label>
      {!onOpen && <p className="notice">This is a saved report, so file contents aren't available. Add the package again to read them.</p>}
      <div className="scroll" tabIndex={0} role="region" aria-label="Files table">
        <table>
          <thead>
            <tr>
              <th scope="col">Path</th>
              <th scope="col" className="number">
                Size
              </th>
              <th scope="col">SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((f) => (
              <tr key={f.path}>
                <th scope="row">
                  {onOpen ? (
                    <button type="button" className="link where" onClick={() => onOpen({ path: f.path, excerpt: "" })}>
                      {f.path}
                    </button>
                  ) : (
                    <span className="where">{f.path}</span>
                  )}
                </th>
                <td className="number">{formatBytes(f.size)}</td>
                <td>
                  <code title={f.sha256}>{f.sha256.slice(0, 16)}…</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > shown.length && <p className="help">Showing 400 of {rows.length.toLocaleString("en-AU")}. Filter to find the rest.</p>}
    </>
  );
}

export function ManifestTab({ report: r }: { report: Report }) {
  return (
    <>
      <div className="row row-end">
        <CopyButton text={r.manifest} label="Copy manifest" />
      </div>
      <pre className="manifest" tabIndex={0}>
        {r.manifest}
      </pre>
    </>
  );
}
