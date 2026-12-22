import type { PastScan } from "./history";
import { TOOL } from "../engine/tool";
import { toJson } from "../engine/format";
import { LevelTag, save, ScanDate } from "./ui";

export function Recent({ scans, onOpen, onClear }: { scans: PastScan[]; onOpen: (scan: PastScan) => void; onClear: () => void }) {
  if (!scans.length) return null;
  return (
    <section className="listing" aria-labelledby="recent-title">
      <header>
        <h2 id="recent-title">Your recent scans</h2>
        <div className="row">
          <button type="button" className="button" onClick={() => save("fossick-recent-scans.json", toJson(scans, TOOL), "application/json")}>
            Save as JSON
          </button>
          <button type="button" className="button button-quiet" onClick={onClear}>
            Clear
          </button>
        </div>
      </header>
      <p>Kept in this browser only, so you can reopen a report or compare it with a newer version.</p>
      <div className="scroll" tabIndex={0} role="region" aria-label="Your recent scans">
        <table className="scans">
          <thead>
            <tr>
              <th scope="col">Extension</th>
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
            {scans.map((s) => (
              <tr key={s.key}>
                <th scope="row">
                  <button type="button" className="link" onClick={() => onOpen(s)}>
                    {s.report.identity.name}
                  </button>
                  <small>Version {s.report.identity.version}</small>
                </th>
                <td>
                  <LevelTag level={s.report.level} />
                </td>
                <td className="number wide">{s.report.access.score}</td>
                <td className="number wide">{s.report.code.score}</td>
                <td className="when">
                  <ScanDate iso={s.scanned} time />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
