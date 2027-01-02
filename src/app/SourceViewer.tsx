import { useEffect, useMemo, useRef, useState } from "react";
import type { Source } from "../engine/analyse";
import type { Evidence } from "../engine/types";
import { readFile, type FileText } from "./client";
import { CopyButton } from "./ui";

const LINES = 300;
const WIDTH = 1600;

/** Shows a file as text, opened at the evidence. Very long lines are cut to a window around the match. */
export function SourceViewer({ itemKey, source, at, why, onClose }: { itemKey: string; source: Source; at: Evidence; why: string | undefined; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const target = useRef<HTMLDivElement>(null);
  const targetKey = `${itemKey}\0${at.path}\0${at.offset ?? 0}\0${at.line ?? 0}`;
  const [loaded, setLoaded] = useState<{ key: string; file: FileText; range: [number, number] } | null>(null);
  const current = loaded?.key === targetKey ? loaded : null;
  const file = current?.file ?? null;
  const range: [number, number] = current?.range ?? [0, LINES];

  useEffect(() => {
    const el = dialog.current;
    if (el && !el.open) el.showModal();
  }, []);

  useEffect(() => {
    let live = true;
    void readFile(itemKey, source, at.path, at.offset ?? 0).then((f) => {
      if (!live) return;
      const index = Math.max(0, (at.line ?? 1) - f.firstLine);
      setLoaded({ key: targetKey, file: f, range: [Math.max(0, index - LINES / 2), index + LINES / 2] });
    });
    return () => {
      live = false;
    };
  }, [itemKey, source, at.path, at.offset, at.line, targetKey]);
  useEffect(() => {
    if (file?.text) target.current?.scrollIntoView({ block: "center" });
  }, [file]);

  const lines = useMemo(() => file?.text?.split("\n") ?? [], [file]);
  // Shown one for one, so highlight positions still line up.
  const show = (s: string) => s.replace(/[\0\u202A-\u202E\u2066-\u2069]/g, "\u25A1");
  const [from, to] = [range[0], Math.min(range[1], lines.length)];
  const shiftRange = (next: [number, number]) => setLoaded((prev) => (prev && prev.key === targetKey ? { ...prev, range: next } : prev));
  return (
    <dialog ref={dialog} className="viewer" onClose={onClose} onClick={(e) => e.target === dialog.current && dialog.current.close()} aria-label={`Source of ${at.path}`}>
      <header>
        <div>
          <h2>
            {at.path}
            {at.line ? `, line ${at.line.toLocaleString("en-AU")}` : ""}
          </h2>
          {why && (
            <p>
              {why}
              {/^Decodes to /.test(at.excerpt) ? `. ${at.excerpt}` : ""}
            </p>
          )}
        </div>
        {file?.text && <CopyButton text={file.text} label={file.clipped ? "Copy this part" : "Copy file"} />}
        <button type="button" className="button" onClick={() => dialog.current?.close()} autoFocus>
          Close
        </button>
      </header>
      <div className="viewer-body" tabIndex={0} role="region" aria-label="File contents">
        {!file && <p className="notice">Reading the file…</p>}
        {file && file.text === null && <p className="notice">{file.message}</p>}
        {file?.text === "" && <p className="notice">This file is empty.</p>}
        {file?.clipped && <p className="notice">This file is very large, so only the part around this point is shown.</p>}
        {from > 0 && (
          <button type="button" className="button button-quiet" onClick={() => shiftRange([Math.max(0, from - LINES), to])}>
            Show earlier lines
          </button>
        )}
        {file?.text && (
          <div className="lines">
            {lines.slice(from, to).map((line, i) => {
              const n = (file.firstLine ?? 1) + from + i;
              const hit = n === at.line;
              // The first line shown may itself start part-way along.
              const column0 = (at.column ?? 1) - 1 - (from + i === 0 ? file.firstColumn : 0);
              const start = line.length > WIDTH ? Math.max(0, (hit ? column0 : 0) - 300) : 0;
              const text = show(line.slice(start, start + WIDTH));
              const column = hit ? Math.max(0, column0 - start) : 0;
              return (
                <div key={n} ref={hit ? target : undefined} className={hit ? "line line-hit" : "line"}>
                  <span className="line-number">{n}</span>
                  <code>
                    {start > 0 && <em>[{start.toLocaleString("en-AU")} characters before] </em>}
                    {hit ? (
                      <>
                        {text.slice(0, column)}
                        <mark>{text.slice(column, column + (at.length ?? 0))}</mark>
                        {text.slice(column + (at.length ?? 0))}
                      </>
                    ) : (
                      text
                    )}
                    {start + WIDTH < line.length && <em> [{(line.length - start - WIDTH).toLocaleString("en-AU")} characters after]</em>}
                  </code>
                </div>
              );
            })}
          </div>
        )}
        {to < lines.length && (
          <button type="button" className="button button-quiet" onClick={() => shiftRange([from, to + LINES])}>
            Show later lines
          </button>
        )}
      </div>
    </dialog>
  );
}
