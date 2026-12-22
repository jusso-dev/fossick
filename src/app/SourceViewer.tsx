import { useEffect, useMemo, useRef, useState } from "react";
import type { Source } from "../engine/analyse";
import type { Evidence } from "../engine/types";
import { readFile } from "./client";
import { CopyButton } from "./ui";

const LINES = 300;
const WIDTH = 1600;

/** Shows a file as text, opened at the evidence. Very long lines are cut to a window around the match. */
export function SourceViewer({ itemKey, source, at, why, onClose }: { itemKey: string; source: Source; at: Evidence; why: string | undefined; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const target = useRef<HTMLDivElement>(null);
  const [file, setFile] = useState<{ text: string | null; message: string } | null>(null);
  const [range, setRange] = useState<[number, number]>(() => [Math.max(0, (at.line ?? 1) - 1 - LINES / 2), (at.line ?? 1) - 1 + LINES / 2]);

  useEffect(() => {
    let live = true;
    dialog.current?.showModal();
    void readFile(itemKey, source, at.path).then((f) => {
      if (live) setFile(f);
    });
    return () => {
      live = false;
    };
  }, [itemKey, source, at.path]);
  useEffect(() => {
    if (file?.text) target.current?.scrollIntoView({ block: "center" });
  }, [file]);

  const lines = useMemo(() => file?.text?.split("\n") ?? [], [file]);
  const [from, to] = [range[0], Math.min(range[1], lines.length)];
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
        {file?.text && <CopyButton text={file.text} label="Copy file" />}
        <button type="button" className="button" onClick={() => dialog.current?.close()} autoFocus>
          Close
        </button>
      </header>
      <div className="viewer-body" tabIndex={0} role="region" aria-label="File contents">
        {!file && <p className="notice">Reading the file…</p>}
        {file && file.text === null && <p className="notice">{file.message}</p>}
        {file?.text === "" && <p className="notice">This file is empty.</p>}
        {from > 0 && (
          <button type="button" className="button button-quiet" onClick={() => setRange([Math.max(0, from - LINES), to])}>
            Show earlier lines
          </button>
        )}
        {file?.text && (
          <div className="lines">
            {lines.slice(from, to).map((line, i) => {
              const n = from + i + 1;
              const hit = n === at.line;
              const start = line.length > WIDTH ? Math.max(0, (hit ? (at.column ?? 1) - 1 : 0) - 300) : 0;
              const text = line.slice(start, start + WIDTH);
              const column = hit ? (at.column ?? 1) - 1 - start : 0;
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
          <button type="button" className="button button-quiet" onClick={() => setRange([from, to + LINES])}>
            Show later lines
          </button>
        )}
      </div>
    </dialog>
  );
}
