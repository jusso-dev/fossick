import { useRef, useState } from "react";
import { nameIn, parseTargets, type Store, type Target } from "../engine/lookup";
import { CURVE, LEVELS, POINTS, SEVERITY_ORDER } from "../engine/score";
import type { PopularItem } from "../engine/popular";
import { BotCheck } from "./BotCheck";
import { Matches } from "./Matches";
import type { PastScan } from "./history";
import { Popular } from "./Popular";
import { Recent } from "./Recent";
import { filesFromInput, type Picked } from "./intake";
import type { Search } from "./search";
import { CopyButton, LEVEL_LABEL, SeverityTag } from "./ui";

const FOLDERS: [string, string][] = [
  ["Chrome on Windows", "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Extensions"],
  ["Chrome on macOS", "~/Library/Application Support/Google/Chrome/Default/Extensions"],
  ["Chrome on Linux", "~/.config/google-chrome/Default/Extensions"],
  ["Edge on Windows", "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Extensions"],
  ["Edge on macOS", "~/Library/Application Support/Microsoft Edge/Default/Extensions"],
];

const CHECKS: [string, string][] = [
  ["Signature", "Confirms the package came from the Chrome or Edge store and has not changed since."],
  ["Site access", "Shows which sites it can reach, including wildcards and optional access."],
  ["Permissions", "Explains each one, flags dangerous pairs, and points out any the code never mentions."],
  ["Code", "Parses every script to find remote code, eval, obfuscation, cookie access, key logging and more."],
  ["Network", "Lists the outside addresses in the code, and flags webhooks, tunnels and bare IP addresses."],
  ["Libraries", "Matches bundled libraries against known vulnerabilities from RetireJS."],
  ["AI review", "When you look up a Chrome extension, Claude reads its public code and explains what it does, with quotes you can check."],
  ["Addresses", "Looks up outside addresses in threat intelligence sources for malware, phishing and abuse."],
];

interface Props {
  onText: (text: string, store: Store) => void;
  search: Search | null;
  onFound: (target: Target) => void;
  onFiles: (picked: Picked[]) => void;
  onSample: () => void;
  onPopular: (item: PopularItem) => void;
  scans: PastScan[];
  onPast: (scan: PastScan) => void;
  onClearPast: () => void;
}

export function Home({ onText, search, onFound, onFiles, onSample, onPopular, scans, onPast, onClearPast }: Props) {
  // Coming back from a report shows the same search again, so another match can be opened.
  const [text, setText] = useState(search?.name ?? "");
  const [store, setStore] = useState<Store>(search?.store ?? "chrome");
  const byName = !parseTargets(text).targets.length && nameIn(text) !== null;
  const files = useRef<HTMLInputElement>(null);
  const folder = useRef<HTMLInputElement>(null);
  const pick = (input: HTMLInputElement) => {
    if (input.files?.length) onFiles(filesFromInput(input.files));
    input.value = "";
  };
  return (
    <div className="home">
      <section className="intro">
        <h1>Dig into an extension before you trust it</h1>
        <p>Fossick unpacks Chrome, Edge and Firefox extensions and shows what they can reach, what their code does, and where to look closer. The analysis runs in this tab, and files you add are never uploaded.</p>
      </section>

      <section className="intake" aria-label="Add extensions">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onText(text, store);
          }}
        >
          <label htmlFor="lookup">Extension name, store link or ID</label>
          <textarea
            id="lookup"
            rows={2}
            spellCheck={false}
            autoCapitalize="none"
            value={text}
            placeholder="For example, Dark Reader"
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              // Shift and Enter still starts a new line, for typing a list.
              if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                e.currentTarget.form?.requestSubmit();
              }
            }}
            aria-describedby="lookup-help"
          />
          <div className="tools">
            <label className="field-inline">
              Look in
              <select value={store} onChange={(e) => setStore(e.target.value as Store)}>
                <option value="chrome">Chrome Web Store</option>
                <option value="edge">Edge Add-ons</option>
                <option value="firefox">Firefox Add-ons</option>
              </select>
            </label>
            <button type="submit" className="button button-main">
              {byName || !text.trim() ? "Search" : "Analyse"}
            </button>
          </div>
          <BotCheck />
          <p id="lookup-help" className="help">
            Search for one name, or paste links and IDs as a list. Chrome and Edge lookups go through Fossick's server, which receives the name or ID, after a Cloudflare Turnstile bot check. Firefox lookups go straight to Mozilla.
          </p>
        </form>
        <div className="dropzone">
          <p>
            <strong>Or drop files anywhere on this page</strong>
            <span>.crx, .xpi, .zip, an unpacked folder, or a saved Fossick report</span>
          </p>
          <div className="row">
            <button type="button" className="button" onClick={() => files.current?.click()}>
              Choose files
            </button>
            <button type="button" className="button" onClick={() => folder.current?.click()}>
              Choose a folder
            </button>
          </div>
          <input ref={files} type="file" multiple hidden accept=".crx,.xpi,.zip,.json" data-testid="files" onChange={(e) => pick(e.currentTarget)} />
          <input ref={folder} type="file" hidden data-testid="folder" onChange={(e) => pick(e.currentTarget)} {...{ webkitdirectory: "" }} />
          <p className="sample">
            Nothing to hand?{" "}
            <button type="button" className="link" onClick={onSample}>
              Try the sample
            </button>
            , a made-up extension that is taken over in an update.
          </p>
        </div>
      </section>

      {search && <Matches search={search} onOpen={onFound} />}
      <Recent scans={scans} onOpen={onPast} onClear={onClearPast} />
      <Popular onOpen={onPopular} />

      <section className="explain">
        <h2>Check everything you have installed</h2>
        <p>Drop your browser's Extensions folder onto this page to audit every extension in the profile at once. Other profiles sit beside Default, in folders such as Profile 1.</p>
        <table className="paths">
          <tbody>
            {FOLDERS.map(([name, path]) => (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td>
                  <code>{path}</code>
                </td>
                <td>
                  <CopyButton text={path} label="Copy path" />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="explain">
        <h2>What it checks</h2>
        <dl className="checks">
          {CHECKS.map(([name, detail]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{detail}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="explain">
        <h2>How the scores work</h2>
        <p>
          There are two scores out of 100. <strong>Access</strong> is what the extension could do, now or after a bad update. <strong>Code</strong> is what the package itself contains that needs a closer look. Each finding adds points, and optional permissions add half. The more points there are, the less each extra one moves the score. One critical finding alone scores {Math.round(100 * (1 - Math.exp(-POINTS.critical / CURVE)))}.
        </p>
        <p>The overall level is the higher of the two. What the code was seen doing is never averaged away: a critical finding there, such as a failed signature check, always makes it very high, and a high one makes it at least moderate.</p>
        <details>
          <summary>Show the formula</summary>
          <p>
            Score = 100 × (1 − e<sup>−points/{CURVE}</sup>)
          </p>
        </details>
        <div className="score-tables">
          <table>
            <thead>
              <tr>
                <th scope="col">Finding</th>
                <th scope="col" className="number">
                  Points
                </th>
              </tr>
            </thead>
            <tbody>
              {SEVERITY_ORDER.map((s) => (
                <tr key={s}>
                  <th scope="row">
                    <SeverityTag severity={s} />
                  </th>
                  <td className="number">{POINTS[s]}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <table>
            <thead>
              <tr>
                <th scope="col">Score</th>
                <th scope="col">Band</th>
              </tr>
            </thead>
            <tbody>
              {LEVELS.map(({ from, level }, i) => (
                <tr key={level}>
                  <td>
                    {from} to {i ? LEVELS[i - 1]!.from - 1 : 100}
                  </td>
                  <td>{LEVEL_LABEL[level]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="explain">
        <h2>What it can't tell you</h2>
        <p>
          A high score is not proof of malice. A good ad blocker needs very broad access and will score high. A low score is not proof of safety either. Fossick reads code without running it, so it can miss behaviour that is well hidden, decided by a server, or inside WebAssembly. Use it to decide where to look, then make the call yourself.
        </p>
      </section>
    </div>
  );
}
