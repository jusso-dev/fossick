import { Component, useCallback, useEffect, useReducer, useRef, useState, type ReactNode } from "react";
import type { Source } from "../engine/analyse";
import { readResults } from "../engine/format";
import { nameIn, parseTargets, type Store, type Target } from "../engine/lookup";
import { AttacksPage } from "./AttacksPage";
import { BotCheck } from "./BotCheck";
import { analyseInWorker } from "./client";
import { Fleet } from "./Fleet";
import { forgetScans, pastScans, rememberScan, type PastScan } from "./history";
import { Home } from "./Home";
import { filesFromDrop, sortPicked, type Picked } from "./intake";
import { fetchDailyReport } from "./Popular";
import { ReportView } from "./ReportView";
import type { PopularItem } from "../engine/popular";
import { parseRoute, routeHash, type Route } from "./route";
import { searchStore, type Search } from "./search";
import { reduce, type Item } from "./state";
import { fetchTarget } from "./stores";
import { formatBytes, isId, ItemLabel, LevelMark, plural, STORE_NAME } from "./ui";

let counter = 0;
const newKey = () => `item-${++counter}`;
const SIGNER = { chrome: "Chrome Web Store", edge: "Microsoft Edge Add-ons" } as const;
const MAX_LOOKUPS = 50;

class Boundary extends Component<{ children: ReactNode; resetKey: string }, { failed: string | null }> {
  override state = { failed: null };
  static getDerivedStateFromError() {
    return { failed: "x" };
  }
  override componentDidUpdate(previous: { resetKey: string }) {
    if (previous.resetKey !== this.props.resetKey && this.state.failed) this.setState({ failed: null });
  }
  override render() {
    return this.state.failed ? <p className="notice">This report could not be shown. If it came from a saved file, the file may be damaged.</p> : this.props.children;
  }
}

function useTheme() {
  const [theme, setTheme] = useState<"light" | "dark">(() => (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "light" ? "dark" : "light"))] as const;
}

export function App() {
  return (
    <Boundary resetKey="app">
      <Main />
    </Boundary>
  );
}

function Main() {
  const [state, dispatch] = useReducer(reduce, undefined, () => ({
    items: [],
    view: parseRoute(location.hash)?.kind === "attacks" ? "attacks" : "home",
  }));
  const [attackSlug, setAttackSlug] = useState<string | undefined>(() => {
    const r = parseRoute(location.hash);
    return r?.kind === "attacks" ? r.slug : undefined;
  });
  const itemsRef = useRef(state.items);
  useEffect(() => {
    itemsRef.current = state.items;
  }, [state.items]);
  const [message, setMessage] = useState("");
  const [scans, setScans] = useState<PastScan[]>([]);
  useEffect(() => void pastScans().then(setScans), []);
  const [dragging, setDragging] = useState(false);
  const [theme, toggleTheme] = useTheme();
  const main = useRef<HTMLElement>(null);

  const run = useCallback(async (item: Item, source: Source) => {
    const update = (change: Partial<Item>) => dispatch({ type: "update", key: item.key, change });
    update({ status: "analysing", progress: "Unpacking", source });
    try {
      const report = await analyseInWorker(item.key, source, (done, total) => update({ progress: `Checked ${done.toLocaleString("en-AU")} of ${plural(total, "file")}` }));
      if (item.target && item.target.store !== "firefox") {
        // Whoever carried the file here can't be trusted, so a lookup only counts if that store signed this extension.
        const { status, signedBy } = report.signature;
        if (report.identity.id !== item.target.id) throw new Error("The file that came back is for a different extension from the one requested.");
        if (status !== "store" || signedBy !== SIGNER[item.target.store]) throw new Error(`The file that came back is not signed by the ${STORE_NAME[item.target.store]}, so it was not used. It may have been changed on the way.`);
      }
      update({ status: "done", progress: "", report, label: report.identity.name });
      if (!item.demo) {
        await rememberScan(report, item.target);
        setScans(await pastScans());
      }
    } catch (e) {
      update({ status: "failed", progress: (e as Error).message });
    }
  }, []);

  const addSources = useCallback(
    (sources: Source[], demo = false) => {
      const items = sources.map((s): Item => ({ key: newKey(), label: s.name, status: "waiting", progress: "Waiting", source: s, demo }));
      dispatch({ type: "add", items });
      items.forEach((item, i) => void run(item, sources[i]!));
      return items;
    },
    [run],
  );

  const addPicked = useCallback(
    async (picked: Picked[]) => {
      setMessage("");
      const { sources, saved } = await sortPicked(picked);
      const problems: string[] = [];
      const opened: Item[] = [];
      for (const file of saved) {
        try {
          for (const { decision, ...report } of readResults(await file.text())) opened.push({ key: newKey(), label: report.identity.name, status: "done", progress: "", report, ...(decision ? { decision } : {}) });
        } catch (e) {
          problems.push(`${file.name}: ${(e as Error).message}`);
        }
      }
      if (opened.length) dispatch({ type: "add", items: opened });
      if (sources.length) addSources(sources);
      if (!sources.length && !opened.length) problems.push("No extensions found there. Add a .crx, .xpi or .zip file, or a folder that contains a manifest.json.");
      setMessage(problems.join(" "));
    },
    [addSources],
  );

  const lookUp = useCallback(
    async (targets: Target[]) => {
      const items = targets.map((t): Item => ({ key: newKey(), label: t.id, status: "waiting", progress: "Waiting", target: t }));
      dispatch({ type: "add", items });
      // Two at a time is polite to the stores and still quick.
      const pending = [...items];
      const worker = async () => {
        for (let item = pending.shift(); item; item = pending.shift()) {
          const { key, target } = item;
          dispatch({ type: "update", key, change: { status: "downloading", progress: `Asking ${target!.store === "chrome" ? "the " : ""}${STORE_NAME[target!.store]}` } });
          try {
            let last = 0;
            const note = (progress: string) => dispatch({ type: "update", key, change: { progress } });
            const source = await fetchTarget(target!, {
              onNote: note,
              onBytes: (n) => {
                if (Date.now() - last < 120) return;
                last = Date.now();
                note(`Downloaded ${formatBytes(n)}`);
              },
            });
            await run(item, source);
          } catch (e) {
            dispatch({ type: "update", key, change: { status: "failed", progress: (e as Error).message } });
          }
        }
      };
      await Promise.all([worker(), worker()]);
    },
    [run],
  );

  const [search, setSearch] = useState<Search | null>(null);
  const searches = useRef(0);
  const findByName = useCallback(async (name: string, store: Store) => {
    const mine = ++searches.current;
    // Only the newest search may change the page, however long an older one takes.
    const update = (change: Partial<Search>) => mine === searches.current && setSearch({ name, store, note: "", results: null, ...change });
    update({ note: "Searching" });
    try {
      update(await searchStore(store, name, (note) => update({ note })));
    } catch (e) {
      update({ problem: (e as Error).message });
    }
  }, []);

  const submitText = useCallback(
    (text: string, store: Store) => {
      const { targets, unknown } = parseTargets(text, store === "edge" ? "edge" : "chrome");
      if (!targets.length) {
        const name = nameIn(text);
        setMessage(name ? "" : "That doesn't look like a name, a store link or an extension ID. Search for one name at a time. Links and IDs can be pasted as a list.");
        if (name) void findByName(name, store);
        return;
      }
      setMessage(
        [targets.length > MAX_LOOKUPS ? `Only the first ${MAX_LOOKUPS} were added.` : "", unknown.length ? `Skipped ${plural(unknown.length, "entry", "entries")} that didn't look like an ID.` : ""].filter(Boolean).join(" "),
      );
      void lookUp(targets.slice(0, MAX_LOOKUPS));
      scrollTo(0, 0);
      main.current?.focus({ preventScroll: true });
    },
    [lookUp, findByName],
  );
  const openFound = useCallback(
    ({ store, id }: Target) => {
      setMessage("");
      void lookUp([{ store, id }]);
      scrollTo(0, 0);
      main.current?.focus({ preventScroll: true });
    },
    [lookUp],
  );

  const trySample = useCallback(async () => {
    setMessage("");
    try {
      const names = ["sample-1.4.0.zip", "sample-1.5.0.zip"];
      const blobs = await Promise.all(names.map((n) => fetch(`/${n}`).then((r) => (r.ok ? r.blob() : Promise.reject(new Error())))));
      const items = addSources(names.map((name, i) => ({ kind: "file", name, blob: blobs[i]! })), true);
      dispatch({ type: "view", view: items[1]!.key });
    } catch {
      setMessage("The sample could not be loaded. Check your connection and try again.");
    }
  }, [addSources]);

  const applyRoute = useCallback(
    (route: Route) => {
      if (!route) return;
      if (route.kind === "attacks") {
        setAttackSlug(route.slug);
        dispatch({ type: "view", view: "attacks" });
        return;
      }
      setAttackSlug(undefined);
      const existing = itemsRef.current.find((i) => i.target?.store === route.target.store && i.target?.id === route.target.id);
      if (existing) {
        dispatch({ type: "view", view: existing.key });
        return;
      }
      void lookUp([route.target]);
    },
    [lookUp],
  );

  // Links such as /#/chrome/<id> open straight to a report. The part after # is never sent to the server.
  const started = useRef(false);
  useEffect(() => {
    if (!started.current) {
      started.current = true;
      const initial = parseRoute(location.hash);
      if (initial?.kind === "target") void lookUp([initial.target]);
    }
    const onHashChange = (e: HashChangeEvent) => {
      const route = parseRoute(location.hash);
      if (route) return applyRoute(route);
      if (!location.hash) {
        let previous = "";
        try {
          previous = new URL(e.oldURL).hash;
        } catch {
          // Ignore malformed oldURL.
        }
        if (parseRoute(previous)) {
          setAttackSlug(undefined);
          dispatch({ type: "view", view: "home" });
        }
      }
    };
    addEventListener("hashchange", onHashChange);
    return () => removeEventListener("hashchange", onHashChange);
  }, [applyRoute, lookUp]);

  const current = state.items.find((i) => i.key === state.view);
  const hash = routeHash(state.view, current, attackSlug);
  const prevHash = useRef<string | null>(null);
  useEffect(() => {
    if (prevHash.current === null) {
      prevHash.current = hash;
      return;
    }
    if (prevHash.current === hash) return;
    prevHash.current = hash;
    if (location.hash !== hash) history.replaceState(null, "", hash || location.pathname + location.search);
  }, [hash]);
  useEffect(() => {
    document.title = state.view === "attacks" ? "Past attacks | Fossick" : current ? `${current.label} | Fossick` : "Fossick: audit browser extensions in your browser";
  }, [current, state.view]);

  const show = (view: string) => {
    setAttackSlug(undefined);
    dispatch({ type: "view", view });
    scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
  };

  // The whole window accepts drops, so a near miss doesn't navigate away to the file.
  useEffect(() => {
    const over = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes("Files")) return;
      e.preventDefault();
      setDragging(true);
    };
    const leave = (e: DragEvent) => {
      if (!e.relatedTarget) setDragging(false);
    };
    const drop = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes("Files")) return;
      e.preventDefault();
      setDragging(false);
      filesFromDrop(e.dataTransfer.items).then(addPicked, () => setMessage("The browser could not read those files."));
    };
    addEventListener("dragover", over);
    addEventListener("dragleave", leave);
    addEventListener("drop", drop);
    return () => {
      removeEventListener("dragover", over);
      removeEventListener("dragleave", leave);
      removeEventListener("drop", drop);
    };
  }, [addPicked]);

  const openPast = useCallback(({ report, target }: PastScan) => {
    dispatch({ type: "add", items: [{ key: newKey(), label: report.identity.name, status: "done", progress: "", report, past: true, ...(target ? { target } : {}) }] });
    scrollTo(0, 0);
  }, []);
  const clearPast = useCallback(() => void forgetScans().then(() => setScans([])), []);

  const openPopular = useCallback(async ({ id, name }: PopularItem) => {
    const item: Item = { key: newKey(), label: name, status: "downloading", progress: "Loading the latest daily report", target: { store: "chrome", id }, daily: true };
    dispatch({ type: "add", items: [item] });
    scrollTo(0, 0);
    try {
      dispatch({ type: "update", key: item.key, change: { status: "done", progress: "", report: await fetchDailyReport(id) } });
    } catch (e) {
      dispatch({ type: "update", key: item.key, change: { status: "failed", progress: (e as Error).message } });
    }
  }, []);

  const openExample = useCallback(
    async (slug: string) => {
      const { buildExample } = await import("../data/attack-examples");
      const blob = buildExample(slug);
      if (!blob) return;
      setAttackSlug(undefined);
      const [item] = addSources([{ kind: "file", name: `${slug}-example.zip`, blob }], true);
      dispatch({ type: "view", view: item!.key });
      scrollTo(0, 0);
    },
    [addSources],
  );

  const home = state.view === "home" || state.view === "attacks";
  return (
    <div className="app">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="top">
        <button type="button" className="wordmark" onClick={() => show("home")}>
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path className="logo-1" d="M3 4h18v4.5L3 6.8z" />
            <path className="logo-2" d="M3 8.8l18 1.7V15L3 13z" />
            <path className="logo-3" d="M3 15l18 2v3H3z" />
          </svg>
          Fossick
        </button>
        <div className="top-actions">
          {state.view !== "home" && (
            <button type="button" className="button" onClick={() => show("home")}>
              Add extensions
            </button>
          )}
          {home && state.items.length > 0 && (
            <button type="button" className="button" onClick={() => show(state.items.length === 1 ? state.items[0]!.key : "all")}>
              Back to results
            </button>
          )}
        </div>
        <nav aria-label="Main">
          {state.view !== "attacks" && (
            <button type="button" className="button button-quiet" onClick={() => show("attacks")}>
              Past attacks
            </button>
          )}
          <button type="button" className="button button-quiet" onClick={toggleTheme}>
            {theme === "light" ? "Dark" : "Light"} mode
          </button>
          <a className="button button-quiet" href="https://github.com/jusso-dev/fossick" target="_blank" rel="noopener">
            Source
          </a>
        </nav>
      </header>

      <div className={home || state.items.length < 2 ? "body" : "body body-rail"}>
        {!home && state.items.length >= 2 && (
          <nav className="rail" aria-label="Extensions">
            <button type="button" className="rail-all" aria-current={state.view === "all" ? "page" : undefined} onClick={() => show("all")}>
              All {plural(state.items.length, "extension")}
            </button>
            <ul>
              {state.items.map((i) => (
                <li key={i.key}>
                  <button type="button" aria-current={state.view === i.key ? "page" : undefined} onClick={() => show(i.key)}>
                    {i.report ? <LevelMark level={i.report.level} /> : <span className={`dot dot-${i.status}`} aria-hidden="true" />}
                    <span className="rail-name">
                      <ItemLabel item={i} />
                    </span>
                    <span className="rail-meta">{i.report ? i.report.identity.version : i.status === "failed" ? "Failed" : i.status === "waiting" ? "Waiting" : "Working"}</span>
                  </button>
                </li>
              ))}
            </ul>
          </nav>
        )}
        <main id="main" ref={main} tabIndex={-1}>
          <p className="message" role="status">
            {message}
          </p>
          <BotCheck />
          {state.view === "attacks" && <AttacksPage slug={attackSlug} onExample={openExample} />}
          {state.view === "home" && <Home onText={submitText} search={search} onFound={openFound} onFiles={addPicked} onSample={trySample} onPopular={openPopular} scans={scans} onPast={openPast} onClearPast={clearPast} />}
          {state.view === "all" && <Fleet items={state.items} onOpen={show} dispatch={dispatch} />}
          {current && (
            <Boundary resetKey={current.key}>
              {current.report ? (
                <ReportView key={current.key} item={{ ...current, report: current.report }} others={state.items.filter((i) => i.key !== current.key && i.report)} dispatch={dispatch} onAnalyse={current.target ? () => void lookUp([current.target!]) : undefined} />
              ) : (
                <section className="pending" aria-busy={current.status !== "failed"}>
                  <header>
                    <h1>{current.target && isId(current) ? `${STORE_NAME[current.target.store]} extension` : current.label}</h1>
                    {isId(current) && <ItemLabel item={current} />}
                  </header>
                  <p className="progress">
                    <span className={`dot dot-${current.status}`} aria-hidden="true" />
                    {current.status === "failed" ? current.progress : `${current.progress}…`}
                  </p>
                  <BotCheck />
                  {current.status === "failed" && (
                    <button type="button" className="button" onClick={() => dispatch({ type: "remove", key: current.key })}>
                      Remove
                    </button>
                  )}
                </section>
              )}
            </Boundary>
          )}
        </main>
      </div>

      <footer className="foot">
        <p>
          Fossick is open source under the MIT licence. Library data comes from <a href="https://github.com/RetireJS/retire.js">RetireJS</a>. It is an independent project, not connected with CRXcavator, Cisco or Duo.
        </p>
      </footer>
      {dragging && (
        <div className="drop-cover" aria-hidden="true">
          <p>Drop to analyse</p>
        </div>
      )}
    </div>
  );
}
