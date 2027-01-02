import { afterEach, describe, expect, test, vi } from "vitest";
import { parseRoute, routeHash } from "../src/app/route";
import { sliceFileText } from "../src/app/text";

const ID = "ddkjiahejlhfcafbddmgiahcphecmpfh";

describe("hash routing", () => {
  test("parses attack and store routes while ignoring anchors and invalid IDs", () => {
    expect(parseRoute("#/attacks")).toEqual({ kind: "attacks" });
    expect(parseRoute("#/attacks/")).toEqual({ kind: "attacks" });
    expect(parseRoute("#/attacks/shadypanda-2025")).toEqual({ kind: "attacks", slug: "shadypanda-2025" });
    expect(parseRoute("#/attacks/shadypanda-2025/")).toEqual({ kind: "attacks", slug: "shadypanda-2025" });
    expect(parseRoute(`#/chrome/${ID}`)).toEqual({ kind: "target", target: { store: "chrome", id: ID } });
    expect(parseRoute(`#/edge/${ID}`)).toEqual({ kind: "target", target: { store: "edge", id: ID } });
    expect(parseRoute("#/firefox/ublock-origin")).toEqual({ kind: "target", target: { store: "firefox", id: "ublock-origin" } });
    expect(parseRoute("#/firefox/uBlock0%40raymondhill.net")).toEqual({ kind: "target", target: { store: "firefox", id: "uBlock0@raymondhill.net" } });

    expect(parseRoute("")).toBeNull();
    expect(parseRoute("#main")).toBeNull();
    expect(parseRoute("#/chrome/not-an-id")).toBeNull();
    expect(parseRoute("#/edge/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")).toBeNull();
    expect(parseRoute("#/firefox/%20")).toBeNull();
    expect(parseRoute(`#/opera/${ID}`)).toBeNull();
  });

  test("formats canonical route hashes", () => {
    expect(routeHash("home", undefined)).toBe("");
    expect(routeHash("attacks", undefined)).toBe("#/attacks");
    expect(routeHash("attacks", undefined, "shadypanda-2025")).toBe("#/attacks/shadypanda-2025");
    expect(routeHash("item-1", { target: { store: "firefox", id: "uBlock0@raymondhill.net" } })).toBe("#/firefox/uBlock0%40raymondhill.net");
    expect(routeHash("item-1", undefined)).toBe("");
  });
});

describe("source file windowing", () => {
  test("keeps firstColumn at 0 when a file starts with a newline", () => {
    expect(sliceFileText("\neval('x')", 0, 1000)).toEqual({
      text: "\neval('x')",
      firstLine: 1,
      firstColumn: 0,
      clipped: false,
    });
    expect(sliceFileText("\n\n", 0, 1000).firstColumn).toBe(0);
  });

  test("clips a very long single line and tracks exact firstColumn", () => {
    const line = "x".repeat(200);
    const slice = sliceFileText(line, 120, 60);
    expect(slice.clipped).toBe(true);
    expect(slice.firstLine).toBe(1);
    expect(slice.firstColumn).toBe(90);
    expect(slice.text).toHaveLength(60);
  });

  test("snaps to a nearby line start and counts firstLine accurately", () => {
    const whole = "line1\nline2\nline3\n" + "a".repeat(80);
    const slice = sliceFileText(whole, 40, 40);
    expect(slice.clipped).toBe(true);
    expect(slice.firstLine).toBe(4);
    expect(slice.firstColumn).toBe(0);
    expect(slice.text.startsWith("aaaa")).toBe(true);
  });

  test("clamps out-of-range offsets without negative columns", () => {
    const slice = sliceFileText("a\nb\n" + "c".repeat(100), 9999, 40);
    expect(slice.firstColumn).toBeGreaterThanOrEqual(0);
    expect(slice.firstLine).toBe(3);
  });
});

describe("worker client", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  test("clears timed-out file read while an analysis is running without replacing the worker", async () => {
    vi.useFakeTimers();
    vi.resetModules();
    const workers: { postMessage: ReturnType<typeof vi.fn>; terminate: ReturnType<typeof vi.fn>; onmessage: ((e: MessageEvent) => void) | null; onerror: (() => void) | null; onmessageerror: (() => void) | null }[] = [];
    class FakeWorker {
      postMessage = vi.fn();
      terminate = vi.fn();
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: (() => void) | null = null;
      onmessageerror: (() => void) | null = null;
      constructor() {
        workers.push(this);
      }
    }
    vi.stubGlobal("Worker", FakeWorker);

    const { analyseInWorker, readFile } = await import("../src/app/client");
    const dummySource = { kind: "file" as const, name: "a.zip", blob: new Blob() };
    const analysis = analyseInWorker("item-1", dummySource, () => {});
    const read = readFile("item-1", dummySource, "a.js", 0);

    const remove = vi.spyOn(Map.prototype, "delete");
    try {
      await vi.advanceTimersByTimeAsync(30_000);
      expect(remove).toHaveBeenCalledWith(0);
    } finally {
      remove.mockRestore();
    }
    const result = await read;
    expect(result.text).toBeNull();
    expect(result.message).toContain("Another extension is still being analysed");
    expect(workers[0]!.terminate).not.toHaveBeenCalled();

    // Completing the running analysis afterwards still works cleanly.
    const report = { identity: { name: "Test" } };
    workers[0]!.onmessage?.({ data: { type: "done", key: "item-1", report } } as MessageEvent);
    await expect(analysis).resolves.toBe(report);
  });

  test("handles worker messageerror by failing the active job and replacing the worker", async () => {
    vi.useFakeTimers();
    vi.resetModules();
    const instances: { terminate: ReturnType<typeof vi.fn>; onmessageerror: (() => void) | null }[] = [];
    class FakeWorker {
      postMessage = vi.fn();
      terminate = vi.fn();
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: (() => void) | null = null;
      onmessageerror: (() => void) | null = null;
      constructor() {
        instances.push(this);
      }
    }
    vi.stubGlobal("Worker", FakeWorker);

    const { analyseInWorker } = await import("../src/app/client");
    const job = analyseInWorker("item-1", { kind: "file", name: "a.zip", blob: new Blob() }, () => {});
    instances[0]!.onmessageerror?.();
    await expect(job).rejects.toThrow("The analysis stopped unexpectedly");
    expect(instances[0]!.terminate).toHaveBeenCalledTimes(1);
  });
});

describe("gate and store client", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  test("storeFetch fails cleanly on 401 without a sitekey instead of loading Turnstile", async () => {
    vi.resetModules();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "Bot check offline." }), { status: 401, headers: { "Content-Type": "application/json" } })));
    const { storeFetch } = await import("../src/app/gate");
    await expect(storeFetch("/api/search/chrome?q=test", () => {})).rejects.toThrow("Bot check offline.");
  });

  test("storeFetch clamps bad Retry-After values and honours AbortSignal while waiting", async () => {
    vi.useFakeTimers();
    vi.resetModules();
    const notes: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 429, headers: { "Retry-After": "-5" } })));
    const { storeFetch } = await import("../src/app/gate");
    const controller = new AbortController();
    const promise = storeFetch("/api/search/chrome?q=test", (n) => notes.push(n), { signal: controller.signal });
    await vi.advanceTimersByTimeAsync(100);
    expect(notes).toEqual(["Lookup limit reached. Trying again in 30 seconds"]);
    controller.abort();
    await expect(promise).rejects.toThrow();
  });

  test("botCheckPlace ignores repeated cleanup so it never removes another active container", async () => {
    vi.resetModules();
    const rendered: unknown[] = [];
    const divA = {};
    const divB = {};
    const boxA = { inert: true, querySelector: () => divA, scrollIntoView: () => {} } as unknown as HTMLElement;
    const boxB = { inert: true, querySelector: () => divB, scrollIntoView: () => {} } as unknown as HTMLElement;
    vi.stubGlobal("innerWidth", 1024);
    vi.stubGlobal("document", { documentElement: { dataset: { theme: "light" } } });
    vi.stubGlobal("window", {
      turnstile: {
        render(container: unknown, opts: { callback: (t: string) => void }) {
          rendered.push(container);
          opts.callback("tok");
          return "w";
        },
        remove() {},
      },
    });
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/pass") return new Response(JSON.stringify({ pass: "ok" }), { headers: { "Content-Type": "application/json" } });
        return calls++ === 0 ? new Response(JSON.stringify({ sitekey: "site" }), { status: 401 }) : new Response("done");
      }),
    );

    const { botCheckPlace, storeFetch } = await import("../src/app/gate");
    const cleanupA = botCheckPlace(boxA)!;
    const cleanupB = botCheckPlace(boxB)!;
    cleanupA();
    // Second cleanup of boxA must NOT splice boxB out of places via splice(-1, 1).
    cleanupA();
    const res = await storeFetch("/api/test", () => {});
    expect(await res.text()).toBe("done");
    expect(rendered).toEqual([divB]);
    cleanupB();
  });

  test("fetchTarget aborts the parallel listing request when package download fails and handles invalid JSON errors", async () => {
    vi.resetModules();
    let listingSignal: AbortSignal | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.startsWith("/api/listing/")) {
          listingSignal = init?.signal ?? undefined;
          return new Promise<Response>((_, reject) => {
            init?.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")));
          });
        }
        return new Response("<html>bad gateway</html>", { status: 502, headers: { "Content-Type": "application/json" } });
      }),
    );

    const { fetchTarget } = await import("../src/app/stores");
    await expect(fetchTarget({ store: "chrome", id: ID }, { onBytes: () => {}, onNote: () => {} })).rejects.toThrow("The download failed with HTTP 502.");
    expect(listingSignal?.aborted).toBe(true);
  });

  test("Firefox fetch rejects non-AMO download URLs and malformed JSON responses cleanly", async () => {
    vi.resetModules();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ current_version: { file: { url: "https://user@addons.mozilla.org/bad.xpi" } } }))),
    );
    const { fetchTarget } = await import("../src/app/stores");
    await expect(fetchTarget({ store: "firefox", id: "demo" }, { onBytes: () => {}, onNote: () => {} })).rejects.toThrow("Firefox Add-ons did not provide a download");

    vi.stubGlobal("fetch", vi.fn(async () => new Response("not json")));
    const { searchStore } = await import("../src/app/search");
    await expect(searchStore("firefox", "demo", () => {})).rejects.toThrow("unreadable response");
  });
});
