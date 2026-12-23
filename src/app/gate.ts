/**
 * Store lookups that go through Fossick's own server. The server asks for a bot check once, then accepts the pass it
 * returns for a while. Turnstile's script is only loaded when that happens, so auditing files never touches it.
 */
import { obj, str } from "../engine/manifest";

interface Turnstile {
  render(container: HTMLElement, options: Record<string, unknown>): string;
  remove(id: string): void;
}
const turnstile = () => (window as unknown as { turnstile?: Turnstile }).turnstile;

const SCRIPT = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
const FALLBACK = "You can still download the package yourself and drop the file in.";

let pass = "";
let pending: Promise<string> | null = null;

function loadTurnstile(): Promise<Turnstile> {
  return new Promise((resolve, reject) => {
    const ready = turnstile();
    if (ready) return resolve(ready);
    const script = document.createElement("script");
    const failed = () => {
      script.remove();
      reject(new Error(`The bot check could not load. A content blocker may be stopping challenges.cloudflare.com. ${FALLBACK}`));
    };
    script.src = SCRIPT;
    script.onload = () => {
      const loaded = turnstile();
      if (loaded) resolve(loaded);
      else failed();
    };
    script.onerror = failed;
    document.head.append(script);
  });
}

/** Every place the check could appear, with the one on the current screen last. */
const places: HTMLElement[] = [];
/** Draws the check in the current place. Only set while one is under way. */
let draw: (() => void) | null = null;

/** A ref for a place. Changing screens part way through a check starts it again on the new one, so it is never lost. */
export function botCheckPlace(box: HTMLElement | null) {
  if (!box) return;
  places.push(box);
  draw?.();
  return () => {
    places.splice(places.indexOf(box), 1);
    draw?.();
  };
}

async function solve(sitekey: string): Promise<string> {
  const api = await loadTurnstile();
  let clear = () => {};
  try {
    return await new Promise<string>((resolve, reject) => {
      const stop = (reason: string) => reject(new Error(`${reason} ${FALLBACK}`));
      draw = () => {
        clear();
        clear = () => {};
        const box = places.at(-1);
        if (!box) return;
        const widget = api.render(box.querySelector("div")!, {
          sitekey,
          action: "lookup",
          appearance: "interaction-only",
          // The usual box is 300 pixels wide, which is too much for the smallest phones.
          size: innerWidth < 360 ? "compact" : "normal",
          retry: "never",
          theme: document.documentElement.dataset.theme ?? "auto",
          callback: resolve,
          "error-callback": (code: unknown) => {
            stop(`The bot check failed${code ? ` (code ${String(code)})` : ""}.`);
            return true;
          },
          "timeout-callback": () => stop("The bot check timed out."),
          "unsupported-callback": () => stop("This browser can't run the bot check."),
          "before-interactive-callback": () => {
            box.inert = false;
            box.scrollIntoView({ block: "nearest" });
          },
          "after-interactive-callback": () => {
            box.inert = true;
          },
        });
        clear = () => {
          box.inert = true;
          api.remove(widget);
        };
      };
      draw();
    });
  } finally {
    draw = null;
    clear();
  }
}

async function getPass(sitekey: string): Promise<string> {
  const token = await solve(sitekey);
  const response = await fetch("/api/pass", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }), credentials: "omit" });
  const body = obj(await response.json().catch(() => null));
  if (!response.ok || !str(body.pass)) throw new Error(str(body.error) || "The bot check could not be completed. Try again.");
  return str(body.pass);
}

const wait = (seconds: number) => new Promise((resolve) => setTimeout(resolve, seconds * 1000));

/** Calls /api, doing the bot check when asked and waiting out rate limits, so long lists finish by themselves. */
export async function storeFetch(path: string, onNote: (text: string) => void, init: RequestInit = {}): Promise<Response> {
  let checks = 0;
  let waits = 0;
  for (;;) {
    const used = pass;
    const response = await fetch(path, { ...init, credentials: "omit", headers: { ...(init.headers as Record<string, string> | undefined), ...(used ? { "X-Fossick-Pass": used } : {}) } });
    if (response.status === 401 && checks < 2) {
      // Another lookup may have finished the check while this one was in flight.
      if (used === pass) {
        checks++;
        const sitekey = str(obj(await response.json().catch(() => null)).sitekey);
        onNote("Waiting for the bot check");
        pending ??= getPass(sitekey).finally(() => (pending = null));
        pass = await pending;
      }
      continue;
    }
    // A daily limit has no Retry-After, because waiting here wouldn't help.
    if (response.status === 429 && response.headers.has("Retry-After") && waits < 6) {
      waits++;
      const seconds = Math.min(60, Number(response.headers.get("Retry-After")) || 30);
      onNote(`Lookup limit reached. Trying again in ${seconds} seconds`);
      await wait(seconds);
      continue;
    }
    return response;
  }
}
