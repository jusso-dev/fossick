/** The stateful parts: one ledger that guards spending and quotas, and one small record per reviewed extension. */
import Anthropic from "@anthropic-ai/sdk";
import { DurableObject } from "cloudflare:workers";
import type { AddressCheck, AiReview } from "../src/engine/opinion";
import type { Env } from "./handle";
import { openRemote } from "./remote";
import { review, ReviewError, worstCost } from "./review";
import { MAX_CHARS, selectCode } from "./select";

const today = () => new Date().toISOString().slice(0, 10);
/** Chrome pads download versions with trailing zeros (1.2 vs 1.2.0.0); treat them as the same release. */
export const plainVersion = (version: string) => version.replace(/(\.0+)+$/, "");

export class Ledger extends DurableObject<Env> {
  constructor(...args: ConstructorParameters<typeof DurableObject<Env>>) {
    super(...args);
    this.ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS spend (day TEXT PRIMARY KEY, usd REAL NOT NULL)");
    this.ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS taken (day TEXT, name TEXT, n INTEGER NOT NULL, PRIMARY KEY (day, name))");
    this.ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS address (host TEXT PRIMARY KEY, body TEXT NOT NULL, at INTEGER NOT NULL)");
  }

  spent(day = today()): number {
    return Number(this.ctx.storage.sql.exec("SELECT usd FROM spend WHERE day = ?", day).toArray()[0]?.usd ?? 0);
  }

  /** Sets aside the most a job could cost, or refuses. Unused money is given back by settle(). */
  reserve(usd: number, limit: number, day = today()): boolean {
    if (this.spent(day) + usd > limit) return false;
    this.ctx.storage.sql.exec("INSERT INTO spend VALUES (?, ?) ON CONFLICT (day) DO UPDATE SET usd = usd + excluded.usd", day, usd);
    const keepFrom = new Date(Date.now() - 2 * 864e5).toISOString().slice(0, 10);
    this.ctx.storage.sql.exec("DELETE FROM spend WHERE day < ?", keepFrom);
    return true;
  }
  settle(day: string, reserved: number, actual: number) {
    this.ctx.storage.sql.exec("UPDATE spend SET usd = MAX(0, usd - ? + ?) WHERE day = ?", reserved, actual, day);
  }

  /** Counts one use against a daily allowance, or refuses. */
  take(name: string, limit: number): boolean {
    const day = today();
    const used = Number(this.ctx.storage.sql.exec("SELECT n FROM taken WHERE day = ? AND name = ?", day, name).toArray()[0]?.n ?? 0);
    if (used >= limit) return false;
    this.ctx.storage.sql.exec("INSERT INTO taken VALUES (?, ?, 1) ON CONFLICT (day, name) DO UPDATE SET n = n + 1", day, name);
    this.ctx.storage.sql.exec("DELETE FROM taken WHERE day < ?", day);
    return true;
  }

  knownAddresses(hosts: string[]): AddressCheck[] {
    const fresh = Date.now() - 24 * 3600e3;
    return hosts.flatMap((h) => this.ctx.storage.sql.exec("SELECT body FROM address WHERE host = ? AND at > ?", h, fresh).toArray().map((r) => JSON.parse(String(r.body)) as AddressCheck));
  }
  saveAddresses(checks: AddressCheck[]) {
    for (const c of checks) this.ctx.storage.sql.exec("INSERT OR REPLACE INTO address VALUES (?, ?, ?)", c.host, JSON.stringify(c), Date.now());
    this.ctx.storage.sql.exec("DELETE FROM address WHERE at < ?", Date.now() - 7 * 864e5);
  }
}

export type ReviewState = { status: "none" } | { status: "running"; since: number } | { status: "failed"; message: string; at: number } | { status: "done"; review: AiReview };

/** Changes when the instructions or model change enough that old reviews should be redone. */
const EDITION = 1;
const STUCK_MS = 8 * 60_000;
interface Job {
  id: string;
  limit: number;
}

export class Review extends DurableObject<Env> {
  private ledger() {
    return this.ctx.exports.Ledger!.getByName("main") as Ledger;
  }

  async state(): Promise<ReviewState> {
    const state = (await this.ctx.storage.get<ReviewState & { edition?: number }>("state")) ?? { status: "none" };
    if (state.status === "running" && Date.now() - state.since > STUCK_MS) return { status: "failed", message: "The review took too long.", at: state.since };
    if (state.status === "done" && state.edition !== EDITION) return { status: "none" };
    return state;
  }

  /** Starts a review unless one is running, or has already covered this version. */
  async begin(job: Job, version?: string): Promise<ReviewState> {
    const state = await this.state();
    if (state.status === "running") return state;
    if (state.status === "done" && (!version || plainVersion(state.review.version) === plainVersion(version))) return state;
    const running = { status: "running" as const, since: Date.now() };
    await this.ctx.storage.put("state", running);
    await this.ctx.storage.put("job", job);
    // An alarm runs on its own, so the review finishes even if the visitor closes the page.
    await this.ctx.storage.setAlarm(Date.now());
    return running;
  }

  async alarm() {
    const job = await this.ctx.storage.get<Job>("job");
    const state = await this.state();
    if (!job || state.status !== "running") return;
    const fail = (message: string) => this.ctx.storage.put("state", { status: "failed", message, at: Date.now() } satisfies ReviewState);
    let day = "";
    let reserved = 0;
    let cost = 0;
    try {
      const selection = await selectCode(await openRemote(job.id));
      const previous = await this.ctx.storage.get<{ review: AiReview; edition: number }>("last");
      if (previous && previous.edition === EDITION && plainVersion(previous.review.version) === plainVersion(selection.version)) {
        await this.ctx.storage.put("state", { status: "done", review: previous.review, edition: EDITION });
        return;
      }
      const most = worstCost(Math.min(MAX_CHARS + 20_000, selection.charsRead));
      day = today();
      if (!(await this.ledger().reserve(most, job.limit, day))) return void (await fail("Today's budget for AI reviews is used up. Try again tomorrow."));
      reserved = most;
      const result = await review(selection, new Anthropic({ apiKey: this.env.ANTHROPIC_API_KEY!, maxRetries: 1 }));
      cost = result.cost;
      await this.ctx.storage.put("last", { review: result.review, edition: EDITION });
      await this.ctx.storage.put("state", { status: "done", review: result.review, edition: EDITION });
    } catch (e) {
      cost = (e as { cost?: number }).cost ?? cost;
      // When a call fails part-way its cost isn't known, so what was set aside stays spent.
      if (e instanceof Anthropic.APIError && !cost) cost = e.status && e.status < 500 ? 0 : reserved;
      console.error("review failed", job.id, e instanceof Error ? e.name : "error", e instanceof Anthropic.APIError ? e.status : "");
      await fail(e instanceof ReviewError || (e instanceof Error && !(e instanceof Anthropic.APIError)) ? (e as Error).message.slice(0, 200) : "The AI service could not finish the review. Try again later.");
    } finally {
      if (reserved) await this.ledger().settle(day, reserved, cost);
    }
  }
}
