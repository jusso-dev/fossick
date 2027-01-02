/** What Cloudflare runs: requests, the hourly job, and the two stateful classes. */
import type { PopularIndex } from "../src/engine/popular";
import { JOB_BUDGET } from "./budget";
import { handle, type Env, type Helpers } from "./handle";
import type { Catalogue } from "./catalogue";
import { plainVersion, type Ledger, type Review } from "./objects";

export { Catalogue } from "./catalogue";
export { Ledger, Review } from "./objects";

interface Context {
  exports: Record<string, { getByName(name: string): unknown }>;
}
const helpers = (env: Env, ctx: Context): Helpers | null =>
  env.ANTHROPIC_API_KEY ? { ledger: ctx.exports.Ledger!.getByName("main") as Ledger, review: (key) => ctx.exports.Review!.getByName(key) as Review } : null;
const catalogue = (env: Env, ctx: Context) => (env.NAMES === "on" ? (ctx.exports.Catalogue!.getByName("chrome") as Catalogue) : null);

export default {
  fetch: (request: Request, env: Env, ctx: Context) => handle(request, env, helpers(env, ctx), catalogue(env, ctx)),

  /** Works through the most used extensions, one or two an hour, reviewing versions that haven't been seen. */
  async scheduled(_event: unknown, env: Env, ctx: Context) {
    await catalogue(env, ctx)?.wake();
    const h = helpers(env, ctx);
    if (!h) return;
    const response = await fetch(`${env.POPULAR_SOURCE}/index.json`, { signal: AbortSignal.timeout(15_000) });
    if (!response.ok) {
      await response.body?.cancel();
      return;
    }
    const { items } = (await response.json()) as PopularIndex;
    let started = 0;
    for (const { id, version } of items) {
      if (started >= 2 || (await h.ledger.spent()) >= JOB_BUDGET) return;
      if (!/^[a-p]{32}$/.test(id)) continue;
      const review = h.review(`chrome:${id}`);
      const state = await review.state();
      if (state.status === "running" || (state.status === "done" && plainVersion(state.review.version) === plainVersion(version)) || (state.status === "failed" && Date.now() - state.at < 3 * 864e5)) continue;
      await review.begin({ id, limit: JOB_BUDGET }, version);
      started++;
    }
  },
};
