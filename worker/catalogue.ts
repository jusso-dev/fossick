/** Keeps the list of Chrome extension names up to date, a little at a time, and answers searches from it. */
import { DurableObject } from "cloudflare:workers";
import type { PopularIndex } from "../src/engine/popular";
import { fetchFrom, STORES, type Env } from "./handle";
import { SEARCHES_EACH } from "./budget";
import { Names, readSitemap } from "./names";
import type { Ledger } from "./objects";
import { readPages, type Book, type Page } from "./search";

const SITEMAP = "https://chromewebstore.google.com/sitemap";
/** Between steps while the list is first being filled, and after that. A full pass then takes about two days. */
const HURRY = 10_000;
const REST = 3600_000;
/** Pages read for everyone's searches in any one minute. Past this, results show what is already known. */
const PAGES_A_MINUTE = 120;
/** Extensions with this many users have their pages read straight away. The rest follow a few an hour. */
const POPULAR = 500_000;

interface Progress {
  pass: number;
  part: number;
  tries: number;
  /** Every part of this pass has been read, so anything not seen really is gone. */
  clean: boolean;
  /** At least one full pass is done. */
  filled: boolean;
  /** When to read the next part, once filled. */
  due: number;
  /** How many names there are. Counted once per step, because counting reads every row. */
  names: number;
}

export class Catalogue extends DurableObject<Env> implements Book {
  private readonly names = new Names(this.ctx.storage.sql);
  private minute = 0;
  private pages = 0;

  private async progress(): Promise<Progress> {
    return (await this.ctx.storage.get<Progress>("progress")) ?? { pass: 1, part: 0, tries: 0, clean: true, filled: false, due: 0, names: 0 };
  }

  /** Alarms keep themselves going, so this only matters the first time, or if one was ever lost. */
  async wake() {
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now());
  }

  async status() {
    await this.wake();
    const { names, filled } = await this.progress();
    return { names, building: !filled };
  }

  async allow(visitor: string) {
    return (this.ctx.exports.Ledger!.getByName("main") as Ledger).take(`search ${visitor}`, SEARCHES_EACH);
  }

  async find(query: string) {
    await this.wake();
    const found = this.names.search(query);
    const minute = Math.floor(Date.now() / 60_000);
    if (minute !== this.minute) [this.minute, this.pages] = [minute, 0];
    const toRead = found.slice(0, 10).filter((x) => !x.read).slice(0, Math.min(6, PAGES_A_MINUTE - this.pages)).map((x) => x.id);
    this.pages += toRead.length;
    return { found, toRead, building: !(await this.progress()).filled };
  }

  async learn(pages: Page[]) {
    const { pass } = await this.progress();
    for (const { listed, subject } of pages) this.names.learn(listed, pass, subject);
  }

  async alarm() {
    const p = await this.progress();
    let hurry = false;
    try {
      if (Date.now() >= p.due) {
        if (p.part === 0) await this.start(p.pass);
        const parts = await this.sitemapParts();
        // A few parts per step at first. Later there is no rush.
        for (let i = p.filled ? 1 : 3; i > 0; i--) if (await this.readPart(p, parts)) break;
        if (p.filled) p.due = Date.now() + REST - HURRY;
      }
      const pages = await readPages(this.names.unread(8));
      await this.learn(pages);
      // If the store stops answering, wait instead of asking for the same pages again.
      hurry = !p.filled || (pages.length > 0 && this.names.popularUnread(POPULAR));
    } catch (e) {
      console.error("catalogue step failed", e instanceof Error ? e.message : "error");
    } finally {
      p.names = this.names.count();
      await this.ctx.storage.put("progress", p);
      await this.ctx.storage.setAlarm(Date.now() + (hurry ? HURRY : p.filled ? REST : 60_000));
    }
  }

  /** The daily check already knows the most used extensions, which gives the page reading somewhere to begin. */
  private async start(pass: number) {
    const response = await fetch(`${this.env.POPULAR_SOURCE}/index.json`, { signal: AbortSignal.timeout(15_000) });
    if (!response.ok) {
      await response.body?.cancel();
      return;
    }
    const { items } = (await response.json()) as PopularIndex;
    this.names.learn(items.map((x) => ({ id: x.id, name: x.name, users: x.users, rating: null, ratings: 0, version: "", category: "", theme: false, site: null })), pass);
  }

  private async sitemapParts(): Promise<number> {
    const index = await fetchFrom(SITEMAP, STORES.chrome.hosts);
    if (!index.ok) {
      await index.body?.cancel();
      throw new Error("The sitemap is empty");
    }
    const parts = (await index.text()).match(/<loc>https:\/\/chromewebstore\.google\.com\/sitemap\?shard=\d+<\/loc>/g)?.length ?? 0;
    if (!parts) throw new Error("The sitemap is empty");
    return parts;
  }

  /** Reads one part of the sitemap. True once the pass is finished. */
  private async readPart(p: Progress, parts: number): Promise<boolean> {
    // The number of parts can shrink between steps, and then the pass is simply over.
    if (p.part < parts) {
      try {
        const response = await fetchFrom(`${SITEMAP}?shard=${p.part}`, STORES.chrome.hosts);
        if (!response.ok) {
          await response.body?.cancel();
          throw new Error(`Part ${p.part} returned HTTP ${response.status}`);
        }
        const entries = readSitemap(await response.text());
        if (!entries.length) throw new Error(`Part ${p.part} is empty`);
        this.names.add(entries, p.pass);
      } catch (e) {
        if (++p.tries < 3) throw e;
        // Skipped after three tries, so one bad part can't stop the rest. Nothing is forgotten after a pass like that.
        p.clean = false;
      }
      p.part++;
      p.tries = 0;
    }
    if (p.part < parts) return false;
    if (p.clean) this.names.forget(p.pass);
    Object.assign(p, { pass: p.pass + 1, part: 0, clean: true, filled: true });
    return true;
  }
}
