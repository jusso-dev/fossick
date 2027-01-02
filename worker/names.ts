/**
 * Finds Chrome extensions by name. Google offers no search for other sites and asks them to stay off its search page, so
 * this keeps its own list. Names come from the store's published sitemap. User counts and publishers come from ordinary
 * listing pages, which also describe a dozen related extensions each.
 */
import type { Listed } from "./listing";

/** The part of a Durable Object's database that this uses, so tests can bring their own. */
export interface Sql {
  exec(query: string, ...values: (string | number | null)[]): { toArray(): Record<string, unknown>[] };
}
export interface Named {
  id: string;
  name: string;
  publisher: string | null;
  users: number | null;
  rating: number | null;
  /** Its own page has been read lately, so the publisher and user count can be relied on. */
  read: boolean;
}

/** The sitemap cuts names off here. */
const CUT = 25;
const THEME = 2;
const STALE = 30 * 864e5;

/** Lower case, no accents, no punctuation. Used for what is stored and for what is asked. */
export const words = (text: string): string[] =>
  text
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .match(/[\p{L}\p{N}]+/gu) ?? [];

/** A single letter has to be a whole word, because as a beginning it would match a tenth of the store. */
const start = (word: string) => (/^[a-z0-9]$/.test(word) ? `"${word}"` : `"${word}"*`);
/** Every word has to start a word in the name. "ad block" also finds "adblock", and the other way round. */
const all = (w: string[]) => (w.length === 1 ? start(w[0]!) : `(${w.map(start).join(" AND ")}) OR ${start(w.join(""))}`);
const any = (w: string[]) => w.map(start).join(" OR ");

export class Names {
  constructor(private readonly sql: Sql) {
    sql.exec(
      "CREATE TABLE IF NOT EXISTS name (n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, slug TEXT NOT NULL, title TEXT, plain TEXT NOT NULL, publisher TEXT, users INTEGER, fame REAL NOT NULL DEFAULT 1, rating REAL, kind INTEGER, read INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL)",
    );
    // fame is the user count on a log scale, worked out here because Cloudflare's SQLite has no logarithms.
    // Only for finding the next page to read. Most rows have no count, and those are left out.
    sql.exec("CREATE INDEX IF NOT EXISTS popular ON name (users DESC) WHERE users IS NOT NULL");
    sql.exec("CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5 (text, content='', contentless_delete=1, prefix='2 3')");
  }

  count(): number {
    return Number(this.sql.exec("SELECT COUNT(*) AS n FROM name").toArray()[0]?.n ?? 0);
  }

  private index(n: number, slug: string, title: string | null) {
    const name = words(title ?? slug);
    this.sql.exec("UPDATE name SET plain = ? WHERE n = ?", name.join(" "), n);
    this.sql.exec("INSERT OR REPLACE INTO words (rowid, text) VALUES (?, ?)", n, [...name, name.join("")].join(" "));
  }

  /** Records one part of the sitemap. Only names that are new or changed cost more than a tick. */
  add(entries: { id: string; slug: string }[], pass: number) {
    for (const { id, slug } of entries) {
      const row = this.sql.exec("SELECT n, slug, title FROM name WHERE id = ?", id).toArray()[0];
      if (row && row.slug === slug) {
        this.sql.exec("UPDATE name SET seen = ? WHERE n = ?", pass, Number(row.n));
        continue;
      }
      const n = row ? Number(row.n) : Number(this.sql.exec("INSERT INTO name (id, slug, plain, seen) VALUES (?, ?, '', ?) RETURNING n", id, slug, pass).toArray()[0]!.n);
      // A changed address means a changed name, so the old title no longer holds.
      if (row) this.sql.exec("UPDATE name SET slug = ?, title = NULL, read = 0, seen = ? WHERE n = ?", slug, pass, n);
      this.index(n, slug, null);
    }
  }

  /** Records what a listing page said about its own extension and the ones beside it. */
  learn(listed: Listed[], pass: number, subject?: { id: string; publisher: string | null }) {
    for (const x of listed) {
      const row = this.sql.exec("SELECT n, title FROM name WHERE id = ?", x.id).toArray()[0];
      const n = row ? Number(row.n) : Number(this.sql.exec("INSERT INTO name (id, slug, plain, seen) VALUES (?, '', '', ?) RETURNING n", x.id, pass).toArray()[0]!.n);
      this.sql.exec("UPDATE name SET title = ?, users = ?, fame = ?, rating = ?, kind = ? WHERE n = ?", x.name, x.users, Math.log10(Math.max(0, x.users) + 10), x.rating, x.theme ? THEME : 1, n);
      // The extension's own page names its publisher. Elsewhere there is at most a website, which is better than nothing.
      if (x.id === subject?.id) this.sql.exec("UPDATE name SET publisher = ? WHERE n = ?", subject.publisher ?? x.site, n);
      else if (x.site) this.sql.exec("UPDATE name SET publisher = COALESCE(publisher, ?) WHERE n = ?", x.site, n);
      if (row?.title !== x.name) this.index(n, "", x.name);
    }
    // Marked even when the page said nothing useful, so it isn't fetched again for every search.
    if (subject) this.sql.exec("UPDATE name SET read = ? WHERE id = ?", Date.now(), subject.id);
  }

  search(query: string, limit = 20): Named[] {
    const asked = words(query).slice(0, 8);
    if (!asked.length) return [];
    const plain = asked.join(" ");
    const cut = words(query.trim().slice(0, CUT)).slice(0, 8);
    const byUse = "(CASE WHEN plain = ? THEN 3 WHEN plain LIKE ? THEN 1.5 ELSE 0 END) + fame DESC, length(plain), name.n";
    // With only some words matching, the rarest word says more than popularity does.
    const byWords = "bm25(words) - (plain = ?) - (plain LIKE ?), COALESCE(users, 0) DESC";
    const queries: [string, string][] = [[all(asked), byUse]];
    if (cut.length && cut.join(" ") !== plain) queries.push([all(cut), byUse]);
    if (asked.length > 1) queries.push([any(asked), byWords]);
    for (const [match, order] of queries) {
      // Copies of a well-known name are common, so user counts decide between names that match about as well.
      const rows = this.sql
        .exec(
          `SELECT id, slug, title, publisher, users, rating, read FROM words JOIN name ON name.n = words.rowid
           WHERE words MATCH ? AND kind IS NOT ${THEME}
           ORDER BY ${order} LIMIT ?`,
          match,
          plain,
          `${plain} %`,
          limit,
        )
        .toArray();
      if (rows.length) return rows.map(named);
    }
    return [];
  }

  /** The most used extensions whose own page hasn't been read lately. */
  unread(limit: number): string[] {
    return this.sql.exec(`SELECT id FROM name WHERE users IS NOT NULL AND kind IS NOT ${THEME} AND read < ? ORDER BY users DESC LIMIT ?`, Date.now() - STALE, limit).toArray().map((r) => String(r.id));
  }

  /** Whether any extension with this many users is still waiting for its page to be read. */
  popularUnread(users: number): boolean {
    return this.sql.exec(`SELECT 1 FROM name WHERE users >= ? AND kind IS NOT ${THEME} AND read < ? LIMIT 1`, users, Date.now() - STALE).toArray().length > 0;
  }

  /** Drops what the store no longer lists, unless so much is gone that the sitemap itself looks wrong. */
  forget(pass: number): number {
    const gone = this.sql.exec("SELECT n FROM name WHERE seen < ?", pass).toArray();
    if (gone.length > this.count() / 5) return 0;
    for (const { n } of gone) {
      this.sql.exec("DELETE FROM words WHERE rowid = ?", Number(n));
      this.sql.exec("DELETE FROM name WHERE n = ?", Number(n));
    }
    return gone.length;
  }
}

function named(r: Record<string, unknown>): Named {
  const slug = String(r.slug);
  return {
    id: String(r.id),
    // Until its page is read, all there is to show is the shortened name from its address.
    name: r.title ? String(r.title) : slug.replaceAll("-", " ") + (slug.length >= CUT ? "…" : ""),
    publisher: r.publisher ? String(r.publisher) : null,
    users: typeof r.users === "number" ? r.users : null,
    rating: typeof r.rating === "number" ? r.rating : null,
    read: Number(r.read) > Date.now() - STALE,
  };
}

/** Names and IDs from one part of the sitemap. Anything that isn't a listing address is ignored. */
export function readSitemap(xml: string): { id: string; slug: string }[] {
  const found: { id: string; slug: string }[] = [];
  for (const m of xml.matchAll(/<loc>https:\/\/chromewebstore\.google\.com\/detail\/([^/<]{1,400})\/([a-p]{32})<\/loc>/g)) {
    try {
      found.push({ id: m[2]!, slug: decodeURIComponent(m[1]!).slice(0, 100) });
    } catch {
      // A name that can't be decoded can't be searched for either.
    }
  }
  return found;
}
