/** Hash routing for shareable links like /#/chrome/<id> and /#/attacks/<slug>. */
import { decode, type Target } from "../engine/lookup";

export type Route = { kind: "attacks"; slug?: string } | { kind: "target"; target: Target } | null;

export function parseRoute(hash: string): Route {
  const attack = /^#\/attacks(?:\/([\w-]+))?\/?$/.exec(hash);
  if (attack) return { kind: "attacks", ...(attack[1] ? { slug: attack[1] } : {}) };
  const m = /^#\/(chrome|edge|firefox)\/([^/]+)$/.exec(hash);
  if (!m) return null;
  const store = m[1] as Target["store"];
  const id = decode(m[2]!);
  if (store === "firefox" ? !id.trim() : !/^[a-p]{32}$/.test(id)) return null;
  return { kind: "target", target: { store, id } };
}

export function routeHash(view: string, current: { target?: Target } | undefined, attackSlug?: string): string {
  if (view === "attacks") return attackSlug ? `#/attacks/${attackSlug}` : "#/attacks";
  if (current?.target) return `#/${current.target.store}/${encodeURIComponent(current.target.id)}`;
  return "";
}
