/** Works out which extension someone means from a store link, an ID, or a pasted list of either. */
export type Store = "chrome" | "edge" | "firefox";
export interface Target {
  store: Store;
  id: string;
}

/** Pasted links can hold a stray %, which decodeURIComponent throws on. */
export function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

const ID = /(?<![a-z])[a-p]{32}(?![a-z])/;

/** What to search for, when the text is a name and not a link or a list. Null when it can't be one. */
export function nameIn(text: string): string | null {
  const name = text.trim();
  // A link to some other site would only give odd matches, and so would several lines run together.
  if (/[\r\n]|:\/\/|^www\.|\w\.\w+\//i.test(name) || !/[\p{L}\p{N}].*[\p{L}\p{N}]/u.test(name)) return null;
  return name.replace(/\s+/g, " ").slice(0, 80).trim();
}

export function parseTargets(text: string, fallback: "chrome" | "edge" = "chrome"): { targets: Target[]; unknown: string[] } {
  const targets = new Map<string, Target>();
  const unknown: string[] = [];
  for (const token of text.split(/[\s,;"']+/).filter(Boolean)) {
    const firefox = /addons\.mozilla\.org\/(?:[\w-]+\/)?(?:firefox|android)\/addon\/([^/?#]+)/i.exec(token);
    const id = ID.exec(token.toLowerCase())?.[0];
    let target: Target | null = null;
    if (firefox) target = { store: "firefox", id: decode(firefox[1]!) };
    else if (id) target = { store: /microsoftedge\.microsoft\.com|edge\.microsoft\.com/i.test(token) ? "edge" : /google\.com/i.test(token) ? "chrome" : fallback, id };
    // Firefox IDs look like name@host or {guid}
    else if (/^(\{[0-9a-f-]{36}\}|[\w.+-]+@[\w.-]+)$/i.test(token)) target = { store: "firefox", id: token };
    if (target) targets.set(`${target.store}:${target.id}`, target);
    else unknown.push(token);
  }
  return { targets: [...targets.values()], unknown };
}
