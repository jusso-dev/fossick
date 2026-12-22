/** Matches a package against the documented attacks in src/data/attacks.ts. */
import { ATTACKS, type Attack } from "../data/attacks";
import { obj, str, type JsonObject } from "./manifest";
import { finding, list } from "./rules";
import type { EndpointRow, Evidence, Finding } from "./types";

const within = (host: string, parent: string) => host === parent || host.endsWith(`.${parent}`);
/** 2.68 and 2.68.0 are the same version. */
const tidy = (version: string) => version.replace(/(?:\.0+)+$/, "");
const sources = (a: Attack) => a.sources.map((s) => s.url);
const reportedBy = (a: Attack) => `Reported by ${list(a.sources.map((s) => s.name))}.`;

export function knownFindings(id: string | null, version: string, endpoints: EndpointRow[]): Finding[] {
  const out: Finding[] = [];
  for (const attack of ATTACKS) {
    const add = (kind: string, ...rest: Parameters<typeof finding> extends [string, ...infer R] ? R : never) => out.push({ ...finding(`known-${kind}:${attack.slug}`, ...rest), attack: attack.slug });
    const match = attack.extensions.find((e) => e.id === id);
    if (match) {
      const at: Evidence[] = [{ path: "manifest.json", excerpt: `${match.id} ${version}` }];
      const extra = { evidence: at, links: sources(attack) };
      if (match.versions === "all") add("extension", "code", "known", "critical", `Known malicious extension: ${attack.title}`, `${attack.what} ${reportedBy(attack)}`, extra);
      else if (match.versions === "unknown") add("extension", "code", "known", "medium", `This extension was hijacked in ${attack.date.slice(0, 4)}`, `It was one of the extensions caught up in the ${attack.title} attack. The report doesn't say which versions, so check that this one is newer. ${reportedBy(attack)}`, extra);
      else if (match.versions.some((v) => tidy(v) === tidy(version))) add("extension", "code", "known", "critical", `Known malicious version: ${attack.title} ${version}`, `${attack.what} ${reportedBy(attack)}`, extra);
      else add("history", "code", "known", "info", "An earlier version of this extension was malicious", `Version ${list(match.versions)} was the bad one, not this one. ${attack.what} ${reportedBy(attack)}`, extra);
    }
    // Ad blockers list these same addresses in order to block them, so addresses in filter lists don't count.
    const contacted = endpoints.filter((e) => !e.listed && attack.hosts.some((h) => within(e.host, h)));
    if (contacted.length) {
      add("address", "code", "known", "critical", `Contains an address used in a known attack: ${attack.title}`, `${list(contacted.map((e) => e.host))} was used by attackers. ${attack.what} ${reportedBy(attack)}`, {
        evidence: contacted.map((e) => ({ path: e.files[0]!, excerpt: e.urls[0]! })),
        links: sources(attack),
      });
    }
  }
  return out;
}

/** The part of a host that was registered, near enough: example.com, example.com.au. */
const registered = (host: string) => {
  const parts = host.split(".");
  return parts.slice(/^(com|co|net|org|gov|edu|ac)\.[a-z]{2}$/.test(parts.slice(-2).join(".")) ? -3 : -2).join(".");
};
const squash = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
/** Words that describe half the store rather than one developer. */
const COMMON = new Set(["chrome", "browser", "extension", "extensions", "google", "firefox", "microsoft", "youtube", "facebook", "download", "downloader", "translate", "translator", "password", "screenshot", "chatgpt", "adblocker", "assistant", "manager", "security", "privacy", "recorder", "shopping", "wallet", "github", "reader", "search", "sample"]);

/** Addresses that contain the extension's name or home site's name, on a domain that isn't the home site. */
export function lookAlikes(manifest: JsonObject, name: string, endpoints: EndpointRow[]): Evidence[] {
  let home = "";
  try {
    home = registered(new URL(str(manifest.homepage_url)).hostname.replace(/^www\./, ""));
  } catch {
    // No usable home page. The name still gives something to compare.
  }
  if (/^(github\.com|google\.com|github\.io|mozilla\.org)$/.test(home)) home = "";
  const brands = new Set([squash(home.split(".")[0] ?? ""), squash(name.split(/[|:(–—-]/)[0] ?? ""), squash(str(obj(manifest.author).email).split("@")[1]?.split(".")[0] ?? "")].filter((b) => b.length >= 6 && b.length <= 24 && !COMMON.has(b)));
  return endpoints
    .filter((e) => !e.listed && !e.flags.includes("reference"))
    .filter((e) => {
      const label = registered(e.host).split(".")[0]!;
      return registered(e.host) !== home && [...brands].some((b) => squash(label).includes(b) && (home !== "" || squash(label) !== b));
    })
    .map((e) => ({ path: e.files[0]!, excerpt: e.urls[0]! }));
}
