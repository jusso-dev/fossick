/**
 * Looks up hosts and IP addresses in threat intelligence sources. Free lists and Cloudflare's malware-blocking DNS cover
 * every address. The three services with quotas are kept for the ones most worth asking about.
 */
import type { AddressCheck } from "../src/engine/opinion";

export interface IntelKeys {
  ABUSEIPDB_API_KEY?: string;
  VIRUSTOTAL_API_KEY?: string;
  SHODAN_API_KEY?: string;
}
export interface Wanted {
  host: string;
  /** Higher is more worth spending a quota on. */
  interest: number;
}
/** Takes one from today's allowance for a service, or says no. */
export type Take = (service: "virustotal" | "abuseipdb" | "shodan") => Promise<boolean>;

const isIp4 = (h: string) => /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/.test(h);
export const isPublicHost = (h: string) =>
  isIp4(h)
    ? !/^(0|10|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.0\.0|192\.168|198\.1[89]|22[4-9]|2[3-5]\d)\./.test(h)
    : h.length <= 253 &&
      /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(h) &&
      !/\.(local|localhost|localdomain|internal|lan|home|test|invalid|example|onion|arpa)$/.test(h);

async function json(url: string, headers: Record<string, string> = {}): Promise<Record<string, unknown> | null> {
  try {
    const response = await fetch(url, { headers: { Accept: "application/json", ...headers }, signal: AbortSignal.timeout(8000) });
    if (!response.ok) {
      await response.body?.cancel();
      return null;
    }
    return (await response.json()) as Record<string, unknown>;
  } catch {
    return null;
  }
}
async function text(url: string): Promise<string> {
  try {
    const response = await fetch(url, { cf: { cacheTtl: 21_600, cacheEverything: true }, signal: AbortSignal.timeout(10_000) } as RequestInit);
    if (!response.ok) {
      await response.body?.cancel();
      return "";
    }
    return await response.text();
  } catch {
    return "";
  }
}
const at = (value: unknown, ...path: string[]): unknown => path.reduce<unknown>((v, k) => (typeof v === "object" && v !== null ? (v as Record<string, unknown>)[k] : undefined), value);
const number = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);

export const toNumber = (ip: string) => ip.split(".").reduce((n, part) => n * 256 + Number(part), 0);
export function inRange(ip: string, cidr: string): boolean {
  const parts = cidr.split("/");
  if (parts.length > 2) return false;
  const [base = "", rawBits = "32"] = parts;
  if (!isIp4(ip) || !isIp4(base) || !/^\d{1,2}$/.test(rawBits)) return false;
  const bits = Number(rawBits);
  if (bits < 1 || bits > 32) return false;
  const size = 2 ** (32 - bits);
  return Math.floor(toNumber(ip) / size) === Math.floor(toNumber(base) / size);
}

interface Lists {
  phishing: Set<string>;
  botnets: Set<string>;
  reported: Set<string>;
  hijacked: string[];
}
/** Hosts where anyone can put a page, so one bad page says nothing about the rest. */
const SHARED = /(^|\.)(github\.io|githubusercontent\.com|google\.com|googleapis\.com|blogspot\.com|wixsite\.com|weebly\.com|webflow\.io|vercel\.app|netlify\.app|pages\.dev|workers\.dev|firebaseapp\.com|web\.app|herokuapp\.com|cloudfront\.net|amazonaws\.com|azurewebsites\.net|t\.me|bit\.ly)$/;

async function loadLists(): Promise<Lists> {
  const [phishing, botnets, reported, hijacked] = await Promise.all([
    text("https://openphish.com/feed.txt"),
    text("https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    text("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"),
    text("https://www.spamhaus.org/drop/drop_v4.json"),
  ]);
  const lines = (s: string) => s.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const hostOf = (url: string) => /^https?:\/\/([^/?#:]+)/i.exec(url)?.[1]?.toLowerCase() ?? "";
  return {
    phishing: new Set(lines(phishing).map(hostOf).filter((h) => h && !SHARED.test(h))),
    botnets: new Set(lines(botnets)),
    reported: new Set(lines(reported)),
    hijacked: lines(hijacked).flatMap((l) => /"cidr"\s*:\s*"([\d./]+)"/.exec(l)?.[1] ?? []),
  };
}

const dns = (server: string, host: string) => json(`https://${server}/dns-query?name=${encodeURIComponent(host)}&type=A`, { Accept: "application/dns-json" });
const addressIn = (answer: Record<string, unknown> | null) => (Array.isArray(answer?.Answer) ? answer.Answer.map((a) => String(at(a, "data"))).find(isIp4) : undefined) ?? null;

async function checkOne({ host }: Wanted, lists: Lists, keys: IntelKeys, take: Take, useQuota: boolean, now: Date): Promise<AddressCheck> {
  const result: AddressCheck = { host, verdict: "unknown", ip: null, hits: [], notes: [], checked: now.toISOString() };
  let bad = 0;
  let odd = 0;
  const hit = (source: string, detail: string, link: string | null, serious: boolean) => {
    result.hits.push({ source, detail, link });
    if (serious) bad++;
    else odd++;
  };
  const literal = isIp4(host);
  if (literal) result.ip = host;
  else {
    const [open, filtered] = await Promise.all([dns("cloudflare-dns.com", host), dns("security.cloudflare-dns.com", host)]);
    result.ip = addressIn(open);
    if (filtered && result.ip && addressIn(filtered) === "0.0.0.0") hit("Cloudflare", "Blocked as malware or phishing by Cloudflare's security DNS", "https://radar.cloudflare.com/domains/domain/" + encodeURIComponent(host), true);
    if (open && !result.ip) result.notes.push("This name does not resolve to an address at the moment");
    if (lists.phishing.has(host)) hit("OpenPhish", "Listed as an active phishing site", "https://openphish.com/", true);
  }
  // Big hosting providers put thousands of customers on one address, so a listed IP only counts against the extension
  // when its code names that IP directly.
  if (result.ip) {
    const ip = result.ip;
    const found: [boolean, string, string, string][] = [
      [lists.botnets.has(ip), "Feodo Tracker", "Listed as a botnet control server", `https://feodotracker.abuse.ch/browse/host/${ip}/`],
      [lists.hijacked.some((c) => inRange(ip, c)), "Spamhaus DROP", "In a network range run by criminals", "https://www.spamhaus.org/drop/"],
      [lists.reported.has(ip), "IPsum", "On three or more public blocklists", "https://github.com/stamparm/ipsum"],
    ];
    for (const [is, source, detail, link] of found) {
      if (!is) continue;
      if (literal || source !== "IPsum") hit(source, detail, link, source !== "IPsum");
      else result.notes.push(`Its server's address is on several public blocklists, which can be caused by other sites on the same server`);
    }
  }
  if (useQuota) {
    if (keys.VIRUSTOTAL_API_KEY && (await take("virustotal"))) {
      const data = await json(`https://www.virustotal.com/api/v3/${literal ? "ip_addresses" : "domains"}/${encodeURIComponent(host)}`, { "x-apikey": keys.VIRUSTOTAL_API_KEY });
      const stats = at(data, "data", "attributes", "last_analysis_stats");
      const malicious = number(at(stats, "malicious"));
      const vendors = malicious + number(at(stats, "suspicious")) + number(at(stats, "harmless")) + number(at(stats, "undetected"));
      const link = `https://www.virustotal.com/gui/${literal ? "ip-address" : "domain"}/${encodeURIComponent(host)}`;
      if (malicious) hit("VirusTotal", `${malicious} of ${vendors} security vendors call it malicious`, link, malicious >= 4);
      else if (vendors) result.notes.push(`None of ${vendors} security vendors on VirusTotal call it malicious`);
    }
    if (literal && keys.ABUSEIPDB_API_KEY && (await take("abuseipdb"))) {
      const data = await json(`https://api.abuseipdb.com/api/v2/check?ipAddress=${host}&maxAgeInDays=90`, { Key: keys.ABUSEIPDB_API_KEY });
      const score = number(at(data, "data", "abuseConfidenceScore"));
      const reports = number(at(data, "data", "totalReports"));
      if (score >= 25) hit("AbuseIPDB", `Abuse confidence ${score}%, from ${reports.toLocaleString("en-AU")} reports in 90 days`, `https://www.abuseipdb.com/check/${host}`, score >= 75);
      else if (data) result.notes.push(reports ? `${reports.toLocaleString("en-AU")} abuse reports in 90 days, with a low confidence of ${score}%` : "No abuse reports in 90 days on AbuseIPDB");
      const owner = at(data, "data", "isp");
      if (typeof owner === "string" && owner) result.notes.push(`Network run by ${owner.slice(0, 80)}`);
    }
    if (literal && keys.SHODAN_API_KEY && (await take("shodan"))) {
      const data = await json(`https://api.shodan.io/shodan/host/${host}?minify=true&key=${encodeURIComponent(keys.SHODAN_API_KEY)}`);
      const ports = at(data, "ports");
      const validPorts = Array.isArray(ports) ? [...new Set(ports.filter((p): p is number => typeof p === "number" && Number.isInteger(p) && p >= 1 && p <= 65_535))].slice(0, 12) : [];
      if (validPorts.length) result.notes.push(`Open ports seen by Shodan: ${validPorts.join(", ")}`);
    }
  }
  result.verdict = bad ? "malicious" : odd ? "suspicious" : result.ip ? "clean" : "unknown";
  return result;
}

export const MAX_HOSTS = 40;
/** How many hosts in one request may use the services with quotas. */
const WITH_QUOTA = 5;

export async function checkAddresses(wanted: Wanted[], keys: IntelKeys, take: Take, now = new Date()): Promise<AddressCheck[]> {
  if (!wanted.length) return [];
  const lists = await loadLists();
  const queue = [...wanted].sort((a, b) => b.interest - a.interest).slice(0, MAX_HOSTS);
  const paid = new Set(queue.slice(0, WITH_QUOTA).map((w) => w.host));
  const out: AddressCheck[] = [];
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let w = queue.shift(); w; w = queue.shift()) out.push(await checkOne(w, lists, keys, take, paid.has(w.host), now));
  }));
  return out;
}
