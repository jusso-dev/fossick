/** Classifies the outside addresses found in a package. */
import type { EndpointFlag } from "./types";

export const ANALYTICS_HOSTS = new Set([
  "google-analytics.com", "googletagmanager.com", "analytics.google.com", "mixpanel.com", "segment.io", "segment.com", "amplitude.com",
  "posthog.com", "sentry.io", "bugsnag.com", "datadoghq.com", "newrelic.com", "nr-data.net", "heap.io", "heapanalytics.com",
  "matomo.cloud", "plausible.io", "doubleclick.net", "branch.io", "appsflyer.com", "statsigapi.net", "launchdarkly.com",
]);
const RECORDING_HOSTS = new Set(["hotjar.com", "hotjar.io", "fullstory.com", "logrocket.com", "logrocket.io", "lr-ingest.io", "clarity.ms", "mouseflow.com", "smartlook.com", "inspectlet.com"]);
const TUNNEL_HOSTS = new Set(["ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "serveo.net", "localhost.run", "loca.lt", "localtunnel.me", "duckdns.org", "no-ip.org", "ddns.net", "hopto.org"]);
const PASTE_HOSTS = new Set(["pastebin.com", "paste.ee", "hastebin.com", "rentry.co", "ghostbin.com", "dpaste.org", "transfer.sh", "gist.githubusercontent.com", "raw.githubusercontent.com"]);
/** Addresses that show up in almost every bundle as namespaces, error help or licence links. */
const REFERENCE_HOSTS = new Set([
  "www.w3.org", "w3.org", "schema.org", "json-schema.org", "react.dev", "reactjs.org", "fb.me", "vuejs.org", "v3-migration.vuejs.org", "angular.io", "angular.dev",
  "developer.mozilla.org", "developer.chrome.com", "mozilla.org", "tools.ietf.org", "www.ietf.org", "opensource.org", "www.apache.org", "creativecommons.org",
  "feross.org", "lodash.com", "jquery.com", "jquery.org", "sizzlejs.com", "getbootstrap.com", "underscorejs.org", "momentjs.com", "npms.io", "npmjs.com", "www.npmjs.com",
  "stackoverflow.com", "en.wikipedia.org", "mathiasbynens.be", "mths.be", "bugs.chromium.org", "crbug.com", "bugzilla.mozilla.org", "ns.adobe.com", "purl.org", "xmlns.com",
  "openoffice.org", "sodipodi.sourceforge.net", "www.inkscape.org", "inkscape.org", "redux.js.org", "redux-toolkit.js.org", "mui.com", "radix-ui.com", "example.com", "www.example.com",
]);

const within = (host: string, set: Set<string>) => {
  let h = host;
  for (;;) {
    if (set.has(h)) return true;
    const dot = h.indexOf(".");
    if (dot < 0) return false;
    h = h.slice(dot + 1);
  }
};

const isIp = (h: string) => (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) && h.split(".").every((o) => Number(o) <= 255)) || h.startsWith("[");
const PRIVATE_IP = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

export const isRealHost = (h: string) =>
  isIp(h) ? !/^(127\.|0\.|\[::1?\])/.test(h) : h.length <= 253 && /^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(h) && !/\.(local|localhost|test|invalid|example|js|json|html|css|png|svg)$/.test(h);

/** Well-known public DNS services, often used to test whether the network is up. */
const PUBLIC_DNS = new Set(["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]);

export function assessHost(host: string): EndpointFlag[] {
  const flags: EndpointFlag[] = [];
  if (isIp(host) && !PUBLIC_DNS.has(host) && !PRIVATE_IP.test(host) && !host.startsWith("169.254.")) flags.push("raw-ip");
  if (host.startsWith("xn--") || host.includes(".xn--")) flags.push("punycode");
  if (within(host, ANALYTICS_HOSTS)) flags.push("analytics");
  if (within(host, RECORDING_HOSTS)) flags.push("session-recording");
  // The service's own site is not a tunnel. Someone's name under it is.
  if (within(host, TUNNEL_HOSTS) && !TUNNEL_HOSTS.has(host.replace(/^www\./, ""))) flags.push("tunnel");
  if (within(host, PASTE_HOSTS)) flags.push("paste");
  if (REFERENCE_HOSTS.has(host)) flags.push("reference");
  return flags;
}

export function assessUrl(url: string, host: string): EndpointFlag[] {
  const flags = assessHost(host);
  if (/^https?:\/\/((?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks|api\.telegram\.org\/bot|hooks\.slack\.com\/(?:services|workflows))/i.test(url)) flags.push("webhook");
  if (/^(http|ws):/i.test(url) && !flags.includes("reference") && !(isIp(host) && (PRIVATE_IP.test(host) || host.startsWith("169.254.")))) flags.push("insecure");
  return flags;
}
