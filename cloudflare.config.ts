import { bindings, defineConfig, exports, triggers } from "cf/config";
import * as entrypoint from "./worker/index.ts" with { type: "cf-worker" };

/**
 * Where this project is deployed. To run your own copy, create a Turnstile widget for your hostname, put its sitekey
 * here and store its secret on the Worker as TURNSTILE_SECRET. Sitekeys are public.
 *
 * names turns on searching the Chrome Web Store by name. The Worker then keeps its own list of about 420,000 names in a
 * Durable Object, which writes more rows a day than Cloudflare's free plan allows.
 *
 * ai turns on AI reviews and address checks. It needs four more secrets: ANTHROPIC_API_KEY, which spends money up to
 * DAILY_BUDGET in worker/budget.ts, and ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY and SHODAN_API_KEY.
 */
const deployments: Record<string, { sitekey: string; domains?: string[]; names?: true; ai?: true }> = {
  production: { sitekey: "0x4AAAAAAG8G9tL7PWoRiwN3", domains: ["fossick.middler.io"], names: true, ai: true },
  yuma: { sitekey: "0x4AAAAAAG8G8HArvDwNiQ5a" },
};

export default defineConfig(({ mode }) => {
  const target = deployments[mode ?? "production"];
  return {
    worker: {
      name: "fossick",
      compatibilityDate: "2026-12-01",
      entrypoint,
      // Only /api runs code. Everything else is a static file with the headers in public/_headers.
      assets: { runWorkerFirst: ["/api/*"], notFoundHandling: "404-page" },
      ...(target?.domains ? { domains: target.domains } : {}),
      previewUrls: false,
      exports: { Catalogue: exports.durableObject({ storage: "sqlite" }), Ledger: exports.durableObject({ storage: "sqlite" }), Review: exports.durableObject({ storage: "sqlite" }) },
      ...(target?.ai ? { triggers: [triggers.scheduled({ schedule: "41 * * * *" })], limits: { cpuMs: 60_000 } } : {}),
      // The privacy promise is that lookups are not recorded, so request logging stays off.
      observability: { enabled: false },
      env: {
        PASSES: bindings.rateLimit({ namespace: "4108", simple: { limit: 10, period: 60 } }),
        LOOKUPS: bindings.rateLimit({ namespace: "4107", simple: { limit: 40, period: 60 } }),
        AREA: bindings.rateLimit({ namespace: "4110", simple: { limit: 160, period: 60 } }),
        EVERYONE: bindings.rateLimit({ namespace: "4109", simple: { limit: 600, period: 60 } }),
        POPULAR_SOURCE: bindings.text("https://raw.githubusercontent.com/jusso-dev/fossick/popular-data"),
        NAMES: bindings.text(!target || target.names ? "on" : "off"),
        // Any other mode is local work and uses Cloudflare's public test keys, which the Worker refuses to honour on a
        // real hostname.
        TURNSTILE_SITEKEY: bindings.text(target?.sitekey ?? "1x00000000000000000000AA"),
        ...(target?.ai ? { ANTHROPIC_API_KEY: bindings.secret(), ABUSEIPDB_API_KEY: bindings.secret(), VIRUSTOTAL_API_KEY: bindings.secret(), SHODAN_API_KEY: bindings.secret() } : {}),
        TURNSTILE_SECRET: target ? bindings.secret() : bindings.text("1x0000000000000000000000000000000AA"),
      },
    },
  };
});
