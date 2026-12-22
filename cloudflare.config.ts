import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./worker/index.ts" with { type: "cf-worker" };

/**
 * Where this project is deployed. To run your own copy, create a Turnstile widget for your hostname, put its sitekey
 * here and store its secret on the Worker as TURNSTILE_SECRET. Sitekeys are public.
 */
const deployments: Record<string, { sitekey: string; domains?: string[] }> = {
  production: { sitekey: "0x4AAAAAAG8G9tL7PWoRiwN3", domains: ["fossick.middler.io"] },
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
      // The privacy promise is that lookups are not recorded, so request logging stays off.
      observability: { enabled: false },
      env: {
        PASSES: bindings.rateLimit({ namespace: "4108", simple: { limit: 10, period: 60 } }),
        LOOKUPS: bindings.rateLimit({ namespace: "4107", simple: { limit: 40, period: 60 } }),
        AREA: bindings.rateLimit({ namespace: "4110", simple: { limit: 160, period: 60 } }),
        EVERYONE: bindings.rateLimit({ namespace: "4109", simple: { limit: 600, period: 60 } }),
        POPULAR_SOURCE: bindings.text("https://raw.githubusercontent.com/jusso-dev/fossick/popular-data"),
        // Any other mode is local work and uses Cloudflare's public test keys, which the Worker refuses to honour on a
        // real hostname.
        TURNSTILE_SITEKEY: bindings.text(target?.sitekey ?? "1x00000000000000000000AA"),
        TURNSTILE_SECRET: target ? bindings.secret() : bindings.text("1x0000000000000000000000000000000AA"),
      },
    },
  };
});
