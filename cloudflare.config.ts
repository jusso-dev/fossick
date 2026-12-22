import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./worker/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "fossick",
    compatibilityDate: "2026-12-01",
    entrypoint,
    // Only /api runs code. Everything else is a static file with the headers in public/_headers.
    assets: { runWorkerFirst: ["/api/*"], notFoundHandling: "404-page" },
    env: {
      LOOKUPS: bindings.rateLimit({ namespace: "4107", simple: { limit: 60, period: 60 } }),
    },
  },
});
