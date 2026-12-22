/// <reference types="vitest/config" />
import { cloudflare } from "@cloudflare/vite-plugin";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Vitest runs the engine and the Worker handler directly, so it doesn't need the Workers runtime.
export default defineConfig(({ mode }) => ({
  plugins: [react(), ...(mode === "test" ? [] : [cloudflare()])],
  worker: { format: "es" as const },
  build: { target: "es2023" },
  test: { include: ["tests/**/*.test.ts"] },
}));
