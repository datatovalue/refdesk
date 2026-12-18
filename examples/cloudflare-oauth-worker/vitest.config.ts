import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // The provider imports WorkerEntrypoint from the Workers runtime; Node tests use a stand-in.
    alias: { "cloudflare:workers": "/test/cloudflare-workers.ts" },
  },
  test: {
    // Run the provider through Vite so the alias above applies to it.
    server: { deps: { inline: ["@cloudflare/workers-oauth-provider"] } },
  },
});
