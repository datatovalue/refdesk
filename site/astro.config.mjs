import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  site: "https://refdesk.dev",
  output: "static",
  integrations: [
    starlight({
      title: "refdesk",
      description:
        "Self-hosted, read-only BigQuery MCP gateway on Cloud Run with column policies, cost caps, shared metrics and a demand loop.",
      favicon: "/favicon.svg",
      // src/pages/404.astro is the branded, noindex not-found page for the whole site.
      disable404Route: true,
      head: [
        { tag: "meta", attrs: { property: "og:image", content: "https://refdesk.dev/og.png" } },
        { tag: "meta", attrs: { property: "og:image:width", content: "1200" } },
        { tag: "meta", attrs: { property: "og:image:height", content: "630" } },
        { tag: "meta", attrs: { name: "twitter:card", content: "summary_large_image" } },
      ],
      logo: {
        light: "./src/assets/logo-light.svg",
        dark: "./src/assets/logo-dark.svg",
        alt: "",
      },
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/datatovalue/refdesk",
        },
      ],
      customCss: ["./src/styles/starlight.css"],
      expressiveCode: {
        styleOverrides: {
          borderRadius: "6px",
          borderColor: "var(--sl-color-hairline-light)",
        },
      },
      sidebar: [
        {
          label: "Start",
          items: [
            { label: "Overview", slug: "docs" },
            { label: "Getting Started", slug: "docs/getting-started" },
            { label: "Connect a Client", slug: "docs/connect" },
            { label: "Architecture", slug: "docs/architecture" },
          ],
        },
        {
          label: "Configure",
          items: [
            { label: "Security & Cost Limits", slug: "docs/security-and-limits" },
            { label: "Authentication", slug: "docs/authentication" },
            { label: "Semantic Layer", slug: "docs/semantic-layer" },
          ],
        },
        {
          label: "Operate",
          items: [
            { label: "Feedback & Triage", slug: "docs/feedback-and-triage" },
            { label: "Demand & Factory", slug: "docs/demand-and-factory" },
            { label: "Deploy on GCP", slug: "docs/deploy-gcp" },
            { label: "Open Schemas", slug: "docs/schemas" },
          ],
        },
      ],
    }),
  ],
  vite: {
    plugins: [tailwindcss()],
  },
});
