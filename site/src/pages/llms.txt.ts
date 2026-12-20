import type { APIRoute } from "astro";
import { getCollection } from "astro:content";

const SITE = "https://refdesk.dev";

const DOC_SECTIONS: ReadonlyArray<{ label: string; slugs: readonly string[] }> = [
  {
    label: "Start",
    slugs: ["docs", "docs/getting-started", "docs/connect", "docs/architecture"],
  },
  {
    label: "Configure",
    slugs: ["docs/security-and-limits", "docs/authentication", "docs/semantic-layer"],
  },
  {
    label: "Operate",
    slugs: ["docs/feedback-and-triage", "docs/demand-and-factory", "docs/deploy-gcp", "docs/schemas"],
  },
];

const SCHEMAS: ReadonlyArray<{ name: string; file: string; description: string }> = [
  {
    name: "Telemetry v1",
    file: "telemetry.v1.schema.json",
    description:
      "JSON Schema 2020-12 contract for stdout request, lookup, query, refusal, and feedback telemetry events.",
  },
  {
    name: "Feedback v1",
    file: "feedback.v1.schema.json",
    description: "CloudEvents 1.0 schema (dev.refdesk.feedback.v1) for user-confirmed report_feedback records.",
  },
  {
    name: "Ticket v1",
    file: "ticket.v1.schema.json",
    description:
      "Engineering ticket schema emitted by refdesk synth-ticket --format json and triage-mcp synthesize_ticket.",
  },
  {
    name: "Spec v1",
    file: "spec.v1.schema.json",
    description: "Identifier-only demand cluster specification schema emitted by refdesk spec and draft_cluster_spec.",
  },
  {
    name: "Shipped v1",
    file: "shipped.v1.schema.json",
    description: "Schema for shipped.yaml entries feeding list_tables.whats_new and refdesk notify-shipped.",
  },
];

export const GET: APIRoute = async () => {
  const entries = await getCollection("docs");
  const bySlug = new Map(entries.map((entry) => [entry.id.replace(/\/index$/, ""), entry]));
  const listed = new Set<string>();

  const lines: string[] = [
    "# Refdesk",
    "",
    "> Self-hosted, read-only BigQuery MCP gateway on Cloud Run with column policies, cost caps, shared metrics, feedback triage, and a demand loop.",
    "",
    `- [Refdesk](${SITE}/): Landing page and product overview for Refdesk.`,
  ];

  for (const section of DOC_SECTIONS) {
    lines.push("", `## ${section.label}`, "");
    for (const slug of section.slugs) {
      const entry = bySlug.get(slug);
      if (!entry) {
        throw new Error(`llms.txt: missing docs entry for slug "${slug}".`);
      }
      listed.add(slug);
      const description = (entry.data.description ?? "").trim();
      lines.push(`- [${entry.data.title}](${SITE}/${slug}/)` + (description ? `: ${description}` : ""));
    }
  }

  for (const slug of bySlug.keys()) {
    if (!listed.has(slug)) {
      throw new Error(`llms.txt: docs entry "${slug}" is not listed in DOC_SECTIONS.`);
    }
  }

  lines.push("", "## JSON Schemas", "");
  for (const schema of SCHEMAS) {
    lines.push(`- [${schema.name}](${SITE}/schemas/${schema.file}): ${schema.description}`);
  }
  lines.push("");

  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
