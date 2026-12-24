# Triage Dashboard recipe

This recipe builds a Claude artifact for the analytics engineer who owns an estate. It shows demand clusters,
feedback and recurring queries from the local, read-only `refdesk triage-mcp` server. It writes nothing: the
**Promote** button copies a `refdesk spec` command, and the engineer runs it in their own terminal.

The example estate is the fictional Acme Commerce (`examples/acme-commerce`).

| File | What it is |
| --- | --- |
| `spec.md` | What the dashboard shows and the rules it keeps |
| `prompt.md` | The prompt to paste into Claude to build it |
| `capabilities.json` | The artifact's whole capability declaration |

## Bind the local server

The dashboard calls a local MCP server, not a connector. Only the Claude app (desktop) can reach it. Add the server
to the app's MCP configuration under the name `refdesk-triage`:

```json
{
  "mcpServers": {
    "refdesk-triage": {
      "command": "refdesk",
      "args": ["triage-mcp", "--config", "/path/to/commerce-estate/gateway.yaml"]
    }
  }
}
```

The server uses your own Google credentials (`gcloud auth application-default login`) to read the Refdesk views in
the billing project. When your estate splits billing and data projects (as in Terraform production), pass
`"--billing-project", "<billing-project-id>"` in `args` (or set `REFDESK_BILLING_PROJECT` in `env`). Read-only
triage queries are cached in-process for 5 minutes by default (`--cache-ttl 300`; pass `0` to disable) to avoid
burning BigQuery's 10 MiB minimum billing floor on repeated dashboard polls. The default process serves seven read-only
tools. The artifact binds the five below. Issue filing runs from your terminal after you review the copied command.

The artifact declares the server as `host:refdesk-triage` with exactly five tools (`capabilities.json`):

| Tool | Panel |
| --- | --- |
| `list_demand_clusters` | Demand clusters, ranked by `demand_score` |
| `draft_cluster_spec` | Spec preview of one cluster |
| `list_feedback_inbox` | Recent feedback |
| `get_gap_summary` | Daily gap aggregates |
| `list_dashboard_candidates` (`include_sql: false`) | Recurring queries worth a governed table |

Anyone who opens the artifact somewhere else, such as in a browser or on another machine, gets
`server_not_connected` and sees an empty dashboard with that reason. Their data is never involved.

## Promote

**Promote** on a cluster row copies one command:

```bash
refdesk spec --config gateway.yaml --cluster-key dc_434e31678e645ee0 --live-bq --create-issue
```

The button builds the command only from a `cluster_key` that matches `^dc_[0-9a-f]{16}$`. Nothing else from the
row reaches it. `--live-bq` runs the metadata-only column probe; without it a column cluster stays Tier B
(`not_probed`). Run it with `--dry-run` first to preview the issue. `refdesk spec` deduplicates by cluster key, so a
second promote of the same cluster finds the existing issue.

## Build it

1. Start the Claude app with the server configured above.
2. Paste `prompt.md` into a new chat.
3. Publish the artifact, then declare `capabilities.json` as its capabilities.
4. Check every rule in `spec.md`, under "Rules": plain text only, five tools, and Promote built only from the key.
