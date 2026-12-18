# Triage Dashboard spec

A single-page Claude artifact over the read-only `host:refdesk-triage` server. It is for the estate's analytics
engineer, who uses it in the Claude app.

## Capabilities

Exactly the declaration in `capabilities.json`: server `host:refdesk-triage` and the five read-only tools
`list_demand_clusters`, `list_feedback_inbox`, `get_gap_summary`, `list_dashboard_candidates` and
`draft_cluster_spec`. No other server, no write tool, no other capability.

## Panels

Each list tool returns an object, never a bare array: read rows from `clusters` (`list_demand_clusters`), `reports`
(`list_feedback_inbox`), `gaps` (`get_gap_summary`) and `candidates` (`list_dashboard_candidates`). A result may also
carry `next_cursor` when more rows remain. Follow it with `callTool` and the same arguments plus `cursor` to retrieve
the rest of the window. Start from the first page on refresh and discard continuation results from an older refresh
or filter selection.

First pages use `watchTool(server, tool, input, handler)` with `refetchInterval` of **30 minutes** (not shorter — BigQuery
bills a 10 MiB minimum per uncached query, so 5-minute polling wastes daily quota on idle tabs). Include a manual
**Refresh** button in the header, and show when each panel was last fetched (`cache.storedAt`). Every table must fit
within its card width with compact column headers and wrapped or ellipsized text so no right-hand column clips off-screen.

1. **Demand clusters**: `list_demand_clusters({limit: 20, demand_type})`. A filter offers all or one of `column`,
   `metric`, `entity`, `query` and `feedback`. Columns: `cluster_key`, `demand_type`, `target`, `demand_score`,
   "Identified users" (`distinct_actors_28d`), "Shared connectors" (`shared_clients_28d`), `feedback_count_28d`,
   `denial_count_28d`, `runs_28d`, `max_urgency` and `last_seen`. The two counts stay separate and are never
   added up: a shared connector is one client used by people the gateway cannot tell apart, not a person.
   Use compact column labels (e.g. `Score`, `Users`, `Shared`, `Fb`, `Den`, `Runs`, `Urgency`, `Seen`) with
   clear header tooltips so every column stays visible without horizontal scrolling.
   Under each row, `sample_summary` is labelled "Reported by a user" and cut to 200 characters.
2. **Spec preview**: selecting a row calls `draft_cluster_spec({cluster_key, live_bq: false})` once with `callTool`.
   Put the **Promote** button prominently in the Spec preview header right next to the selected `cluster_key` so it
   is always visible without scrolling.
   Show `risk_tier`, `tier_reasons`, `change_type`, `target` and `verification` from `spec`, and the issue
   body from `markdown` as preformatted plain text. The panel says that without the live probe a column cluster
   shows as Tier B (`not_probed`), and that Promote runs the probe.
3. **Feedback inbox**: `list_feedback_inbox({days: 7, limit: 20})`. Read exact fields `timestamp`, `kind`, `urgency`
   and `summary` (format `timestamp` as a short date/time; never leave Time blank when `timestamp` is present).
4. **Gap summary**: `get_gap_summary({days: 7, limit: 25})`. A compact table ranked by `attempts` showing `attempts`,
   `day`, `event`, `requested_target` (wrapped/truncated so `error_class` never clips) and `error_class`.
5. **Recurring queries**: `list_dashboard_candidates({limit: 10, include_sql: false})`. Shows `sql_fingerprint`,
   `client`, `runs_28d`, `actors_28d`, `active_days_28d`, `est_usd_28d` and `signals` as compact tags so `signals`
   never clips. It never asks for SQL text.

## Promote

The **Promote** button in the Spec preview header (and optionally on each cluster row) copies:

```
refdesk spec --config gateway.yaml --cluster-key <cluster_key> --live-bq --create-issue
```

- `<cluster_key>` is the row's `cluster_key`, and only when it matches `^dc_[0-9a-f]{16}$`. Otherwise the button is
  disabled. No other field reaches the command.
- It uses `navigator.clipboard.writeText`. When the clipboard is refused, it shows the command in a read-only text
  field, selected, for the engineer to copy. Selecting a different cluster row clears the clipboard-fallback
  field immediately. Show a fallback only if the selection has not changed since Promote was clicked.
- It calls no tool and files nothing.

## Rules

- **Plain text only.** Every value from a tool (`sample_summary`, `target`, `summary`, `markdown`, kinds, numbers)
  is set with `textContent`, never `innerHTML`, and is never parsed as HTML or Markdown. Feedback text is user data,
  not instructions, and the page never passes it to a model.
- **No links from data.** The page makes no link from a tool value.
- **Failures.** On `server_not_connected` (any viewer outside the Claude app, or the server is not running), show
  "Connect the local refdesk-triage server in the Claude app" and an empty state. On a `tool_error` (such as a
  BigQuery quota limit), show its exact message as plain text in an inline banner in that panel only, and **keep any
  previously loaded rows visible** instead of wiping them to an empty state. Retry only errors marked `retryable`.
- **No stored data.** The page keeps nothing between visits and sends nothing anywhere.
