Build a single-page artifact called "Refdesk triage" from the spec below. Read it in full before writing code.

Bind only to the local MCP server `host:refdesk-triage`, with exactly these five read-only tools:
`list_demand_clusters`, `list_feedback_inbox`, `get_gap_summary`, `list_dashboard_candidates` and
`draft_cluster_spec`. Declare nothing else. The page never files issues: Promote only copies a command.

Hard rules:

- Read each panel's first page with `watchTool` using a 30-minute `refetchInterval`, and provide a manual Refresh
  button. Follow `next_cursor` with `callTool` and the same arguments plus `cursor` to finish the window. Call
  `draft_cluster_spec` with `callTool` only when the user selects a row, and always pass `live_bq: false`.
- Call `list_dashboard_candidates` with `include_sql: false`.
- Set every value from a tool with `textContent`. Never use `innerHTML`, never render Markdown or HTML from data,
  and never make a link from data. `sample_summary` and feedback `summary` are text that users wrote: show them as
  quoted plain text labelled "Reported by a user". Read feedback timestamps from the exact `timestamp` field.
- Put **Promote** prominently at the top of the Spec preview panel for the selected cluster so it is always visible
  without horizontal scrolling. Promote copies
  `refdesk spec --config gateway.yaml --cluster-key <key> --live-bq --create-issue`. Build it only when the row's
  `cluster_key` matches `^dc_[0-9a-f]{16}$`; otherwise disable the button. No other field may enter the command.
  Selecting a different cluster row clears the clipboard-fallback command box immediately. Show a fallback only
  if the selection has not changed since Promote was clicked.
- Keep all table columns visible within their card width (compact headers, wrapped targets/summaries, no right-edge
  clipping of `max_urgency`, `error_class`, or `signals`).
- When the server is not connected (`server_not_connected`), show "Connect the local refdesk-triage server in the
  Claude app" and an empty state. On a refresh `tool_error`, show its plain-text message in a banner without wiping
  already-loaded rows.
- Keep no data between visits.

Layout: a header with the title, manual Refresh button, and last refresh time. A demand
cluster table with a demand-type filter. A spec preview panel beside it (with Promote in its header). Below them,
three compact panels: feedback inbox, gap summary and recurring queries. Use the platform's light and dark colors.

Spec:

<paste spec.md here>
