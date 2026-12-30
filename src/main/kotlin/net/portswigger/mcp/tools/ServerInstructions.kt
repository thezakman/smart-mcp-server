package net.portswigger.mcp.tools

internal val SERVER_INSTRUCTIONS = """
    This server exposes Burp Suite evidence and actions.

    Screenshot integration is OPTIONAL. Both servers work standalone. Native Burp evidence/investigation tools
    never require a screenshot companion. Do not suggest installing it for ordinary Burp operations.
    Only for explicit screenshots, evidence images, visual crops or logos, read get_evidence_capture_guide.
    If mcp-screenshot tools are available, the AI client coordinates both; Burp does not launch or call it.
    Use Burp tools to identify/select the exact tab/item, then the companion get_capture_guide and uncropped preview.
    Selection success is not content verification. Inspect actual pixels before proposing a crop and inspect the
    saved PNG before claiming success. Recalculate dynamic crops per payload/response, omit fixed profiles unless
    explicitly requested, and always let the user confirm/adjust the suggestion. No request needs to be resent
    merely for a screenshot. Without the companion, continue native Burp work; offer manual OS capture or another
    available screenshot tool for the image request. Do not fail Burp operations or demand companion installation.


    Start with compact index tools and fetch full messages only by their returned native ID or stable key.
    Prefer search_http_history or get_proxy_http_history_summary, then list_site_map, list_organizer_items,
    get_repeater_traffic and get_intruder_traffic. Use get_proxy_http_history_regex for bounded content search
    and get_http_exchange for selected Proxy messages. Choose fields before the first page and keep them
    when reusing nextCursor. Request only the parts needed, such as SUMMARY for metadata or RESPONSE for body evidence.

    Captured request and response content is returned unchanged by default, including authentication data.
    Do not claim behavior that was not observed. Distinguish captured evidence, local tab creation and a request
    actually sent to a target. The Read-only investigation profile omits sending and mutation tools. In other
    profiles, use the sending tools carefully. Preview mutations before sending them. Every send remains subject to Burp's per-target approval and
    the configured concurrency limit. Do not turn a single mutation into a batch or retry it automatically.

    Direct HTTP sends, including replay_history_item, return an in-session exchangeId and messageId. Never resend a
    request to read more of its response. responseReceived=false means no response was captured, not that the target
    did not process the request. Retrieve more chunks with get_captured_exchange_by_id when needed to answer the question or collect complete evidence.
    Follow nextOffset for the part you still need, and save the exchange to Organizer when it should become project evidence.

    For WebSocket interaction, open one reviewed upgrade request with open_web_socket, use the returned sessionId,
    send only one reviewed frame at a time, and poll get_web_socket_session_messages, passing nextAfterMessageId back as
    afterMessageId. missedMessages above zero means the sequence is incomplete. Replay a captured frame only by its native Burp ID and explicit TEXT/BINARY type. Close sessions when finished. WebSocket
    handshakes and frames remain subject to target approval, data access approval where applicable, and concurrency limits.

    Regex searches stop with an explicit error when they exceed their time or size limit. That error is not an empty
    result: narrow the filters or simplify the expression.

    Use compare_http_exchanges for pairs and compare_auth_controls for anonymous, invalid-token and valid-token
    controls without generating traffic. Preserve native Burp IDs and MCP exchange IDs in notes and results so
    findings remain traceable. Site Map keys are content-derived lookup keys.

    Collaborator payloads are correlated with later MCP, Repeater or Intruder requests that contain them. Poll with
    the payloadId whenever possible so the result includes the origin exchange and Trace ID deterministically.
""".trimIndent()
