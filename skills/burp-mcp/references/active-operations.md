# Active operations and diagnostics

Read this reference only when the task requires target traffic, managed WebSockets, Collaborator activity, or Burp configuration changes.

## HTTP requests

Use Burp tools for authorized target traffic. If the required Burp path is unavailable, report the block instead of silently sending the request through a direct client.

Before sending, review the complete serialized request: destination, protocol, credentials, body, and expected effect. Remove unrequested assistant, model, vendor, tool, or assessment identifiers and unnecessary trace headers. Use ordinary minimal headers and field-compatible neutral values; do not silently change credentials or alter the source evidence.

- Replay an unchanged captured request with `replay_history_item` and a confirmed native Proxy ID. When it returns an `exchangeId`, read further response chunks with `get_captured_exchange_by_id`; do not replay the request to see more of the same response.
- For one explicit mutation, call `preview_request_mutation`, inspect the resulting request, and pass its `mutatedSha256` to `send_mutated_request` as `expectedRequestSha256`.
- For an explicitly constructed request, use `send_http1_request` or `send_http2_request` according to the live schema. HTTP/2 headers and body are separate arguments.
- For deliberate framing or line-ending tests, use `normalizeLineEndings: false` only when the connected schema supports it. This prevents MCP-side normalization but does not guarantee wire-byte identity because Montoya or Burp may still transform the message.
- To prepare manual work without sending, use `create_repeater_tab_from_history` or `send_history_item_to_intruder`. The latter prepares Intruder but does not start an attack.

Do not automatically retry a send after a timeout: the target may have received it. Reconcile captured traffic and the action log before deciding whether another send is justified. `responseReceived: false` means no response was captured, not that the target did not process the request. In that case, report the attempt and limitation without inventing a status or impact. A direct MCP response and a confirmed Proxy-history entry are separate evidence states.

## Managed WebSockets

Distinguish Proxy WebSocket history from sessions opened by this MCP server.

- `open_web_socket` sends a reviewed upgrade handshake and returns a managed `sessionId`.
- `send_web_socket_message` sends one reviewed TEXT or Base64-encoded BINARY frame.
- `replay_web_socket_message` sends one captured Proxy-history payload by native message ID; specify TEXT or BINARY because Proxy history does not expose the original frame type.
- Poll `get_web_socket_session_messages`, passing `nextAfterMessageId` back as `afterMessageId`. A non-zero `missedMessages` means frames were evicted before they were read, so do not present that sequence as complete. Close only the managed sessions covered by the task.

Respect payload bounds and direction safeguards. Do not infer TEXT/BINARY from printable content alone. Empty or truncated history does not prove that no activity occurred.

## Collaborator

`generate_collaborator_payload` creates a payload; `get_collaborator_interactions` polls DNS, HTTP, and SMTP interactions. Prefer polling with `payloadId`, which scopes results to that MCP-generated payload. Polling without it covers the Collaborator client managed by this extension, not every payload visible in Burp or created by other extensions.

Generating a payload does not authorize inserting or sending it. Preserve the payload ID, origin evidence, and correlation confidence. Repeated custom data can make attribution ambiguous; missing correlation does not prove the absence of an interaction. A DNS or HTTP callback alone does not automatically prove exploitability. Use a bounded observation window appropriate to the test.

Server/profile reconnects may reuse the Collaborator client while the same extension instance remains loaded, but extension reloads and Burp restarts have different persistence boundaries. Check the live tool description before promising access to earlier payloads.

## Configuration, logs, and version state

Use `get_mcp_diagnostics` to identify the loaded extension version (`server.extensionVersion`, from 1.15.4), endpoints, profile, and runtime state. Return only the diagnostic fields needed for the task.

Before changing settings, export the relevant scope with `output_project_options` or `output_user_options`. Apply the smallest necessary fragment through `set_project_options` or `set_user_options`, preserving the required top-level object and merge semantics from the live schema. Do not enable mutation tools or disable approvals merely to make a denied call succeed.

`get_mcp_action_log` is bounded local action metadata, not a complete HTTP evidence store. Detailed logging may include bounded arguments, configuration fragments, and errors. Credential filtering for configuration exports is not a general action-log sanitizer, and disabling detailed logging does not necessarily erase earlier entries.

After rebuilding or updating the extension, the client may need to reconnect before its schemas change. Keep these states distinct: source edited, JAR built, extension reloaded, MCP client reconnected, and tool visible in the current session. Do not reload automatically when doing so would discard in-memory observations needed by the task.
