# Cisco AI Defense Intercept Plugin

The **AI Defense Intercept** plugin (`ai-defense-intercept`) intercepts AI/LLM and
[MCP](https://modelcontextprotocol.io/) traffic on Kong Gateway and submits prompts,
completions, and tool calls to **Cisco AI Defense** for inspection before allowing
them through. It blocks or forwards traffic based on the AI Defense verdict.

It operates in two phases:

- **Access phase** — inspects the client request (prompt / MCP tool call) before forwarding upstream.
- **Response phase** — inspects the upstream response (completion / MCP tool result) before returning it to the client.

## Integration modes

Cisco AI Defense integrates with Kong in two ways. This guide covers **API Intercept** mode (the
`ai-defense-intercept` plugin) in detail; **Gateway** mode needs no plugin at all (see
[Gateway Mode](#gateway-mode)).

| Mode | How traffic is inspected | Kong service `url` points to | Plugin required |
| --- | --- | --- | --- |
| **API Intercept** (this plugin) | Kong calls the AI Defense **inspection API** out-of-band, then blocks or forwards based on the verdict | your real LLM / MCP endpoint | `ai-defense-intercept` |
| **Gateway** | Inspection happens **inline** inside the AI Defense **gateway**, which proxies to the LLM / MCP server | the AI Defense **gateway endpoint** | none |

## How it works

The plugin captures the request and/or response, transforms it into the inspection
payload expected by AI Defense (per the configured profile), calls the AI Defense
inspection API, and enforces the verdict (`Allow` → forward, `Block` → block).

The plugin priority is **1000** (it runs early, after authentication plugins such as `key-auth`).

```mermaid
sequenceDiagram
    autonumber
    participant Client
    participant Kong as Kong Gateway<br/>ai-defense-intercept
    participant AID as Cisco AI Defense<br/>Inspection API
    participant Upstream as Upstream (LLM / MCP server)

    Client->>Kong: Request (prompt / MCP tools/call)
    Kong->>Kong: Build inspection payload (per profile)
    Kong->>AID: Inspect request
    AID-->>Kong: Verdict (Allow / Block)
    alt Block
        Kong->>Client: Block response (standard error envelope)
    else Allow
        Kong->>Upstream: Forward request
        Upstream-->>Kong: Response (completion / tool result)
        Kong->>Kong: Buffer + build inspection payload
        Kong->>AID: Inspect response
        AID-->>Kong: Verdict (Allow / Block)
        alt Block
            Kong->>Client: Block response (standard error envelope)
        else Allow
            Kong->>Client: Upstream response
        end
    end
```

### Profiles

The `profile` selects sensible payload defaults for the kind of traffic on the route.
An explicit `request_payload_mode` / `response_payload_mode` always overrides the profile default.

| Profile | Use case | Request payload | Response payload |
| --- | --- | --- | --- |
| `model` | OpenAI-compatible chat / Bedrock Converse | `chat_messages` | `chat_messages` |
| `mcp` | Model Context Protocol (JSON-RPC) | `raw_body` | `mcp_jsonrpc` |
| `custom` (default) | Anything else | `raw_body` | `inspection_envelope` |

Payload modes:

- **`chat_messages`** — extracts `{ "messages": [{ "role", "content" }] }` from OpenAI chat
  completions and Bedrock Converse (request and response shapes), normalizing multipart content.
  It also reads the Anthropic Messages API: the text of `tool_result` blocks is inspected, and an
  Anthropic reply (JSON or SSE stream) becomes one assistant message whose `tool_use` blocks are
  sent as OpenAI-style `tool_calls`. System messages are sent first, because AI Defense does not
  flag a conversation that ends on a system message. Routes with `check_response` ask the
  upstream for an uncompressed reply (`accept-encoding: identity`), so it can be inspected.
  `chat_messages_scope` and `max_message_bytes` limit how much is sent.
  Streamed replies (Anthropic Messages and OpenAI chat completions) are reassembled first, so AI Defense
  sees the reply text and tool calls rather than raw event-stream chunks.
- **`mcp_jsonrpc`** — sends the MCP JSON-RPC message. For **responses**, the plugin merges the
  originating request's `method` and `params` with the response `result`/`error`
  (`{ jsonrpc, id, method, params, result }`), because the AI Defense MCP inspector requires
  `method`/`params` for response inspection. Handles direct JSON-RPC and SSE-wrapped payloads.
- **`raw_body`** — sends the raw request/response body unchanged.
- **`inspection_envelope`** — wraps the body in a `tools/call` JSON-RPC envelope with configurable
  inspection name / payload field.

### MCP control-message bypass

MCP JSON-RPC handshake/control messages (`initialize`, `initialized`, `ping`,
`notifications/initialized`, `tools/list`, `resources/list`, `prompts/list`) carry no scannable
content, so the plugin **bypasses** inspection for them (and their responses) by default. Configure
via `mcp_bypass_control_methods` and `mcp_control_methods`.

### Verdict

The decision is driven by the AI Defense `action` field (`Allow` → allowed, `Block` → blocked,
`Redact` → see below), read from the top level or nested under `result`. A non-2xx response, transport failure, or
unparseable body is treated as an **operational error** (not a content verdict) and routed through
the fail-open / fail-closed path.

### Redact verdicts

AI Defense returns `Redact` when a privacy policy (PII, PHI, PCI or a custom data profile) is set to
redact. A Redact verdict is a content decision: it never counts toward the circuit breaker and is never
turned into a fail-open/fail-closed error.

- `redact_action: block` treats every Redact verdict exactly like Block.
- `redact_action: redact` (default) forwards the content with AI Defense's masks applied: each detected
  value is replaced by AI Defense's token, for example `Who is jean@email.com?` becomes
  `Who is [EMAIL]?`.

**How masks are applied.** AI Defense returns the messages it inspected with values replaced
(`redacted_content`) and the character positions it detected (`detected_spans`). The plugin checks that
the masked text is exactly the inspected text with tokens at reported positions, maps each mask back to
the string it came from in the original body, and rewrites only those JSON strings. Every other byte of
the body (other fields, message structure, `tool_use` / `tool_result` blocks, thinking blocks and their
signatures, images) is forwarded as received, and the same input always produces the same output.
For a message sent as several text parts, AI Defense returns either one masked entry per part or, in
some AI Defense builds, the parts flattened into one string joined by single spaces (with the detected
positions still given per part). The plugin accepts both forms and maps each mask back to its part; a
mask that covers the space between two parts blocks the request.

**Supported today:** `chat_messages` requests (OpenAI chat completions, Anthropic Messages, Bedrock
Converse): message text and the text inside Anthropic `tool_result` blocks; and `chat_messages` replies
in JSON (OpenAI chat completions, every choice; Anthropic Messages text blocks; Bedrock Converse text
parts) and event streams (Anthropic Messages, OpenAI chat completions). A redacted stream keeps its shape: the same events in the same
order, with only the text deltas that overlap a masked value edited (a value split across several deltas
is replaced in the first one and removed from the others, which may become empty). `message_start`,
`message_delta`, tool-use and thinking blocks, signatures, pings and error events pass through unchanged;
in OpenAI streams only `choices[].delta.content` is edited, and chunk metadata, role deltas, tool-call
fragments, `finish_reason`, usage chunks and `data: [DONE]` pass through unchanged. Tool calls are never masked: when a reply that contains tool calls needs redacting, AI Defense answers
Block instead of Redact, even when the detected values are only in the reply text, and the reply is blocked.
If AI Defense ever returns a Redact verdict whose masked message changes a tool call's name or arguments,
the plugin blocks (`tool_call_masked`) rather than forward the arguments unmasked. Event streams may end
lines with CRLF, LF or a lone CR; the line endings are kept.
Messages shortened by `max_message_bytes` have the inspected start and end masked; the middle, which AI
Defense never saw, is forwarded as received.

**MCP** (`profile: mcp`): AI Defense returns the whole JSON-RPC message with values masked. For a request
(for example `tools/call` arguments) the masked message must keep the same `id` and `method` and differ
only in strings that gained tokens; those strings are written into the original body. For a response
(`mcp_jsonrpc`), the masked `result` (or `error`) is put back into the server's reply, as plain JSON or as
an event stream with one message, keeping its framing. Masks AI Defense applied only to the request's
`params` (sent along for context) do not change the response. When the request itself was redacted, the
response check carries the masked `params` the server received, not the original values.

**`inspection_envelope`**: the body travels as one string argument of a `tools/call` message. For a
JSON object or array body, the masked argument must parse and differ from the original only in string
values that gained tokens (no key, value or type changed or removed); those strings are written into the
original body. Any other body is replaced by the masked argument when it is the original with substrings
replaced by tokens. Masks in the arguments the plugin adds (`path`, `method`, `tr_id`, ...) are ignored,
since they are not forwarded; they must keep their structure.

**Which payload modes apply masks:**

| Payload mode | Redact verdict |
| --- | --- |
| `chat_messages` (request and response) | Masks applied in place |
| `raw_body` request on `profile: mcp` / `mcp_jsonrpc` response | Masks applied (MCP) |
| `inspection_envelope` (request and response) | Masked body forwarded |
| `raw_body` on routes that are not `profile: mcp` | Blocked |

For `raw_body` on routes that are not `profile: mcp`, the body goes to AI Defense as-is, and the chat
inspection endpoint answers with its own normalised message list (role and content only), not the body.
The plugin has no way to put the masked text back without dropping fields such as `model` or
`max_tokens`, so a Redact verdict there blocks. Use `chat_messages` for chat-shaped bodies (OpenAI,
Anthropic, Bedrock), `profile: mcp` for MCP, or `inspection_envelope` for other text bodies; or set
`redact_action: block` to make the behavior explicit.

**Reply formats.** Masks are applied to OpenAI chat completions (JSON and stream), Anthropic Messages
(JSON and stream), Bedrock Converse (JSON) and single-message MCP replies. Formats the plugin does not
parse are inspected as raw text and a Redact verdict on them blocks (unless nothing in them was masked):

- Bedrock streamed replies (`ConverseStream`, `InvokeModelWithResponseStream`) use AWS's binary
  event-stream format (`application/vnd.amazon.eventstream`); the plugin sends the binary body as text,
  so they are not meaningfully inspected.
- The OpenAI Responses API (`output[]`; streamed as `response.output_text.delta` events) is not parsed,
  streamed or not.

**What is inspected, and therefore masked:**

- Message text (string content and `text` parts) and the text inside Anthropic `tool_result` blocks.
- Not inspected, passed through unchanged: images, audio, video and documents (Anthropic `image` /
  `document`, including inside `tool_result`; OpenAI `image_url` / `input_audio` / `file`; Bedrock
  `image` / `document` / `video`). This includes Anthropic plain-text documents (`source.type: "text"`),
  whose text is not inspected.
- A message with no text parts at all is inspected as its JSON-encoded `content` array (base64 data
  included, clipped to `max_message_bytes`); a Redact verdict that masks it blocks.
- The Anthropic top-level `system` field is not inspected.
- `thinking` and `redacted_thinking` blocks in Anthropic replies are not inspected, so they are never
  masked and pass through unchanged, in JSON and streamed replies. On current Claude models
  `thinking.display` defaults to `"omitted"`, so these blocks carry no readable text; with
  `display: "summarized"` they carry a summary that is not inspected. Clients must send thinking blocks
  back unmodified, so the plugin never edits them.

**MCP replies with several messages.** With MCP's streamable HTTP transport, a server may answer one
request with an event stream holding several JSON-RPC messages, for example `notifications/progress` or
`notifications/message` events followed by the result. Such a reply is **not inspected** today: the
plugin sends its messages to `/inspect/mcp` as a JSON array (each merged with the request's `method` and
`params`, which also overwrites a notification's own `method`), the endpoint accepts a single message, so
the call fails and the route's fail mode applies: blocked as unavailable with `fail_closed: true`,
forwarded **uninspected** with `fail_closed: false`, and counted toward the circuit breaker. A reply with
one message (plain JSON, or an event stream with one message) is inspected and masked normally.

**Gateway mode.** On routes where Kong forwards to the AI Defense Gateway instead of running this plugin,
redaction is handled (or not) by the AI Defense Gateway.

**Not supported:** remembering masks across requests (the plugin is stateless; use
`chat_messages_scope: all` to mask the whole history), restoring original values in replies, and changing
AI Defense's token format.

**When masks cannot be applied faithfully, the plugin blocks.** The standard block response
(`AI_DEFENSE_REQUEST_BLOCKED` / `AI_DEFENSE_RESPONSE_BLOCKED`, `block_status`, your error format) is
returned instead, whatever `fail_closed` says; a Redact verdict never produces a 502 and never forwards
content AI Defense asked to mask. Each such block is counted in
`kong_ai_defense_redaction_fallbacks_total{phase, reason}`, with `reason` one of:

| Reason | Meaning |
| --- | --- |
| `unsupported_mode` | The payload mode or reply format has no masking path. |
| `missing_redacted_content` / `invalid_redacted_content` | AI Defense sent no masked content, or content that is not a message list. |
| `shape_mismatch` | The masked messages do not match what was sent (count, roles, parts). |
| `alignment_failed` | The masked text is not the sent text with tokens at reported positions (includes a whole message replaced by `REDACTED`). |
| `unmapped_region` | A mask covers text the plugin added (the truncation marker, a join between two texts). |
| `unparsed_format` | A mask falls in content the plugin sent as raw or encoded text (a format it does not parse, a message with no text parts). |
| `structure_mismatch` | A masked MCP message or `inspection_envelope` JSON body differs in more than masked strings (id, method, keys, numbers). |
| `duplicate_key` | The body (or an event-stream line) is JSON with an object holding the same key twice. Parsers disagree on which occurrence counts, so a mask could miss the value the upstream reads. |
| `tool_call_masked` | The masked message changes a tool call (name or arguments); tool calls are forwarded as received. |
| `multi_message` | An MCP response event stream holding more than one message. |
| `invalid_output` | The rewritten body would not parse. |
| `internal_error` | Unexpected error while applying the masks. |

**Headers.** On a redacted request the upstream receives `x-ai-defense-request-decision: redact` and
`x-ai-defense-request-reason`; the client response carries `x-ai-defense-request-decision: redact`,
`x-ai-defense-request-categories` and `x-ai-defense-request-event-id`. A redacted reply keeps its status
and content type and carries `x-ai-defense-response-decision: redact`, `x-ai-defense-response-reason`,
`x-ai-defense-response-categories`, `x-ai-defense-response-event-id` and `x-ai-defense-transaction-id`.

**Multi-turn conversations and `chat_messages_scope`.** With `latest_turn`, only the newest turn is
inspected, so only the newest turn is masked. Agent clients such as Claude Code never see the masked
prompt and resend earlier turns as they first sent them, so a value masked on one request reaches the
upstream on the next. To redact the whole history, use `chat_messages_scope: all` on routes with a
Redact policy. This matters more on Claude models with preserved thinking (Opus 5.5, Sonnet 5.5,
Haiku 5.5, Fable 5.1/5.2): a thinking block is bound to the exact earlier messages it was produced with,
so a turn that was masked on one request and resent unmasked on the next can make the API reject the
request (400) or reason from outdated thinking. With `all`, earlier turns are masked again identically on
every request. The plugin logs a warning whenever it masks a request on a `latest_turn` route that left
earlier turns out.

### Resilience

- **Fail mode** — `fail_closed` (default `true`) blocks traffic when inspection is unavailable; set
  `false` to fail open (forward uninspected, with skip headers).
- **Retries** — `max_retries` retries transport-level callout failures (not HTTP status codes).
- **Circuit breaker** — after `circuit_breaker_failures` consecutive failures the plugin stops
  calling AI Defense for `circuit_breaker_cooldown_seconds` and applies the fail mode directly. A
  401/403 caused by a caller-supplied key (`defense_api_key_source_header`), or by a missing key, is
  the caller's problem and doesn't count, so one client can't open the breaker for everyone; a
  401/403 with the configured `defense_api_key` still counts. State is shared across workers through
  `shared_dict`; without it (dict not declared, or on Dedicated Cloud Gateways) each worker keeps its
  own.
- **Metrics** — when `metrics` is enabled, `kong_ai_defense_*` counters/histograms are published on
  Kong's bundled Prometheus exporter (`/metrics`).

## Configuration reference

| Parameter | Required | Default | Description |
| --- | :--: | --- | --- |
| `profile` | No | `custom` | `custom` \| `mcp` \| `model` — selects payload defaults. |
| `defense_url` | **Yes** | — | AI Defense inspection endpoint. Must be `https://`. |
| `defense_api_key` | No¹ | — | AI Defense API key. Encrypted + referenceable (use a Vault reference). |
| `defense_api_key_source_header` | No¹ | — | Header to read the AI Defense key from per request (stripped before upstream). |
| `defense_api_key_header` | No | `X-Cisco-AI-Defense-API-Key` | Header used to send the key to AI Defense. |
| `defense_headers` | No | `{}` | Extra headers sent to AI Defense. |
| `timeout` | No | `10000` | Callout timeout (ms), 100–60000. |
| `fail_closed` | No | `true` | Block traffic when inspection is unavailable. |
| `block_status` | No | `400` | HTTP status for blocked/errored traffic, 400–599. |
| `client_error_format` | No | `generic` | Shape of the client-facing error body: `generic` \| `anthropic` \| `openai`. Only the body shape changes; `block_status` and headers are unaffected. |
| `error_template` | No | — | Fully custom client-facing error body. When set, overrides `client_error_format` (see [Custom error template](#custom-error-template)). |
| `error_content_type` | No | `application/json` | `Content-Type` returned with a rendered `error_template` (ignored when `error_template` is unset). |
| `check_request` | No | `true` | Inspect the request. |
| `check_response` | No | `true` | Inspect the response. |
| `redact_action` | No | `redact` | What a `Redact` verdict does: `redact` (apply AI Defense's masks) \| `block` (treat as Block). See [Redact verdicts](#redact-verdicts). |
| `request_payload_mode` | No | (profile) | `raw_body` \| `inspection_envelope` \| `chat_messages`. |
| `response_payload_mode` | No | (profile) | `raw_body` \| `inspection_envelope` \| `chat_messages` \| `mcp_jsonrpc`. |
| `chat_messages_scope` | No | `all` | `all` \| `latest_turn`. `chat_messages` requests only: `latest_turn` sends only the messages after the last assistant message (for agent clients that resend the whole conversation). |
| `max_message_bytes` | No | `0` | `chat_messages` only: longest content sent for one message or tool-call argument; longer text keeps its start and end around a truncation marker. `0` disables the limit. |
| `ssl_verify` | No | `true` | Verify the AI Defense TLS certificate. |
| `max_body_bytes` | No | `10485760` (10 MiB) | Maximum request/response bytes inspected. For requests, bounds file-backed body reads; `0` disables the plugin limit. |
| `max_retries` | No | `1` | Extra retries on transport callout failure, 0–5. |
| `keepalive_pool` | No | `10` | Keepalive connection pool size to AI Defense. |
| `circuit_breaker` | No | `true` | Enable the circuit breaker. |
| `circuit_breaker_failures` | No | `5` | Consecutive failures before opening, 1–1000. |
| `circuit_breaker_cooldown_seconds` | No | `30` | Open duration, 1–3600. |
| `metrics` | No | `true` | Publish `kong_ai_defense_*` via the bundled Prometheus plugin. |
| `shared_dict` | No | `ai_defense` | `lua_shared_dict` for cross-worker circuit-breaker state. If it isn't declared (or on Dedicated Cloud Gateways), the breaker is per worker and Kong logs a warning once per worker. |
| `mcp_bypass_control_methods` | No | `true` | Skip inspection for MCP control messages. |
| `mcp_control_methods` | No | (handshake list) | MCP methods treated as control messages. |
| `propagate_request_id` | No | `true` | Send the Kong request id to AI Defense and reflect it to the client. |
| `request_inspection_name` / `response_inspection_name` | No | `kong_request_inspection` / `kong_response_inspection` | Envelope inspection names (`inspection_envelope` mode). |
| `request_payload_field` / `response_payload_field` | No | `request` / `response` | Envelope payload field names (`inspection_envelope` mode). |

¹ At least one of `defense_api_key` or `defense_api_key_source_header` is required.

## Block / error response format

All plugin-generated responses use a consistent, versioned envelope. Detail stays in logs and
response headers; the body is intentionally generic so it never leaks inspection internals or
detected content to the caller.

```json
{
  "error": {
    "code": "AI_DEFENSE_RESPONSE_BLOCKED",
    "message": "Response blocked by Cisco AI Defense Policy.",
    "decision": "block",
    "phase": "response",
    "transaction_id": "a1b2c3d4-..."
  }
}
```

| `code` | `decision` | When |
| --- | --- | --- |
| `AI_DEFENSE_REQUEST_BLOCKED` / `AI_DEFENSE_RESPONSE_BLOCKED` | `block` | AI Defense returned `Block`. |
| `AI_DEFENSE_REQUEST_UNAVAILABLE` / `AI_DEFENSE_RESPONSE_UNAVAILABLE` | `error` | Fail-closed: inspection unavailable / errored. |
| `AI_DEFENSE_PAYLOAD_TOO_LARGE` | `error` | Body exceeds `max_body_bytes`. |

Response headers on every plugin-generated response:

| Header | Description |
| --- | --- |
| `x-ai-defense-decision` | `block` or `error` |
| `x-ai-defense-phase` | `request` or `response` |
| `x-ai-defense-categories` | Comma-separated triggering rulesets (e.g. `PII,Prompt Injection`), when available |
| `x-ai-defense-transaction-id` | Correlation id; matches the AI Defense / orchestrator logs |

AI Defense policy blocks and fail-closed response inspection errors use the configurable
`block_status` (default `400`). Request payload-size errors use `413`; other fail-closed request
inspection errors use `502`. Use `decision` / `code` — not status alone — to distinguish a policy
block from an inspection failure.

### Provider-native error shapes

Set `client_error_format` to return the block/error body in a shape a specific client already
understands, without changing `block_status` or the response headers:

| Value | Body shape |
| --- | --- |
| `generic` (default) | `{"error":{code,message,decision,phase,transaction_id,...}}` |
| `anthropic` | `{"type":"error","error":{"type","message"}}` (Anthropic Messages API) |
| `openai` | `{"error":{message,type,code}}` (OpenAI-compatible) |

### Custom error template

For full control over the client-facing block/error body — for example to match an internal error
contract or a gateway's house style — set `error_template`. When present it **overrides**
`client_error_format`: the string is rendered and returned verbatim with `error_content_type`
(default `application/json`).

Placeholders use `{{name}}` and are substituted from the current decision. Interpolated values are
JSON-escaped automatically when `error_content_type` is a JSON type, so free-form text stays valid
JSON. If rendering fails, the plugin falls back to the default (`client_error_format`) body.

| Placeholder | Value |
| --- | --- |
| `{{code}}` | Error code, e.g. `AI_DEFENSE_REQUEST_BLOCKED`. |
| `{{message}}` | Human-readable message. |
| `{{decision}}` | `block` or `error`. |
| `{{phase}}` | `request` or `response`. |
| `{{transaction_id}}` | Correlation id (matches AI Defense / orchestrator logs). |
| `{{event_id}}` | AI Defense event id, when available. |
| `{{categories}}` | Comma-separated triggering rulesets, when available. |
| `{{status}}` | The HTTP status being returned. |

Example — a flat, branded JSON error:

```yaml
plugins:
  - name: ai-defense-intercept
    config:
      defense_url: https://<your-tenant>.api.inspect.aidefense.aiteam.cisco.com/api/v1/inspect/chat
      error_content_type: application/json
      error_template: >-
        {"status":"blocked","provider":"cisco-ai-defense",
        "error_code":"{{code}}","phase":"{{phase}}","decision":"{{decision}}",
        "message":"{{message}}","transaction_id":"{{transaction_id}}",
        "event_id":"{{event_id}}","categories":"{{categories}}"}
```

A blocked request then returns (HTTP `block_status`):

```json
{
  "status": "blocked",
  "provider": "cisco-ai-defense",
  "error_code": "AI_DEFENSE_REQUEST_BLOCKED",
  "phase": "request",
  "decision": "block",
  "message": "Request blocked by Cisco AI Defense Policy.",
  "transaction_id": "ebd9623e-...",
  "event_id": "8dda428f-...",
  "categories": "SECURITY_VIOLATION,SAFETY_VIOLATION"
}
```

`error_template` is not limited to JSON — set `error_content_type` to `text/plain`, `text/html`,
etc. to return a non-JSON body (placeholders are then substituted without JSON escaping).

## Install

The plugin can be deployed three ways. For **production**, prefer the **custom Docker image**
(this repository's model — the plugin, and optionally the declarative config, are baked in and
immutable). Use the **volume mount** for local development.

### Prerequisites

- Kong Gateway 3.4 or later (this repo builds on `kong/kong-gateway:3.14`).
- Kong 3.9.2 and later can read file-backed request bodies through the PDK; older supported versions use a bounded read of Nginx's cached body file.
- A Cisco AI Defense inspection endpoint (`https://`) and API key.
- Network egress from Kong to the AI Defense endpoint.
- If you configure an Nginx `client_max_body_size` cap, keep it at least as high as the plugin's `max_body_bytes` limit.
- An `lua_shared_dict` named `ai_defense` for cross-worker circuit-breaker state
  (`KONG_NGINX_HTTP_LUA_SHARED_DICT="ai_defense 16m"`).

Copy the plugin folder `plugins/ai-defense-intercept/` (`handler.lua`, `schema.lua`, `redaction.lua`).
Since version 0.8.0 the plugin has a third file, `redaction.lua`; Kong fails to load the plugin without
it, so install the whole folder.

### Kong Self-Managed

You run and manage the Kong data planes yourself (your own Docker image or Kubernetes deployment).
Install the plugin on your data planes using one of the options below. For Kong-managed
**Dedicated Cloud Gateways** (Kong operates the data planes), use custom-plugin streaming instead —
see [Kong Dedicated Cloud Enterprise Gateway](#kong-dedicated-cloud-enterprise-gateway).

#### Kong Konnect control plane — upload the plugin schema (optional)

Only needed when your self-managed data planes attach to a **Konnect control plane**: the control
plane needs the schema to validate the plugin's config. Skip this for standalone Kong with no
Konnect control plane — the schema is baked into the image or provided via ConfigMap (Options 2
and 3).

```sh
export KONNECT_TOKEN="your-konnect-personal-access-token"
export CONTROL_PLANE_ID="your-control-plane-id"

curl -X POST \
  "https://us.api.konghq.com/v2/control-planes/${CONTROL_PLANE_ID}/core-entities/plugin-schemas" \
  -H "Authorization: Bearer ${KONNECT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"lua_schema\": $(jq -Rs '.' schema.lua)}"
```

#### Deployment options

Install the plugin files on your self-managed data planes one of three ways. For **production**,
prefer the custom Docker image (Option 2).

##### Option 1 — Docker with volume mount (development)

Mount the plugin source into a stock Kong Gateway image and enable it. Recommended for
**development only** (the plugin is mounted at runtime, not baked in).

```yaml
# docker-compose.yml
services:
  kong:
    image: kong/kong-gateway:3.14
    environment:
      KONG_PLUGINS: "bundled,ai-defense-intercept"
      KONG_NGINX_HTTP_LUA_SHARED_DICT: "ai_defense 16m"
    volumes:
      - ./plugins/ai-defense-intercept:/usr/local/share/lua/5.1/kong/plugins/ai-defense-intercept:ro
```

```bash
docker compose up -d
```

##### Option 2 — Custom Docker image (production, recommended)

Bake the plugin into the image so it is self-contained and reproducible:

```dockerfile
FROM kong/kong-gateway:3.14
USER root
COPY plugins/ai-defense-intercept /usr/local/share/lua/5.1/kong/plugins/ai-defense-intercept
RUN chown -R kong:kong /usr/local/share/lua/5.1/kong/plugins/ai-defense-intercept
USER kong
ENV KONG_PLUGINS=bundled,ai-defense-intercept
ENV KONG_NGINX_HTTP_LUA_SHARED_DICT="ai_defense 16m"
ENV KONG_NGINX_HTTP_CLIENT_MAX_BODY_SIZE=100m
```

```bash
docker build -f docker/Dockerfile -t <registry>/ai-defense-kong-plugin:<tag> .
docker push <registry>/ai-defense-kong-plugin:<tag>
```

This repository's [`docker/Dockerfile`](../docker/Dockerfile) additionally bakes the declarative
config as a template and renders secrets at startup — see the [README](../README.md).

##### Option 3 — Kubernetes

**Recommended:** deploy the custom image from Option 2 (plugin baked in):

```yaml
containers:
  - name: kong-gateway
    image: <registry>/ai-defense-kong-plugin:<tag>
    env:
      - name: KONG_PLUGINS
        value: "bundled,ai-defense-intercept"
      - name: KONG_NGINX_HTTP_LUA_SHARED_DICT
        value: "ai_defense 16m"
```

**Alternative — mount the plugin via a ConfigMap** (use a stock Kong image without rebuilding):

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: ai-defense-intercept-plugin
data:
  handler.lua: |
    # paste plugins/ai-defense-intercept/handler.lua contents here
  schema.lua: |
    # paste plugins/ai-defense-intercept/schema.lua contents here
  redaction.lua: |
    # paste plugins/ai-defense-intercept/redaction.lua contents here
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: kong
spec:
  template:
    spec:
      containers:
        - name: kong
          image: kong/kong-gateway:3.14
          env:
            - name: KONG_PLUGINS
              value: "bundled,ai-defense-intercept"
            - name: KONG_NGINX_HTTP_LUA_SHARED_DICT
              value: "ai_defense 16m"
          volumeMounts:
            - name: plugin
              mountPath: /usr/local/share/lua/5.1/kong/plugins/ai-defense-intercept
      volumes:
        - name: plugin
          configMap:
            name: ai-defense-intercept-plugin
```

#### Verify the plugin is loaded

```bash
# Plugin files present
docker exec <kong-container> ls -la /usr/local/share/lua/5.1/kong/plugins/ai-defense-intercept/
# Plugin enabled
docker exec <kong-container> printenv KONG_PLUGINS
# Plugin referenced in logs / Admin API
docker logs <kong-container> 2>&1 | grep -i "ai-defense-intercept"
curl -s http://localhost:8001/ | grep -o ai-defense-intercept   # Admin API (keep private)
```

You should see `handler.lua`, `schema.lua` and `redaction.lua`.

### Kong Dedicated Cloud Enterprise Gateway

Dedicated Cloud Gateway data planes are operated by Kong, so customers cannot install custom files
or build their own data-plane image. Instead, the plugin's schema and handler are uploaded to the
Konnect control plane as a **custom plugin**, and Konnect streams it to every data plane of that
control plane.

Custom plugins have tighter rules than plugins installed on disk:

- One `handler.lua` and one `schema.lua`, nothing else: no additional Lua modules, DAOs,
  migrations or custom Admin APIs.
- Kong documents a 100 KB upload limit for plugin files.
- No `init_worker` handler, no timers, no filesystem access.
- The handler runs in Kong's Lua sandbox (`untrusted_lua`), which allows only listed modules and
  APIs. Custom validation belongs in `handler.lua`, not in custom schema validation.
- A Konnect personal or system access token is needed to upload.

The plugin source has three files (`handler.lua`, `schema.lua`, `redaction.lua`) and is larger than
100 KB, so it can't be uploaded as is. Upload the **generated two-file build** instead.

#### Files to upload

`scripts/build_dcg.sh` turns the source into `dist/dcg/handler.lua` (with `redaction.lua` inlined)
and `dist/dcg/schema.lua`: comments, blank lines and indentation are removed, and the build proves
the compiled code is unchanged. This repository commits the result under `dist/dcg/`, so you can
upload those two files directly; CI checks they match the source. To rebuild after changing the
plugin (Docker required), and commit the result:

```sh
scripts/build_dcg.sh          # writes dist/dcg/ and prints the sizes
```

The build fails if either file, or the JSON upload body, would exceed 100,000 bytes, or if the code
uses anything Kong's `lax` sandbox doesn't allow.

#### Requirements

- **`KONG_UNTRUSTED_LUA=lax`** on the Dedicated Cloud Gateway. The default, `strict`, allows no
  network modules, so the plugin can't call AI Defense at all. `lax` applies to **every** custom
  plugin on that gateway, not only this one. Without it the plugin still loads, every inspection
  fails (so `fail_closed` decides), and Kong logs once per worker:
  `cannot load resty.http (...); on Konnect Dedicated Cloud Gateways set KONG_UNTRUSTED_LUA=lax`.
- Kong Gateway 3.9.2 or later (Kong then reads large request bodies itself; the sandbox has no file
  access).
- The AI Defense key comes from the caller: Dedicated Cloud Gateways only accept environment
  variables prefixed with `KONG_` or `OTEL_`, so use `defense_api_key_source_header` (below). The
  plugin removes that header before proxying to the LLM.

#### Upload

```sh
export KONNECT_TOKEN="your-konnect-personal-or-system-access-token"
export CONTROL_PLANE_ID="your-control-plane-id"

curl -X POST \
  "https://us.api.konghq.com/v2/control-planes/${CONTROL_PLANE_ID}/core-entities/custom-plugins" \
  -H "Authorization: Bearer ${KONNECT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$(jq -n \
        --rawfile handler dist/dcg/handler.lua \
        --rawfile schema dist/dcg/schema.lua \
        '{name: "ai-defense-intercept", handler: $handler, schema: $schema}')"
```

The Konnect UI and decK (`custom_plugins` entries with `name`, `handler` and `schema`) work too.

#### Configure

Enable the plugin on a service or route as in [Enable Cisco AI Defense Intercept](#enable-cisco-ai-defense-intercept),
with these settings:

```yaml
config:
  defense_api_key_source_header: X-Cisco-AI-Defense-API-Key   # callers send the AI Defense key
  fail_closed: true
  metrics: false            # the sandbox has no Prometheus exporter
```

Not available on Dedicated Cloud Gateways:

- **Cross-worker circuit breaker.** The sandbox has no `ngx.shared`, so `shared_dict` has no effect:
  each worker keeps its own breaker state (Kong logs this once per worker).
- **Plugin Prometheus metrics.** Decisions are still in the `x-ai-defense-*` headers and the logs.

#### Upgrades

Kong refuses to change a custom plugin's `schema` (or `name`) while plugin instances use it; the
`handler` can be updated in place. The generated `schema.lua` changes only when the schema code
changes (comments are stripped and it carries no version). When it does change, remove the plugin
from your services and routes, update the custom plugin, and add the plugin back.

The generated `handler.lua` starts with
`-- Generated by scripts/build_dcg.sh from ai-defense-intercept <version>`; stack traces from a
Dedicated Cloud Gateway refer to its line numbers.

This build was tested with Kong 3.14's custom-plugin loader locally, not on a
Dedicated Cloud Gateway.

## Enable Cisco AI Defense Intercept

Once installed, enable the plugin on a service or route. The only required setting is `defense_url`;
supply the AI Defense API key via `defense_api_key` (a Vault reference) or
`defense_api_key_source_header`. Pick the method that matches how you run Kong.

### Declarative (DB-less)

```yaml
plugins:
  - name: ai-defense-intercept
    config:
      profile: model
      defense_url: https://<your-ai-defense-host>/api/v1/inspect/chat
      defense_api_key_source_header: X-Cisco-AI-Defense-API-Key
      fail_closed: true
      check_request: true
      check_response: true
```

### Admin API (DB-backed Kong Gateway)

```sh
curl -X POST http://localhost:8001/services/<service>/plugins \
  --data "name=ai-defense-intercept" \
  --data "config.profile=model" \
  --data "config.defense_url=https://<your-ai-defense-host>/api/v1/inspect/chat" \
  --data "config.defense_api_key_source_header=X-Cisco-AI-Defense-API-Key"
```

### Kong Konnect

```sh
curl -X POST \
  "https://us.api.konghq.com/v2/control-planes/${CONTROL_PLANE_ID}/core-entities/plugins" \
  -H "Authorization: Bearer ${KONNECT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "ai-defense-intercept",
    "service": {"id": "YOUR_SERVICE_ID"},
    "config": {
      "profile": "model",
      "defense_url": "https://<your-ai-defense-host>/api/v1/inspect/chat",
      "defense_api_key_source_header": "X-Cisco-AI-Defense-API-Key"
    }
  }'
```

For the AI Defense key, prefer a Kong
[Vault reference](https://docs.konghq.com/gateway/latest/kong-enterprise/secrets-management/)
(`defense_api_key: "{vault://env/ai-defense-key}"`) or supply it per request via
`defense_api_key_source_header`. Never hardcode the key.

## Echo client headers back on the response

The plugin surfaces its own correlation id (`x-ai-defense-transaction-id`). If you also want
selected **client request headers reflected back on the response** — for example a session id or a
correlation id that an agent client sends on every request — that is a Kong concern, not a plugin
feature. A stock `post-function` on the same route echoes any headers you list, unchanged. Add the
header names you want reflected to `echo_headers`:

```yaml
plugins:
  - name: post-function
    config:
      header_filter:
        - |
          local echo_headers = {
            "x-session-id",
            "x-request-id",
            "x-correlation-id",
          }
          for _, name in ipairs(echo_headers) do
            local value = kong.request.get_header(name)
            if value then kong.response.set_header(name, value) end
          end
```

Notes:

- Use the `header_filter` phase (not `access`) so `kong.response.set_header` lands on the proxied
  upstream response; the request headers are still readable there.
- Requires `KONG_UNTRUSTED_LUA=on` (the serverless `post-function` plugin must be enabled).
- Headers are echoed **as-is**. List only headers that are safe to reflect — do not echo credential
  / authorization headers back to the client.

## Test

Allowed request (chat route):

```bash
curl -i http://localhost:8000/model/inspection \
  -H 'apikey: <client-key>' \
  -H 'content-type: application/json' \
  -H 'X-Cisco-AI-Defense-API-Key: <ai-defense-key>' \
  -d '{"messages":[{"role":"user","content":"What is 2+2?"}]}'
```

A request whose prompt violates policy returns the block envelope with HTTP `block_status`:

```json
{ "error": { "code": "AI_DEFENSE_REQUEST_BLOCKED", "message": "Request blocked by Cisco AI Defense Policy.", "decision": "block", "phase": "request", "transaction_id": "..." } }
```

## Observe

Logs (the plugin logs verdicts, categories, and the AI Defense response body on non-2xx):

```bash
# Docker
docker logs <kong-container> 2>&1 | grep -i "ai-defense-intercept"
# Kubernetes
kubectl logs -f deploy/ai-defense-kong-plugin | grep -i "ai-defense-intercept"
```

Correlate a client-visible `transaction_id` with the AI Defense / orchestrator logs to see the full
verdict (rulesets, scores).

Metrics: when `metrics` is enabled and the bundled `prometheus` plugin is on, `kong_ai_defense_*`
series appear on Kong's `/metrics` endpoint (decisions, errors, fail-mode, circuit-breaker events,
retries, callout latency). `kong_ai_defense_redaction_fallbacks_total{phase, reason}` counts Redact
verdicts that were blocked because the masks could not be applied; `reason` is a fixed code such as
`unsupported_mode` or `alignment_failed`.

## Limitations

- Response inspection requires response buffering (enabled automatically when `check_response` is true).
- Inspection callouts are synchronous, bounded by `timeout` (default 10s).
- `block_status` applies to both blocks and fail-closed errors; callers differentiate via `decision` / `code`.
- The response phase cannot change the HTTP status once response headers have been sent by the upstream in non-buffered paths.
- On Kong Konnect Dedicated Cloud Gateways the plugin needs `KONG_UNTRUSTED_LUA=lax`, and runs without a cross-worker circuit breaker or plugin metrics; see [Kong Dedicated Cloud Enterprise Gateway](#kong-dedicated-cloud-enterprise-gateway).

## Security considerations

- Store the AI Defense key in a Vault reference or inject it per request; never bake it into the image or config.
- Keep `ssl_verify: true` in production.
- Keep the Kong Admin API private (loopback / internal only); expose only the proxy port.
- Review blocked traffic and circuit-breaker events; alert on elevated `ai_defense_errors_total` / `ai_defense_fail_mode_total`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Plugin not loading | `docker exec <kong> ls /usr/local/share/lua/5.1/kong/plugins/ai-defense-intercept/`; confirm `KONG_PLUGINS` includes `ai-defense-intercept`. |
| Dedicated Cloud Gateway: every request fails closed, log says `cannot load resty.http` | Set `KONG_UNTRUSTED_LUA=lax` on the gateway. |
| Dedicated Cloud Gateway: updating the custom plugin is refused | The `schema` changed while plugin instances use it; remove the plugin from services/routes, update, re-add. |
| Everything returns the block envelope | Inspection is failing and `fail_closed=true`. Check logs for the AI Defense response body (now logged on non-2xx) and verify `defense_url` / key. |
| PII/violations not blocked | Confirm the content reaches the inspected payload (esp. MCP, where only the prompt string is scanned), and that the AI Defense **policy** for your tenant enforces (blocks) the ruleset rather than monitors it. |
| MCP response inspection 400 (`requires method and params`) | Ensure `response_payload_mode: mcp_jsonrpc` (the plugin merges request `method`/`params` into the response payload). |
| Reason shows only `Block` | Upgrade to the standardized error format; the triggering rulesets appear in `x-ai-defense-categories` / logs. |

## Gateway Mode

In gateway mode you do **not** run the inspection plugin. Instead, point the Kong service at the
**AI Defense gateway endpoint** for your connection — that is, replace the LLM / MCP endpoint with
its AI Defense gateway equivalent. The gateway inspects the traffic inline and forwards it to the
underlying model / MCP server.

You get the gateway endpoint (with your tenant id, connection id, and — for MCP — server id) from
the AI Defense console when you create a connection.

**LLM / model endpoint** — replace the model URL with the gateway URL:

```diff
- url: https://<your-llm-host>/openai/deployments/<deployment>/chat/completions
+ # Gateway: Kong -> AI Defense gateway -> model (inline inspection)
+ url: https://<ai-defense-gateway-host>/<tenant-id>/connections/<connection-id>/openai/deployments/<deployment>/chat/completions
```

**MCP endpoint** — replace the MCP server URL with the MCP gateway URL:

```diff
- url: https://<your-mcp-host>/mcp
+ # Gateway: Kong -> AI Defense MCP gateway -> MCP server (inline inspection)
+ url: https://<ai-defense-mcp-gateway-host>/mcp/tenant/<tenant-id>/connections/<connection-id>/server/<server-id>
```

Declarative example (gateway mode — note there is **no** `ai-defense-intercept` plugin):

```yaml
services:
  - name: model-gateway
    url: https://<ai-defense-gateway-host>/<tenant-id>/connections/<connection-id>/openai/deployments/<deployment>/chat/completions
    routes:
      - name: model-gateway-route
        paths:
          - /model/gateway
    # No ai-defense-intercept plugin: the AI Defense gateway inspects inline.

  - name: mcp-gateway
    url: https://<ai-defense-mcp-gateway-host>/mcp/tenant/<tenant-id>/connections/<connection-id>/server/<server-id>
    routes:
      - name: mcp-gateway-route
        paths:
          - /mcp/gateway
    # No ai-defense-intercept plugin: the AI Defense gateway inspects inline.
```

> **Which mode?** Use **gateway mode** when AI Defense should also broker the upstream connection
> (managed upstream credentials, connection-level policy) and you want the simplest Kong config —
> you only swap the URL. Use **API Intercept** when Kong must keep talking directly to your existing
> model / MCP endpoint and you want AI Defense to inspect without changing the upstream.

## Related resources

- [Repository README](../README.md) — build the custom image, run locally, deploy.
- [Cisco AI Defense](https://www.cisco.com/site/us/en/products/security/ai-defense/index.html)
