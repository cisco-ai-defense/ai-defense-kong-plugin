-- Copyright 2026 Cisco Systems, Inc. and its affiliates
--
-- Licensed under the Apache License, Version 2.0 (the "License");
-- you may not use this file except in compliance with the License.
-- You may obtain a copy of the License at
--
--     http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS,
-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
-- See the License for the specific language governing permissions and
-- limitations under the License.
--
-- SPDX-License-Identifier: Apache-2.0

local cjson = require "cjson.safe"
local redaction = require "kong.plugins.ai-defense-intercept.redaction"

local AiDefenseGuard = {
  VERSION = "0.8.3",
  PRIORITY = 1000,
}

-- Per-profile defaults for payload transformation modes. An explicit
-- request_payload_mode / response_payload_mode in the plugin config always
-- wins; these are only the fallback when the operator did not set one.
local PROFILE_PAYLOAD_DEFAULTS = {
  custom = {
    request_payload_mode = "raw_body",
    response_payload_mode = "inspection_envelope",
  },
  mcp = {
    request_payload_mode = "raw_body",
    response_payload_mode = "mcp_jsonrpc",
  },
  model = {
    request_payload_mode = "chat_messages",
    response_payload_mode = "chat_messages",
  },
}

local function resolve_payload_mode(conf, kind)
  local explicit = conf[kind .. "_payload_mode"]
  if explicit and explicit ~= "" then
    return explicit
  end

  local defaults = PROFILE_PAYLOAD_DEFAULTS[conf.profile] or PROFILE_PAYLOAD_DEFAULTS.custom
  return defaults[kind .. "_payload_mode"]
end

local function sanitize_header_value(value)
  if value == nil then
    return nil
  end

  value = tostring(value):gsub("[\r\n]", " ")
  if #value > 256 then
    return value:sub(1, 253) .. "..."
  end

  return value
end

local function route_name()
  local ok, route = pcall(kong.router.get_route)
  return ok and route and route.name or ""
end

local function service_name()
  local ok, service = pcall(kong.router.get_service)
  return ok and service and service.name or ""
end

-- Correlation id so an AI Defense verdict can be traced back to a Kong request.
-- Prefers Kong's request id (also surfaced as the Kong-Request-ID header),
-- falling back to the nginx request id.
local function request_id()
  local cached = kong.ctx.plugin.tr_id
  if cached and cached ~= "" then
    return cached
  end

  local id
  local ok, value = pcall(function()
    return kong.request.get_id()
  end)
  if ok and value and value ~= "" then
    id = value
  else
    id = ngx.var.request_id or "unknown"
  end

  kong.ctx.plugin.tr_id = id
  return id
end

local function profile_value(conf, model_value, mcp_value, custom_value)
  if conf.profile == "model" then
    return model_value
  end

  if conf.profile == "mcp" then
    return mcp_value
  end

  return custom_value
end

local function read_request_body_file(max_allowed_file_size)
  -- Kong's custom-plugin sandbox (Konnect Dedicated Cloud Gateways) exposes no
  -- file access. Kong 3.9.2+ reads spooled bodies in get_raw_body itself, so
  -- this fallback is only needed by older Kong outside the sandbox.
  if type(io) ~= "table" or type(io.open) ~= "function" then
    return nil, "request body is in a temporary file and file access is not available"
  end

  local ok, body_file = pcall(ngx.req.get_body_file)
  if not ok then
    return nil, "failed to locate cached request body: " .. tostring(body_file)
  end
  if not body_file then
    return nil, "request body was not available in memory or a temporary file"
  end

  local file, err = io.open(body_file, "rb")
  if not file then
    return nil, "failed to open cached request body: " .. tostring(err)
  end

  local size = file:seek("end")
  if not size then
    file:close()
    return nil, "failed to determine cached request body size"
  end
  if max_allowed_file_size > 0 and size > max_allowed_file_size then
    file:close()
    return nil, ("request body file too big: %d > %d"):format(size, max_allowed_file_size)
  end

  local position, seek_err = file:seek("set")
  if not position then
    file:close()
    return nil, "failed to rewind cached request body: " .. tostring(seek_err)
  end

  local body, read_err = file:read("*a")
  file:close()
  if not body then
    return nil, "failed to read cached request body: " .. tostring(read_err)
  end

  return body
end

local function get_request_body(conf)
  -- Kong normally reads the request body only from Nginx's in-memory client
  -- body buffer. Larger bodies spill to a temporary file, so pass the plugin's
  -- configured limit to let the PDK read that file as well. A limit of 0 is
  -- unlimited; the schema uses a finite default to bound Lua memory use.
  local max_allowed_file_size = conf.max_body_bytes or 0
  local ok, body, err = pcall(kong.request.get_raw_body, max_allowed_file_size)
  if not ok then
    return nil, body
  end

  -- Kong added native file-backed reads in 3.9.2. On older supported versions,
  -- get_raw_body() returns this buffer error; read Nginx's cached body file
  -- directly, enforcing the same configured size limit before allocating it.
  if not body and err
      and tostring(err):match("request body did not fit into client body buffer") then
    return read_request_body_file(max_allowed_file_size)
  end

  return body or "", err
end

local function get_response_body()
  local ok, body = pcall(kong.service.response.get_raw_body)
  if not ok then
    return nil, body
  end

  return body or "", nil
end

-- Returns the AI Defense key and where it came from: "request" (the caller's
-- defense_api_key_source_header), "config" (defense_api_key), or nil.
local function defense_api_key(conf)
  local ctx_key = kong.ctx.plugin.defense_api_key
  if ctx_key and ctx_key ~= "" then
    return ctx_key, "request"
  end

  if conf.defense_api_key and conf.defense_api_key ~= "" then
    return conf.defense_api_key, "config"
  end

  if conf.defense_api_key_source_header and conf.defense_api_key_source_header ~= "" then
    local key = kong.request.get_header(conf.defense_api_key_source_header)
    if key and key ~= "" then
      return key, "request"
    end
  end

  return nil
end

-- The verdict is driven solely by the AI Defense `action` field:
--   "Block" -> blocked, "Allow" -> allowed, "Redact" -> forward with AI
--   Defense's masks applied (see redaction_from_body).
-- The field may appear at the top level or nested under `result`.
-- Returns "allow", "block", "redact", or nil when no recognizable action is present.
local function action_from_body(body)
  if type(body) ~= "table" then
    return nil
  end

  if type(body.result) == "table" then
    local nested = action_from_body(body.result)
    if nested ~= nil then
      return nested
    end
  end

  local action = body.action
  if type(action) ~= "string" then
    return nil
  end

  action = action:lower()
  if action == "allow" then
    return "allow"
  end

  if action == "block" then
    return "block"
  end

  if action == "redact" then
    return "redact"
  end

  return nil
end

-- AI Defense reports span indexes as UInt64Value, which proto3 JSON may
-- encode as strings ("12"). Accept a non-negative integer in either form.
local function span_index(value)
  local n = tonumber(value)
  if n and n >= 0 and n == math.floor(n) then
    return n
  end
  return nil
end

-- The redaction data that accompanies a Redact verdict, read from the same
-- level that carried the action (`result` for MCP, top level for chat):
--   content: redacted_content, a JSON string (nil when absent)
--   spans:   detected_spans + detected_pii as { msg, part, s, e } (0-based
--            character offsets, end exclusive; part nil when not multipart)
local function redaction_from_body(body)
  local level = body
  if type(body) == "table" and type(body.result) == "table"
      and action_from_body(body.result) ~= nil then
    level = body.result
  end
  if type(level) ~= "table" then
    return { spans = {} }
  end

  local spans, seen = {}, {}
  for _, field in ipairs({ "detected_spans", "detected_pii" }) do
    if type(level[field]) == "table" then
      for _, sp in ipairs(level[field]) do
        if type(sp) == "table" then
          local msg = span_index(sp.message_index)
          local s, e = span_index(sp.start_index), span_index(sp.end_index)
          local part = sp.content_part_index ~= nil and span_index(sp.content_part_index) or nil
          local part_ok = sp.content_part_index == nil or sp.content_part_index == cjson.null or part ~= nil
          if msg and s and e and e > s and part_ok then
            local key = table.concat({ msg, part or "-", s, e }, ":")
            if not seen[key] then
              seen[key] = true
              spans[#spans + 1] = { msg = msg, part = part, s = s, e = e }
            end
          end
        end
      end
    end
  end

  local content = level.redacted_content
  return { content = type(content) == "string" and content or nil, spans = spans }
end

local function reason_from_body(body, fallback)
  if type(body) ~= "table" then
    return fallback
  end

  if type(body.result) == "table" then
    local nested = reason_from_body(body.result, nil)
    if nested ~= nil then
      return nested
    end
  end

  -- Only strings: a JSON-RPC error answer carries `error` as an object (its
  -- text is error.message), and a table would reach logs and headers as
  -- "table: 0x...".
  local err = body.error
  if type(err) == "table" then
    err = err.message
  end
  local candidates = { body.reason, body.message, body.category, err, body.action }
  for i = 1, 5 do -- not ipairs: any of these may be nil
    local value = candidates[i]
    if type(value) == "string" and value ~= "" then
      return value
    end
  end
  return fallback
end

-- AI Defense's event id (top level for chat, nested under `result` for MCP).
-- Captured even on allow so it isn't lost when policies run in monitor mode.
local function event_id_from_body(body)
  if type(body) ~= "table" then
    return nil
  end
  -- Only accept a non-empty string. JSON null decodes to a truthy cjson sentinel
  -- and non-scalar values are not header-safe, so ignore them and fall through
  -- to result.event_id rather than emitting a bad header / aborting the request.
  if type(body.event_id) == "string" and body.event_id ~= "" then
    return body.event_id
  end
  if type(body.result) == "table"
      and type(body.result.event_id) == "string" and body.result.event_id ~= "" then
    return body.result.event_id
  end
  return nil
end

-- Best-effort extraction of the triggering ruleset/category names from an AI
-- Defense verdict. The exact response shape can vary, so several common layouts
-- are checked. Returns a de-duplicated list (possibly empty). Used to populate
-- the x-ai-defense-categories header / logs; never the client body.
local function collect_violation_categories(body, verdict, acc, seen)
  acc = acc or {}
  seen = seen or {}

  if type(body) ~= "table" then
    return acc
  end

  -- Pattern A: ruleset_types = [{ name, response = { status } }]
  if type(body.ruleset_types) == "table" then
    for _, rs in ipairs(body.ruleset_types) do
      if type(rs) == "table" and type(rs.name) == "string" then
        local status = type(rs.response) == "table" and rs.response.status
        if status and tostring(status):lower() ~= "safe" and not seen[rs.name] then
          seen[rs.name] = true
          table.insert(acc, rs.name)
        end
      end
    end
  end

  -- Pattern B: classifications / categories = ["PII", ...] or [{ name }]
  for _, key in ipairs({ "classifications", "categories" }) do
    if type(body[key]) == "table" then
      for _, c in ipairs(body[key]) do
        local name
        if type(c) == "string" then
          name = c
        elseif type(c) == "table" then
          name = c.name or c.category or c.ruleset
        end
        if name and not seen[name] then
          seen[name] = true
          table.insert(acc, name)
        end
      end
    end
  end

  -- Pattern C: rules = [{ name/rule_name/ruleset, decision }] (block decisions;
  -- on a Redact verdict also the rules decided "redact", so the header names
  -- what was masked).
  if type(body.rules) == "table" then
    for _, r in ipairs(body.rules) do
      if type(r) == "table" then
        local name = r.name or r.rule_name or r.ruleset
        local decision = r.decision and tostring(r.decision):lower()
        local counted = decision == "block" or decision == "unsafe"
            or (verdict == "redact" and decision == "redact")
        if name and counted and not seen[name] then
          seen[name] = true
          table.insert(acc, name)
        end
      end
    end
  end

  -- Recurse into a nested result wrapper.
  if type(body.result) == "table" then
    collect_violation_categories(body.result, verdict, acc, seen)
  end

  return acc
end

-- Shared memory zone holding circuit-breaker state across workers. Falls back
-- to nil (per-worker breaker) when the operator did not declare the
-- lua_shared_dict, or when ngx.shared itself is unavailable (Kong's
-- custom-plugin sandbox, e.g. Konnect Dedicated Cloud Gateways), so the plugin
-- never hard-fails on a missing zone. Warns once per worker.
local shared_warned = false

local function shared_zone(conf)
  local name = conf.shared_dict
  if not name or name == "" then
    return nil
  end
  local shared = ngx.shared
  local zone = shared and shared[name] or nil
  if not zone and not shared_warned then
    shared_warned = true
    kong.log.warn("AI defense: shared dict '", name, "' ",
      shared and "is not declared" or "is not available (custom-plugin sandbox)",
      "; circuit breaker state is per worker")
  end
  return zone
end

-- Metrics are published through Kong's bundled Prometheus plugin: we register
-- our counters/histogram on the exporter's shared Prometheus instance, so they
-- show up on Kong's existing /metrics endpoint (prefixed with kong_).
--
-- Registration is lazy because this plugin's priority (1000) is higher than the
-- prometheus plugin (13), so the exporter may not be initialized yet during our
-- init_worker. We retry on each request until the instance is available, then
-- cache it per worker. All recording is best-effort and never affects traffic.
-- If the exporter module can't be loaded at all (Kong's custom-plugin sandbox
-- refuses it, e.g. on Konnect Dedicated Cloud Gateways), that won't change in
-- this worker: remember it, log once, and stop trying.
local prom_metrics
local prom_warn_logged = false
local prom_unavailable = false

local function ensure_metrics(conf)
  if not conf.metrics or prom_unavailable then
    return nil
  end

  if prom_metrics then
    return prom_metrics
  end

  local ok, exporter = pcall(require, "kong.plugins.prometheus.exporter")
  if not ok or type(exporter) ~= "table" or not exporter.get_prometheus then
    prom_unavailable = true
    kong.log.warn("AI defense: Prometheus exporter unavailable; plugin metrics disabled")
    return nil
  end

  local prometheus = exporter.get_prometheus()
  if not prometheus then
    if not prom_warn_logged then
      kong.log.warn("AI defense: Prometheus exporter not ready; metrics will ",
        "register once the bundled prometheus plugin is enabled and initialized")
      prom_warn_logged = true
    end
    return nil
  end

  local registered, m = pcall(function()
    return {
      decisions = prometheus:counter(
        "ai_defense_decisions_total",
        "AI Defense allow/block decisions",
        { "phase", "decision" }),
      errors = prometheus:counter(
        "ai_defense_errors_total",
        "AI Defense inspection errors (callout, non-2xx, unparseable)",
        { "phase" }),
      fail_mode = prometheus:counter(
        "ai_defense_fail_mode_total",
        "AI Defense fail-open/fail-closed outcomes when inspection is unavailable",
        { "phase", "mode" }),
      circuit = prometheus:counter(
        "ai_defense_circuit_events_total",
        "AI Defense circuit breaker events",
        { "event" }),
      redaction_fallbacks = prometheus:counter(
        "ai_defense_redaction_fallbacks_total",
        "Redact verdicts that could not be applied and were blocked instead",
        { "phase", "reason" }),
      retries = prometheus:counter(
        "ai_defense_callout_retries_total",
        "AI Defense inspection callout retries",
        { "phase" }),
      latency = prometheus:histogram(
        "ai_defense_callout_latency_ms",
        "AI Defense inspection callout latency in milliseconds",
        { "phase" },
        { 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000 }),
    }
  end)

  if not registered or type(m) ~= "table" then
    kong.log.err("AI defense: failed to register Prometheus metrics: ", tostring(m))
    return nil
  end

  prom_metrics = m
  kong.log.info("AI defense Prometheus metrics registered on Kong exporter")
  return prom_metrics
end

local function record_decision(conf, phase, decision)
  local m = ensure_metrics(conf)
  if m and m.decisions then
    m.decisions:inc(1, { phase, decision })
  end
end

local function record_error(conf, phase)
  local m = ensure_metrics(conf)
  if m and m.errors then
    m.errors:inc(1, { phase })
  end
end

local function record_fail_mode(conf, phase, mode)
  local m = ensure_metrics(conf)
  if m and m.fail_mode then
    m.fail_mode:inc(1, { phase, mode })
  end
end

local function record_circuit(conf, event)
  local m = ensure_metrics(conf)
  if m and m.circuit then
    m.circuit:inc(1, { event })
  end
end

local function record_redaction_fallback(conf, phase, reason)
  local m = ensure_metrics(conf)
  if m and m.redaction_fallbacks then
    m.redaction_fallbacks:inc(1, { phase, reason })
  end
end

local function record_retry(conf, phase)
  local m = ensure_metrics(conf)
  if m and m.retries then
    m.retries:inc(1, { phase })
  end
end

local function record_latency(conf, phase, elapsed_ms)
  local m = ensure_metrics(conf)
  if m and m.latency then
    m.latency:observe(elapsed_ms, { phase })
  end
end

-- Circuit breaker keyed by defense_url. When AI Defense produces repeated
-- failures the breaker "opens" for a cooldown window; while open we skip the
-- callout entirely and let the configured fail_closed/fail_open behavior apply.
-- Uses the shared zone when available (cluster-consistent per node) and falls
-- back to a per-worker table otherwise.
local cb_worker_state = {}

local function cb_key(conf)
  return conf.defense_url or "default"
end

local function circuit_is_open(conf)
  if not conf.circuit_breaker then
    return false
  end

  local key = cb_key(conf)
  local zone = shared_zone(conf)

  if zone then
    local open_until = zone:get("cb:open:" .. key)
    return open_until ~= nil and open_until > ngx.now()
  end

  local st = cb_worker_state[key]
  return st ~= nil and (st.open_until or 0) > ngx.now()
end

local function circuit_record_success(conf)
  if not conf.circuit_breaker then
    return
  end

  local key = cb_key(conf)
  local zone = shared_zone(conf)

  if zone then
    zone:delete("cb:fails:" .. key)
    zone:delete("cb:open:" .. key)
    return
  end

  cb_worker_state[key] = { failures = 0, open_until = 0 }
end

local function circuit_record_failure(conf)
  if not conf.circuit_breaker then
    return
  end

  local key = cb_key(conf)
  local threshold = conf.circuit_breaker_failures or 5
  local cooldown = conf.circuit_breaker_cooldown_seconds or 30
  local zone = shared_zone(conf)
  local failures

  if zone then
    failures = zone:incr("cb:fails:" .. key, 1, 0)
    if failures and failures >= threshold then
      zone:set("cb:open:" .. key, ngx.now() + cooldown, cooldown)
    end
  else
    local st = cb_worker_state[key] or { failures = 0, open_until = 0 }
    st.failures = (st.failures or 0) + 1
    failures = st.failures
    if failures >= threshold then
      st.open_until = ngx.now() + cooldown
    end
    cb_worker_state[key] = st
  end

  if failures and failures >= threshold then
    record_circuit(conf, "opened")
    kong.log.err(
      "AI defense circuit breaker OPEN",
      " url=", conf.defense_url,
      " failures=", failures,
      " cooldown_s=", cooldown
    )
  end
end

-- resty.http is loaded on first use, not when the module loads: Kong runs a
-- custom plugin's top level to validate it at upload time, and a control plane
-- validating under KONG_UNTRUSTED_LUA=strict would refuse the module. If the
-- data plane refuses it too (not lax), that won't change in this worker:
-- remember the error and log it once.
local http
local http_unavailable

local function http_module()
  if http then
    return http
  end
  if http_unavailable then
    return nil, http_unavailable
  end
  local ok, mod = pcall(require, "resty.http")
  if ok and type(mod) == "table" then
    http = mod
    return http
  end
  http_unavailable = "resty.http unavailable: " .. tostring(mod)
  kong.log.err("AI defense: cannot load resty.http (", tostring(mod), "); on Konnect ",
    "Dedicated Cloud Gateways set KONG_UNTRUSTED_LUA=lax")
  return nil, http_unavailable
end

local function call_defense(conf, body, phase)
  if body == nil or body == "" then
    body = "{}"
  end

  -- A gateway configuration problem, not an AI Defense failure: no callout is
  -- made and the circuit breaker is not touched.
  local http_lib, http_err = http_module()
  if not http_lib then
    return nil, "callout error: " .. http_err
  end

  if circuit_is_open(conf) then
    record_circuit(conf, "short_circuit")
    kong.log.warn("AI defense ", phase, " skipped: circuit breaker open url=", conf.defense_url)
    return nil, "circuit breaker open: AI defense temporarily unavailable"
  end

  local headers = {
    ["content-type"] = "application/json",
    ["x-ai-defense-phase"] = phase,
    ["x-kong-route"] = route_name(),
    ["x-kong-service"] = service_name(),
  }

  if conf.propagate_request_id then
    headers["x-ai-defense-transaction-id"] = request_id()
  end

  for name, value in pairs(conf.defense_headers or {}) do
    headers[name] = value
  end

  local api_key, api_key_source = defense_api_key(conf)
  if api_key and api_key ~= "" then
    headers[conf.defense_api_key_header] = api_key
  end

  kong.log.info(
    "AI defense ", phase, " inspection starting",
    " url=", conf.defense_url,
    " route=", headers["x-kong-route"],
    " service=", headers["x-kong-service"],
    " payload_bytes=", #body
  )

  local attempts = (conf.max_retries or 0) + 1
  local started_at = ngx.now()
  local res, err

  for attempt = 1, attempts do
    local httpc = http_lib.new()
    httpc:set_timeout(conf.timeout)

    res, err = httpc:request_uri(conf.defense_url, {
      method = "POST",
      body = body,
      headers = headers,
      ssl_verify = conf.ssl_verify,
      keepalive_timeout = 60000,
      keepalive_pool = conf.keepalive_pool or 10,
    })

    if res then
      break
    end

    if attempt < attempts then
      record_retry(conf, phase)
      kong.log.warn(
        "AI defense ", phase, " callout attempt ", attempt, "/", attempts,
        " failed, retrying: ", tostring(err)
      )
    end
  end

  local elapsed_ms = math.floor((ngx.now() - started_at) * 1000)
  record_latency(conf, phase, elapsed_ms)

  -- Transport failure (connection refused, timeout, TLS error, ...).
  if not res then
    circuit_record_failure(conf)
    kong.log.err(
      "AI defense ", phase, " inspection call failed",
      " elapsed_ms=", elapsed_ms,
      " error=", tostring(err)
    )
    return nil, "callout error: " .. tostring(err)
  end

  -- A non-2xx from the inspection API (e.g. 401/403 auth failure, 5xx) is an
  -- operational error, NOT a content decision. Surfacing it as a "block" would
  -- mask misconfiguration, so we route it through the fail-open/closed path
  -- and count it toward the circuit breaker. Exception: a 401/403 caused by a
  -- caller-supplied (or missing) key is that caller's problem; counting it
  -- would let one client open the breaker for everyone.
  if res.status < 200 or res.status >= 300 then
    local caller_key_error = (res.status == 401 or res.status == 403)
      and api_key_source ~= "config"
    if not caller_key_error then
      circuit_record_failure(conf)
    end
    -- Surface the inspection API's response body (truncated/sanitized): for a
    -- 400 this carries the validation error explaining why the payload was
    -- rejected, which is essential for diagnosing misconfiguration.
    kong.log.err(
      "AI defense ", phase, " inspection returned non-2xx",
      " status=", res.status,
      " elapsed_ms=", elapsed_ms,
      caller_key_error and " breaker=not_counted reason=caller_key" or "",
      " response_body=", sanitize_header_value(res.body)
    )
    return nil, "AI defense returned HTTP " .. tostring(res.status)
  end

  local parsed_body = cjson.decode(res.body or "")
  local action = action_from_body(parsed_body)
  local reason = reason_from_body(parsed_body, "no explicit action from AI defense")
  local categories = collect_violation_categories(parsed_body, action)
  local event_id = event_id_from_body(parsed_body)

  kong.log.info(
    "AI defense ", phase, " inspection completed",
    " status=", res.status,
    " elapsed_ms=", elapsed_ms,
    " response_bytes=", #(res.body or ""),
    " action=", tostring(action),
    " categories=", (#categories > 0 and table.concat(categories, ",") or "none"),
    " reason=", sanitize_header_value(reason)
  )

  if action then
    -- A Redact verdict is a content decision like Allow and Block, never an
    -- operational error, so it also resets the circuit breaker.
    circuit_record_success(conf)
    return {
      verdict = action,
      allowed = action == "allow",
      reason = reason,
      status = res.status,
      categories = categories,
      event_id = event_id,
      redaction = action == "redact" and redaction_from_body(parsed_body) or nil,
    }
  end

  -- 2xx but no usable verdict: the service is reachable but not returning a
  -- contract-compliant response. Treat as a failure for the breaker.
  circuit_record_failure(conf)
  return nil, "AI defense response missing recognizable action field"
end

local function jsonrpc_id(raw_body)
  local decoded = cjson.decode(raw_body or "")

  if type(decoded) == "table" and decoded.id ~= nil then
    return decoded.id
  end

  return 1
end

local function inspection_envelope(raw_body, name, payload_field, extra_arguments)
  local arguments = extra_arguments or {}
  arguments[payload_field] = raw_body or ""

  return cjson.encode({
    jsonrpc = "2.0",
    id = jsonrpc_id(raw_body),
    method = "tools/call",
    params = {
      name = name,
      arguments = arguments,
    },
  })
end

-- Provenance. Every text the chat builders send to AI Defense is also recorded
-- as segments (see redaction.lua): which original string each byte came from,
-- and where that string sits in the raw body (a JSON path, or a JSON path in
-- one data: line of an event stream). A Redact verdict is applied through this
-- record. Recording never changes what is sent.
local function new_track()
  return { origins = {} }
end

local function json_loc(path)
  return { kind = "json", path = path }
end

local function extend_path(path, ...)
  local out = {}
  for i, v in ipairs(path) do
    out[i] = v
  end
  for i = 1, select("#", ...) do
    out[#out + 1] = (select(i, ...))
  end
  return out
end

-- Register an original string and return segments covering it. Without a
-- track the segments are left unmapped.
local function origin_segs(track, text, loc)
  if type(text) ~= "string" or text == "" then
    return {}
  end
  if not track then
    return redaction.seg_literal(text)
  end
  local id = #track.origins + 1
  track.origins[id] = { text = text, loc = loc }
  return redaction.seg_origin(id, text)
end

-- The texts of an Anthropic tool_result block, in order. Its content is
-- either a string or an array of { type = "text", text = ... } parts.
-- Returns { { text, segs } } for non-empty texts; `base` is the block's path.
local function tool_result_texts(item, base, track)
  local out = {}
  local inner = item.content
  if type(inner) == "string" and inner ~= "" then
    out[#out + 1] = { text = inner, segs = origin_segs(track, inner, json_loc(extend_path(base, "content"))) }
  elseif type(inner) == "table" then
    for k, sub in ipairs(inner) do
      if type(sub) == "table" and type(sub.text) == "string" and sub.text ~= "" then
        out[#out + 1] = {
          text = sub.text,
          segs = origin_segs(track, sub.text, json_loc(extend_path(base, "content", k, "text"))),
        }
      end
    end
  end
  return out
end

-- Normalize a message "content" into a plain string. Handles:
--   * OpenAI string content
--   * Bedrock Converse / OpenAI / Anthropic multipart arrays: [{ text = "..." }, ...]
--   * Anthropic tool_result parts, whose text is nested one level down. This is
--     where tool output lands, file contents included, so it must be inspected.
-- Returns nil when no textual content can be extracted. Also returns the
-- string's segments (`base` is the content's path); text parts are joined
-- with "\n", and encoded content (no text parts) is unmapped.
local function normalize_content_tracked(content, base, track)
  if type(content) == "string" then
    return content, origin_segs(track, content, json_loc(base))
  end

  if type(content) == "table" then
    local pieces = {}
    for j, item in ipairs(content) do
      if type(item) == "table" and type(item.text) == "string" and item.text ~= "" then
        pieces[#pieces + 1] = origin_segs(track, item.text, json_loc(extend_path(base, j, "text")))
      elseif type(item) == "table" and item.type == "tool_result" then
        for _, t in ipairs(tool_result_texts(item, extend_path(base, j), track)) do
          pieces[#pieces + 1] = t.segs
        end
      end
    end

    if #pieces > 0 then
      local segs = redaction.seg_join(pieces, "\n")
      return redaction.seg_text(segs), segs
    end

    local ok, encoded = pcall(cjson.encode, content)
    if ok and encoded then
      return encoded, redaction.seg_literal(encoded)
    end
  end

  return nil, {}
end

local function normalize_content(content)
  return (normalize_content_tracked(content, {}, nil))
end

-- Keep the start and end of text within max_bytes. Both ends are kept because
-- an injection can sit at either: a pasted document's first line, or a
-- request appended after a long tool output. A cut never splits a UTF-8
-- character (AI Defense would receive invalid UTF-8). The cut points live in
-- redaction.clip_bounds so redaction can map positions back through them.
local clip = redaction.clip

-- Structured request content for AI Defense. Returns a plain string for string
-- content, or a typed parts array [{type="text",text=...}] for a multipart
-- message, so each text block stays a discrete content part instead of being
-- flattened into one string (a later injection is then not diluted by an
-- earlier benign part, e.g. Claude Code's system-reminder). The set of text
-- inspected is identical to normalize_content (message text + tool_result
-- text), clipped per part. Falls back to normalize_content's behaviour (encoded
-- content) when there is no discrete text, so coverage is unchanged.
--
-- Also returns the message kind ("string", "parts" or "fallback") and one
-- unit { sent, segs } per string or part sent. `base` is the content's path.
local function structured_content_tracked(content, max_bytes, base, track)
  if type(content) == "string" then
    if content == "" then
      return nil
    end
    local segs = redaction.seg_clip(origin_segs(track, content, json_loc(base)), max_bytes)
    local sent = redaction.seg_text(segs)
    return sent, "string", { { sent = sent, segs = segs } }
  end

  if type(content) ~= "table" then
    return nil
  end

  -- Collect the inspected text blocks in order (message text + tool_result
  -- text) - the same set normalize_content would gather.
  local texts = {}
  for j, item in ipairs(content) do
    if type(item) == "table" then
      if type(item.text) == "string" and item.text ~= "" then
        texts[#texts + 1] = {
          text = item.text,
          segs = origin_segs(track, item.text, json_loc(extend_path(base, j, "text"))),
        }
      elseif item.type == "tool_result" then
        for _, t in ipairs(tool_result_texts(item, extend_path(base, j), track)) do
          texts[#texts + 1] = t
        end
      end
    end
  end

  if #texts == 0 then
    -- No discrete text (e.g. a tool_use-only message): preserve
    -- normalize_content's fallback so inspection coverage does not change.
    local normalized = normalize_content(content)
    if type(normalized) == "string" and normalized ~= "" then
      local sent = clip(normalized, max_bytes)
      return sent, "fallback", { { sent = sent, segs = redaction.seg_literal(sent) } }
    end
    return nil
  end

  -- The byte budget is per MESSAGE, shared across all its parts - NOT per part.
  -- Applying the limit to each block independently would let N blocks produce
  -- up to N * max_bytes (e.g. two parallel tool_result values ~ 40 KB under a
  -- 20 KB limit), defeating the limit the Anthropic route sets to avoid
  -- oversized inspect/chat calls (which, with fail_closed:false, would forward
  -- uninspected). Account for the "\n" joins used when the parts are combined.
  local total = 0
  for i, t in ipairs(texts) do
    total = total + #t.text
    if i > 1 then
      total = total + 1
    end
  end

  if max_bytes and max_bytes > 0 and total > max_bytes then
    -- Over the shared budget: truncate the COMBINED message head+tail (so an
    -- injection at either end survives) and send it as one structured text
    -- part. Discreteness is dropped only when the message would otherwise blow
    -- the inspect limit.
    local pieces = {}
    for i, t in ipairs(texts) do
      pieces[i] = t.segs
    end
    local segs = redaction.seg_clip(redaction.seg_join(pieces, "\n"), max_bytes)
    local sent = redaction.seg_text(segs)
    return { { type = "text", text = sent } }, "parts", { { sent = sent, segs = segs } }
  end

  -- Within budget: keep each block as a discrete part so a later injection is
  -- not diluted by an earlier benign part.
  local parts, units = {}, {}
  for i, t in ipairs(texts) do
    parts[i] = { type = "text", text = t.text }
    units[i] = { sent = t.text, segs = t.segs }
  end
  return parts, "parts", units
end

local function structured_content(content, max_bytes)
  return (structured_content_tracked(content, max_bytes, {}, nil))
end

-- Tool calls go to AI Defense as OpenAI-style tool_calls, not as text. The
-- difference is not cosmetic: the same "rm -rf /" command is flagged as Tool
-- Exploitation in tool_calls and allowed when it appears as plain assistant
-- text. String input values are clipped individually so the arguments stay
-- valid JSON.
local function tool_call(id, name, input, max_bytes)
  local args
  if type(input) == "table" then
    local clipped = {}
    for k, v in pairs(input) do
      clipped[k] = clip(v, max_bytes)
    end
    args = cjson.encode(clipped) or "{}"
  else
    args = clip(tostring(input or ""), max_bytes)
  end

  return {
    id = id or "call",
    type = "function",
    ["function"] = { name = name or "tool", arguments = args },
  }
end

-- The assistant message AI Defense should see for an Anthropic reply: text
-- blocks as content, tool_use blocks as tool_calls. Thinking blocks are left
-- out; they are not output the user or a tool acts on.
-- block_segs[b], when given, holds the segments of content[b]'s text. Also
-- returns the content's unit { sent, segs }.
local function anthropic_assistant_message(content, max_bytes, block_segs)
  local texts, pieces, calls = {}, {}, {}
  for b, block in ipairs(content) do
    if type(block) == "table" then
      if block.type == "text" and type(block.text) == "string" and block.text ~= "" then
        table.insert(texts, block.text)
        table.insert(pieces, block_segs and block_segs[b] or redaction.seg_literal(block.text))
      elseif block.type == "tool_use" then
        table.insert(calls, tool_call(block.id, block.name, block.input, max_bytes))
      end
    end
  end

  if #texts == 0 and #calls == 0 then
    return nil
  end

  local message = { role = "assistant", content = clip(table.concat(texts, "\n"), max_bytes) }
  if #calls > 0 then
    message.tool_calls = calls
  end
  local segs = redaction.seg_clip(redaction.seg_join(pieces, "\n"), max_bytes)
  return message, { sent = message.content, segs = segs }
end

-- Reassemble a streamed Anthropic reply (text/event-stream) into the same
-- content blocks a non-streaming reply carries. Blocks arrive one at a time,
-- keyed by index: text as text_delta fragments, tool input as partial JSON
-- that is only parseable once the block is complete.
-- Also returns block_segs: for each text block in the result, the segments of
-- its fragments (content_block_start text, then each text_delta), located by
-- line number and JSON path.
local function anthropic_sse_content(raw_body, track)
  if type(raw_body) ~= "string" or not raw_body:find("message_start", 1, true) then
    return nil
  end

  local blocks, order = {}, {}
  for li, line in ipairs(redaction.sse_lines(raw_body)) do
    local _, data = redaction.sse_data(line.text)
    local event = data and data:find("%S") and cjson.decode(data)
    if type(event) == "table" and event.index ~= nil then
      local idx = event.index
      if event.type == "content_block_start" and type(event.content_block) == "table" then
        local cb = event.content_block
        blocks[idx] = { type = cb.type, id = cb.id, name = cb.name, text = { cb.text or "" }, json = {}, segs = {} }
        if type(cb.text) == "string" then
          blocks[idx].segs[1] = origin_segs(track, cb.text,
            { kind = "sse", line = li, path = { "content_block", "text" } })
        end
        table.insert(order, idx)
      elseif event.type == "content_block_delta" and blocks[idx] and type(event.delta) == "table" then
        local delta = event.delta
        if delta.type == "text_delta" and type(delta.text) == "string" then
          table.insert(blocks[idx].text, delta.text)
          table.insert(blocks[idx].segs, origin_segs(track, delta.text,
            { kind = "sse", line = li, path = { "delta", "text" } }))
        elseif delta.type == "input_json_delta" and type(delta.partial_json) == "string" then
          table.insert(blocks[idx].json, delta.partial_json)
        end
      end
    end
  end

  local content, block_segs = {}, {}
  for _, idx in ipairs(order) do
    local b = blocks[idx]
    if b.type == "text" then
      table.insert(content, { type = "text", text = table.concat(b.text) })
      block_segs[#content] = redaction.seg_concat(b.segs)
    elseif b.type == "tool_use" then
      local raw_input = table.concat(b.json)
      local input = raw_input ~= "" and cjson.decode(raw_input) or {}
      table.insert(content, { type = "tool_use", id = b.id, name = b.name, input = input or raw_input })
    end
  end
  return content, block_segs
end

-- Reassemble a streamed OpenAI chat completion (data: chunks with
-- choices[].delta) into one reply per choice: content fragments joined into
-- the text, tool_calls fragments joined per tool index. Returns nil when no
-- chunk carries a choices array. Each choice: { text, segs, tools = { { id,
-- name, arguments } } }, in ascending choice index; segs locate every content
-- fragment by line number and JSON path.
local function openai_sse_content(raw_body, track)
  if type(raw_body) ~= "string" then
    return nil
  end

  local choices, order, seen = {}, {}, false
  for li, line in ipairs(redaction.sse_lines(raw_body)) do
    local _, data = redaction.sse_data(line.text)
    local chunk = data and data:find("%S") and cjson.decode(data)
    if type(chunk) == "table" and type(chunk.choices) == "table" then
      seen = true
      for c, choice in ipairs(chunk.choices) do
        if type(choice) == "table" then
          local idx = tonumber(choice.index) or (c - 1)
          local st = choices[idx]
          if not st then
            st = { texts = {}, segs = {}, tools = {}, tool_order = {} }
            choices[idx] = st
            order[#order + 1] = idx
          end
          local delta = choice.delta
          if type(delta) == "table" then
            if type(delta.content) == "string" and delta.content ~= "" then
              st.texts[#st.texts + 1] = delta.content
              st.segs[#st.segs + 1] = origin_segs(track, delta.content,
                { kind = "sse", line = li, path = { "choices", c, "delta", "content" } })
            end
            if type(delta.tool_calls) == "table" then
              for t, tc in ipairs(delta.tool_calls) do
                if type(tc) == "table" then
                  local ti = tonumber(tc.index) or (t - 1)
                  local tool = st.tools[ti]
                  if not tool then
                    tool = { name = {}, args = {} }
                    st.tools[ti] = tool
                    st.tool_order[#st.tool_order + 1] = ti
                  end
                  if not tool.id and type(tc.id) == "string" and tc.id ~= "" then
                    tool.id = tc.id
                  end
                  local fn = tc["function"]
                  if type(fn) == "table" then
                    if type(fn.name) == "string" then
                      tool.name[#tool.name + 1] = fn.name
                    end
                    if type(fn.arguments) == "string" then
                      tool.args[#tool.args + 1] = fn.arguments
                    end
                  end
                end
              end
            end
          end
        end
      end
    end
  end

  if not seen then
    return nil
  end

  table.sort(order)
  local out = {}
  for _, idx in ipairs(order) do
    local st = choices[idx]
    table.sort(st.tool_order)
    local tools = {}
    for _, ti in ipairs(st.tool_order) do
      local tool = st.tools[ti]
      tools[#tools + 1] = { id = tool.id, name = table.concat(tool.name), arguments = table.concat(tool.args) }
    end
    out[#out + 1] = { text = table.concat(st.texts), segs = redaction.seg_concat(st.segs), tools = tools }
  end
  return out
end

-- Index of the first message in the latest turn: everything after the last
-- assistant message. If the conversation ends on an assistant message (a
-- prefill), that message alone is the turn.
local function latest_turn_start(messages)
  for i = #messages, 1, -1 do
    local m = messages[i]
    if type(m) == "table" and m.role == "assistant" then
      return i < #messages and i + 1 or i
    end
  end
  return 1
end

-- Builds the chat_messages inspection payload. Returns the encoded payload and
-- its provenance context:
--   { format, origins, messages = { { role, kind, units, source_index } } (in
--     payload order), scope_first, scope_excluded }
local function chat_messages_body(raw_body, default_role, opts)
  opts = opts or {}
  local max_bytes = opts.max_message_bytes or 0
  local decoded = cjson.decode(raw_body or "")
  local messages, meta = {}, {}
  local track = new_track()
  local ctx = { origins = track.origins, messages = meta, scope_first = 1, scope_excluded = false }

  local function single(format, message, unit)
    ctx.format = format
    meta[1] = { role = message.role, kind = "string", units = { unit }, source_index = 1,
      tool_calls = message.tool_calls }
    return cjson.encode({ messages = { message } }), ctx
  end

  -- Streamed Anthropic reply: not JSON, so it is recognised before decoding
  -- matters. Without this the whole event stream would be inspected as one
  -- blob of JSON fragments, with the text split across token-sized deltas.
  if decoded == nil then
    local content, block_segs = anthropic_sse_content(raw_body, track)
    local message, unit
    if content then
      message, unit = anthropic_assistant_message(content, max_bytes, block_segs)
    end
    if message then
      return single("anthropic_sse", message, unit)
    end

    -- Streamed OpenAI reply: inspected as the reply it carries (text and tool
    -- calls per choice), the same shape as a non-streamed one, instead of as
    -- raw chunks where values split across fragments go unseen.
    local choices = openai_sse_content(raw_body, track)
    for c, choice in ipairs(choices or {}) do
      local calls = {}
      for _, tool in ipairs(choice.tools) do
        local input = cjson.decode(tool.arguments)
        calls[#calls + 1] = tool_call(tool.id, tool.name ~= "" and tool.name or nil,
          type(input) == "table" and input or tool.arguments, max_bytes)
      end
      if choice.text ~= "" or #calls > 0 then
        local sent = clip(choice.text, max_bytes)
        local m = { role = "assistant", content = sent }
        if #calls > 0 then
          m.tool_calls = calls
        end
        table.insert(messages, m)
        table.insert(meta, { role = "assistant", kind = "string",
          units = { { sent = sent, segs = redaction.seg_clip(choice.segs, max_bytes) } }, source_index = c,
          tool_calls = m.tool_calls })
      end
    end
    if #messages > 0 then
      ctx.format = "openai_sse"
      return cjson.encode({ messages = messages }), ctx
    end
  end

  -- Request shape (OpenAI chat completions, Bedrock Converse and the Anthropic
  -- Messages API all use a top-level messages[] array; content may be a string
  -- or a parts array).
  if type(decoded) == "table" and type(decoded.messages) == "table" then
    local first = 1
    if opts.scope == "latest_turn" then
      first = latest_turn_start(decoded.messages)
    end
    ctx.scope_first = first
    ctx.scope_excluded = first > 1

    for i = first, #decoded.messages do
      local message = decoded.messages[i]
      if type(message) == "table" then
        -- Preserve each text block as a discrete content part (vs flattening to
        -- one string), so an injection in a later part is not diluted by an
        -- earlier benign part. Same inspected text set as before, clipped per
        -- part; plain-string content and the no-text fallback are unchanged.
        local content, kind, units = structured_content_tracked(message.content, max_bytes,
          { "messages", i, "content" }, track)
        if content ~= nil then
          local role = message.role or default_role or "user"
          table.insert(messages, { role = role, content = content })
          table.insert(meta, { role = role, kind = kind, units = units, source_index = i })
        end
      end
    end

    if #messages > 0 then
      -- System messages go first, other order preserved. AI Defense returns
      -- is_safe=true for a conversation that ENDS on a system message, even
      -- when the user message before it is a plain prompt injection, so a
      -- client could otherwise evade inspection by appending one. Claude Code
      -- does exactly that on every request, with its environment context.
      local ordered, ordered_meta = {}, {}
      for pass = 1, 2 do
        for i, m in ipairs(messages) do
          if (pass == 1) == (m.role == "system") then
            table.insert(ordered, m)
            table.insert(ordered_meta, meta[i])
          end
        end
      end
      ctx.format = "request"
      ctx.messages = ordered_meta
      return cjson.encode({ messages = ordered }), ctx
    end
  end

  -- Anthropic Messages response shape: top-level content[] of text and
  -- tool_use blocks.
  if type(decoded) == "table" and decoded.type == "message" and type(decoded.content) == "table" then
    local block_segs = {}
    for b, block in ipairs(decoded.content) do
      if type(block) == "table" and block.type == "text" and type(block.text) == "string" then
        block_segs[b] = origin_segs(track, block.text, json_loc({ "content", b, "text" }))
      end
    end
    local message, unit = anthropic_assistant_message(decoded.content, max_bytes, block_segs)
    if message then
      return single("anthropic_json", message, unit)
    end
  end

  -- OpenAI response shape: choices[].message.content
  if type(decoded) == "table" and type(decoded.choices) == "table" then
    for c, choice in ipairs(decoded.choices) do
      local message = type(choice) == "table" and choice.message or nil
      local content, segs
      if type(message) == "table" then
        content, segs = normalize_content_tracked(message.content, { "choices", c, "message", "content" }, track)
      end
      if type(content) == "string" and content ~= "" then
        local role = message.role or default_role or "assistant"
        local sent = clip(content, max_bytes)
        table.insert(messages, { role = role, content = sent })
        table.insert(meta, { role = role, kind = "string",
          units = { { sent = sent, segs = redaction.seg_clip(segs, max_bytes) } }, source_index = c })
      end
    end
    if #messages > 0 then
      ctx.format = "openai_json"
    end
  end

  -- Bedrock Converse response shape: output.message.content[].text
  if #messages == 0
      and type(decoded) == "table"
      and type(decoded.output) == "table"
      and type(decoded.output.message) == "table" then
    local message = decoded.output.message
    local content, segs = normalize_content_tracked(message.content, { "output", "message", "content" }, track)
    if type(content) == "string" and content ~= "" then
      local role = message.role or default_role or "assistant"
      local sent = clip(content, max_bytes)
      table.insert(messages, { role = role, content = sent })
      table.insert(meta, { role = role, kind = "string",
        units = { { sent = sent, segs = redaction.seg_clip(segs, max_bytes) } }, source_index = 1 })
      ctx.format = "bedrock_json"
    end
  end

  if #messages == 0 then
    local role = default_role or "assistant"
    local sent = clip(raw_body or "", max_bytes)
    table.insert(messages, { role = role, content = sent })
    meta[1] = { role = role, kind = "fallback", units = { { sent = sent, segs = redaction.seg_literal(sent) } },
      source_index = 1 }
    ctx.format = "fallback"
  end

  return cjson.encode({ messages = messages }), ctx
end

local function looks_like_json(value)
  if type(value) ~= "string" then
    return false
  end

  value = value:gsub("^%s+", "")
  return value:sub(1, 1) == "{" or value:sub(1, 1) == "["
end

-- The AI Defense MCP inspect endpoint requires `method` and `params` in the
-- body for response inspection, but an MCP JSON-RPC response only carries
-- `id` + `result`/`error`. Merge the originating request's method/params
-- (captured during the access phase) with the response result so the endpoint
-- receives {jsonrpc, id, method, params, result}.
local function merge_mcp_response(resp)
  local ctx = kong.ctx.plugin.mcp_request or {}

  local merged = {
    jsonrpc = "2.0",
    id = (type(resp) == "table" and resp.id) or ctx.id or 1,
  }

  if ctx.method ~= nil then
    merged.method = ctx.method
  end
  if ctx.params ~= nil then
    merged.params = ctx.params
  end

  if type(resp) == "table" then
    if resp.result ~= nil then
      merged.result = resp.result
    end
    if resp.error ~= nil then
      merged.error = resp.error
    end
  end

  return merged
end

local function mcp_jsonrpc_body(raw_body)
  -- Direct JSON-RPC object (a response carries jsonrpc/result/error).
  local decoded = cjson.decode(raw_body or "")
  if type(decoded) == "table"
      and (decoded.jsonrpc ~= nil or decoded.result ~= nil or decoded.error ~= nil) then
    return cjson.encode(merge_mcp_response(decoded))
  end

  -- SSE-wrapped JSON-RPC payload(s).
  local merged_items = {}
  for line in tostring(raw_body or ""):gmatch("([^\r\n]+)") do
    local data = line:match("^data:%s*(.+)$")
    if data and data ~= "[DONE]" and looks_like_json(data) then
      local item = cjson.decode(data)
      if type(item) == "table" then
        table.insert(merged_items, merge_mcp_response(item))
      end
    end
  end

  if #merged_items == 1 then
    return cjson.encode(merged_items[1])
  end

  if #merged_items > 1 then
    return cjson.encode(merged_items)
  end

  -- Nothing decodable: still emit request context so inspection has method/params.
  return cjson.encode(merge_mcp_response(decoded))
end

-- Capture the MCP JSON-RPC request's method/params/id so the response phase
-- can build a contract-compliant merged inspection payload.
local function capture_mcp_request(raw_body)
  local decoded = cjson.decode(raw_body or "")
  if type(decoded) == "table" and decoded.method ~= nil then
    kong.ctx.plugin.mcp_request = {
      method = decoded.method,
      params = decoded.params,
      id = decoded.id,
    }
  end
end

local DEFAULT_MCP_CONTROL_METHODS = {
  "initialize",
  "initialized",
  "ping",
  "notifications/initialized",
  "tools/list",
  "resources/list",
  "prompts/list",
}

-- When the request is an MCP JSON-RPC control/handshake message with no
-- scannable content, return its method name so the caller can bypass the
-- (wasteful) inspection callout. Returns nil otherwise.
local function mcp_control_method(conf, raw_body)
  if not conf.mcp_bypass_control_methods then
    return nil
  end

  local decoded = cjson.decode(raw_body or "")
  if type(decoded) ~= "table" then
    return nil
  end

  -- Only JSON-RPC payloads (single object) are eligible; batches/arrays and
  -- non-RPC bodies are always inspected.
  if decoded.jsonrpc == nil and decoded.method == nil then
    return nil
  end

  local method = decoded.method
  if type(method) ~= "string" then
    return nil
  end

  local control = conf.mcp_control_methods
  if not control or #control == 0 then
    control = DEFAULT_MCP_CONTROL_METHODS
  end

  for _, name in ipairs(control) do
    if name == method then
      return method
    end
  end

  return nil
end

-- The inspection payload for a request or response body, plus a context
-- describing it ({ mode = <payload mode>, ... }) for applying a Redact verdict.
local function request_inspection_body(conf, raw_body)
  local payload_mode = resolve_payload_mode(conf, "request")
  if payload_mode == "chat_messages" then
    local body, ctx = chat_messages_body(raw_body, "user", {
      scope = conf.chat_messages_scope,
      max_message_bytes = conf.max_message_bytes,
    })
    ctx.mode = payload_mode
    return body, ctx
  end

  if payload_mode == "raw_body" then
    return raw_body, { mode = payload_mode }
  end

  local inspection_name = profile_value(conf, "kong_model_request_inspection", conf.request_inspection_name, conf.request_inspection_name)
  local payload_field = profile_value(conf, "request", conf.request_payload_field, conf.request_payload_field)

  local envelope = inspection_envelope(raw_body, inspection_name, payload_field, {
    tr_id = conf.propagate_request_id and request_id() or nil,
    path = kong.request.get_path(),
    method = kong.request.get_method(),
  })
  return envelope, { mode = payload_mode, envelope = envelope, payload_field = payload_field }
end

local function response_inspection_body(conf, raw_body)
  local payload_mode = resolve_payload_mode(conf, "response")
  if payload_mode == "chat_messages" then
    local body, ctx = chat_messages_body(raw_body, "assistant", {
      max_message_bytes = conf.max_message_bytes,
    })
    ctx.mode = payload_mode
    return body, ctx
  end

  if payload_mode == "mcp_jsonrpc" then
    return mcp_jsonrpc_body(raw_body), { mode = payload_mode }
  end

  if payload_mode == "raw_body" then
    return raw_body, { mode = payload_mode }
  end

  local inspection_name = profile_value(conf, "kong_model_response_inspection", "kong_mcp_response_inspection", conf.response_inspection_name)
  local payload_field = profile_value(conf, "response", "response", conf.response_payload_field)

  local envelope = inspection_envelope(raw_body, inspection_name, payload_field, {
    tr_id = conf.propagate_request_id and request_id() or nil,
    upstream_status = kong.response.get_status(),
  })
  return envelope, { mode = payload_mode, envelope = envelope, payload_field = payload_field }
end

-- Standard client-facing error envelope. Detail (reason/categories) stays in
-- logs and headers; the body is intentionally generic to avoid leaking
-- inspection internals or detected content to the caller.
local function error_body(code, message, decision, phase, txn, event_id)
  return {
    error = {
      code = code,
      message = message,
      decision = decision,
      phase = phase,
      transaction_id = txn,
      event_id = event_id,
    },
  }
end

local function categories_header(categories)
  if type(categories) == "table" and #categories > 0 then
    return table.concat(categories, ",")
  end
  return nil
end

-- Map an HTTP status to an Anthropic Messages API error `type`. Used only when
-- client_error_format = "anthropic". Falls back to invalid_request_error so an
-- unmapped status still yields a schema-valid error object.
local ANTHROPIC_ERROR_TYPE = {
  [400] = "invalid_request_error",
  [401] = "authentication_error",
  [403] = "permission_error",
  [404] = "not_found_error",
  [413] = "request_too_large",
  [429] = "rate_limit_error",
  [500] = "api_error",
  [502] = "api_error",
  [529] = "overloaded_error",
}

-- Render the client-facing error body in the shape the caller's SDK expects.
-- "generic" (default) preserves the original envelope exactly, so existing
-- consumers (Bedrock, MCP, custom) are unaffected. "anthropic"/"openai" emit a
-- schema-valid error object so strict clients (e.g. Claude Code on the native
-- Anthropic API) can parse the block/fail response instead of treating it as a
-- malformed reply. Only the body shape changes; status and headers are set by
-- the callers and are unaffected.
local function client_error_payload(conf, status, code, message, decision, phase, txn, event_id, categories)
  local fmt = conf.client_error_format or "generic"

  if fmt == "anthropic" then
    local detail = message
    local cats = categories_header(categories)
    if cats then
      detail = detail .. " [" .. cats .. "]"
    end
    if event_id and event_id ~= "" then
      detail = detail .. " (event_id=" .. event_id .. ")"
    end
    return {
      type = "error",
      error = {
        type = ANTHROPIC_ERROR_TYPE[status] or "invalid_request_error",
        message = detail,
      },
    }
  end

  if fmt == "openai" then
    return {
      error = {
        message = message,
        type = "invalid_request_error",
        code = code,
      },
    }
  end

  -- Default: unchanged generic envelope.
  return error_body(code, message, decision, phase, txn, event_id)
end

-- Produce the client-facing error body. Returns (body, content_type):
--   * when error_template is set -> (rendered string, error_content_type)
--   * otherwise                  -> (client_error_payload table, nil) [unchanged]
-- Rendering substitutes {{placeholder}} tokens and, for JSON content types,
-- JSON-escapes each interpolated value so untrusted content (categories, etc.)
-- cannot break the JSON structure. Any failure falls back to the default body,
-- so a bad template never aborts traffic.
local function render_client_error(conf, status, code, message, decision, phase, txn, event_id, categories)
  local template = conf.error_template
  if not template or template == "" then
    return client_error_payload(conf, status, code, message, decision, phase, txn, event_id, categories), nil
  end

  local content_type = conf.error_content_type or "application/json"
  local is_json = content_type:lower():find("json", 1, true) ~= nil

  local ok, rendered = pcall(function()
    local function esc(value)
      value = value == nil and "" or tostring(value)
      if is_json then
        local encoded = cjson.encode(value)
        return encoded and encoded:sub(2, -2) or value
      end
      return value
    end

    local repl = {
      code = esc(code),
      message = esc(message),
      decision = esc(decision),
      phase = esc(phase),
      transaction_id = esc(txn),
      event_id = esc(event_id),
      categories = esc(categories_header(categories) or ""),
      status = esc(status),
    }

    return (template:gsub("{{([%w_]+)}}", function(key) return repl[key] end))
  end)

  if not ok or type(rendered) ~= "string" then
    kong.log.warn("AI defense: error_template render failed; using default error body: ", tostring(rendered))
    return client_error_payload(conf, status, code, message, decision, phase, txn, event_id, categories), nil
  end

  return rendered, content_type
end

local function block_request(conf, categories, event_id)
  local txn = conf.propagate_request_id and request_id() or nil
  local body, content_type = render_client_error(conf, conf.block_status, "AI_DEFENSE_REQUEST_BLOCKED",
    "Request blocked by Cisco AI Defense Policy.", "block", "request", txn, event_id, categories)
  local headers = {
    ["x-ai-defense-decision"] = "block",
    ["x-ai-defense-phase"] = "request",
    ["x-ai-defense-categories"] = categories_header(categories),
    ["x-ai-defense-transaction-id"] = txn,
    ["x-ai-defense-request-event-id"] = event_id,
  }
  if content_type then
    headers["content-type"] = content_type
  end
  return kong.response.exit(conf.block_status, body, headers)
end

local function fail_request_or_continue(conf, status, message, code)
  record_error(conf, "request")
  kong.log.err("AI defense request check failed (fail_closed=", tostring(conf.fail_closed), "): ", message)

  if conf.fail_closed then
    record_fail_mode(conf, "request", "closed")
    local txn = conf.propagate_request_id and request_id() or nil
    local public_message = "Cisco AI Defense request inspection unavailable."
    if code == "AI_DEFENSE_PAYLOAD_TOO_LARGE" then
      public_message = "Request body exceeds the configured inspection size limit."
    end
    local body, content_type = render_client_error(conf, status, code or "AI_DEFENSE_REQUEST_UNAVAILABLE",
      public_message, "error", "request", txn, nil, nil)
    local headers = {
      ["x-ai-defense-decision"] = "error",
      ["x-ai-defense-phase"] = "request",
      ["x-ai-defense-transaction-id"] = txn,
    }
    if content_type then
      headers["content-type"] = content_type
    end
    return kong.response.exit(status, body, headers)
  end

  record_fail_mode(conf, "request", "open")
  kong.service.request.set_header("x-ai-defense-request-decision", "skipped")
  kong.service.request.set_header("x-ai-defense-request-reason", sanitize_header_value(message))
end

local function set_blocked_response(conf, code, message, decision, categories, event_id)
  local txn = conf.propagate_request_id and request_id() or nil
  local rendered, content_type = render_client_error(conf, conf.block_status, code, message,
      decision, "response", txn, event_id, categories)
  local body
  if type(rendered) == "string" then
    body = rendered
  else
    body = cjson.encode(rendered)
        or '{"error":{"code":"' .. code .. '","decision":"' .. decision .. '","phase":"response"}}'
  end

  kong.response.set_status(conf.block_status)
  kong.response.set_header("content-type", content_type or "application/json")
  kong.response.set_header("x-ai-defense-decision", decision)
  kong.response.set_header("x-ai-defense-phase", "response")
  local cats = categories_header(categories)
  if cats then
    kong.response.set_header("x-ai-defense-categories", cats)
  end
  if event_id and event_id ~= "" then
    kong.response.set_header("x-ai-defense-response-event-id", event_id)
  end
  if txn then
    kong.response.set_header("x-ai-defense-transaction-id", txn)
  end
  kong.response.clear_header("content-length")
  kong.response.clear_header("content-encoding")

  local ok, err = pcall(kong.response.set_raw_body, body)
  if not ok then
    kong.log.err("could not replace blocked response body: ", err)
  end
end

local function fail_response_or_continue(conf, message, code)
  record_error(conf, "response")
  kong.log.err("AI defense response check failed (fail_closed=", tostring(conf.fail_closed), "): ", message)

  if conf.fail_closed then
    record_fail_mode(conf, "response", "closed")
    local public_message = "Cisco AI Defense response inspection unavailable."
    if code == "AI_DEFENSE_PAYLOAD_TOO_LARGE" then
      public_message = "Response body exceeds the configured inspection size limit."
    end
    set_blocked_response(conf, code or "AI_DEFENSE_RESPONSE_UNAVAILABLE",
      public_message, "error", nil)
    return
  end

  record_fail_mode(conf, "response", "open")
  kong.response.set_header("x-ai-defense-response-decision", "skipped")
  kong.response.set_header("x-ai-defense-response-reason", sanitize_header_value(message))
end

-- Returns true when a configured max_body_bytes limit (>0) is exceeded.
local function body_too_large(conf, body)
  local limit = conf.max_body_bytes or 0
  return limit > 0 and body ~= nil and #body > limit
end

-- Chat body formats whose Redact verdicts are applied. The raw-body fallback
-- is listed too: a verdict that masks nothing in it forwards it unchanged,
-- and one that does is refused as "unparsed_format".
local REDACTABLE_CHAT_FORMATS = {
  request = true,
  anthropic_json = true,
  openai_json = true,
  bedrock_json = true,
  anthropic_sse = true,
  openai_sse = true,
  fallback = true,
}

-- Applies a Redact verdict to the body it was given for. Returns the new body
-- and { edits = n }, or nil and a reason code (a fixed word, safe to log and
-- to use as a metric label); the caller then blocks.
local function apply_redaction(conf, phase, raw_body, inspection_ctx, decision)
  local ctx = inspection_ctx
  if not ctx then
    return nil, "unsupported_mode"
  end

  if ctx.mode == "chat_messages" then
    if not REDACTABLE_CHAT_FORMATS[ctx.format] then
      return nil, "unsupported_mode"
    end
    return redaction.apply_chat(raw_body or "", ctx, decision.redaction)
  end

  -- MCP: the request (and a raw_body response) is one JSON-RPC message that AI
  -- Defense returns whole with values masked; an mcp_jsonrpc response was sent
  -- merged with the request's method/params, and its masked result goes back
  -- into the original response.
  if ctx.mode == "raw_body" and conf.profile == "mcp" then
    return redaction.apply_mcp_message(raw_body, decision.redaction)
  end
  if ctx.mode == "mcp_jsonrpc" and phase == "response" then
    return redaction.apply_mcp_response(raw_body, decision.redaction)
  end
  if ctx.mode == "inspection_envelope" then
    return redaction.apply_envelope(raw_body, ctx.envelope, ctx.payload_field, decision.redaction)
  end

  return nil, "unsupported_mode"
end

-- apply_redaction must never turn a Redact verdict into a 502 or forward
-- content AI Defense asked to mask, so an error inside it becomes a block.
-- Only the error's code location is logged: the message could quote content.
local function safe_apply_redaction(conf, phase, raw_body, inspection_ctx, decision)
  local ok, new_body, info = pcall(apply_redaction, conf, phase, raw_body, inspection_ctx, decision)
  if not ok then
    local where = tostring(new_body):match("^([^:]+:%d+):") or "unknown"
    kong.log.err("AI defense ", phase, " redaction raised an error at ", where)
    return nil, "internal_error"
  end
  if type(new_body) ~= "string" then
    return nil, type(info) == "string" and info or "internal_error"
  end
  return new_body, nil, type(info) == "table" and info or {}
end

local function redact_log_suffix(decision)
  return " categories=" .. (categories_header(decision.categories) or "none")
      .. " event_id=" .. tostring(decision.event_id)
end

-- Returns true when the request was blocked (the caller must stop), false
-- when the redacted request continues upstream.
local function redact_request(conf, decision, body, inspection_ctx)
  if conf.redact_action == "block" then
    record_decision(conf, "request", "block")
    kong.log.warn("AI defense request Redact verdict handled as block (redact_action=block)",
      redact_log_suffix(decision))
    block_request(conf, decision.categories, decision.event_id)
    return true
  end

  local new_body, reason, info = safe_apply_redaction(conf, "request", body, inspection_ctx, decision)
  if not new_body then
    record_decision(conf, "request", "block")
    record_redaction_fallback(conf, "request", reason)
    kong.log.warn("AI defense request redaction could not be applied (reason=", reason, "); blocking",
      redact_log_suffix(decision))
    block_request(conf, decision.categories, decision.event_id)
    return true
  end

  if new_body ~= body then
    kong.service.request.set_raw_body(new_body)
    -- The response check sends the request's params with the reply; send
    -- the masked ones the upstream received, not the original values.
    if kong.ctx.plugin.mcp_request then
      capture_mcp_request(new_body)
    end
  end
  record_decision(conf, "request", "redact")
  kong.log.info("AI defense request redacted edits=", tostring(info.edits or 0), redact_log_suffix(decision))

  -- With latest_turn, earlier turns were neither inspected nor masked. Agent
  -- clients resend them as they first sent them, so values masked on an earlier
  -- request can reach the upstream later, and a resent turn that no longer
  -- matches what the model saw can invalidate Claude's preserved thinking.
  if inspection_ctx and inspection_ctx.mode == "chat_messages" and inspection_ctx.scope_excluded then
    kong.log.warn("AI defense request redacted on a chat_messages_scope=latest_turn route: earlier turns ",
      "were not inspected and may be resent unmasked, which can also invalidate preserved thinking; ",
      "use chat_messages_scope=all to redact the whole conversation")
  end

  kong.service.request.set_header("x-ai-defense-request-decision", "redact")
  kong.service.request.set_header("x-ai-defense-request-reason", sanitize_header_value(decision.reason))
  kong.response.set_header("x-ai-defense-request-decision", "redact")
  local cats = categories_header(decision.categories)
  if cats then
    kong.response.set_header("x-ai-defense-request-categories", sanitize_header_value(cats))
  end
  if decision.event_id and decision.event_id ~= "" then
    kong.response.set_header("x-ai-defense-request-event-id", decision.event_id)
  end
  return false
end

local function redact_response(conf, decision, body, inspection_ctx)
  if conf.redact_action == "block" then
    record_decision(conf, "response", "block")
    kong.log.warn("AI defense response Redact verdict handled as block (redact_action=block)",
      redact_log_suffix(decision))
    return set_blocked_response(conf, "AI_DEFENSE_RESPONSE_BLOCKED", "Response blocked by Cisco AI Defense Policy.",
      "block", decision.categories, decision.event_id)
  end

  local new_body, reason, info = safe_apply_redaction(conf, "response", body, inspection_ctx, decision)
  if not new_body then
    record_decision(conf, "response", "block")
    record_redaction_fallback(conf, "response", reason)
    kong.log.warn("AI defense response redaction could not be applied (reason=", reason, "); blocking",
      redact_log_suffix(decision))
    return set_blocked_response(conf, "AI_DEFENSE_RESPONSE_BLOCKED", "Response blocked by Cisco AI Defense Policy.",
      "block", decision.categories, decision.event_id)
  end

  if new_body ~= body then
    kong.response.clear_header("content-length")
    local ok, err = pcall(kong.response.set_raw_body, new_body)
    if not ok then
      -- The masked body could not be set, so the original must not go out.
      local where = tostring(err):match("^([^:]+:%d+):") or "unknown"
      kong.log.err("AI defense could not replace the redacted response body at ", where)
      record_decision(conf, "response", "block")
      record_redaction_fallback(conf, "response", "internal_error")
      return set_blocked_response(conf, "AI_DEFENSE_RESPONSE_BLOCKED",
        "Response blocked by Cisco AI Defense Policy.", "block", decision.categories, decision.event_id)
    end
  end
  record_decision(conf, "response", "redact")
  kong.log.info("AI defense response redacted edits=", tostring(info.edits or 0), redact_log_suffix(decision))

  kong.response.set_header("x-ai-defense-response-decision", "redact")
  kong.response.set_header("x-ai-defense-response-reason", sanitize_header_value(decision.reason))
  local cats = categories_header(decision.categories)
  if cats then
    kong.response.set_header("x-ai-defense-response-categories", sanitize_header_value(cats))
  end
  if decision.event_id and decision.event_id ~= "" then
    kong.response.set_header("x-ai-defense-response-event-id", decision.event_id)
  end
  if conf.propagate_request_id then
    kong.response.set_header("x-ai-defense-transaction-id", request_id())
  end
end

function AiDefenseGuard:access(conf)
  if conf.defense_api_key_source_header and conf.defense_api_key_source_header ~= "" then
    kong.ctx.plugin.defense_api_key = kong.request.get_header(conf.defense_api_key_source_header)
    kong.service.request.clear_header(conf.defense_api_key_source_header)
  end

  if conf.propagate_request_id then
    kong.service.request.set_header("x-ai-defense-transaction-id", request_id())
  end

  -- MCP response inspection needs the request's method/params, so the body must
  -- be read even when request inspection itself is disabled.
  local need_mcp_request_ctx = conf.check_response
      and resolve_payload_mode(conf, "response") == "mcp_jsonrpc"

  -- Read the body once if inspection, MCP-bypass detection, or MCP response
  -- context capture needs it.
  local request_body, body_err
  if conf.check_request or conf.mcp_bypass_control_methods or need_mcp_request_ctx then
    request_body, body_err = get_request_body(conf)
  end

  -- MCP control-message bypass: handshakes (initialize, tools/list, ping, ...)
  -- carry no scannable content, so skip the inspection callout entirely for
  -- both the request and the corresponding response.
  if conf.mcp_bypass_control_methods and not body_err and request_body then
    local method = mcp_control_method(conf, request_body)
    if method then
      kong.ctx.plugin.mcp_bypassed = true
      record_decision(conf, "request", "bypass")
      kong.log.info("AI defense: MCP control message '", method,
        "' bypassed inspection (tr=", request_id(), ")")
      kong.service.request.set_header("x-ai-defense-request-decision", "bypassed")
      return
    end
  end

  -- Remember the MCP request method/params for the response inspection merge.
  if need_mcp_request_ctx and not body_err and request_body then
    capture_mcp_request(request_body)
  end

  if conf.check_request then
    local body, err = request_body, body_err
    if err then
      -- Kong reports a file-backed body over max_allowed_file_size with this
      -- specific error. Classify it like an oversized in-memory body instead
      -- of reporting a generic body-read failure.
      if (conf.max_body_bytes or 0) > 0
          and tostring(err):match("^request body file too big:") then
        return fail_request_or_continue(conf, 413,
          "request body exceeds max_body_bytes (" .. conf.max_body_bytes .. ")",
          "AI_DEFENSE_PAYLOAD_TOO_LARGE")
      end

      return fail_request_or_continue(conf, 502, "request body could not be read: " .. tostring(err),
        "AI_DEFENSE_REQUEST_UNAVAILABLE")
    end

    body = body or ""

    if body_too_large(conf, body) then
      return fail_request_or_continue(conf, 413,
        "request body " .. #body .. " bytes exceeds max_body_bytes (" .. conf.max_body_bytes .. ")",
        "AI_DEFENSE_PAYLOAD_TOO_LARGE")
    end

    kong.log.info("AI defense request validation enabled")

    local decision
    local inspection_body, inspection_ctx = request_inspection_body(conf, body)
    if not inspection_body then
      return fail_request_or_continue(conf, 502, "request inspection body could not be encoded",
        "AI_DEFENSE_REQUEST_UNAVAILABLE")
    end

    decision, err = call_defense(conf, inspection_body, "request")
    if not decision then
      return fail_request_or_continue(conf, 502, err, "AI_DEFENSE_REQUEST_UNAVAILABLE")
    end

    if decision.verdict == "redact" then
      -- A blocked request stops here; a redacted one continues, so the
      -- response setup below (buffering, accept-encoding: identity) still runs.
      if redact_request(conf, decision, body, inspection_ctx) then
        return
      end
    elseif decision.verdict == "block" then
      record_decision(conf, "request", "block")
      kong.log.warn("request blocked by AI defense: ", decision.reason,
        " categories=", categories_header(decision.categories) or "none")
      return block_request(conf, decision.categories, decision.event_id)
    else
      record_decision(conf, "request", "allow")
      kong.log.info("AI defense request validation allowed reason=", sanitize_header_value(decision.reason))
      kong.service.request.set_header("x-ai-defense-request-decision", "allow")
      kong.service.request.set_header("x-ai-defense-request-reason", sanitize_header_value(decision.reason))
      if decision.event_id and decision.event_id ~= "" then
        kong.response.set_header("x-ai-defense-request-event-id", decision.event_id)
      end
    end
  end

  if conf.check_response then
    kong.service.request.enable_buffering()
    -- The buffered body is inspected as-is, and nothing here decompresses it.
    -- Clients such as Claude Code ask for gzip, and a compressed reply would
    -- reach AI Defense as binary, find no violation, and be allowed: a silent
    -- pass rather than an error. So ask the upstream for an uncompressed one.
    kong.service.request.set_header("accept-encoding", "identity")
  end
end

function AiDefenseGuard:response(conf)
  if not conf.check_response or kong.response.get_source() ~= "service" then
    return
  end

  -- The matching request was an MCP control/handshake message; nothing to scan.
  if kong.ctx.plugin.mcp_bypassed then
    kong.log.info("AI defense: skipping response scan for bypassed MCP control message")
    return
  end

  local upstream_body, err = get_response_body()
  if err then
    return fail_response_or_continue(conf, "response body could not be read: " .. tostring(err),
      "AI_DEFENSE_RESPONSE_UNAVAILABLE")
  end

  if body_too_large(conf, upstream_body) then
    return fail_response_or_continue(conf,
      "response body " .. #upstream_body .. " bytes exceeds max_body_bytes (" .. conf.max_body_bytes .. ")",
      "AI_DEFENSE_PAYLOAD_TOO_LARGE")
  end

  local inspection_body, inspection_ctx = response_inspection_body(conf, upstream_body)
  if not inspection_body then
    return fail_response_or_continue(conf, "response inspection body could not be encoded",
      "AI_DEFENSE_RESPONSE_UNAVAILABLE")
  end

  kong.log.info(
    "AI defense response validation enabled",
    " upstream_status=", kong.response.get_status(),
    " upstream_body_bytes=", #(upstream_body or ""),
    " inspection_payload_bytes=", #inspection_body
  )

  local decision
  decision, err = call_defense(conf, inspection_body, "response")
  if not decision then
    return fail_response_or_continue(conf, err, "AI_DEFENSE_RESPONSE_UNAVAILABLE")
  end

  if decision.verdict == "redact" then
    return redact_response(conf, decision, upstream_body, inspection_ctx)
  end

  if decision.verdict == "block" then
    record_decision(conf, "response", "block")
    kong.log.warn("response blocked by AI defense: ", decision.reason,
      " categories=", categories_header(decision.categories) or "none")
    set_blocked_response(conf, "AI_DEFENSE_RESPONSE_BLOCKED", "Response blocked by Cisco AI Defense Policy.",
      "block", decision.categories, decision.event_id)
    return
  end

  record_decision(conf, "response", "allow")
  kong.log.info("AI defense response validation allowed reason=", sanitize_header_value(decision.reason))
  kong.response.set_header("x-ai-defense-response-decision", "allow")
  kong.response.set_header("x-ai-defense-response-reason", sanitize_header_value(decision.reason))
  if decision.event_id and decision.event_id ~= "" then
    kong.response.set_header("x-ai-defense-response-event-id", decision.event_id)
  end
  if conf.propagate_request_id then
    kong.response.set_header("x-ai-defense-transaction-id", request_id())
  end
end

-- Internal functions exposed for the unit tests under tests/. Not part of the
-- plugin's interface; Kong never reads this field.
AiDefenseGuard._internal = {
  action_from_body = action_from_body,
  collect_violation_categories = collect_violation_categories,
  normalize_content = normalize_content,
  clip = clip,
  structured_content = structured_content,
  anthropic_assistant_message = anthropic_assistant_message,
  anthropic_sse_content = anthropic_sse_content,
  openai_sse_content = openai_sse_content,
  chat_messages_body = chat_messages_body,
  mcp_jsonrpc_body = mcp_jsonrpc_body,
  inspection_envelope = inspection_envelope,
  request_inspection_body = request_inspection_body,
  response_inspection_body = response_inspection_body,
  circuit_is_open = circuit_is_open,
  redaction_from_body = redaction_from_body,
  structured_content_tracked = structured_content_tracked,
  normalize_content_tracked = normalize_content_tracked,
  -- The redaction module this handler uses (inlined in the generated DCG
  -- handler), so tests can inject faults into it in both forms.
  redaction = redaction,
}

return AiDefenseGuard
