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

-- Redaction engine for ai-defense-intercept: pure functions, no Kong PDK.
--
-- On a Redact verdict AI Defense returns `redacted_content` (the messages it
-- was sent, with detected values replaced by "[ENTITY]" tokens) and the spans
-- it detected. The handler records, for every text it sent, where each byte
-- came from in the original body ("segments"). This module:
--   * aligns a sent text with its masked counterpart, using the reported spans
--     as the only places a mask may start and end (align);
--   * maps the resulting edits back to the original strings (map_edits);
--   * rewrites only those string literals in the original JSON, leaving every
--     other byte untouched (json_string_locations, splice_strings);
--   * validates whole-message masking for MCP and the inspection envelope
--     (is_token_substitution, masked_tree_diff);
--   * splits and reassembles event streams line by line (sse_lines, sse_data).
local cjson = require "cjson.safe"

local M = {}

-- JSON-encode a replacement string. cjson escapes "/" as "\/"; that setting is
-- global to the module (shared with Kong and every plugin), so it is not
-- changed. Instead "\/" is turned back into "/" wherever the backslash is not
-- itself escaped, so an edited literal differs from the original only where
-- text was masked.
local function encode_string(value)
  local encoded = cjson.encode(value)
  if not encoded then
    return nil
  end
  return (encoded:gsub("(\\*)\\/", function(backslashes)
    if #backslashes % 2 == 0 then
      return backslashes .. "/"
    end
  end))
end
M.encode_string = encode_string

M.TRUNCATION_MARKER = "\n[... truncated for inspection ...]\n"

-- A redaction token as AI Defense writes it: "[EMAIL]", "[REDACTED]", or a
-- combined label for identical spans. No brackets or line breaks inside.
local TOKEN_PATTERN = "^%[[^%[%]\r\n]+%]"
M.TOKEN_PATTERN = TOKEN_PATTERN

---------------------------------------------------------------------------
-- UTF-8
---------------------------------------------------------------------------

-- A UTF-8 continuation byte (10xxxxxx) never starts a character.
local function is_continuation(text, pos)
  local b = text:byte(pos)
  return b ~= nil and b >= 0x80 and b < 0xC0
end
M.is_continuation = is_continuation

-- 0-based byte offset of every character start, plus #text at the end:
-- offsets[r] for r = 0..n, where n is the number of characters. AI Defense
-- counts characters (Go runes); Lua strings are bytes.
function M.rune_offsets(text)
  local offsets, r = {}, 0
  for pos = 1, #text do
    if not is_continuation(text, pos) then
      offsets[r] = pos - 1
      r = r + 1
    end
  end
  offsets[r] = #text
  return offsets, r
end

---------------------------------------------------------------------------
-- Clipping (max_message_bytes)
---------------------------------------------------------------------------

-- Where clip() cuts text: keep bytes 1..head_end and tail_start..#text around
-- the marker. Returns nil when the text is kept whole. Both the plain clip and
-- the segment clip use this, so their cut points are identical.
function M.clip_bounds(text_len, byte_at, max_bytes)
  if not max_bytes or max_bytes <= 0 or text_len <= max_bytes then
    return nil
  end

  local keep = max_bytes - #M.TRUNCATION_MARKER
  if keep < 2 then
    keep = max_bytes
  end

  local head_end = math.floor(keep / 2)
  while head_end > 0 and byte_at(head_end + 1) do
    head_end = head_end - 1
  end

  local tail_start = text_len - (keep - head_end) + 1
  while tail_start <= text_len and byte_at(tail_start) do
    tail_start = tail_start + 1
  end

  return head_end, tail_start
end

-- Keep the start and end of text within max_bytes (see the handler's notes).
function M.clip(text, max_bytes)
  if type(text) ~= "string" then
    return text
  end
  local head_end, tail_start = M.clip_bounds(#text, function(pos)
    return is_continuation(text, pos)
  end, max_bytes)
  if not head_end then
    return text
  end
  return text:sub(1, head_end) .. M.TRUNCATION_MARKER .. text:sub(tail_start)
end

---------------------------------------------------------------------------
-- Segments: a sent text and where each of its bytes came from
--   { text = <bytes>, origin = <id|nil>, o_start = <0-based offset in origin> }
-- origin nil marks bytes the plugin added (a join separator, the marker).
---------------------------------------------------------------------------

function M.seg_origin(id, text)
  if text == nil or text == "" then
    return {}
  end
  return { { text = text, origin = id, o_start = 0 } }
end

function M.seg_literal(text)
  if text == nil or text == "" then
    return {}
  end
  return { { text = text } }
end

function M.seg_concat(lists)
  local out = {}
  for _, list in ipairs(lists) do
    for _, seg in ipairs(list) do
      out[#out + 1] = seg
    end
  end
  return out
end

function M.seg_join(lists, sep)
  local out = {}
  for i, list in ipairs(lists) do
    if i > 1 and sep ~= "" then
      out[#out + 1] = { text = sep }
    end
    for _, seg in ipairs(list) do
      out[#out + 1] = seg
    end
  end
  return out
end

function M.seg_text(segs)
  local parts = {}
  for i, seg in ipairs(segs) do
    parts[i] = seg.text
  end
  return table.concat(parts)
end

-- Bytes from..to (1-based, inclusive) of the concatenated text.
local function seg_slice(segs, from, to)
  local out, pos = {}, 0
  for _, seg in ipairs(segs) do
    local s, e = pos + 1, pos + #seg.text
    local a, b = math.max(s, from), math.min(e, to)
    if a <= b then
      out[#out + 1] = {
        text = seg.text:sub(a - pos, b - pos),
        origin = seg.origin,
        o_start = seg.origin and (seg.o_start + (a - s)) or nil,
      }
    end
    pos = e
  end
  return out
end

-- clip() on a segment list: the same cut points, with the marker unmapped.
function M.seg_clip(segs, max_bytes)
  local text = M.seg_text(segs)
  local head_end, tail_start = M.clip_bounds(#text, function(pos)
    return is_continuation(text, pos)
  end, max_bytes)
  if not head_end then
    return segs
  end
  return M.seg_concat({
    seg_slice(segs, 1, head_end),
    { { text = M.TRUNCATION_MARKER } },
    seg_slice(segs, tail_start, #text),
  })
end

---------------------------------------------------------------------------
-- Alignment of one sent text with its masked version
---------------------------------------------------------------------------

local function sorted_unique(values)
  local seen, out = {}, {}
  for _, v in ipairs(values) do
    if not seen[v] then
      seen[v] = true
      out[#out + 1] = v
    end
  end
  table.sort(out)
  return out
end

-- sent:   the text the plugin sent for one message or content part
-- masked: AI Defense's version of it from redacted_content
-- spans:  { { s = <char>, e = <char> }, ... } reported for this text
-- Returns edits { { s, e, token } } as 0-based byte offsets into sent (e
-- exclusive), ascending and non-overlapping, such that replacing each region
-- with its token turns sent into masked exactly; or nil, "alignment_failed".
--
-- Regions may start at any reported start and end at any reported end, which
-- also covers spans AI Defense merged because they overlapped. Spans for
-- values that were detected but not masked are simply not used.
function M.align(sent, masked, spans)
  if sent == masked then
    return {}
  end
  if type(sent) ~= "string" or type(masked) ~= "string" or not spans or #spans == 0 then
    return nil, "alignment_failed"
  end

  local offsets, n = M.rune_offsets(sent)
  local starts, ends = {}, {}
  for _, sp in ipairs(spans) do
    if sp.s > n or sp.e > n or sp.e <= sp.s then
      return nil, "alignment_failed"
    end
    starts[#starts + 1] = offsets[sp.s]
    ends[#ends + 1] = offsets[sp.e]
  end
  starts, ends = sorted_unique(starts), sorted_unique(ends)

  -- A depth-first search over states (i, j, k): i and j are 0-based byte
  -- positions in sent and masked, k the index of the next candidate start in
  -- `starts` (all of them >= i). At a candidate start p the search first tries
  -- a mask from p to each later candidate end (a token in masked), in order,
  -- then no mask at p. The stack is explicit rather than recursive: one level
  -- per candidate start would overflow the Lua stack on texts with a few
  -- thousand detected values. Options are generated one at a time, and states
  -- that cannot reach the end are memoised.
  local failed = {}

  -- First index in `ends` whose value is > p (ends is sorted).
  local function first_end_after(p)
    local lo, hi = 1, #ends + 1
    while lo < hi do
      local mid = math.floor((lo + hi) / 2)
      if ends[mid] > p then
        hi = mid
      else
        lo = mid + 1
      end
    end
    return lo
  end

  -- Prepares a frame for state (i, j, k). Returns "done" when the rest of
  -- sent and masked match with no more masks, "dead" when the state cannot
  -- succeed, or "open" with the frame ready for next_option().
  local function enter(frame)
    local i, j, k = frame.i, frame.j, frame.k
    frame.key = i .. ":" .. j .. ":" .. k
    if failed[frame.key] then
      return "dead"
    end
    local p = starts[k]
    if not p then
      return sent:sub(i + 1) == masked:sub(j + 1) and "done" or "dead"
    end
    local len = p - i
    if masked:sub(j + 1, j + len) ~= sent:sub(i + 1, p) then
      return "dead"
    end
    frame.p, frame.jp = p, j + len
    frame.token = masked:match(TOKEN_PATTERN, frame.jp + 1)
    frame.ei = frame.token and first_end_after(p) or (#ends + 1)
    frame.k2 = k
    frame.skip_tried = false
    return "open"
  end

  -- The next state to try from frame, with the edit taking it there (false
  -- for "no mask at p"), or nil when every option has been tried.
  local function next_option(frame)
    local e = ends[frame.ei]
    if e then
      frame.ei = frame.ei + 1
      while starts[frame.k2] and starts[frame.k2] < e do
        frame.k2 = frame.k2 + 1
      end
      return { i = e, j = frame.jp + #frame.token, k = frame.k2 },
        { s = frame.p, e = e, token = frame.token }
    end
    if not frame.skip_tried then
      frame.skip_tried = true
      return { i = frame.i, j = frame.j, k = frame.k + 1 }, false
    end
    return nil
  end

  local stack = { { i = 0, j = 0, k = 1 } }
  while #stack > 0 do
    local frame = stack[#stack]
    if not frame.entered then
      frame.entered = true
      local state = enter(frame)
      if state == "done" then
        local edits = {}
        for d = 1, #stack - 1 do
          if stack[d].chosen then
            edits[#edits + 1] = stack[d].chosen
          end
        end
        return edits
      end
      frame.dead = state == "dead"
    end

    local child, edit
    if not frame.dead then
      child, edit = next_option(frame)
    end
    if child then
      frame.chosen = edit
      stack[#stack + 1] = child
    else
      failed[frame.key] = true
      stack[#stack] = nil
    end
  end
  return nil, "alignment_failed"
end

---------------------------------------------------------------------------
-- Mapping edits from the sent text to the original strings
---------------------------------------------------------------------------

-- segs:  the segments of the sent text
-- edits: from align()
-- Returns { [origin_id] = { { s, e, text } } } in origin byte offsets (0-based,
-- e exclusive), or nil, "unmapped_region" when an edit touches bytes the plugin
-- added (a separator or the truncation marker).
--
-- An edit spanning several consecutive pieces (stream fragments) puts the
-- token in the first piece and removes the masked bytes from the others.
function M.map_edits(segs, edits)
  local positioned, pos = {}, 0
  for _, seg in ipairs(segs) do
    positioned[#positioned + 1] = { seg = seg, s = pos, e = pos + #seg.text }
    pos = pos + #seg.text
  end

  local by_origin = {}
  local function add(origin, s, e, text)
    local list = by_origin[origin]
    if not list then
      list = {}
      by_origin[origin] = list
    end
    list[#list + 1] = { s = s, e = e, text = text }
  end

  for _, edit in ipairs(edits) do
    local first = true
    local covered = edit.s
    for _, p in ipairs(positioned) do
      if p.s < edit.e and p.e > edit.s then
        if not p.seg.origin or p.s > covered then
          return nil, "unmapped_region"
        end
        local a = math.max(edit.s, p.s) - p.s + p.seg.o_start
        local b = math.min(edit.e, p.e) - p.s + p.seg.o_start
        add(p.seg.origin, a, b, first and edit.token or "")
        first = false
        covered = math.min(edit.e, p.e)
      end
    end
    if first or covered < edit.e then
      return nil, "unmapped_region"
    end
  end

  return by_origin
end

-- Apply { { s, e, text } } (0-based, e exclusive) to a string.
function M.apply_string_edits(text, list)
  table.sort(list, function(a, b) return a.s < b.s end)
  local parts, pos = {}, 0
  for _, ed in ipairs(list) do
    if ed.s < pos or ed.e > #text or ed.s > ed.e then
      return nil, "overlapping edits"
    end
    parts[#parts + 1] = text:sub(pos + 1, ed.s)
    parts[#parts + 1] = ed.text
    pos = ed.e
  end
  parts[#parts + 1] = text:sub(pos + 1)
  return table.concat(parts)
end

---------------------------------------------------------------------------
-- Locating and replacing string literals in raw JSON
---------------------------------------------------------------------------

-- Path elements: object keys are strings, array positions are 1-based numbers
-- (as in the table cjson decodes).
function M.path_key(path)
  local parts = {}
  for i, el in ipairs(path) do
    parts[i] = type(el) == "number" and ("#" .. el) or ("." .. el)
  end
  return table.concat(parts, "\0")
end

local function locate(json, wanted)
  local found = {}
  local pos = 1
  local len = #json

  local function skip_ws()
    pos = json:find("[^ \t\r\n]", pos) or (len + 1)
  end

  local function fail(what, duplicate)
    error({ json_error = what .. " at byte " .. pos, duplicate = duplicate }, 0)
  end

  local function read_string()
    local start = pos
    local i = pos + 1
    while true do
      local q = json:find('["\\]', i)
      if not q then
        fail("unterminated string")
      end
      if json:byte(q) == 34 then -- "
        pos = q + 1
        return start, q
      end
      i = q + 2
    end
  end

  local parse_value

  local function child_key(prefix, el)
    local part = type(el) == "number" and ("#" .. el) or ("." .. el)
    if prefix == "" then
      return part
    end
    return prefix .. "\0" .. part
  end

  parse_value = function(key)
    skip_ws()
    local c = json:byte(pos)
    if c == 123 then -- {
      pos = pos + 1
      skip_ws()
      if json:byte(pos) == 125 then
        pos = pos + 1
        return
      end
      local seen = {}
      while true do
        skip_ws()
        if json:byte(pos) ~= 34 then
          fail("expected object key")
        end
        local ks, ke = read_string()
        local raw = json:sub(ks, ke)
        local name = raw:find("\\", 1, true) and cjson.decode(raw) or raw:sub(2, -2)
        if type(name) ~= "string" then
          fail("bad object key")
        end
        -- cjson keeps the last of duplicate keys, other parsers the first: a
        -- mask written to one occurrence could leave the value the upstream
        -- reads unmasked, so documents with duplicate keys are refused.
        if seen[name] then
          fail("duplicate key", true)
        end
        seen[name] = true
        skip_ws()
        if json:byte(pos) ~= 58 then -- :
          fail("expected ':'")
        end
        pos = pos + 1
        parse_value(child_key(key, name))
        skip_ws()
        local d = json:byte(pos)
        pos = pos + 1
        if d == 125 then
          return
        elseif d ~= 44 then
          fail("expected ',' or '}'")
        end
      end
    elseif c == 91 then -- [
      pos = pos + 1
      skip_ws()
      if json:byte(pos) == 93 then
        pos = pos + 1
        return
      end
      local index = 0
      while true do
        index = index + 1
        parse_value(child_key(key, index))
        skip_ws()
        local d = json:byte(pos)
        pos = pos + 1
        if d == 93 then
          return
        elseif d ~= 44 then
          fail("expected ',' or ']'")
        end
      end
    elseif c == 34 then
      local s, e = read_string()
      if wanted[key] then
        found[key] = { from = s, to = e }
      end
    else
      local s, e = json:find("^[%w%.%+%-]+", pos)
      if not s then
        fail("unexpected character")
      end
      pos = e + 1
    end
  end

  parse_value("")
  skip_ws()
  if pos <= len then
    fail("trailing data")
  end
  return found
end

-- json:  a JSON document
-- paths: list of paths whose string literal is wanted
-- Returns { [path_key] = { from, to } } (1-based byte positions of the opening
-- and closing quote), or nil, an error and, for an object with a duplicate key,
-- the reason code "duplicate_key".
function M.json_string_locations(json, paths)
  local wanted = {}
  for _, path in ipairs(paths or {}) do
    wanted[M.path_key(path)] = true
  end
  local ok, res = pcall(locate, json, wanted)
  if not ok then
    local dup = type(res) == "table" and res.duplicate and "duplicate_key" or nil
    return nil, type(res) == "table" and res.json_error or tostring(res), dup
  end
  return res
end

-- True when a JSON document has an object with the same key twice.
function M.has_duplicate_keys(json)
  local _, _, code = M.json_string_locations(json, {})
  return code == "duplicate_key"
end

-- Replace string literals in json.
-- changes: { { path = {...}, old = <current value>, new = <new value> } }
-- Each literal must currently decode to `old`; only the changed literals'
-- bytes change. Returns the new document, or nil, a reason and, for a
-- document with a duplicate key, the code "duplicate_key".
function M.splice_strings(json, changes)
  if #changes == 0 then
    return json
  end
  local paths = {}
  for i, ch in ipairs(changes) do
    paths[i] = ch.path
  end
  local locations, err, code = M.json_string_locations(json, paths)
  if not locations then
    return nil, err, code
  end

  local reps = {}
  for _, ch in ipairs(changes) do
    local loc = locations[M.path_key(ch.path)]
    if not loc then
      return nil, "string not found"
    end
    if cjson.decode(json:sub(loc.from, loc.to)) ~= ch.old then
      return nil, "string does not hold the expected value"
    end
    local encoded = encode_string(ch.new)
    if not encoded then
      return nil, "cannot encode replacement"
    end
    reps[#reps + 1] = { from = loc.from, to = loc.to, text = encoded }
  end

  table.sort(reps, function(a, b) return a.from < b.from end)
  local parts, pos = {}, 1
  for _, r in ipairs(reps) do
    if r.from < pos then
      return nil, "overlapping replacements"
    end
    parts[#parts + 1] = json:sub(pos, r.from - 1)
    parts[#parts + 1] = r.text
    pos = r.to + 1
  end
  parts[#parts + 1] = json:sub(pos)
  return table.concat(parts)
end

---------------------------------------------------------------------------
-- Whole-message masking checks (MCP, inspection envelope)
---------------------------------------------------------------------------

-- True when masked is original with one or more substrings replaced by
-- tokens: the literal text between tokens appears in original, in order, the
-- first as a prefix and the last as a suffix.
function M.is_token_substitution(original, masked)
  if type(original) ~= "string" or type(masked) ~= "string" or original == masked then
    return false
  end

  local literals, ntokens, pos = {}, 0, 1
  local lit_start = 1
  while pos <= #masked do
    local s, e = masked:find("%[[^%[%]\r\n]+%]", pos)
    if not s then
      break
    end
    literals[#literals + 1] = masked:sub(lit_start, s - 1)
    ntokens = ntokens + 1
    lit_start = e + 1
    pos = e + 1
  end
  literals[#literals + 1] = masked:sub(lit_start)
  if ntokens == 0 then
    return false
  end

  local first, last = literals[1], literals[#literals]
  if original:sub(1, #first) ~= first then
    return false
  end
  if #first + #last > #original or original:sub(#original - #last + 1) ~= last then
    return false
  end

  local cursor = #first + 1
  local limit = #original - #last
  for i = 2, #literals - 1 do
    local lit = literals[i]
    if lit ~= "" then
      local s, e = original:find(lit, cursor, true)
      if not s or e > limit then
        return false
      end
      cursor = e + 1
    end
  end
  return true
end

local function copy_path(path, el)
  local out = {}
  for i, v in ipairs(path) do
    out[i] = v
  end
  out[#out + 1] = el
  return out
end

-- Compares an original decoded JSON value with AI Defense's masked one.
-- Returns { { path, old, new } } for every string that was masked, or nil,
-- "structure_mismatch" if anything else differs (keys, lengths, types,
-- numbers, literals, or a string changed without a redaction token).
function M.masked_tree_diff(original, masked, path, changes)
  path = path or {}
  changes = changes or {}

  if type(original) ~= type(masked) then
    return nil, "structure_mismatch"
  end

  if type(original) == "string" then
    if original ~= masked then
      if not M.is_token_substitution(original, masked) then
        return nil, "structure_mismatch"
      end
      changes[#changes + 1] = { path = path, old = original, new = masked }
    end
    return changes
  end

  if type(original) == "table" then
    for k, v in pairs(original) do
      if masked[k] == nil then
        return nil, "structure_mismatch"
      end
      local ok, reason = M.masked_tree_diff(v, masked[k], copy_path(path, k), changes)
      if not ok then
        return nil, reason
      end
    end
    for k in pairs(masked) do
      if original[k] == nil then
        return nil, "structure_mismatch"
      end
    end
    return changes
  end

  if original ~= masked then
    return nil, "structure_mismatch"
  end
  return changes
end

---------------------------------------------------------------------------
-- Event streams
---------------------------------------------------------------------------

-- Split a body into lines, keeping each line ending so the stream can be
-- reassembled byte for byte:
-- { { text = <line>, eol = "\n" | "\r\n" | "\r" | "" } }.
-- Event streams may end lines with CRLF, LF or a lone CR.
function M.sse_lines(raw)
  local lines, pos = {}, 1
  while pos <= #raw do
    local s = raw:find("[\r\n]", pos)
    if not s then
      lines[#lines + 1] = { text = raw:sub(pos), eol = "" }
      break
    end
    local e = s
    if raw:byte(s) == 13 and raw:byte(s + 1) == 10 then
      e = s + 1
    end
    lines[#lines + 1] = { text = raw:sub(pos, s - 1), eol = raw:sub(s, e) }
    pos = e + 1
  end
  return lines
end

function M.sse_join(lines)
  local parts = {}
  for i, line in ipairs(lines) do
    parts[i] = line.text .. line.eol
  end
  return table.concat(parts)
end

-- For a "data:" line: the prefix ("data:" plus one optional space) and the
-- payload after it. nil for any other line.
function M.sse_data(line_text)
  local prefix = line_text:match("^data: ?")
  if not prefix then
    return nil
  end
  return prefix, line_text:sub(#prefix + 1)
end

---------------------------------------------------------------------------
-- Applying a Redact verdict to a chat_messages body
---------------------------------------------------------------------------

local function unit_spans(spans, msg_index, part_index, single_unit)
  local out = {}
  for _, sp in ipairs(spans or {}) do
    if sp.msg == msg_index then
      local match
      if part_index == nil then
        match = sp.part == nil or sp.part == 0
      else
        match = sp.part == part_index or (sp.part == nil and single_unit)
      end
      if match then
        out[#out + 1] = sp
      end
    end
  end
  return out
end

-- Rewrite the edited origin strings in the raw body: JSON paths in a JSON
-- document, or JSON paths inside individual data: lines of an event stream.
local function rewrite_origins(raw, origins, new_texts)
  local json_changes, sse_changes = {}, {}
  for id, new_text in pairs(new_texts) do
    local origin = origins[id]
    local change = { path = origin.loc.path, old = origin.text, new = new_text }
    if origin.loc.kind == "sse" then
      local list = sse_changes[origin.loc.line]
      if not list then
        list = {}
        sse_changes[origin.loc.line] = list
      end
      list[#list + 1] = change
    else
      json_changes[#json_changes + 1] = change
    end
  end

  if next(sse_changes) then
    local lines = M.sse_lines(raw)
    for line_no, changes in pairs(sse_changes) do
      local line = lines[line_no]
      local prefix, data = M.sse_data(line and line.text or "")
      if not prefix then
        return nil, "internal_error"
      end
      local new_data, _, code = M.splice_strings(data, changes)
      if code then
        return nil, code
      end
      if not new_data or cjson.decode(new_data) == nil then
        return nil, "invalid_output"
      end
      line.text = prefix .. new_data
    end
    return M.sse_join(lines)
  end

  local out, _, code = M.splice_strings(raw, json_changes)
  if not out then
    return nil, code or "internal_error"
  end
  if cjson.decode(out) == nil then
    return nil, "invalid_output"
  end
  return out
end

-- True when the tool calls in AI Defense's masked message are the ones the
-- plugin sent: same count, names and arguments (compared as decoded JSON when
-- both parse). Tool calls are forwarded as received, so a masked argument
-- cannot be honoured. AI Defense usually leaves tool calls out of
-- redacted_content (it answers Block when they need masking); absent means
-- nothing in them was masked.
local function tool_calls_unchanged(sent, masked)
  if masked == nil or masked == cjson.null then
    return true
  end
  if type(masked) ~= "table" then
    return false
  end
  sent = sent or {}
  if #masked ~= #sent then
    return false
  end
  for t, call in ipairs(sent) do
    local mc = masked[t]
    local fn, mfn = call["function"] or {}, type(mc) == "table" and mc["function"] or nil
    if type(mfn) ~= "table" or mfn.name ~= fn.name then
      return false
    end
    if mfn.arguments ~= fn.arguments then
      local a, b = cjson.decode(fn.arguments or ""), cjson.decode(mfn.arguments or "")
      local changes = type(a) == "table" and type(b) == "table" and M.masked_tree_diff(a, b)
      if not changes or #changes > 0 then
        return false
      end
    end
  end
  return true
end

-- chat_messages formats whose body is one JSON document. Event streams are
-- checked line by line when they are rewritten.
local JSON_FORMATS = { request = true, anthropic_json = true, openai_json = true, bedrock_json = true }

-- raw:  the original request or response body
-- ctx:  the provenance context from the chat_messages builder
-- red:  { content = redacted_content, spans = { { msg, part, s, e } } }
-- Returns the body with AI Defense's masks applied in place (unchanged when
-- nothing in it was masked) and { edits = n }, or nil and a reason code.
function M.apply_chat(raw, ctx, red)
  if not red or type(red.content) ~= "string" then
    return nil, "missing_redacted_content"
  end
  local masked = cjson.decode(red.content)
  if type(masked) ~= "table" then
    return nil, "invalid_redacted_content"
  end
  if #masked ~= #ctx.messages then
    return nil, "shape_mismatch"
  end
  if JSON_FORMATS[ctx.format] and M.has_duplicate_keys(raw) then
    return nil, "duplicate_key"
  end

  local edits_by_origin, total = {}, 0
  for m, meta in ipairs(ctx.messages) do
    local mm = masked[m]
    if type(mm) ~= "table" or mm.role ~= meta.role then
      return nil, "shape_mismatch"
    end
    if not tool_calls_unchanged(meta.tool_calls, mm.tool_calls) then
      return nil, "tool_call_masked"
    end

    -- work: one entry per piece of text to align, { sent, segs, masked, spans }
    local work = {}
    if meta.kind == "parts" and type(mm.content) == "string" then
      -- Some AI Defense builds return a multipart message flattened into one
      -- string, parts joined by a single space, while the spans keep per-part
      -- offsets. Align against the parts joined the same way, with each span
      -- shifted by its part's position. An edit that falls on a separator
      -- maps to no origin and blocks (unmapped_region).
      local sents, seg_lists, spans, offset = {}, {}, {}, 0
      for u, unit in ipairs(meta.units) do
        sents[u], seg_lists[u] = unit.sent, unit.segs
        for _, sp in ipairs(red.spans or {}) do
          if sp.msg == m - 1 and sp.part == u - 1 then
            spans[#spans + 1] = { msg = sp.msg, s = sp.s + offset, e = sp.e + offset }
          end
        end
        local _, n = M.rune_offsets(unit.sent)
        offset = offset + n + 1
      end
      for _, sp in ipairs(red.spans or {}) do
        if sp.msg == m - 1 and sp.part == nil then
          spans[#spans + 1] = sp -- already an offset into the flattened text
        end
      end
      work[1] = { sent = table.concat(sents, " "), segs = M.seg_join(seg_lists, " "),
        masked = mm.content, spans = spans }
    elseif meta.kind == "parts" then
      if type(mm.content) ~= "table" or #mm.content ~= #meta.units then
        return nil, "shape_mismatch"
      end
      for p, part in ipairs(mm.content) do
        if type(part) ~= "table" or type(part.text) ~= "string" then
          return nil, "shape_mismatch"
        end
        local unit = meta.units[p]
        work[p] = { sent = unit.sent, segs = unit.segs, masked = part.text,
          spans = unit_spans(red.spans, m - 1, p - 1, #meta.units == 1) }
      end
    else
      if type(mm.content) ~= "string" then
        return nil, "shape_mismatch"
      end
      for u, unit in ipairs(meta.units) do
        work[u] = { sent = unit.sent, segs = unit.segs, masked = u == 1 and mm.content or nil,
          spans = unit_spans(red.spans, m - 1, nil, #meta.units == 1) }
      end
    end

    for _, unit in ipairs(work) do
      local edits, reason = M.align(unit.sent, unit.masked, unit.spans)
      if not edits then
        return nil, reason
      end
      if #edits > 0 then
        if meta.kind == "fallback" then
          return nil, "unparsed_format"
        end
        local by_origin, map_reason = M.map_edits(unit.segs, edits)
        if not by_origin then
          return nil, map_reason
        end
        for id, list in pairs(by_origin) do
          local acc = edits_by_origin[id] or {}
          for _, ed in ipairs(list) do
            acc[#acc + 1] = ed
          end
          edits_by_origin[id] = acc
        end
        total = total + #edits
      end
    end
  end

  if total == 0 then
    return raw, { edits = 0 }
  end

  local new_texts = {}
  for id, list in pairs(edits_by_origin) do
    local text = M.apply_string_edits(ctx.origins[id].text, list)
    if not text then
      return nil, "internal_error"
    end
    new_texts[id] = text
  end

  local out, reason = rewrite_origins(raw, ctx.origins, new_texts)
  if not out then
    return nil, reason
  end
  return out, { edits = total }
end

---------------------------------------------------------------------------
-- Applying a Redact verdict to MCP JSON-RPC messages
---------------------------------------------------------------------------

local function decode_masked(red)
  if not red or type(red.content) ~= "string" then
    return nil, "missing_redacted_content"
  end
  local masked = cjson.decode(red.content)
  if type(masked) ~= "table" then
    return nil, "invalid_redacted_content"
  end
  return masked
end

local function prefixed(changes, prefix)
  for _, ch in ipairs(changes) do
    local path = {}
    for i, el in ipairs(prefix) do
      path[i] = el
    end
    for _, el in ipairs(ch.path) do
      path[#path + 1] = el
    end
    ch.path = path
  end
  return changes
end

-- Splice masked strings into a JSON document; the result must still parse.
local function splice_checked(doc, changes)
  if #changes == 0 then
    return doc
  end
  local out, _, code = M.splice_strings(doc, changes)
  if not out then
    return nil, code or "internal_error"
  end
  if cjson.decode(out) == nil then
    return nil, "invalid_output"
  end
  return out
end

-- A whole JSON-RPC message (an MCP request inspected as raw_body): AI Defense
-- returns the entire message with values masked. It must keep the same id and
-- method and differ only in strings that gained tokens; those strings are
-- spliced into the original bytes.
function M.apply_mcp_message(raw, red)
  local masked, reason = decode_masked(red)
  if not masked then
    return nil, reason
  end
  local original = cjson.decode(raw or "")
  if type(original) ~= "table" then
    return nil, "unparsed_format"
  end
  if M.has_duplicate_keys(raw) then
    return nil, "duplicate_key"
  end
  if masked.id ~= original.id or masked.method ~= original.method then
    return nil, "structure_mismatch"
  end
  local changes, diff_reason = M.masked_tree_diff(original, masked)
  if not changes then
    return nil, diff_reason
  end
  local out, err = splice_checked(raw, changes)
  if not out then
    return nil, err
  end
  return out, { edits = #changes }
end

-- An MCP response inspected as { jsonrpc, id, method, params, result|error }
-- (mcp_jsonrpc mode). The masked result (or error) is put back into the
-- original response, a plain JSON body or an event stream holding one
-- message. Masks in the request's method/params are not part of the response
-- and are ignored.
function M.apply_mcp_response(raw, red)
  local masked, reason = decode_masked(red)
  if not masked then
    return nil, reason
  end

  local doc, lines, line_no
  local original = cjson.decode(raw or "")
  if type(original) == "table" then
    doc = raw
  else
    lines = M.sse_lines(raw or "")
    local count = 0
    for i, line in ipairs(lines) do
      local _, data = M.sse_data(line.text)
      local item = data and data:find("%S") and cjson.decode(data)
      if type(item) == "table" then
        count = count + 1
        line_no, doc, original = i, data, item
      end
    end
    if count > 1 then
      return nil, "multi_message"
    end
    if count == 0 then
      return nil, "unparsed_format"
    end
  end

  if M.has_duplicate_keys(doc) then
    return nil, "duplicate_key"
  end
  if original.id ~= nil and masked.id ~= original.id then
    return nil, "structure_mismatch"
  end
  local key = original.result ~= nil and "result" or (original.error ~= nil and "error" or nil)
  if not key or masked[key] == nil then
    return nil, "structure_mismatch"
  end

  local changes, diff_reason = M.masked_tree_diff(original[key], masked[key])
  if not changes then
    return nil, diff_reason
  end
  local out, err = splice_checked(doc, prefixed(changes, { key }))
  if not out then
    return nil, err
  end
  if lines and out ~= doc then
    local prefix = M.sse_data(lines[line_no].text)
    lines[line_no].text = prefix .. out
    out = M.sse_join(lines)
  elseif lines then
    out = raw
  end
  return out, { edits = #changes }
end

---------------------------------------------------------------------------
-- Applying a Redact verdict to an inspection_envelope body
---------------------------------------------------------------------------

-- envelope: the JSON-RPC tools/call message the plugin sent, with the whole
-- body as the string argument `field`. AI Defense returns that message with
-- values masked; the masked argument becomes the new body. Everything else in
-- the envelope must be unchanged, and the argument must be the original body
-- with substrings replaced by tokens (still valid JSON if the body was JSON).
function M.apply_envelope(raw, envelope, field, red)
  local masked, reason = decode_masked(red)
  if not masked then
    return nil, reason
  end
  local sent = cjson.decode(envelope or "")
  if type(sent) ~= "table" or type(sent.params) ~= "table" or type(sent.params.arguments) ~= "table" then
    return nil, "internal_error"
  end
  if masked.id ~= sent.id or masked.method ~= sent.method or type(masked.params) ~= "table"
      or masked.params.name ~= sent.params.name or type(masked.params.arguments) ~= "table" then
    return nil, "structure_mismatch"
  end

  local sent_args, masked_args = sent.params.arguments, masked.params.arguments
  for k in pairs(masked_args) do
    if sent_args[k] == nil then
      return nil, "structure_mismatch"
    end
  end
  -- The other arguments (path, method, tr_id, ...) were added by the plugin
  -- and are not forwarded, so masks in them are ignored; only their structure
  -- must be unchanged.
  for k, v in pairs(sent_args) do
    if k ~= field and not M.masked_tree_diff(v, masked_args[k]) then
      return nil, "structure_mismatch"
    end
  end

  local payload = masked_args[field]
  if type(payload) ~= "string" then
    return nil, "structure_mismatch"
  end
  raw = raw or ""
  if payload == raw then
    return raw, { edits = 0 }
  end

  -- A JSON body: the masks must replace text inside string values only, with
  -- every key, value and type unchanged; the masked strings are spliced into
  -- the original bytes, as for MCP messages.
  local original = cjson.decode(raw)
  if original ~= nil and cjson.decode(payload) == nil then
    return nil, "invalid_output"
  end
  if type(original) == "table" then
    if M.has_duplicate_keys(raw) then
      return nil, "duplicate_key"
    end
    local masked_body = cjson.decode(payload)
    local changes, diff_reason = M.masked_tree_diff(original, masked_body)
    if not changes then
      return nil, diff_reason
    end
    local out, err = splice_checked(raw, changes)
    if not out then
      return nil, err
    end
    return out, { edits = #changes }
  end

  if not M.is_token_substitution(raw, payload) then
    return nil, "structure_mismatch"
  end
  return payload, { edits = 1 }
end

return M
