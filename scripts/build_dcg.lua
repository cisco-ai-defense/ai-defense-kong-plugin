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

-- Builds the two-file form of the ai-defense-intercept plugin for Kong Konnect
-- Dedicated Cloud Gateways (custom plugins: one handler.lua + one schema.lua,
-- 100 KB upload limit, Kong's untrusted_lua sandbox).
--
-- Run through scripts/build_dcg.sh (inside the Kong image, so LuaJIT and the
-- sandbox allowlists are the ones Kong uses):
--   scripts/build_dcg.sh                 build into dist/dcg/
--   scripts/build_dcg.sh --check         exit 1 if dist/dcg/ differs from a fresh build
--   scripts/build_dcg.sh --out <dir>     build into <dir>
--   scripts/build_dcg.sh --src <dir>     read the plugin from <dir>
--   scripts/build_dcg.sh --max-bytes <n> size limit (default 100000; tests only)
--
-- Steps: minify (comments, blank lines, indentation; never inside strings),
-- prove each file's bytecode is unchanged, inline redaction.lua into the
-- handler, check the code against Kong's sandbox allowlists, check sizes.

local cjson = require "cjson.safe"

local M = {}

local INLINE_LINE = 'local redaction = require "kong.plugins.ai-defense-intercept.redaction"'
local DEFAULT_MAX = 100000

-- Base functions LuaJIT has but Kong's sandbox does not provide.
local DENIED_FUNCTIONS = {
  "setmetatable", "getmetatable", "rawget", "rawset", "rawequal", "rawlen", "load",
  "loadstring", "loadfile", "dofile", "collectgarbage", "getfenv", "setfenv", "newproxy",
  "module",
}

-- Roots whose dotted paths must be on the allowlist.
local CHECKED_ROOTS = {
  kong = true, ngx = true, string = true, table = true, math = true, bit = true,
  coroutine = true, os = true, io = true, jit = true, package = true, debug = true,
}

-- Paths the sandbox hides that the plugin uses behind a guard, and the only
-- function each may appear in.
local GUARDED = {
  ["ngx.shared"] = "shared_zone",
  ["io.open"] = "read_request_body_file",
}

-- Modules the generated handler may require, and how.
local DIRECT_REQUIRES = { ["cjson.safe"] = true }
local PCALL_REQUIRES = { ["resty.http"] = true, ["kong.plugins.prometheus.exporter"] = true }
local SCHEMA_REQUIRES = { ["kong.db.schema.typedefs"] = true }

local function fail(msg)
  error({ build_error = msg }, 0)
end

local function read(path)
  local f, err = io.open(path, "rb")
  if not f then
    fail("cannot read " .. path .. ": " .. tostring(err))
  end
  local s = f:read("*a")
  f:close()
  return s
end

-- Scan Lua source the way the Lua lexer does. With blank_strings = false,
-- returns minified source: comments removed (a block comment becomes one
-- space), each line trimmed, blank lines dropped; string literals (short and
-- long) copied verbatim. With blank_strings = true, returns the code with every
-- string literal replaced by "" and comments by a space, line structure and
-- indentation kept: used for checks that must not match inside strings.
function M.scan(src, blank_strings)
  local lines, cur = {}, {}
  local i, n = 1, #src

  local function emit(s)
    cur[#cur + 1] = s
  end

  -- Newlines inside strings never end a line, so every line starts and ends
  -- outside a string and trimming it can't touch string contents.
  local function end_line()
    local s = table.concat(cur)
    cur = {}
    if blank_strings then
      lines[#lines + 1] = s
      return
    end
    s = s:gsub("^[ \t\r\f\v]+", ""):gsub("[ \t\r\f\v]+$", "")
    if s ~= "" then
      lines[#lines + 1] = s
    end
  end

  while i <= n do
    local c = src:sub(i, i)
    if c == "\n" then
      end_line()
      i = i + 1
    elseif c == "-" and src:sub(i + 1, i + 1) == "-" then
      local eq = src:match("^%[(=*)%[", i + 2)
      if eq then
        local close = "]" .. eq .. "]"
        local j = src:find(close, i + 4 + #eq, true)
        if not j then
          fail("unterminated block comment at byte " .. i)
        end
        emit(" ")
        i = j + #close
      else
        local j = src:find("\n", i, true)
        i = j or (n + 1)
      end
    elseif c == "[" and src:match("^%[=*%[", i) then
      local eq = src:match("^%[(=*)%[", i)
      local close = "]" .. eq .. "]"
      local j = src:find(close, i + #eq + 2, true)
      if not j then
        fail("unterminated long string at byte " .. i)
      end
      emit(blank_strings and '""' or src:sub(i, j + #close - 1))
      i = j + #close
    elseif c == '"' or c == "'" then
      local j = i + 1
      while true do
        local d = src:sub(j, j)
        if d == "" or d == "\n" then
          fail("unterminated string at byte " .. i)
        end
        if d == "\\" then
          j = j + 2
        elseif d == c then
          break
        else
          j = j + 1
        end
      end
      emit(blank_strings and '""' or src:sub(i, j))
      i = j + 1
    else
      emit(c)
      i = i + 1
    end
  end
  end_line()

  local out = table.concat(lines, "\n")
  return blank_strings and out or (out .. "\n")
end

-- Leading block of "--" comment lines (the plugin repo's license header),
-- returned verbatim with its newlines, or "".
function M.header(src)
  local out, pos = {}, 1
  while true do
    local line, nxt = src:match("^([^\n]*)\n()", pos)
    if not line or not line:match("^%-%-") then
      break
    end
    out[#out + 1] = line .. "\n"
    pos = nxt
  end
  return table.concat(out)
end

local function bytecode(src, name)
  local fn, err = loadstring(src, "=" .. name)
  if not fn then
    fail(name .. " does not compile: " .. tostring(err))
  end
  return string.dump(fn, true)
end

-- True when two chunks compile to the same bytecode (debug info stripped).
-- Both functions stay alive and the GC is paused while dumping: if a constant
-- string were collected and interned again between the two compilations,
-- LuaJIT could hash it differently, reorder the keys of table-constructor
-- templates, and report a difference that isn't there.
local function same_bytecode(a, a_name, b, b_name)
  collectgarbage("stop")
  local fa, err_a = loadstring(a, "=" .. a_name)
  local fb, err_b = loadstring(b, "=" .. b_name)
  local same = fa and fb and string.dump(fa, true) == string.dump(fb, true)
  collectgarbage("restart")
  if not fa then
    fail(a_name .. " does not compile: " .. tostring(err_a))
  end
  if not fb then
    fail(b_name .. " does not compile: " .. tostring(err_b))
  end
  return same
end

-- Minify one file and prove the result compiles to the same bytecode.
function M.minify_checked(src, name)
  local out = M.scan(src, false)
  if not same_bytecode(src, name, out, name .. " (minified)") then
    fail(name .. ": minified code compiles differently from the source")
  end
  return out
end

function M.inline(handler_min, redaction_min)
  local pattern = "\n" .. INLINE_LINE:gsub("%p", "%%%0") .. "\n"
  local count = 0
  for line in handler_min:gmatch("[^\n]*") do
    if line == INLINE_LINE then
      count = count + 1
    end
  end
  if count ~= 1 then
    fail("expected the line `" .. INLINE_LINE .. "` exactly once in handler.lua, found " .. count)
  end
  local s, e = ("\n" .. handler_min):find(pattern)
  local before = handler_min:sub(1, s - 1)
  local after = handler_min:sub(e)
  return before .. "local redaction = (function()\n" .. redaction_min .. "end)()\n" .. after
end

-- Kong's sandbox allowlist for KONG_UNTRUSTED_LUA=lax, read from the Kong
-- installation running this script.
function M.lax_allowlist()
  local set = {}
  local ok, env = pcall(require, "kong.tools.sandbox.environment.lax")
  if not ok or type(env) ~= "string" then
    fail("cannot load Kong's lax sandbox allowlist: " .. tostring(env))
  end
  for word in env:gmatch("%S+") do
    set[(word:gsub(":", "."))] = true
  end

  local path = package.searchpath("kong.tools.sandbox.environment.init", package.path)
  if not path then
    fail("cannot find kong/tools/sandbox/environment/init.lua")
  end
  local text = read(path)
  for name, prefix in pairs({ NGX_ALLOWLIST = "ngx.", KONG_LOG_ALLOWLIST = "kong.log." }) do
    local body = text:match("local " .. name .. "%s*=%s*(%b{})")
    if not body then
      fail("cannot parse " .. name .. " in " .. path)
    end
    for key in body:gmatch("([%a_][%w_]*)%s*=%s*true") do
      set[prefix .. key] = true
    end
  end
  -- environment/init.lua: "only support kong.ctx.shared and kong.ctx.plugin".
  set["kong.ctx.plugin"] = true
  set["kong.ctx.shared"] = true
  return set
end

local function allowed(path, allow)
  local parts = {}
  for p in path:gmatch("[^%.]+") do
    parts[#parts + 1] = p
  end
  for k = #parts, 2, -1 do
    if allow[table.concat(parts, ".", 1, k)] then
      return true
    end
  end
  return false
end

-- Byte ranges of top-level `local function <name>` definitions in indented
-- source (from the definition to the first `end` in column 0).
local function function_range(code, name)
  local s = code:find("\nlocal function " .. name .. "%(")
  if not s then
    return nil
  end
  local e = code:find("\nend\n", s + 1, true)
  return s, e or #code
end

local function line_of(code, pos)
  local _, count = code:sub(1, pos):gsub("\n", "")
  return count + 1
end

-- Sandbox checks on one source file (indented, strings blanked).
function M.check_source(src, name, allow)
  local code = "\n" .. M.scan(src, true) .. "\n"
  local errors = {}
  local function err(pos, msg)
    errors[#errors + 1] = ("%s:%d: %s"):format(name, line_of(code, pos) - 1, msg)
  end

  local guard_ranges = {}
  for path, fname in pairs(GUARDED) do
    local s, e = function_range(code, fname)
    guard_ranges[path] = s and { s, e, fname }
  end
  local function guarded_ok(path, pos)
    local r = guard_ranges[path]
    return r and pos >= r[1] and pos <= r[2]
  end

  -- Dotted paths on checked roots must be allowlisted.
  for pos, path in code:gmatch("()([%a_][%w_]*[%.:][%w_%.:]*[%w_])") do
    local prev = code:sub(pos - 1, pos - 1)
    local root = path:match("^[%a_][%w_]*")
    if CHECKED_ROOTS[root] and not prev:match("[%w_%.:]") then
      local norm = path:gsub(":", ".")
      local guard
      for g in pairs(GUARDED) do
        if norm == g or norm:sub(1, #g + 1) == g .. "." then
          guard = g
        end
      end
      if guard then
        if not guarded_ok(guard, pos) then
          err(pos, "`" .. guard .. "` is hidden by Kong's sandbox; use it only inside "
            .. GUARDED[guard] .. "() behind a guard")
        end
      elseif not allowed(norm, allow) then
        err(pos, "`" .. path .. "` is not on Kong's lax sandbox allowlist")
      end
    end
  end

  -- No aliasing of the kong/ngx namespaces (keeps the path check sound).
  for pos, root, rest, after in code:gmatch("[^=~<>]=%s*()([%a_][%w_]*)(%.?[%a_]?[%w_]*)%s*()") do
    if root == "kong" or root == "ngx" then
      local nxt = code:sub(after, after)
      local norm = root .. rest
      local is_call_or_deeper = nxt == "(" or nxt == "." or nxt == ":" or nxt == "["
      if not is_call_or_deeper and not (GUARDED[norm] and guarded_ok(norm, pos)) then
        err(pos, "do not alias `" .. norm .. "`; call it through its full path")
      end
    end
  end

  -- Base functions the sandbox does not provide.
  for _, fname in ipairs(DENIED_FUNCTIONS) do
    for pos in code:gmatch("()" .. fname .. "%s*%(") do
      local prev = code:sub(pos - 1, pos - 1)
      local before = code:sub(math.max(1, pos - 9), pos - 1)
      if not prev:match("[%w_%.:]") and not before:match("function%s+$") then
        err(pos, "`" .. fname .. "` is not available in Kong's sandbox")
      end
    end
  end

  for pos in code:gmatch("()[^%w_]package[^%w_]") do
    err(pos + 1, "`package` is not available in Kong's sandbox")
  end
  for pos in code:gmatch("()init_worker") do
    err(pos, "custom plugins may not implement init_worker")
  end

  return errors
end

-- require rules on a generated file (strings intact, comments gone).
function M.check_requires(min, name, direct_ok, pcall_ok)
  local errors = {}
  local blanked = M.scan(min, true)
  local _, total = (" " .. blanked):gsub("[^%w_%.:]require[^%w_]", "")
  local seen = 0
  for mod in min:gmatch("pcall%(%s*require%s*,%s*[\"']([^\"']+)[\"']%s*%)") do
    seen = seen + 1
    if not pcall_ok[mod] then
      errors[#errors + 1] = name .. ": pcall(require, \"" .. mod .. "\") is not allowed"
    end
  end
  for mod in min:gmatch("[^%w_]require%s*%(?%s*[\"']([^\"']+)[\"']") do
    seen = seen + 1
    if not direct_ok[mod] then
      errors[#errors + 1] = name .. ": require \"" .. mod .. "\" is not allowed"
        .. (pcall_ok[mod] and " at load time; load it with pcall(require, ...) on first use" or "")
    end
  end
  if seen ~= total then
    errors[#errors + 1] = name .. ": require must be called with a string literal"
  end
  return errors
end

function M.build(opts)
  local src = opts.src or "plugins/ai-defense-intercept"
  local max = opts.max_bytes or DEFAULT_MAX
  local handler_src = read(src .. "/handler.lua")
  local redaction_src = read(src .. "/redaction.lua")
  local schema_src = read(src .. "/schema.lua")

  local version = handler_src:match('VERSION%s*=%s*"([^"]+)"')
  if not version then
    fail("cannot find VERSION in handler.lua")
  end

  local errors = {}
  local allow = opts.allowlist or M.lax_allowlist()
  for _, e in ipairs(M.check_source(handler_src, "handler.lua", allow)) do errors[#errors + 1] = e end
  for _, e in ipairs(M.check_source(redaction_src, "redaction.lua", allow)) do errors[#errors + 1] = e end

  local handler_min = M.minify_checked(handler_src, "handler.lua")
  local redaction_min = M.minify_checked(redaction_src, "redaction.lua")
  local schema_min = M.minify_checked(schema_src, "schema.lua")

  local handler = M.header(handler_src)
    .. "-- Generated by scripts/build_dcg.sh from ai-defense-intercept " .. version
    .. ". Do not edit.\n"
    .. M.inline(handler_min, redaction_min)
  local schema = M.header(schema_src) .. schema_min

  bytecode(handler, "generated handler.lua")
  for _, e in ipairs(M.check_requires(handler, "generated handler.lua", DIRECT_REQUIRES, PCALL_REQUIRES)) do
    errors[#errors + 1] = e
  end
  for _, e in ipairs(M.check_requires(schema, "generated schema.lua", SCHEMA_REQUIRES, {})) do
    errors[#errors + 1] = e
  end
  if not schema:match('name%s*=%s*"ai%-defense%-intercept"') then
    errors[#errors + 1] = 'generated schema.lua: name = "ai-defense-intercept" not found'
  end

  local json = cjson.encode({ name = "ai-defense-intercept", handler = handler, schema = schema })
  local sizes = { handler = #handler, schema = #schema, json = #json }
  for _, k in ipairs({ "handler", "schema", "json" }) do
    if sizes[k] > max then
      errors[#errors + 1] = ("%s is %d bytes; the limit is %d"):format(
        k == "json" and "the JSON upload body" or ("generated " .. k .. ".lua"), sizes[k], max)
    end
  end

  if #errors > 0 then
    fail("sandbox/size checks failed:\n  " .. table.concat(errors, "\n  "))
  end
  return { handler = handler, schema = schema, sizes = sizes, version = version, max = max }
end

local function write(path, content)
  local f, err = io.open(path, "wb")
  if not f then
    fail("cannot write " .. path .. ": " .. tostring(err))
  end
  f:write(content)
  f:close()
end

function M.main(args)
  local opts, out, check = {}, "dist/dcg", false
  local i = 1
  while i <= #args do
    local a = args[i]
    if a == "--check" then
      check = true
    elseif a == "--out" then
      i = i + 1; out = args[i]
    elseif a == "--src" then
      i = i + 1; opts.src = args[i]
    elseif a == "--max-bytes" then
      i = i + 1; opts.max_bytes = tonumber(args[i])
    else
      io.stderr:write("unknown argument: ", tostring(a), "\n")
      return 2
    end
    i = i + 1
  end

  local ok, res = pcall(M.build, opts)
  if not ok then
    io.stderr:write("build_dcg: ", type(res) == "table" and res.build_error or tostring(res), "\n")
    return 1
  end

  local files = { ["handler.lua"] = res.handler, ["schema.lua"] = res.schema }
  if check then
    local stale = {}
    for name, content in pairs(files) do
      local f = io.open(out .. "/" .. name, "rb")
      local current = f and f:read("*a")
      if f then f:close() end
      if current ~= content then
        stale[#stale + 1] = out .. "/" .. name
      end
    end
    if #stale > 0 then
      table.sort(stale)
      io.stderr:write("build_dcg: out of date: ", table.concat(stale, ", "),
        "\nRun scripts/build_dcg.sh and commit the result.\n")
      return 1
    end
    print("build_dcg: " .. out .. " is up to date")
    return 0
  end

  os.execute("mkdir -p '" .. out:gsub("'", "'\\''") .. "'")
  for name, content in pairs(files) do
    write(out .. "/" .. name, content)
  end
  print(("build_dcg: ai-defense-intercept %s -> %s"):format(res.version, out))
  print(("  handler.lua %6d bytes"):format(res.sizes.handler))
  print(("  schema.lua  %6d bytes"):format(res.sizes.schema))
  print(("  JSON upload %6d bytes (limit %d, headroom %d)"):format(
    res.sizes.json, res.max, res.max - math.max(res.sizes.handler, res.sizes.schema, res.sizes.json)))
  return 0
end

if arg and arg[0] and arg[0]:match("build_dcg%.lua$") then
  os.exit(M.main(arg))
end

return M
