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
local typedefs = require "kong.db.schema.typedefs"
return {
name = "ai-defense-intercept",
fields = {
{ consumer = typedefs.no_consumer },
{ protocols = typedefs.protocols_http },
{
config = {
type = "record",
fields = {
{
profile = {
type = "string",
default = "custom",
one_of = { "custom", "mcp", "model" },
},
},
{
defense_url = {
type = "string",
required = true,
match = "^https://",
},
},
{
defense_api_key = {
type = "string",
encrypted = true,
referenceable = true,
},
},
{
defense_api_key_header = {
type = "string",
default = "X-Cisco-AI-Defense-API-Key",
},
},
{
defense_api_key_source_header = {
type = "string",
},
},
{
defense_headers = {
type = "map",
keys = { type = "string" },
values = { type = "string" },
default = {},
},
},
{
timeout = {
type = "integer",
default = 10000,
between = { 100, 60000 },
},
},
{
fail_closed = {
type = "boolean",
default = true,
},
},
{
block_status = {
type = "integer",
default = 400,
between = { 400, 599 },
},
},
{
client_error_format = {
type = "string",
default = "generic",
one_of = { "generic", "anthropic", "openai" },
},
},
{
error_template = {
type = "string",
},
},
{
error_content_type = {
type = "string",
default = "application/json",
},
},
{
check_request = {
type = "boolean",
default = true,
},
},
{
check_response = {
type = "boolean",
default = true,
},
},
{
redact_action = {
type = "string",
default = "redact",
one_of = { "redact", "block" },
},
},
{
request_payload_mode = {
type = "string",
one_of = { "raw_body", "inspection_envelope", "chat_messages" },
},
},
{
response_payload_mode = {
type = "string",
one_of = { "raw_body", "inspection_envelope", "chat_messages", "mcp_jsonrpc" },
},
},
{
chat_messages_scope = {
type = "string",
default = "all",
one_of = { "all", "latest_turn" },
},
},
{
max_message_bytes = {
type = "integer",
default = 0,
between = { 0, 104857600 },
},
},
{
request_inspection_name = {
type = "string",
default = "kong_request_inspection",
},
},
{
response_inspection_name = {
type = "string",
default = "kong_response_inspection",
},
},
{
request_payload_field = {
type = "string",
default = "request",
},
},
{
response_payload_field = {
type = "string",
default = "response",
},
},
{
ssl_verify = {
type = "boolean",
default = true,
},
},
{
max_body_bytes = {
type = "integer",
default = 10485760,
between = { 0, 104857600 },
},
},
{
max_retries = {
type = "integer",
default = 1,
between = { 0, 5 },
},
},
{
keepalive_pool = {
type = "integer",
default = 10,
between = { 1, 1000 },
},
},
{
circuit_breaker = {
type = "boolean",
default = true,
},
},
{
circuit_breaker_failures = {
type = "integer",
default = 5,
between = { 1, 1000 },
},
},
{
circuit_breaker_cooldown_seconds = {
type = "integer",
default = 30,
between = { 1, 3600 },
},
},
{
metrics = {
type = "boolean",
default = true,
},
},
{
shared_dict = {
type = "string",
default = "ai_defense",
},
},
{
mcp_bypass_control_methods = {
type = "boolean",
default = true,
},
},
{
mcp_control_methods = {
type = "array",
elements = { type = "string" },
default = {
"initialize",
"initialized",
"ping",
"notifications/initialized",
"tools/list",
"resources/list",
"prompts/list",
},
},
},
{
propagate_request_id = {
type = "boolean",
default = true,
},
},
},
entity_checks = {
{
at_least_one_of = {
"defense_api_key",
"defense_api_key_source_header",
},
},
},
},
},
},
}
