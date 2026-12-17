#!/usr/bin/env sh
# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# Build the Kong Konnect Dedicated Cloud Gateway form of ai-defense-intercept
# (dist/dcg/handler.lua + dist/dcg/schema.lua). Runs inside the Kong image so
# LuaJIT and the sandbox allowlists match Kong's. See scripts/build_dcg.lua.
# Usage: scripts/build_dcg.sh [--check] [--out <dir>] [--src <dir>] [--max-bytes <n>]
set -eu
IMAGE="${KONG_TEST_IMAGE:-kong/kong-gateway:3.14}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/w" -w /w \
  --entrypoint resty "$IMAGE" scripts/build_dcg.lua "$@"
