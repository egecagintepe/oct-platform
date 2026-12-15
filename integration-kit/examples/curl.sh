#!/usr/bin/env bash
set -euo pipefail
OCT_URL="${OCT_URL:-http://127.0.0.1:18400}"
curl -s -X POST "$OCT_URL/api/v1/lookup" \
  -H "Authorization: Bearer $OCT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"1.10.16.42"}'
