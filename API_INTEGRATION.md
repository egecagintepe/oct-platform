# OCT V1.1 — API, SDK & CLI Integration Guide

OCT provides 4 consumption modes on a single codebase:
1. **Standalone Web UI** (`http://127.0.0.1:18400`)
2. **REST API (`/api/v1`)** consumed by internal corporate applications
3. **Python SDK & `oct` CLI** (`integration-kit/python-sdk/oct_sdk.py`, `src/sentinel/cli.py`)
4. **Standards-Based Feeds & Webhooks** (STIX 2.1, read-only TAXII 2.1, JSON, CSV, Plain Text `txt`, `cef`, Wazuh CDB, Zeek Intel, Suricata IPREP, Splunk CSV, Elastic NDJSON, HMAC-SHA256 webhooks)

## 1. Service Token Authentication (`token_once`)

Create a scoped service token as an authenticated `admin`:
```bash
curl -s -X POST http://127.0.0.1:18400/api/v1/service-tokens \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: <CSRF_TOKEN>" \
  -b cookies.txt \
  -d '{"name":"siem-pull","scopes":["lookup:read","export:read"],"ttl_days":90}'
```
Response:
```json
{"id": 1, "name": "siem-pull", "token_once": "snt_..."}
```
> **Important:** The raw secret is returned once under `token_once`. Store it immediately in your secret manager.

Use it via `Authorization: Bearer <token_once>`:
```bash
curl -s -X POST http://127.0.0.1:18400/api/v1/lookup \
  -H "Authorization: Bearer $OCT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"1.10.16.42"}'
```

## 2. Python SDK (`integration-kit/python-sdk/oct_sdk.py`)
```python
from oct_sdk import OctClient

client = OctClient("http://127.0.0.1:18400", service_token=token)
print(client.healthz())
print(client.lookup("1.10.16.42"))
print(client.bulk_lookup(["1.10.16.42", "evil[.]example"]))
stix_bundle = client.export_feed("stix2", limit=100)
```

## 3. CLI (`oct`)
```bash
oct normalize "hxxps://evil[.]example[.]com/login"
oct lookup 1.10.16.42
oct bulk 1.10.16.42 8.8.8.8
oct export --format cef --limit 100
oct sync --source spamhaus_drop
```

## 4. Multi-Language Examples
See `integration-kit/examples/` for ready-to-run `curl.sh`, `powershell.ps1`, `javascript_fetch.mjs`, `csharp_client.cs`, and `custom_adapter_example.py`, plus `integration-kit/openapi/openapi.json` and `integration-kit/postman/OCT_V1_Collection.json`.
