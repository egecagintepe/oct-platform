# Integrate with OCT in 5 Minutes

## 1. Generate a Scoped Service Token
In **Integration Hub -> Exports & Tokens**, create a scoped `ServiceToken` (shown once, stored as SHA-256 hash).

## 2. Query Single or Bulk IOCs (cURL / PowerShell / Python)
```bash
curl -s -X POST http://127.0.0.1:18400/api/v1/lookup \
  -H "Authorization: Bearer $OCT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"1.10.16.42"}'
```

## 3. Python SDK
```python
from oct_sdk import OctClient
client = OctClient("http://127.0.0.1:18400", service_token=OCT_TOKEN)
print(client.lookup("1.10.16.42"))
```

## 4. Pull STIX 2.1 / TAXII 2.1 / SIEM Formats
- STIX 2.1: `GET /api/v1/exports/stix2`
- TAXII 2.1: `GET /api/v1/taxii2/api-root/collections/sentinel-approved-iocs-v1/objects/`
- Wazuh CDB: `GET /api/v1/exports/wazuh_cdb`
- Zeek Intel: `GET /api/v1/exports/zeek_intel`
- Suricata IPREP: `GET /api/v1/exports/suricata_iprep`
