# Connector Development Guide

1. **No-Code Path (Recommended):** Use **Integration Hub -> Source Builder** to configure JSON, CSV, TXT, JSONL, STIX, or TAXII feeds with field mapping, license policy, and HTTPS allowlisting.
2. **Code Path (`SourceAdapter`):**
   - Implement `plan(etag, last_modified) -> FetchPlan` and `parse(payload, content_type) -> ParseResult` in `src/sentinel/sources/`.
   - Keep adapters pure (zero DB or network calls). All HTTP calls run through `sentinel.ingest.http_client.fetch_feed_bytes` with TLS verification, `allowed_hosts`, no redirects, and DNS-rebinding checks.
   - Register the adapter in `ADAPTER_REGISTRY` and add its catalog metadata in `src/sentinel/store/bootstrap.py`.
   - Reference example: `integration-kit/examples/custom_adapter_example.py`.
