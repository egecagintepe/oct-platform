# OCT Embedding & Developer Guide

OCT supports 7 integration models using the same single codebase:
1. **Standalone:** Full Docker Compose stack (`deploy/compose/docker-compose.yml`).
2. **Headless:** API + Worker + Postgres without Web UI (`integration-kit/headless/docker-compose.headless.yml`).
3. **Python SDK:** `integration-kit/python-sdk/oct_sdk.py`.
4. **CLI:** `oct normalize | lookup | bulk | export | sync` (`src/sentinel/cli.py`).
5. **Data Provider:** STIX 2.1, TAXII 2.1, JSON, CSV, Wazuh, Zeek, Suricata, Splunk, Elastic.
6. **Embedded Core:** Import `sentinel.core.normalize`, `sentinel.core.defang`, `sentinel.core.scoring` directly in Python (zero DB/network dependencies).
7. **Custom Connector:** Implement `SourceAdapter` (`plan` + `parse`) as shown in `integration-kit/examples/custom_adapter_example.py`.
