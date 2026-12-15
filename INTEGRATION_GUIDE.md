# OCT Integration Guide

OCT provides a single core with profile support (`OCT_EDITION=community` or `OCT_EDITION=enterprise`) and 7 integration models:
- **Standalone Web + API** (`deploy/compose/docker-compose.yml`)
- **Headless Engine** (`integration-kit/headless/docker-compose.headless.yml`)
- **Python SDK** (`integration-kit/python-sdk/oct_sdk.py`)
- **CLI** (`oct normalize | lookup | bulk | export | sync`)
- **Data Provider** (STIX 2.1, TAXII 2.1, JSON, CSV, Wazuh, Zeek, Suricata, Splunk, Elastic)
- **Embedded Core** (`sentinel.core.normalize`, `sentinel.core.defang`, `sentinel.core.scoring`)
- **Custom Connector** (`SourceAdapter` protocol + Universal Source Builder UI)

See [QUICK_CONNECT.md](QUICK_CONNECT.md) for 5-minute setup and [SUPPORTED_INTEGRATIONS.md](SUPPORTED_INTEGRATIONS.md) for the verified integration status matrix.
