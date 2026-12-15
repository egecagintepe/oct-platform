# Quick Connect Guide (~5 Minutes)

1. Open **Integration Hub -> Quick Connect** in OCT (`http://127.0.0.1:18400`).
2. Select target product (e.g., `Wazuh`, `Splunk`, `FortiGate`, `n8n`, `Webhook`), enter connection name, optional HTTPS endpoint, auth type, and minimum confidence.
3. Click **Create Connector** -> OCT hashes any secret, generates ready-to-use pull/push configuration, and displays required permissions.
4. Click **Test** (validates HTTPS + DNS-rebinding protection) and **Dry-Run** (verifies IOC filters without side effects).
5. Use **Integration Hub -> Exports & Tokens** to generate a scoped `ServiceToken` for pull integrations.
