# Supported Integrations Matrix

Status definitions: `LOCAL_TESTED` (verified locally with real output/mock receiver), `IMPLEMENTED` (code & config generator ready), `CONFIG_REQUIRED` (requires target credentials/endpoint), `NOT_SUPPORTED` (not supported in v1.0).

| Product | Category | Versions | Protocol | Status |
|---|---|---|---|---|
| Wazuh | SIEM / XDR | 4.7+, 4.9 | HTTPS Pull (CDB List) | `LOCAL_TESTED` |
| Splunk Enterprise | SIEM | 9.1+, 9.3 | HTTPS Pull (Lookup CSV) | `LOCAL_TESTED` |
| Elastic Security | SIEM | 8.12+, 8.16 | HTTPS Pull (Threat NDJSON) | `LOCAL_TESTED` |
| Suricata | NIDS | 7.0+ | HTTPS Pull (IPREP) | `LOCAL_TESTED` |
| Zeek | NSM | 6.0+, 7.0 | HTTPS Pull (Intel TSV) | `LOCAL_TESTED` |
| STIX 2.1 | Standard | 2.1 | OASIS STIX 2.1 Bundle | `LOCAL_TESTED` |
| TAXII 2.1 | Standard | 2.1 | OASIS TAXII 2.1 Read-Only | `LOCAL_TESTED` |
| CSV / JSON / JSONL | Standard | RFC 4180 / 8259 | Formula-Safe CSV & JSON Pull | `LOCAL_TESTED` |
| HMAC Webhook / n8n | SOAR / Webhook | v1 / 1.x | HTTPS POST + X-Sentinel-Signature | `LOCAL_TESTED` |
| Generic REST API | Generic | v1 | HTTPS JSON/STIX REST | `IMPLEMENTED` |
| Microsoft Sentinel | SIEM | 2024-04-01 / GA | STIX 2.1 Upload REST API | `CONFIG_REQUIRED` |
| IBM QRadar | SIEM | 7.5 | REST Reference Set API | `CONFIG_REQUIRED` |
| Graylog | SIEM / Log | 5.2+, 6.0 | HTTPS Lookup Table | `CONFIG_REQUIRED` |
| FortiGate (FortiOS) | Firewall / EDL | 7.2–7.6 | HTTPS External Threat Feed (No auto-block) | `CONFIG_REQUIRED` |
| Palo Alto (PAN-OS) | Firewall / EDL | 10.2, 11.1 | HTTPS EDL (No auto-block) | `CONFIG_REQUIRED` |
| Microsoft Defender | EDR | v1.0 | OAuth2 TiIndicators REST API | `CONFIG_REQUIRED` |
| CrowdStrike Falcon | EDR | IOC API v2 | OAuth2 Falcon IOC REST API | `CONFIG_REQUIRED` |
| Jenkins | CI/CD | 2.4x LTS | HTTPS Webhook / REST | `CONFIG_REQUIRED` |
| Microsoft Teams | Notification | Workflows | HTTPS Adaptive Card Webhook | `CONFIG_REQUIRED` |
| SMTP Email | Notification | RFC 5321 TLS | SMTP STARTTLS | `CONFIG_REQUIRED` |
| SFTP | File Transfer | SSH-2 | SFTP | `NOT_SUPPORTED` |
