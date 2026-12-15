# Source Catalog & License Matrix

**Last Reviewed:** 2026-12-15

Every source has independent `license_status` and `health_status`. Sources without verified commercial/internal approval remain `disabled` or `review_required` and are tested via fixtures only.

| Source ID | Name | IOC / Context Types | Plan | License / Terms | Initial Status | Allowed Hosts | Sync Interval | Export Policy |
|---|---|---|---|---|---|---|---|---|
| `cert_pl_domains` | CERT Polska Warning List | Domain (phishing) | P0 | Commercial use permitted on official page; attribution | `approved` | `hole.cert.pl` | 15m (min 5m) | `internal_and_attributed_export` |
| `spamhaus_drop` | Spamhaus DROP / DROPv6 / ASN-DROP | CIDR, ASN | P0 | Fair-use & copyright attribution required | `approved` | `www.spamhaus.org` | 12h (min 1h) | `internal_and_attributed_export` |
| `eset_malware_ioc` | ESET malware-ioc | Hash (SHA1/SHA256/MD5), Domain, IP (historical research) | P0 | BSD-2-Clause (per-file attribution; data only) | `approved` | `raw.githubusercontent.com`, `api.github.com` | 24h | `internal_and_attributed_export` |
| `feodo_tracker` | abuse.ch Feodo Tracker | C2 IP | P0-opt | CC0 (currently empty dataset per official FAQ) | `approved` | `feodotracker.abuse.ch` | 6h | `internal_and_export` |
| `sslbl` | abuse.ch SSLBL | Cert / JA3 | RETIRED | Retiring: no new entries Dec 3, 2026; shutdown Feb 2, 2027 | `retired` | - | - | `none` |
| `sgb_usom` | SGB / USOM Zararli Baglantilar | IP, Domain, URL | P0-cand | Pending usage/storage/export confirmation (TXT ended Jun 2026) | `review_required` | `www.usom.gov.tr` | - | `none` |
| `threatfox` | abuse.ch ThreatFox | IP, Domain, URL, Hash | P1-cand | Requires Auth-Key & commercial terms approval | `auth_required` | `threatfox-api.abuse.ch` | - | `none` |
| `urlhaus` | abuse.ch URLhaus | URL, Domain, IP | P1-cand | Requires Auth-Key & commercial terms approval | `auth_required` | `urlhaus-api.abuse.ch` | - | `none` |
| `malwarebazaar` | abuse.ch MalwareBazaar | Hash metadata only | P1-cand | Requires Auth-Key & commercial terms approval | `auth_required` | `mb-api.abuse.ch` | - | `none` |
| `cisa_kev` | CISA KEV Catalog | CVE (context) | P1 | Public domain (US Gov) | `approved` | `www.cisa.gov` | 12h | `internal_and_export` |
| `first_epss` | FIRST EPSS | CVE probability (context) | P1 | Free for public/internal use with attribution | `approved` | `api.first.org` | 24h | `internal_and_export` |
| `mitre_attack` | MITRE ATT&CK STIX 2.1 | Actor, Technique, Malware (context) | P1 | Apache-2.0 | `approved` | `raw.githubusercontent.com` | 7d | `internal_and_export` |
| `cloud_ip_ranges` | Public Cloud IP Ranges (AWS/Cloudflare) | CIDR (context-only) | P0 | Public JSON; context only (not benign/malicious) | `approved` | `ip-ranges.amazonaws.com` | 24h | `internal_only` |
| `nextron_sigbase` | Nextron signature-base | Hash/IOC | P1-cand | DRL 1.1 review required | `review_required` | `raw.githubusercontent.com` | - | `none` |
| `elastic_labs` | Elastic Security Labs | Research IOC | P1-cand | ELv2 review required | `review_required` | `raw.githubusercontent.com` | - | `none` |
