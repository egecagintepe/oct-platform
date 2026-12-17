# Threat Intelligence Source Catalog (`V1.1`)

All sources are governed by fail-closed licensing, egress allowlisting, TLS verification, DNS-rebinding guards, `ETag`/`Last-Modified` conditional requests, exponential backoff + jitter retries, and last-known-good preservation.

| Source ID | Maintainer | Official URL | License & Commercial Eligibility | Update Frequency | Auth / Rate Limits | IOC Types | Classification | Default |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `cert_pl_domains` | CERT Polska | `https://hole.cert.pl/domains/domains.txt` | Commercial use permitted per official page (`https://cert.pl/en/warning-list/`) | ~5–15 min | None; ETag/Last-Modified | Domain | **Active** | Enabled |
| `spamhaus_drop` | The Spamhaus Project | `https://www.spamhaus.org/drop/drop_v4.json` | Fair-use with attribution (`https://www.spamhaus.org/blocklists/drop-fair-use-policy/`) | ~12 h | None; respectful polling | IPv4 CIDR | **Active** | Enabled |
| `spamhaus_drop_v6` | The Spamhaus Project | `https://www.spamhaus.org/drop/drop_v6.json` | Fair-use with attribution | ~12 h | None; respectful polling | IPv6 CIDR | **Active** | Enabled |
| `spamhaus_asn_drop` | The Spamhaus Project | `https://www.spamhaus.org/drop/asndrop.json` | Fair-use with attribution | ~12 h | None; respectful polling | ASN | **Active** | Enabled |
| `et_compromised_ips` | Proofpoint Emerging Threats | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | BSD / Internal enterprise defense (`internal_only`, no resale) | ~6 h | None | IPv4 | **Active** | Enabled |
| `feodo_tracker` | abuse.ch | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` | CC0 1.0 (`https://feodotracker.abuse.ch/faq/` — currently empty upstream) | ~6 h | None | IPv4 | **Active** | Enabled |
| `eset_malware_ioc` | ESET Research | `https://github.com/eset/malware-ioc` | BSD-2-Clause | Ad-hoc research | GitHub raw/API limits | SHA256, SHA1, MD5, Domain, IPv4 | **Historical Research** | Enabled |
| `tor_exit_nodes` | The Tor Project | `https://check.torproject.org/torbulkexitlist` | Public list (`internal_only`) | ~1–6 h | None | IPv4 | **Context-Only** | Enabled |
| `cloud_ip_ranges` | Amazon Web Services | `https://ip-ranges.amazonaws.com/ip-ranges.json` | Public reference (`internal_only`) | Daily | None | IPv4/IPv6 CIDR | **Context-Only** | Enabled |
| `cisa_kev` | CISA (US Gov) | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | US Gov Public Domain | Daily / as updated | None | CVE | **Context-Only** | Enabled |
| `first_epss` | FIRST.org | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Public/internal use with attribution | Daily | None | CVE + EPSS score | **Context-Only** | Enabled |
| `mitre_attack` | MITRE | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` | Apache-2.0 | Periodic releases | GitHub raw | Techniques / Groups | **Context-Only** | Enabled |
| `threatfox` | abuse.ch | `https://threatfox-api.abuse.ch/api/v1/` | Auth-Key + commercial terms approval required | Near real-time | `Auth-Key` header | IP, Domain, URL, Hash | **Restricted** | **Disabled** |
| `urlhaus` | abuse.ch | `https://urlhaus-api.abuse.ch/v1/` | Auth-Key + commercial terms approval required | Near real-time | `Auth-Key` header | URL, Hash | **Restricted** | **Disabled** |
| `malwarebazaar` | abuse.ch | `https://mb-api.abuse.ch/api/v1/` | Auth-Key + commercial terms approval required | Near real-time | `Auth-Key` header | MD5, SHA1, SHA256 | **Restricted** | **Disabled** |
| `sgb_usom` | TR CERT (USOM) | `https://www.usom.gov.tr/url-list.txt` | Pending explicit API & storage/redistribution confirmation | Hourly | Review required | Domain, URL, IP | **Restricted** | **Disabled** |
| `openphish_community` | OpenPhish | `https://openphish.com/feed.txt` | Non-commercial only (`openphish.com/terms.html`) | N/A | Commercial license required | URL | **Restricted** | **Disabled** |
| `sans_dshield` | SANS ISC | `https://feeds.dshield.org/` | CC BY-NC-SA (prohibits commercial product bundling) | N/A | Custom User-Agent + 429 | IPv4 | **Restricted** | **Disabled** |
| `sslbl` | abuse.ch | `https://abuse.ch/blog/sslbl-is-being-retired/` | Retired upstream (shutdown Feb 2, 2027) | Retired | N/A | JA3 / Cert / IP | **Retired** | **Disabled** |
