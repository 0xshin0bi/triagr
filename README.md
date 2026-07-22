# triagr - CLI

Multi-source IOC enrichment tool for **analyst triage**.

- triagr relies does not perform additional calculations or analysis, but merely presents the important data for a CTI analyst in a comfortable way. 
- Queries up to 14 threat-intel APIs in parallel.
- Normalises every response into one set of triage-focused categories.
- Prints a structured console report, or exports to PDF.
- Every fact carries the source that reported it; corroborating sources are merged, disagreements are flagged as **DISPUTE**, which gives the analyst more control.

---

## Requirements

- Python 3.8+
- Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Configuration

- Copy [`.env.example`](.env.example) to `.env` in the project root:
  ```bash
  cp .env.example .env
  ```
- Fill in the keys you have.
- A source is enabled automatically once its key(s) are set.
- Leave a key blank (or omit it) to disable that source - it's skipped silently.

### SDKs used

- Most sources are called directly over `requests`: VirusTotal, AbuseIPDB, MDTI, MISP, Cymru, URLScan, ThreatFox, Spur, OpenAI.
- A few go through the vendor's official Python SDK:

| Source | SDK package |
|--------|-------------|
| CrowdStrike Falcon | `crowdstrike-falconpy` |
| GreyNoise | `greynoise` |
| Shodan | `shodan` |
| IPInfo | `ipinfo` |
| Censys | `censys` |

---

## Usage

### Single IOC

```bash
python triagr.py -s <IOC>
```

### Single IOC with an AI verdict

- Appending `--ai` requests a GPT-4o-mini verdict after all sources are collected.
- Requires `OPENAI_API_KEY`.

```bash
python triagr.py -s <IOC> --ai
```

### Export to PDF

- Comma-separate multiple IOCs.
- Saved to the current directory with a timestamped name, or a custom path via `-o`.

```bash
python triagr.py -pdf "1.1.1.1, evil.com, 5d41402abc4b2a76b9719d911017c592"
python triagr.py -pdf "1.1.1.1, evil.com" -o my_report.pdf
```

### Enrich from a file

- Pass a `.txt` file with one IOC per line.
- Defanged IOCs are cleaned automatically; duplicates are removed.
- Pair with `-pdf` to export all of them into one report; comma-separated IOCs on the command line are merged in too.

```bash
python triagr.py -input iocs.txt
python triagr.py -input iocs.txt -pdf
python triagr.py -input iocs.txt -pdf "8.8.8.8" -o my_report.pdf
```

### IP comparison table in PDF

- Add `--table-ip` to any PDF command for a side-by-side comparison table of all IPv4 addresses, inserted before the individual IOC sections.
- Split into two parts:
  - **Identity & Flags** - IP, In MISP, ASN, ASN name, org/hosting, CIDR, Is VPN, Is Bot, Is TOR
  - **Activity** - IP, passive DNS, VT communicating / downloaded / referrer file counts
- Silently ignored if none of the IOCs are IPv4.

```bash
python triagr.py -pdf "1.1.1.1, 8.8.8.8, 9.9.9.9" --table-ip
python triagr.py -input iocs.txt -pdf --table-ip -o report.pdf
```

---

## Supported IOC types

| Type | Example |
|------|---------|
| IPv4 | `1.2.3.4` |
| Domain | `evil.com` |
| FQDN | `sub.evil.com` |
| MD5 hash | `5d41402abc4b2a76b9719d911017c592` |
| SHA1 hash | `aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d` |
| SHA256 hash | `2cf24db...` |

- Defanged IOCs (e.g. `1.2.3[.]4`, `hxxps://evil[.]com`) are cleaned automatically.

---

## Output sections

As mentioned, each category answers one triage question.

| Section | Triage question | What it contains |
|---------|------------------|-------------------|
| **RISK / REPUTATION** | Is it bad? | Abuse score, GreyNoise/VT/MDTI/Cymru/ThreatFox verdicts |
| **ATTRIBUTION** | Who is behind it? | Threat actor, malware family, threat types, kill chain, YARA rules, PE sections, VT submissions, tags |
| **ANONYMIZATION** | Is it hiding? | VPN, TOR, proxy, relay, hosting flags (multi-source consensus, disputes flagged) |
| **BEHAVIORAL INDICATORS** | How does it act? | Bot flag, targeted countries, Spur client activity |
| **NETWORK ACTIVITY** | What is it doing? | Open ports, port details, Cymru netflow, GreyNoise scanning, URLScan files/URLs, VT relationship counts |
| **HISTORICAL / PASSIVE DNS** | What has it done before? | First/last seen, passive DNS, reverse hostnames, URLScan observations |
| **IDENTITY** | What is it? | ASN, org, CIDR, country, ISP, WHOIS, GreyNoise RIOT block, file metadata |
| **AI VERDICT** | Quick summary | GPT-4o-mini verdict, confidence, reasoning (`--ai` only) |

- Empty sections are hidden automatically - except `ATTRIBUTION`, always shown so "nothing found" never looks like "not checked".
- Each value shows its source in grey brackets, e.g. `[GreyNoise]`.
- Sources that disagree (e.g. VPN vs. not) are marked **DISPUTE** instead of silently resolved.

### Cross-source overlap

Overlapping answers from different providers are kept on purpose - agreement (or disagreement) between independent sources is itself signal:

- **Anonymization** - VPN/TOR/proxy/hosting consensus-voted across IPInfo, Spur, GreyNoise, and others.
- **Passive DNS** - merged from VirusTotal, MDTI, and Team Cymru, de-duplicated by most-recent sighting.
- **Attribution** - pooled from VirusTotal, CrowdStrike, ThreatFox, and MISP.
- **Risk / reputation** - AbuseIPDB, GreyNoise, VirusTotal, MDTI, Cymru, and ThreatFox each contribute their own verdict side by side.
- **Network activity** - open ports unified across Shodan, Censys, and Cymru, keeping the freshest observation per port.

Net result: an analyst gets the overlap of everything that has an opinion on an IOC, with attribution intact so the reasoning stays auditable.

---

## API sources

| Source | Env var(s) | Covers |
|--------|-----------|--------|
| CrowdStrike Falcon | `CS_CLIENT_ID`, `CS_CLIENT_SECRET` | Threat actors, malware families, kill chain, reports |
| VirusTotal | `VT_SECRET` | File/IP/domain verdicts, engine score, relations, submissions |
| GreyNoise | `GN_SECRET` | Noise/RIOT classification, scanning activity, CVEs, tags |
| Shodan | `SHODAN_SECRET` | Open ports, service banners |
| AbuseIPDB | `ABUSE_SECRET` | Abuse confidence score, report history |
| IPInfo | `II_SECRET` | Geolocation, ASN, VPN/TOR/proxy/hosting flags |
| URLScan | `US_SECRET` | Passive scan observations, related files and URLs |
| Team Cymru Scout | `CM_SECRET` | WHOIS, netflow communications, passive DNS, tags |
| ThreatFox | `THREATFOX_SECRET` | Malware IOCs, threat types, confidence, tags |
| MDTI (Microsoft) | `MDTI_TENANT_ID`, `MDTI_CLIENT_ID`, `MDTI_CLIENT_SECRET` | Threat score, passive DNS, WHOIS, reputation |
| Spur | `SPUR_SECRET` | VPN/tunnel operators, client count and behaviour |
| Censys | `CENSYS_OLD_API_ID`, `CENSYS_OLD_API_SECRET` | Host/service enumeration |
| MISP | `MISP_SECRET`, `MISP_API_DOMAIN` | CTI tags (self-hosted; both required to enable) |
| OpenAI | `OPENAI_API_KEY` | AI verdict (`--ai` flag only) |

---

## Source connectivity

- After each console run, triagr prints a **SOURCE CONNECTIVITY** summary - one line per source.
- Separates "checked, nothing found" from "never answered", which an empty data section alone can't tell you.

| State | Meaning |
|-------|---------|
| **ok** (green) | Reachable and authenticated - an empty section genuinely means "nothing found" |
| **auth failed** (yellow) | Reached the API but the key was rejected (401/403) |
| **rate limited** (yellow) | Throttled (429) - results may be partial |
| **unreachable** (red) | Timeout / connection / DNS failure |
| **server error** (red) | The API returned a 5xx |
| **off** (grey) | Not configured (no key in `.env`) |
| **idle** (grey) | Configured but not queried for this IOC type (e.g. Shodan on a domain) |

---

## Tips

- Empty sections mean no source returned results for that IOC type - check **SOURCE CONNECTIVITY** to confirm the source was actually reachable.
- The startup banner lists which APIs are active based on your `.env`.
- PDF reports mirror the console sections; the SOURCE CONNECTIVITY summary is console-only.
- File hashes skip IP-only sources (GreyNoise, Shodan, AbuseIPDB, etc.) automatically.
- Every HTTP call has a 20-second default timeout; override with the `TRIAGR_HTTP_TIMEOUT` env var (seconds).
- Team Cymru's `/details` endpoint is much slower for high-volume IPs (public resolvers, large CDNs return multi-megabyte netflow sets), so it gets its own 120-second budget — override with `TRIAGR_CYMRU_TIMEOUT` (seconds).
