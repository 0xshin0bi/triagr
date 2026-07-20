# triagr — CLI

Multi-source IOC enrichment tool for **analyst triage**. Point it at an IP, domain, FQDN, or file hash and it queries up to 14 threat-intel APIs **in parallel**, normalises every response into a single set of triage-focused categories, and prints a structured, colour-coded report (or exports it to PDF).

The whole point is **context density with attribution**: instead of pivoting through 15 consoles, you get one page where every fact carries the source that reported it, corroborating sources are merged, and disagreements are flagged — so you can make a call quickly and defensibly.

---

## Requirements

- Python 3.8+
- Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Configuration

Copy [`.env.example`](.env.example) to `.env` in the project root and fill in the keys you have.  
Each API is enabled automatically as soon as its key(s) are filled in.  
Leave a key blank or omit it to disable that source — the tool will skip it silently.

```bash
cp .env.example .env
```

### SDKs used

Most sources are queried via plain HTTP; a few go through the vendor's official Python SDK:

| Source | SDK package |
|--------|-------------|
| CrowdStrike Falcon | `crowdstrike-falconpy` |
| GreyNoise | `greynoise` |
| Shodan | `shodan` |
| IPInfo | `ipinfo` |
| Censys | `censys` |

Everything else (VirusTotal, AbuseIPDB, MDTI, MISP, Cymru, URLScan, ThreatFox, Spur, OpenAI) is called directly over `requests`.

---

## Usage

### Enrich a single IOC

```bash
python triagr.py -s <IOC>
```

### Enrich a single IOC with an AI verdict

Appending `--ai` requests a GPT-4o-mini verdict after all sources are collected.  
Requires `OPENAI_API_KEY` to be set.

```bash
python triagr.py -s <IOC> --ai
```

### Export one or more IOCs to PDF

Comma-separate multiple IOCs. The PDF is saved to the current directory with a timestamped name, or to a custom path via `-o`.

```bash
python triagr.py -pdf "1.1.1.1, evil.com, 5d41402abc4b2a76b9719d911017c592"
python triagr.py -pdf "1.1.1.1, evil.com" -o my_report.pdf
```

### Enrich IOCs from a file

Pass a `.txt` file containing one IOC per line. Defanged IOCs are cleaned automatically. Duplicate entries are removed before enrichment.

```bash
python triagr.py -input iocs.txt
```

Pair with `-pdf` to export all IOCs from the file into a single PDF report. You can optionally add comma-separated IOCs directly on the command line at the same time — both sources are merged and deduplicated.

```bash
python triagr.py -input iocs.txt -pdf
python triagr.py -input iocs.txt -pdf "8.8.8.8" -o my_report.pdf
```

### IP comparison table in PDF

Add `--table-ip` to any PDF command to insert a side-by-side comparison table of all IPv4 addresses at the start of the report (after the cover page, before individual IOC sections).  
The table is split into two sections:

- **Identity & Flags** — IP, In MISP, ASN, ASN name, org/hosting, CIDR, Is VPN, Is Bot, Is TOR  
- **Activity** — IP, passive DNS, VT communicating / downloaded / referrer file counts

```bash
python triagr.py -pdf "1.1.1.1, 8.8.8.8, 9.9.9.9" --table-ip
python triagr.py -input iocs.txt -pdf --table-ip -o report.pdf
```

If none of the provided IOCs are IPv4 addresses, `--table-ip` is silently ignored.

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

Defanged IOCs (e.g. `1.2.3[.]4` or `hxxps://evil[.]com`) are cleaned automatically.

---

## Output sections — the triage backbone

Every source is normalised into the same small set of categories, chosen so an analyst can answer the questions that actually drive a triage decision — *is it bad, who is behind it, is it hiding, what is it doing, what has it done before, and what is it?* Read them top-down and you have a verdict.

Sections with no data for a given IOC are hidden automatically (`ATTRIBUTION` is always shown so "checked, nothing found" never looks like "not checked").

| Section | Triage question it answers | What it contains |
|---------|---------------------------|------------------|
| **RISK / REPUTATION** | *Is it bad?* | Abuse score, GreyNoise/VT/MDTI/Cymru/ThreatFox verdicts |
| **ATTRIBUTION** | *Who is behind it?* | Threat actor, malware family, threat types, kill chain, ThreatFox context, YARA rules, PE sections, VT submissions, associated tags |
| **ANONYMIZATION** | *Is it hiding?* | VPN, TOR, proxy, relay, hosting flags (consensus across multiple sources; disputes flagged) |
| **BEHAVIORAL INDICATORS** | *How does it act?* | Bot flag; targeted countries; Spur client activity |
| **NETWORK ACTIVITY** | *What is it doing?* | Open ports, port details, Cymru netflow, GreyNoise scanning, URLScan files/URLs, VT relationship counts |
| **HISTORICAL / PASSIVE DNS** | *What has it done before?* | First/last seen, passive DNS records, reverse hostnames, URLScan observations |
| **IDENTITY** | *What is it?* | ASN, org, CIDR, country, ISP, WHOIS record, GreyNoise RIOT block, file metadata (hashes) |
| **AI VERDICT** | *Quick summary* | GPT-4o-mini verdict, confidence, and reasoning (`--ai` only) |

Each value shows the source API in grey brackets, e.g. `[GreyNoise]`.
When multiple sources disagree (e.g. one says VPN, another does not), the row is marked **DISPUTE**.

### Cross-source overlap — why the same fact appears from several systems

triagr deliberately keeps **overlapping** answers from different providers rather than picking one, because in triage the *agreement* (or disagreement) between independent sources is itself signal. Within each category, values from different systems are merged so you see the full corroboration at a glance:

- **Anonymization (VPN / TOR / proxy / hosting)** — consensus-voted across **IPInfo, Spur, GreyNoise** (and others). A unanimous "VPN" is stronger than one vendor's guess; a split is surfaced as **DISPUTE** instead of being silently resolved.
- **Passive DNS / resolutions** — merged from **VirusTotal, MDTI, and Team Cymru**, de-duplicated by most-recent sighting, each record tagged with the source that saw it.
- **Attribution (actors / malware families)** — pooled from **VirusTotal, CrowdStrike, ThreatFox, and MISP**, so a family named by one is corroborated (or contradicted) by the others.
- **Risk / reputation verdicts** — **AbuseIPDB, GreyNoise, VirusTotal, MDTI, Cymru, ThreatFox** each contribute their own score/verdict side by side, so a single noisy source can't dominate the picture.
- **Network activity (open ports / services)** — unified across **Shodan, Censys, and Cymru**, keeping the freshest observation per port while retaining first-seen history.

The result is that an analyst gets the **best possible context per IOC**: not one vendor's opinion, but the overlap of everything that has an opinion — with attribution intact so the reasoning is auditable.

<details>
<summary>Full section field reference</summary>

| Section | What it contains |
|---------|-----------------|
| **AI VERDICT** | GPT-4o-mini verdict, confidence, and reasoning (`--ai` only) |
| **RISK / REPUTATION** | Abuse score, GreyNoise/VT/MDTI/Cymru/ThreatFox verdicts |
| **ATTRIBUTION** | Threat actor, malware family, threat types, kill chain, ThreatFox context, YARA rules, PE sections, VT submissions, associated tags |
| **ANONYMIZATION** | VPN, TOR, proxy, relay, hosting flags (consensus across multiple sources; disputes are flagged) |
| **BEHAVIORAL INDICATORS** | Bot flag; targeted countries; Spur client activity |
| **NETWORK ACTIVITY** | Open ports, port details, Cymru netflow, GreyNoise scanning, URLScan files/URLs, VT relationship counts |
| **HISTORICAL / PASSIVE DNS** | First/last seen, passive DNS records, reverse hostnames, URLScan observations |
| **IDENTITY** | ASN, org, CIDR, country, ISP, WHOIS record, GreyNoise RIOT block, file metadata (hashes) |

</details>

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
| MISP | `MISP_SECRET` | CTI tags (optional, organisation-specific) |
| OpenAI | `OPENAI_API_KEY` | AI verdict (`--ai` flag only) |

---

## Source connectivity

After each console run (single IOC or `-input` console mode) triagr prints a **SOURCE CONNECTIVITY** summary — one line per source so you can trust the coverage of that particular triage. This separates *"the source was checked and had nothing"* from *"the source never answered"*, which an empty data section alone can't tell you:

| State | Meaning |
|-------|---------|
| **ok** (green) | Reachable and authenticated — a blank data section genuinely means "nothing found" |
| **auth failed** (yellow) | Reached the API but the key was rejected (401/403) |
| **rate limited** (yellow) | Throttled (429) — results may be partial |
| **unreachable** (red) | Timeout / connection / DNS failure — the API never answered |
| **server error** (red) | The API returned a 5xx |
| **off** (grey) | Not configured (no key in `.env`) |
| **idle** (grey) | Configured but not queried for this IOC type (e.g. Shodan on a domain) |

---

## Tips

- The tool prints **only sections that have data**. An empty section means no source returned relevant results for that IOC type — cross-check the **SOURCE CONNECTIVITY** summary to confirm the source was actually reachable.
- The startup banner lists which APIs are currently active based on your `.env`.
- PDF reports include all the same enrichment data as the terminal output, grouped by the same sections (the SOURCE CONNECTIVITY summary is console-only).
- For file hashes, IP-only sources (GreyNoise, Shodan, AbuseIPDB, etc.) are skipped automatically.
- Every HTTP call has a default **20-second timeout**; override it with the `TRIAGR_HTTP_TIMEOUT` environment variable (seconds) if a source is slow on your network.