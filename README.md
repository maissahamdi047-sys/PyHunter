# PyHunter — PCAP and Authentication Log Analysis

PyHunter is a Python command-line tool developed and tested on Windows (Python 3.11+). It reads PCAP/PCAPNG captures, Unix authentication logs, and Windows EVTX/XML exports; applies YAML-based detection rules; optionally enriches indicators with VirusTotal; and generates HTML and JSON reports with MITRE ATT&CK references.

> PyHunter analyzes files; Npcap/Wireshark are only required when capturing traffic. Use it with data you are authorized to inspect.

## Capabilities

- Parse network captures, `auth.log`-style files, and Windows security events (including 4624/4625).
- Detect configured patterns such as port scans, SSH/RDP authentication brute force, and high-entropy DNS queries.
- Add explainable alert and overall risk scores, ATT&CK mapping, and a generated incident narrative.
- Produce self-contained HTML and machine-readable JSON reports; export SOAR-oriented JSON and draft blocklists.
- Support VirusTotal enrichment with local caching and offline operation.
- Provide optional response artifacts in dry-run form; applying containment requires an explicit option.

## Processing workflow

```text
Input files → Parsers and normalization → YAML rules and detectors
           → Optional enrichment → HTML / JSON / SOAR artifacts
```

## Requirements and installation

Python 3.11 or later is recommended. On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest
```

On Linux, activate the environment with `source .venv/bin/activate` after creating it using `python3.11 -m venv .venv`.

## Usage

Generate lab data and analyze it offline:

```powershell
python -m pyhunter lab --out lab_data
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --auth-log lab_data\auth.log --annee 2026 `
  --evtx lab_data\security_events.xml --cache lab_data\vt_cache_demo.json --offline --out rapport
```

For current options, run `python -m pyhunter --help` and `python -m pyhunter analyze --help`. VirusTotal access requires a key supplied through `VT_API_KEY` or the supported CLI option. Avoid putting API keys in shell history or committed files.

## Repository structure

| Path | Purpose |
|---|---|
| `pyhunter/ingest/` | Input readers and event normalization |
| `pyhunter/detectors/` | Detection logic |
| `rules/` | YAML detection rules |
| `pyhunter/enrich.py` | Optional VirusTotal enrichment, cache, and offline behavior |
| `pyhunter/report.py`, `mitre.py` | Report generation and ATT&CK mapping |
| `tests/` | Automated tests |
| `docs/` | Test scenarios, Red Hat guide, and response procedure |
| `exemple_rapport/` | Example lab report |

## Limitations and safe use

Detection is rule- and heuristic-based; slow scans may fall outside configured time windows and DNS entropy can produce false positives. The VirusTotal demonstration cache contains sample data. Review findings in context before taking action; generated containment artifacts are not a substitute for incident-response approval.

## Author

**Maissa Hamdi** — [Repository](https://github.com/maissahamdi047-sys/PyHunter)
