# 0xHIJACKED — CVE hunting & version-aware scanner

```
 _______    __________  ________   
/ ____/ |  / / ____/\ \/ / ____/   
/ /    | | / / __/    \  / __/      
/ /___  | |/ / /___    / / /___      
\____/  |___/_____/   /_/_____/    
       HIJACKED1.github.io

INF: Current 0xHIJACKED version v0.0.2
```

A small command-line tool to search CVE data for a product / keyword and match results against a target version. Designed for red-teamers and security researchers who want a quick, readable table of potentially relevant CVEs for a given product/version.

---

## Features

* Query by product name or keyword.
* Match CVEs against a target (partial) version (e.g. `9.0.0`) to show likely impact.
* Human-friendly table output with CVSS, severity, EPSS, affected version ranges, age (days) and template availability.
* Lightweight: runs with Python 3 and a single script (`CvEye.py`).

---

## Installation

. Clone your repo (or place `CvEye.py` in a folder):

```bash
git clone https://github.com/HIJACKED1/0xHIJACKED.git
cd 0xHIJACKED
chmod +x install.sh
./install
```


> The tool is a single script (`CvEye.py`). If there are additional dependencies, list them in `requirements.txt`.

---

## Usage

Basic pattern:

```bash
CvEye -q "<keyword|product>" --mode <mode> --version-like "<version>"

or

CvEye -q "<keyword|product>"
```

Example (your provided command):

```bash
CvEye -q "kibana" --mode keyword --version-like "9.0.0"
```

Sample output:

```
╭────────────────┬──────┬──────────┬──────────┬─────────┬─────────────────────────────────────────────────────┬─────┬──────────╮
│ ID             │ CVSS │ SEVERITY │ EPSS     │ PRODUCT │ VERSION                                             │ AGE │ TEMPLATE │
├────────────────┼──────┼──────────┼──────────┼─────────┼─────────────────────────────────────────────────────┼─────┼──────────┤
│ CVE-2025-25018 │ 8.7  │ HIGH     │ 0.000330 │ kibana  │ >=7.0.0,<8.18.8, >=8.19.0,<8.19.5, >=9.0.0,<9.0.8 … │ 30  │ ❌       │
│ CVE-2025-25017 │ 8.2  │ HIGH     │ 0.000330 │ kibana  │ >=7.0.0,<8.18.8, >=8.19.0,<8.19.4, >=9.0.0,<9.0.7 … │ 30  │ ❌       │
│ CVE-2025-25009 │ 8.7  │ HIGH     │ 0.000370 │ kibana  │ >=7.0.0,<8.18.8, >=8.19.0,<8.19.5, >=9.0.0,<9.0.8 … │ 33  │ ❌       │
│ CVE-2025-25010 │ 6.5  │ MEDIUM   │ 0.000410 │ kibana  │ >=9.0.0,<9.0.6, >=9.1.0,<9.1.3                      │ 73  │ ❌       │
│ CVE-2025-25014 │ 9.1  │ CRITICAL │ 0.006040 │ kibana  │ >=8.3.0,<8.17.6, 8.18.0, 9.0.0                      │ 187 │ ❌       │
╰────────────────┴──────┴──────────┴──────────┴─────────┴─────────────────────────────────────────────────────┴─────┴──────────╯
```

---

## CLI options (documented / common)

> The script you provided uses at least these arguments. If your script supports more flags, add them to this list.

* `-q`, `--query` — product name or keyword to search (e.g. `kibana`).
* `--mode` — search mode (example: `keyword`, `product`, etc.).
* `--version-like` — target version (partial or full) to compare against affected version ranges (e.g. `9.0.0`).

(Optional/Recommended additional flags you may implement)

* `--format` — output format (`table` (default), `json`, `csv`).
* `--output-file` — write results to file (e.g. `--output-file results.json`).
* `--min-cvss` — filter results below this CVSS score.
* `--days` — only show CVEs published within the last N days.
* `--quiet` — minimal output for scripting.

---

## Output explanation

* **ID** — CVE identifier (e.g. `CVE-2025-25018`).
* **CVSS** — CVSS v3 (base) score (numeric).
* **SEVERITY** — human severity derived from CVSS (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
* **EPSS** — Exploit Prediction Scoring System value (when available).
* **PRODUCT** — matched product keyword (e.g. `kibana`).
* **VERSION** — affected version ranges as reported by the data source (may be single versions, ranges, or comma-separated sets).
* **AGE** — age of CVE in days (how long since it was published/assigned).
* **TEMPLATE** — whether a pre-made exploitation template (PoC, script, or integration) is available (`✅` or `❌`).

---

## Examples

Search Kibana CVEs that may impact version `9.0.0`:

```bash
CvEye -q "kibana" --mode keyword --version-like "9.0.0"
```

Search for a string in product descriptions:

```bash
CvEye -q "logstash" --mode keyword --version-like "7.16"
```

Save JSON output:

```bash
CvEye -q "kibana" --mode keyword --version-like "9.0.0" --format json --output-file kibana-cves-9.0.0.json
```

---

## Recommended workflow (red team / researcher)

1. Run the script for the product(s) you are targeting.
2. Inspect `CVSS` / `SEVERITY` / `EPSS` to prioritize.
3. Check `VERSION` ranges to verify whether your target install version is affected.
4. If `TEMPLATE` is `❌`, search public PoCs or craft a test case in a safe lab.
5. Validate in an isolated environment before attempting any offensive testing in production.

---

## Contributing

PRs welcome. Suggested improvements:

* Add `--format json/csv` and `--output-file`.
* Integrate multiple CVE data sources for redundancy.
* Add automatic PoC/template lookup or CVE references (exploit-db, GitHub, etc.).
* Add tests and CI.

When opening a PR, include:

* Description of the change.
* Example commands and sample output.
* Any new dependencies added.

---

## Changelog

* `v0.0.2` — initial public release (basic keyword + version-like matching and table output).

---

## License

Pick a license (e.g. MIT) and add a `LICENSE` file. Example:

```
MIT License
Copyright (c) 2025 HIJACKED1
```

---

## Contact

Repo: `https://github.com/HIJACKED1/0xHIJACKED`
Author / Maintainer: `HIJACKED1` (your GitHub handle)

---

If you want, I can:

* generate a `requirements.txt`,
* add a CLI `argparse` skeleton for `cve.py`, or
* implement `--format json` example.

Tell me which one and I’ll add it.
