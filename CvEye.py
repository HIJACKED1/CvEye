#!/usr/bin/env python3
# CVEMAPS — CLI with VERSION filter and EPSS
# deps: requests, rich, pyfiglet
# data: NVD CVE 2.0 + FIRST EPSS
# author: HIJACKED

import os
import sys
import time
import json
import argparse
import textwrap
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple
import requests

APP_NAME = "0xHIJACKED"
APP_VER = "v0.0.1"

# --- endpoints ---
NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPES = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"

# --- utils ---
def iso8601(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

def parse_date(s: str) -> Optional[datetime]:
    if not s:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s.replace("Z", ""), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "")).astimezone(timezone.utc)
    except Exception:
        return None

def days_age(pub: Optional[str]) -> Optional[int]:
    dt = parse_date(pub) if pub else None
    if not dt:
        return None
    return max(0, (datetime.now(timezone.utc) - dt).days)

def pick_sev_score(cve: Dict[str, Any]) -> Tuple[str, Optional[float]]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr and arr[0].get("cvssData"):
            base = arr[0]
            sev = base.get("baseSeverity") or base.get("severity") or ""
            sc = base["cvssData"].get("baseScore")
            if not sev and sc is not None:
                s = float(sc)
                sev = "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW" if s > 0 else "NONE"
            return sev, sc
    return "", None

def human_err(msg: str):
    print(f"[!] {msg}", file=sys.stderr)

# --- NVD ---
def nvd_resolve_cpes(keyword: str, api_key: Optional[str]) -> List[str]:
    headers = {"apiKey": api_key} if api_key else {}
    params = {"keywordSearch": keyword, "resultsPerPage": 2000}
    while True:
        r = requests.get(NVD_CPES, params=params, headers=headers, timeout=30)
        if r.status_code == 429:
            time.sleep(1.5)
            continue
        r.raise_for_status()
        break
    data = r.json()
    cpes = []
    for item in data.get("products", []):
        c = (item.get("cpe") or {}).get("cpeName")
        if not c:
            continue
        lc = c.lower()
        if any(tok in lc for tok in keyword.lower().replace("-", "_").split()):
            cpes.append(c)
    return list(dict.fromkeys(cpes))[:25]

def _apply_date_filters(params, since, until):
    ps, pu = parse_date(since), parse_date(until)
    if ps:
        params["pubStartDate"] = iso8601(ps)
    if pu:
        params["pubEndDate"] = iso8601(pu)

def nvd_fetch_keyword(keyword, since, until, severity, limit, api_key):
    headers = {"apiKey": api_key} if api_key else {}
    params = {"keywordSearch": keyword, "resultsPerPage": 2000, "startIndex": 0}
    _apply_date_filters(params, since, until)
    if severity:
        params["cvssV3Severity"] = severity.upper()
    out = []
    while True:
        r = requests.get(NVD_CVES, params=params, headers=headers, timeout=30)
        if r.status_code == 429:
            time.sleep(1.5)
            continue
        r.raise_for_status()
        data = r.json()
        vulns = data.get("vulnerabilities") or []
        out.extend([v.get("cve") or {} for v in vulns])
        if 0 < limit <= len(out):
            break
        total, start = data.get("totalResults", 0), data.get("startIndex", params["startIndex"])
        got = len(vulns)
        if got == 0 or start + got >= total:
            break
        params["startIndex"] = start + got
        time.sleep(0.5)
    return out[:limit]

# --- EPSS ---
def fetch_epss_bulk(cve_ids: List[str]) -> Dict[str, float]:
    epss = {}
    chunk = 180
    for i in range(0, len(cve_ids), chunk):
        ids = cve_ids[i:i + chunk]
        try:
            r = requests.get(EPSS_API, params={"cve": ",".join(ids)}, timeout=30)
            if not r.ok:
                continue
            data = r.json()
        except Exception:
            continue
        for row in data.get("data", []):
            try:
                epss[row["cve"]] = float(row.get("epss", 0.0))
            except Exception:
                pass
        time.sleep(0.25)
    return epss

# --- VERSION extraction ---
def _iter_cpe_matches(cfg):
    if not cfg:
        return
    nodes = []
    if isinstance(cfg, dict):
        nodes = cfg.get("nodes") or []
    elif isinstance(cfg, list):
        for conf in cfg:
            if isinstance(conf, dict):
                nodes.extend(conf.get("nodes") or [])

    def walk(ns):
        for node in ns:
            for m in (node.get("cpeMatch") or []):
                yield m
            for ch in node.get("children") or []:
                yield from walk(ch)
    yield from walk(nodes)

def _format_range(m):
    vsi, vse, vei, vee = (m.get(k) for k in (
        "versionStartIncluding", "versionStartExcluding",
        "versionEndIncluding", "versionEndExcluding"))
    p = []
    if vsi: p.append(f">={vsi}")
    if vse: p.append(f">{vse}")
    if vei: p.append(f"<={vei}")
    if vee: p.append(f"<{vee}")
    return ",".join(p) if p else None

def _extract_versions_from_cpe23uri(uri):
    try:
        parts = uri.split(":")
        if len(parts) >= 6:
            v = parts[5]
            return None if v in ("*", "-", "") else v
    except Exception:
        pass
    return None

def cve_versions(cve, product_guess):
    cfg = cve.get("configurations")
    if not cfg:
        return "-"
    tokens = [t for t in (product_guess or "").lower().replace("-", "_").split() if t]
    found = []
    for m in _iter_cpe_matches(cfg):
        uri = m.get("criteria") or m.get("cpeName") or m.get("cpe23Uri") or ""
        luri = uri.lower()
        if tokens and not any(t in luri for t in tokens):
            continue
        ver = _extract_versions_from_cpe23uri(uri) or _format_range(m)
        if ver:
            found.append(ver)
    uniq = []
    for x in found:
        if x not in uniq:
            uniq.append(x)
    if not uniq:
        return "-"
    return ", ".join(uniq[:3]) + (" …" if len(uniq) > 3 else "")

# --- normalize ---
def normalize_rows(raw, product_guess):
    rows, seen = [], set()
    for c in raw:
        cid = c.get("id")
        if not cid or cid in seen:
            continue
        seen.add(cid)
        sev, score = pick_sev_score(c)
        rows.append({
            "id": cid,
            "published": c.get("published"),
            "severity": (sev or "").upper(),
            "score": float(score) if isinstance(score, (int, float)) else None,
            "product": product_guess.lower(),
            "version": cve_versions(c, product_guess),
            "age": days_age(c.get("published")),
            "template": "❌",
            "epss": None
        })
    rows.sort(key=lambda r: r["published"] or "", reverse=True)
    return rows

# --- UI ---
def print_header():
    from rich.console import Console
    from rich.text import Text
    c = Console()
    ascii_block = r"""   _______    __________  ________   
  / ____/ |  / / ____/\ \/ / ____/   
 / /    | | / / __/    \  / __/      
/ /___  | |/ / /___    / / /___      
\____/  |___/_____/   /_/_____/    """
    try:
        from pyfiglet import Figlet
        f = Figlet(font="slant")
        c.print(Text(f.renderText("cvemap"), style="bold cyan"))
    except Exception:
        c.print(Text(ascii_block, style="bold cyan"))
    c.print(Text("       HIJACKED1.github.io\n", style="magenta"))
    c.print(f"[bold cyan]INF[/]: [green]Current {APP_NAME} version {APP_VER}[/]\n")

def _style_cvss(score):
    if score is None: return "-"
    s = float(score)
    if s >= 9: return f"[red]{s:.1f}[/]"
    if s >= 7: return f"[dark_orange3]{s:.1f}[/]"
    if s >= 4: return f"[yellow]{s:.1f}[/]"
    return f"[green]{s:.1f}[/]"

def _style_epss(v):
    if v is None: return "-"
    if v >= 0.5: return f"[red]{v:.6f}[/]"
    if v >= 0.2: return f"[dark_orange3]{v:.6f}[/]"
    if v >= 0.05: return f"[yellow]{v:.6f}[/]"
    return f"[green]{v:.6f}[/]"

def _sev_style(sev):
    s = (sev or "").upper()
    return {
        "CRITICAL": "bold white on red3",
        "HIGH": "bold red3",
        "MEDIUM": "bold dark_orange3",
        "LOW": "bold green3"
    }.get(s, "white")

def print_table(rows):
    from rich.console import Console
    from rich.table import Table
    from rich import box
    c = Console()
    t = Table(box=box.ROUNDED, expand=False, padding=(0,1), border_style="grey54")
    for col in ["ID","CVSS","SEVERITY","EPSS","PRODUCT","VERSION","AGE","TEMPLATE"]:
        t.add_column(col, style="white")
    for r in rows:
        t.add_row(
            f"[cyan]{r['id']}[/]",
            _style_cvss(r["score"]),
            f"[{_sev_style(r['severity'])}]{r['severity']}[/]",
            _style_epss(r["epss"]),
            r["product"],
            r["version"],
            str(r["age"]) if r["age"] is not None else "-",
            "[red]❌[/]"
        )
    c.print(t)

# --- main ---
def main():
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("-q","--query")
    p.add_argument("--mode", choices=["cpe","keyword"], default="cpe")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--severity")
    p.add_argument("--version-like", dest="version_like")
    p.add_argument("--max", type=int, default=200)
    p.add_argument("--format", choices=["table","json","csv"], default="table")
    p.add_argument("-h","--help", action="store_true")
    args = p.parse_args()

    if args.help:
        print_header()
        print("Usage: cve.py -q kibana [--version-like 8.18] [--mode keyword]")
        sys.exit(0)

    print_header()
    query = args.query or input(f"{APP_NAME} -q ").strip()
    if not query:
        human_err("no query supplied")
        sys.exit(2)

    api_key = os.getenv("NVD_API_KEY")
    raw = nvd_fetch_keyword(query, args.since, args.until, args.severity, args.max, api_key)

    rows = normalize_rows(raw, query)
    if args.version_like:
        flt = args.version_like.lower()
        rows = [r for r in rows if flt in (r.get("version") or "").lower()]

    ids = [r["id"] for r in rows]
    epss_map = fetch_epss_bulk(ids)
    for r in rows:
        if r["id"] in epss_map:
            r["epss"] = epss_map[r["id"]]

    if args.format == "table":
        print_table(rows)
    elif args.format == "json":
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        import csv
        fields = ["id","published","severity","score","epss","product","version","age","template"]
        w = csv.DictWriter(sys.stdout, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k:r.get(k,"") for k in fields})

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
