from __future__ import annotations

import argparse
import html
import json
import re
from pathlib import Path
from urllib.parse import quote

from check_security_finops import RULES
from estimate_delta import read
from normalize_plan import clean

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"ERROR": "error", "WARNING": "warning", "NOTE": "note"}


def location(finding):
    filename = finding.get("source_file") or "plan.json"
    line = finding.get("source_line", 1)
    if not isinstance(filename, str) or type(line) is not int or line < 1:
        raise ValueError
    path = filename.replace("\\", "/")
    if path.startswith("/") or ".." in path.split("/") or ":" in path:
        path = path.split("/")[-1]
    return {"physicalLocation": {"artifactLocation": {"uri": quote(path or "plan.json", safe="/")},
                                 "region": {"startLine": line}}}


def render(report, cost=None):
    results, used = [], {}
    for f in report["findings"]:
        key = f["rule_id"]
        severity, remediation = RULES[key]
        if severity != f["severity"]:
            raise ValueError
        used[key] = {"id": key, "shortDescription": {"text": remediation},
                     "defaultConfiguration": {"level": LEVEL[severity]}}
        message = f"{f['address']} — {f['evidence']} {remediation}"
        results.append({"ruleId": key, "level": LEVEL[severity], "message": {"text": clean(message)},
                        "locations": [location(f)]})
    run = {"tool": {"driver": {"name": "cn-cloud-iac-guard", "version": "0.1.0",
                               "rules": [used[k] for k in sorted(used)]}}, "results": results}
    if cost:
        run["properties"] = {k: cost[k] for k in ("monthly_delta_cny", "known_subtotal_cny", "unknown_count",
                                                  "budget_breached", "requires_manual_review", "snapshot_stale")}
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}


def escape(value):
    safe = html.escape(clean(str(value)), quote=False).replace("\n", " ").replace("\r", " ")
    return re.sub(r"([\\|\x60*_\[\]])", r"\\\1", safe).replace("@", "&#64;")


def markdown(report, cost=None):
    lines = ["## China cloud pre-flight", ""]
    if report.get("blocked") or (cost and cost["budget_breached"]):
        lines.append("**Gate blocked.** Resolve error findings or a budget breach.")
    if report.get("requires_manual_review") or (cost and cost["requires_manual_review"]):
        lines.append("**Manual review required.** The available evidence is incomplete or out of date.")
    if cost:
        total = cost["monthly_delta_cny"]
        lines += ["", "Monthly base cost change (CNY) — **" + (escape(total) if total is not None else "UNKNOWN") + "**",
                  "", f"Known subtotal {escape(cost['known_subtotal_cny'])} · Unknown resources {cost['unknown_count']}",
                  "", f"Snapshot {escape(cost['snapshot_date'])}" + (" (stale or future-dated)" if cost["snapshot_stale"] else "")]
        if cost.get("budget_monthly_cny") is not None:
            verdict = {None: "undetermined", True: "exceeded", False: "within limit"}[cost["budget_breached"]]
            lines.append(f"\nMonthly change budget {escape(cost['budget_monthly_cny'])} CNY — {verdict}")
        for item in cost["resources"]:
            if item["pricing_status"] == "UNKNOWN":
                lines.append(f"\n- {escape(item['address'])} — {escape(item['reason'])}")
    if report["findings"]:
        lines += ["", "| Severity | Rule | Resource | Evidence | Remediation |", "|---|---|---|---|---|"]
        for f in report["findings"]:
            lines.append("| " + " | ".join(escape(f[k]) for k in
                                          ("severity", "rule_id", "address", "evidence", "remediation")) + " |")
    else:
        lines += ["", "No matches for the configured rules in the supplied values."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Render SARIF 2.1.0 and an optional local PR summary.")
    parser.add_argument("--findings", required=True, type=Path)
    parser.add_argument("--cost", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args()
    try:
        report = read(args.findings)
        cost = read(args.cost) if args.cost else None
        sarif = render(report, cost)
        if args.markdown_out:
            with args.markdown_out.open("x", encoding="utf-8") as file:
                file.write(markdown(report, cost))
        print(json.dumps(sarif, ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        parser.exit(1, "Invalid input or Markdown destination already exists or is unavailable.\n")


if __name__ == "__main__":
    main()
