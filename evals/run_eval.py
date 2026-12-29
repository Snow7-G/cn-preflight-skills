from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import sys
import tempfile
import unittest
from collections import Counter
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

from validate_skills_spec import CLOUD, INFRA, LAUNCH, ROOT, require, validate

sys.path.insert(0, str(ROOT / "tests"))
from support import FIXTURES, cli, mirror_server

import audit_sdk_and_pipl as sdk
import check_beian_markup as filing
import check_lockfile_hygiene as locks
import check_security_finops as guard
import estimate_delta as pricing
import normalize_plan as normal
import probe_env as probe
import render_sarif as sarif
import scan_cn_network_blocks as network

EXPECTED_RULES = {
    "replace": ["CN-SEC-004"], "database": ["CN-FIN-002"], "variable": ["CN-FIN-001"],
    "gpu": ["CN-SEC-005", "CN-FIN-003"], "admin": ["CN-SEC-001"],
    "bucket": ["CN-SEC-002", "CN-SEC-004", "CN-FIN-004"], "ingress": ["CN-SEC-003"],
}
ACTIONS = ["create", "update", "delete", "replace", "database", "fixed", "variable",
           "gpu", "admin", "bucket", "ingress", "noop"]
DELTAS = {
    "alicloud": ["284.70", "82.271", "-76.65", "153.30", "262", "452.60", None, None, None, None, None, "0"],
    "tencentcloud": ["204.40", "233.60", "-36.50", "116.80", "408", "777.45", None, None, None, None, None, "0"],
}
LAUNCH_CASES = {
    "next-dirty": [
        ("fonts.googleapis.com", "app/page.tsx", 5), ("cdn.jsdelivr.net", "app/page.tsx", 6),
        ("www.google.com/recaptcha", "app/page.tsx", 7), ("s3.amazonaws.com", "next.config.mjs", 3),
        ("ICP_PLACEHOLDER", "app/page.tsx", 8), ("MIIT_LINK_MISSING", "app/page.tsx", 8),
        ("CN_MOBILE_PATTERN", "app/page.tsx", 2), ("CN_ID_PATTERN", "app/page.tsx", 3),
        ("CROSS_BORDER_TELEMETRY", "next.config.mjs", 2),
        ("@sentry/nextjs", "package.json", 5), ("posthog-js", "package.json", 6),
    ],
    "android": [("ACCESS_FINE_LOCATION", "AndroidManifest.xml", 2),
                ("READ_PHONE_STATE", "AndroidManifest.xml", 3),
                ("cn.jiguang.sdk:jpush", "build.gradle", 2), ("com.umeng.umsdk:common", "build.gradle", 3)],
    "ios": [("NSLocationWhenInUseUsageDescription", "Info.plist", 3),
            ("CROSS_BORDER_TELEMETRY", "Info.plist", 6),
            ("Sentry", "Podfile", 3), ("AMapLocation", "Podfile", 4)],
    "vue-clean": [],
}


def score(cases):
    expected, found, extra, controls, false_positives = 0, 0, 0, 0, 0
    for wanted, observed in cases:
        want, got = Counter(wanted), Counter(observed)
        expected += len(wanted)
        found += sum((want & got).values())
        extra += sum((got - want).values())
        controls += int(not wanted)
        false_positives += int(not wanted and bool(observed))
    require(expected and controls, "Evaluation lacks positive or negative controls")
    return {"found": found, "expected": expected, "controls": controls, "false": false_positives,
            "extra": extra, "passed": found == expected and not extra}


def contents(folder):
    return {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def infra():
    folder = FIXTURES / INFRA
    env = pricing.read(folder / "env.json")
    public, private = [probe.probe(folder / name, env) for name in ("home", "private")]
    require(not public["issues"] and not private["issues"], "Invalid configuration fixture")
    require("FAKE_" not in json.dumps([public, private]), "Configuration redaction failed")
    cases = [(["private"], ["private"] if private["private_registry_detected"] else []),
             ([], ["private"] if public["private_registry_detected"] else [])]
    expected = {"package-lock.json": (3, "mirror"), "pnpm-lock.yaml": (4, "private-or-unknown"),
                "uv.lock": (4, "mirror")}
    for group in ("dirty", "clean"):
        rows = locks.scan(folder / group)
        require("FAKE_" not in json.dumps(rows), "Lockfile redaction failed")
        for name, match in expected.items():
            require((folder / group / name).is_file(), "Missing lockfile case")
            actual = [(r["line"], r["kind"]) for r in rows if r["file"] == name]
            cases.append(([match] if group == "dirty" else [], actual))
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        root = Path(temp)
        home, backups = root / "home", root / "snapshots"
        shutil.copytree(folder / "home", home)
        before = contents(home)
        args = ("--home", home, "--backup-dir", backups)
        preview = cli("apply_plan", *args)
        require(preview["mode"] == "dry-run" and before == contents(home) and not backups.exists(),
                "Dry-run mutated sandbox")
        result = cli("apply_plan", *args, "--apply")
        require("FAKE_" not in json.dumps([preview, result]), "Diff redaction failed")
        require(result["plan"] == preview["plan"], "Preview and applied plan differ")
        manifest = pricing.read(backups / result["backup_id"] / "manifest.json")
        require(len(manifest["files"]) == 6 and any(f["created"] for f in manifest["files"]),
                "Missing backup entries")
        for record in manifest["files"]:
            path = home / record["path"]
            require(hashlib.sha256(path.read_bytes()).hexdigest() == record["applied_sha256"],
                    "Applied content checksum mismatch")
            if not record["created"]:
                data = before[path.relative_to(home)]
                require(hashlib.sha256(data).hexdigest() == record["sha256"], "Original checksum mismatch")
        restored = cli("apply_plan", *args, "--rollback", result["backup_id"])
        require(contents(home) == before and restored["restored_files"] == 6, "Byte rollback failed")
        with mirror_server() as (url, requests):
            file = root / "mirrors.json"
            file.write_text(json.dumps({"npm": [url + p for p in ("/ok", "/fallback", "/bad", "/redirect")]}))
            results = cli("bench_mirrors", "--mirrors-file", file, "--allow-localhost-for-test")["results"]
            require([r["reachable"] for r in results] == [True, True, False, False] and
                    {r["status"] for r in results} == {200, 302, 503} and
                    results[0]["latency_ms"] <= results[1]["latency_ms"] and
                    ("GET", "/fallback") in requests and all(p != "/trap" for _, p in requests),
                    "Mirror benchmark regression")
    return {**score(cases), "rollback": restored["verified_files"], "bench": len(results)}


def check_sarif(document, findings):
    require(document["version"] == "2.1.0" and document["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
            and len(document["runs"]) == 1, "SARIF header")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    descriptors = {r["id"]: r for r in driver["rules"]}
    require(driver["name"] == CLOUD and len(descriptors) == len(driver["rules"]) and
            set(descriptors) == {f["rule_id"] for f in findings}, "SARIF descriptors")
    require(len(run["results"]) == len(findings), "SARIF result count")
    for row, finding in zip(run["results"], findings):
        rule = descriptors[row["ruleId"]]
        require(rule["id"] == finding["rule_id"] and rule["shortDescription"]["text"] and
                row["level"] == finding["severity"].lower() in ("note", "warning", "error") and
                finding["address"] in row["message"]["text"], "SARIF result")
        site = row["locations"][0]["physicalLocation"]
        require(site["artifactLocation"]["uri"] == finding["source_file"] and
                site["region"]["startLine"] == finding["source_line"] >= 1, "SARIF location")


def cloud():
    folder = FIXTURES / CLOUD
    require(len(list(folder.glob("*.json"))) == 24, "Expected 24 plans")
    card = pricing.read(pricing.DEFAULT)
    cases, known, unknown, valid = [], 0, 0, 0
    for provider, expected in DELTAS.items():
        for i, (label, amount) in enumerate(zip(ACTIONS, expected), 1):
            path = folder / f"{provider}-{i:02d}-{label}.json"
            plan = normal.parse_json(path.read_text(encoding="utf-8"), path.name)
            require(len(plan["resources"]) == 1 and plan["resources"][0]["provider"] == provider,
                    "Missing plan resource")
            require("FAKE" not in json.dumps(plan) and "LTAIFIXTURE" not in json.dumps(plan), "Redaction failed")
            cost = pricing.estimate(plan, card, date(2026, 12, 29))
            row = cost["resources"][0]
            require(row["replacement"] == (label == "replace"), "Incorrect replacement flag")
            if amount is None:
                require(row["pricing_status"] == "UNKNOWN" and row["requires_manual_review"] and
                        row["monthly_delta_cny"] is None and cost["monthly_delta_cny"] is None and
                        cost["requires_manual_review"], "Unknown cost treated as a price")
                unknown += 1
            else:
                require(Decimal(cost["monthly_delta_cny"]) == Decimal(row["monthly_delta_cny"]) == Decimal(amount)
                        and row["pricing_status"] == "KNOWN" and not cost["requires_manual_review"],
                        f"Cost mismatch for {path.name}")
                known += 1
            report = guard.check(plan, cost)
            cases.append((EXPECTED_RULES.get(label, []), [f["rule_id"] for f in report["findings"]]))
            require(report["blocked"] == (label in ("gpu", "admin", "bucket", "ingress")), "Incorrect PR gate")
            check_sarif(json.loads(json.dumps(sarif.render(report, cost))), report["findings"])
            valid += 1
    require(valid == 24 and known == 14 and unknown == 10, "Incomplete price or SARIF coverage")
    return {**score(cases), "known": known, "unknown": unknown, "sarif": valid}


def launch():
    folder = FIXTURES / LAUNCH
    cases = []
    for project, expected in LAUNCH_CASES.items():
        path = folder / project
        web, filings, inventory = network.scan(path), filing.check(path), sdk.audit(path)
        actual = [(r["matched"], r["file"], r["line"]) for r in web]
        actual.extend((r["rule_id"], r["file"], r["line"]) for r in filings["findings"] + inventory["findings"])
        actual.extend((r["package"], r["file"], r["line"]) for r in inventory["disclosures"])
        if project == "vue-clean":
            require(filings["icp_present"] and filings["public_security_present"], "Clean markup missed")
        require(all(d["package"] in sdk.markdown(inventory) for d in inventory["disclosures"]), "Missing SDK row")
        cases.append((expected, actual))
    return {**score(cases), "projects": len(cases)}


def source_manifest():
    paths = [ROOT / name for name in ("LICENSE", "pyproject.toml", "README.md", "README.zh-CN.md",
                                     "PERMISSIONS.md", ".gitignore", ".github/workflows/ci.yml")]
    for name in ("skills", "evals", "tests"):
        paths.extend(p for p in (ROOT / name).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    digest = hashlib.sha256()
    names = []
    for p in sorted(paths):
        name = p.relative_to(ROOT).as_posix()
        names.append(name)
        digest.update(name.encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return digest.hexdigest(), sorted(names + ["VERIFIED.md"])


def percent(numerator, denominator):
    return f"{numerator}/{denominator} ({100 * numerator / denominator:.0f}%)"


def report(results, errors, units, started, manifest):
    lines = ["# China Dev Pre-Flight verification", "", "**" + ("FAIL" if errors else "PASS") + "**", "",
             f"Started {started} · Finished {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
             "", f"Executor {platform.python_implementation()} {platform.python_version()} · Offline fixtures and loopback HTTP",
             "", f"Unit tests ran {units.testsRun} · Failures {len(units.failures)} · Errors {len(units.errors)}"
             f" · Skips {len(units.skipped)}", ""]
    if errors:
        lines += ["## Failed checks", ""] + ["- " + e for e in errors] + [""]
    if "spec" in results:
        spec = results["spec"]
        lines += [f"Local Agent Skills spec checks passed for {spec['skills']} skills and {spec['source_files']} "
                  f"Python sources. Longest source has {spec['max_source_lines']} lines.", ""]
    lines += ["## Seeded fixtures", "", "| Skill | Recall | False-positive rate | Extra findings |",
              "|---|---:|---:|---:|"]
    for name in (INFRA, CLOUD, LAUNCH):
        if name in results:
            item = results[name]
            lines.append(f"| {name} | {percent(item['found'], item['expected'])} | "
                         f"{percent(item['false'], item['controls'])} | {item['extra']} |")
    lines += ["", "Recall counts seeded detections, including SDK inventory entries. False-positive rate counts "
              "clean controls with at least one unexpected match. Controls are registry or lockfile cases, "
              "cloud plans and a clean Vue app respectively. Extra matches also fail strict mode.", ""]
    if INFRA in results:
        item = results[INFRA]
        lines += [f"- Rollback fidelity {percent(item['rollback'], 6)} with byte and deletion checks. "
                  f"Benchmark validated {item['bench']} local endpoints and GET fallback."]
    if CLOUD in results:
        item = results[CLOUD]
        lines += [f"- Decimal accuracy {percent(item['known'], 14)}. UNKNOWN review {percent(item['unknown'], 10)}. "
                  f"SARIF 2.1.0 structure and finding links {percent(item['sarif'], 24)}."]
    if LAUNCH in results:
        lines += [f"- Launch checks covered {results[LAUNCH]['projects']} projects across Next.js, Vue, Android and iOS."]
    if "spec" in results:
        trigger = results["spec"]["triggers"]
        lines += ["", "## Bilingual trigger audit", "",
                  f"{trigger['cases']} phrase-based cases · {trigger['collisions']} sibling collisions · "
                  f"{trigger['mismatches']} label mismatches", "",
                  "| Skill | EN positive | EN negative | ZH positive | ZH negative |", "|---|---:|---:|---:|---:|"]
        for name, bins in trigger["counts"].items():
            lines.append(f"| {name} | {bins['en']['positive']} | {bins['en']['negative']} | "
                         f"{bins['zh']['positive']} | {bins['zh']['negative']} |")
    lines += ["", "## Reproduction and scope", "",
              "Run `python3 -m unittest discover -s tests -v` and `python3 evals/run_eval.py --strict` at the repository root.",
              "The validator checks this suite's YAML subset and emitted SARIF fields. No live model routing, "
              "external schema service, cloud billing, carrier reachability or legal status was tested.", ""]
    if manifest:
        digest, names = manifest
        lines += [f"Source SHA-256 excluding this generated report and caches — `{digest}`", "",
                  f"<details><summary>File inventory ({len(names)} files)</summary>", "", "```text",
                  *names, "```", "", "</details>", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Run offline contracts and regenerate VERIFIED.md.")
    parser.add_argument("--strict", action="store_true", help="Return nonzero on any regression.")
    args = parser.parse_args()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results, errors = {}, []
    for name, check in (("spec", validate), (INFRA, infra), (CLOUD, cloud), (LAUNCH, launch)):
        try:
            results[name] = check()
            if not results[name].get("passed", True):
                errors.append(name + " fixture mismatch")
            print(name, results[name])
        except Exception as exc:
            errors.append(name + " failed (" + type(exc).__name__ + ")")
            print(errors[-1], file=sys.stderr)
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    units = unittest.TextTestRunner(verbosity=1).run(suite)
    if not units.testsRun or not units.wasSuccessful() or units.skipped or units.expectedFailures:
        errors.append("Unit tests incomplete or failing")
    try:
        manifest = source_manifest()
    except OSError:
        errors.append("Source inventory incomplete")
        manifest = None
    output = report(results, errors, units, started, manifest)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=ROOT, delete=False) as handle:
        handle.write(output)
    output_path = Path(handle.name)
    output_path.chmod(0o644)
    output_path.replace(ROOT / "VERIFIED.md")
    print(("FAIL" if errors else "PASS") + " — VERIFIED.md regenerated")
    return int(args.strict and bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
