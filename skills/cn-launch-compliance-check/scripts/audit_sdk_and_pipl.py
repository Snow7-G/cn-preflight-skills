from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from scan_cn_network_blocks import REFERENCES, WEB, domains, sources

CATALOG = json.loads((REFERENCES / "cn_sdk_catalog.json").read_text(encoding="utf-8"))
NAMES = {"package.json", "requirements.txt", "pyproject.toml", "build.gradle", "build.gradle.kts",
         "Podfile", "Package.swift"}
CODE = WEB | {".py", ".xml", ".plist", ".java", ".kt", ".m", ".mm", ".swift", ".dart", ".json"}
PATTERNS = {
    "ACCESS_FINE_LOCATION": re.compile(r"\bACCESS_FINE_LOCATION\b"),
    "READ_PHONE_STATE": re.compile(r"\bREAD_PHONE_STATE\b"),
    "NSLocationWhenInUseUsageDescription": re.compile(r"\bNSLocationWhenInUseUsageDescription\b"),
    "CN_ID_PATTERN": re.compile(r"(?:\\d|\[0-9\])\{1[67]\}(?:\[[^\]]*[xX][^\]]*\]|[xX])|"
                                r"(?:idcard|identity_card|身份证).*?(?:\\d|\[0-9\])\{1[578]\}", re.I),
    "CN_MOBILE_PATTERN": re.compile(r"1\[[3-9][^\]]*\](?:\\d|\[0-9\])\{9\}|"
                                    r"(?:mobile|phone|手机号).*?(?:\\d|\[0-9\])\{11\}", re.I),
}


def canonical(key):
    if key.startswith("pypi:"):
        key = re.sub(r"[-_.]+", "-", key)
    return key.lower()


INDEX = {canonical(coord): (coord, row) for row in CATALOG["sdks"] for coord in row["packages"]}


def requirements(text):
    for line, raw in enumerate(text.splitlines(), 1):
        match = re.match(r"\s*([a-zA-Z0-9_.-]+)(?=[\[<>=!~;@\s]|$)", raw)
        if match:
            yield "pypi:" + match[1], line


def python_project(text):
    section, in_list = "", False
    for line, raw in enumerate(text.splitlines(), 1):
        raw = raw.split("#", 1)[0].strip()
        if not raw:
            continue
        header = re.fullmatch(r"\[([^][]+)\]", raw)
        if header:
            section, in_list = header[1], False
            continue
        if re.fullmatch(r"tool\.poetry(?:\.group\.[^.]+)?\.(?:dev-)?dependencies", section):
            name = raw.partition("=")[0].strip().strip("'\"")
            if "=" in raw:
                yield "pypi:" + name, line
        if (section == "project" and re.match(r"dependencies\s*=", raw)) or (
            section in ("project.optional-dependencies", "dependency-groups") and "=" in raw and not in_list
        ):
            in_list = True
            raw = raw.partition("=")[2]
        if in_list:
            for entry in re.findall(r"""["']([^"']+)["']""", raw):
                for coord, _ in requirements(entry):
                    yield coord, line
            if raw.rstrip(", ").endswith("]"):
                in_list = False


def coordinates(name, text):
    if name == "package.json":
        data = json.loads(text)
        for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            packages = data.get(section, {})
            if not isinstance(packages, dict):
                raise ValueError
            for key in packages:
                if canonical("npm:" + key) not in INDEX:
                    continue
                match = re.search(re.escape(json.dumps(key)) + r"\s*:", text)
                yield "npm:" + key, text[:match.start()].count("\n") + 1 if match else 1
        return
    if name == "requirements.txt":
        yield from requirements(text)
        return
    if name == "pyproject.toml":
        yield from python_project(text)
        return
    if name in ("Package.swift", "build.gradle", "build.gradle.kts"):
        text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
        text = re.sub(r"(?m)(?<!:)//.*$", "", text)
    if name == "Package.swift":
        for match in re.finditer(r'\.package\s*\([^)]*?\burl\s*:\s*"https://github\.com/([^"]+)"', text):
            yield "swift:" + match[1].rstrip("/").removesuffix(".git"), text[:match.start()].count("\n") + 1
        return
    for line, raw in enumerate(text.splitlines(), 1):
        if name == "Podfile":
            match = re.match(r"""^\s*pod\s*\(?\s*["']([^"'/]+)""", raw)
            if match:
                yield "pod:" + match[1], line
        elif name.startswith("build.gradle"):
            for package in re.findall(r"""["']([\w.-]+:[\w.-]+)(?=[:'"])""", raw):
                yield "gradle:" + package, line
            fields = dict(re.findall(r"""(group|name)\s*[:=]\s*["']([\w.-]+)["']""", raw))
            if "group" in fields and "name" in fields:
                yield "gradle:" + fields["group"] + ":" + fields["name"], line


def audit(root):
    disclosures, findings = [], []
    seen = set()
    for file, content in sources(root, CODE, NAMES):
        name = Path(file).name
        if name in NAMES:
            for coord, line in coordinates(name, content):
                key = canonical(coord)
                if key not in INDEX or (file, key) in seen:
                    continue
                seen.add((file, key))
                package, sdk = INDEX[key]
                ecosystem, package = package.split(":", 1)
                entry = {k: v for k, v in sdk.items() if k != "packages"}
                disclosures.append({"package": package, "ecosystem": ecosystem, "file": file, "line": line, **entry})
        for line, text in enumerate(content.splitlines(), 1):
            evidence = {"file": file, "line": line, "severity": "REVIEW"}
            for code, pattern in PATTERNS.items():
                if pattern.search(text.replace("\\\\", "\\")):
                    findings.append({"rule_id": code, **evidence})
            for key, _ in domains(text, CATALOG["telemetry_domains"]):
                findings.append({"rule_id": "CROSS_BORDER_TELEMETRY", "domain": key, **evidence})
    return {"title": "PIPL Third-Party SDK Disclosure Table", "catalog_version": CATALOG["version"],
            "scope": CATALOG["scope"], "disclosures": disclosures, "findings": findings}


def source_label(row):
    path = re.sub(r"[^\w./ -]", "_", row["file"])
    return f"{path} (line {row['line']})"


def markdown(report):
    lines = ["# " + report["title"], "", report["scope"], "",
             "| Package | Vendor | Category | Potential data | Cross-border review | Declaration |",
             "|---|---|---|---|---|---|"]
    for row in report["disclosures"]:
        flag = "Prioritize" if row["cross_border"] else "Verify"
        cells = [row["ecosystem"] + ":" + row["package"], row["vendor"], row["category"],
                 row["data_collection"], flag, source_label(row)]
        lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "## Static review signals", ""]
    for f in report["findings"]:
        lines.append(f"- {f['rule_id']} — {source_label(f)}")
    if not report["findings"]:
        lines.append("No configured signals matched.")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Inventory declared SDKs and flag potential privacy review items.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    format_group = parser.add_mutually_exclusive_group()
    format_group.add_argument("--json", action="store_true")
    format_group.add_argument("--markdown", action="store_true")
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.root)
        if args.markdown_out:
            with args.markdown_out.open("x", encoding="utf-8") as file:
                file.write(markdown(report))
        if args.markdown:
            print(markdown(report), end="")
        else:
            print(json.dumps(report, indent=2, ensure_ascii=False))
    except (OSError, ValueError, TypeError, AttributeError):
        parser.exit(1, "Invalid project, dependency manifest or unavailable Markdown output path.\n")


if __name__ == "__main__":
    main()
