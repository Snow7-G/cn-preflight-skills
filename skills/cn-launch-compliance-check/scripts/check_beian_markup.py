from __future__ import annotations

import argparse
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from scan_cn_network_blocks import sources

TEMPLATES = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".php", ".ejs", ".jsp", ".astro"}
PROVINCE = "[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]"
ICP = re.compile(PROVINCE + r"ICP备([0-9Xx]{8})号(?:-[0-9]+)?")
POLICE = re.compile(PROVINCE + r"公网安备\s*([0-9Xx]{14})号")
EXAMPLES = {"00000000", "12345678", "XXXXXXXX", "00000000000000", "12345678901234", "XXXXXXXXXXXXXX"}


def is_miit(href):
    try:
        url = urlsplit((href or "").strip("{}'\" "))
        return url.scheme == "https" and url.netloc.lower() == "beian.miit.gov.cn"
    except ValueError:
        return False


class Filings(HTMLParser):
    def __init__(self, file):
        super().__init__()
        self.file = file
        self.hidden = False
        self.linked = False
        self.records = []

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self.hidden = True
        if tag == "a":
            self.linked = is_miit(dict(attrs).get("href"))

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self.hidden = False
        if tag == "a":
            self.linked = False

    def handle_data(self, data):
        if self.hidden:
            return
        for kind, pattern in (("ICP", ICP), ("PUBLIC_SECURITY", POLICE)):
            for match in pattern.finditer(data):
                digits = match[1].upper()
                item = {"file": self.file, "line": self.getpos()[0] + data[:match.start()].count("\n"),
                        "kind": kind, "number": match[0],
                        "placeholder": digits in EXAMPLES or "X" in digits}
                if kind == "ICP":
                    item["miit_link"] = self.linked
                self.records.append(item)


def check(root):
    records, findings, templates = [], [], []
    for name, content in sources(root, TEMPLATES):
        templates.append(name)
        reader = Filings(name)
        reader.feed(content)
        reader.close()
        records.extend(reader.records)
    for item in records:
        code = None
        if item["placeholder"]:
            code = item["kind"] + "_PLACEHOLDER"
        elif item.get("miit_link") is False:
            code = "MIIT_LINK_MISSING"
        if code:
            findings.append({"rule_id": code, "file": item["file"], "line": item["line"]})
    if templates and not any(r["kind"] == "ICP" for r in records):
        findings.append({"rule_id": "ICP_MISSING", "file": None, "line": None})
    valid = [r for r in records if not r["placeholder"]]
    return {"templates_scanned": len(templates), "applicable": bool(templates),
            "icp_present": any(r["kind"] == "ICP" for r in valid),
            "public_security_present": any(r["kind"] == "PUBLIC_SECURITY" for r in valid),
            "records": records, "findings": findings}


def main():
    parser = argparse.ArgumentParser(description="Check static filing-number text and its enclosing MIIT anchor.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.root), indent=2, ensure_ascii=False))
    except (ValueError, OSError):
        parser.exit(1, "Cannot read templates under --root.\n")


if __name__ == "__main__":
    main()
