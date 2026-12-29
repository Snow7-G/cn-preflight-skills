from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

REFERENCES = Path(__file__).resolve().parents[1] / "references"
CATALOG = json.loads((REFERENCES / "cn_blocked_domains.json").read_text(encoding="utf-8"))
WEB = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".css", ".scss", ".js", ".ts",
       ".mjs", ".cjs", ".conf", ".nginx"}
SKIP = {"node_modules", ".git", "dist", ".next", ".venv", "__pycache__", "build", "Pods", ".gradle"}
DOMAIN = re.compile(
    r"(?i)(?<![\w.@-])(?:(?:https?:)?//(?:[^\s/?#@\"'<>]*@)?)?"
    r"(?P<host>(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*)(?![\w.-])(?::\d+)?"
    r"(?P<path>/[^?#\s\"'<>)}\],;]*)?"
)


def fail(error):
    raise error


def sources(root, suffixes, names=()):
    if not root.exists() or root.is_symlink():
        raise ValueError
    if root.is_file():
        entries = [(root.parent, [], [root.name])]
        root = root.parent
    else:
        entries = os.walk(root, onerror=fail)
    for folder, dirs, files in entries:
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(files):
            file = Path(folder) / name
            config = name.startswith(("vite.config.", "next.config.")) and ".js" in suffixes
            if not config and name not in names and file.suffix.lower() not in suffixes:
                continue
            if file.is_symlink() or not file.is_file():
                continue
            data = file.read_bytes()
            if b"\x00" in data:
                continue
            try:
                content = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                continue
            yield file.relative_to(root).as_posix(), content


def domains(line, catalog):
    for match in DOMAIN.finditer(line.replace("\\/", "/")):
        host, path = match["host"].lower(), match["path"] or ""
        for key in catalog:
            base, _, prefix = key.partition("/")
            if host != base and not host.endswith("." + base):
                continue
            if prefix and path != "/" + prefix and not path.startswith("/" + prefix + "/"):
                continue
            yield key, host
            break


def scan(root):
    findings = []
    for file, content in sources(root, WEB):
        for line, text in enumerate(content.splitlines(), 1):
            for key, host in domains(text, CATALOG["domains"]):
                findings.append({"file": file, "line": line, "domain": host, "matched": key,
                                 **CATALOG["domains"][key]})
    return findings


def main():
    parser = argparse.ArgumentParser(description="Find source references to high-risk external dependencies offline.")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project directory or source file")
    args = parser.parse_args()
    try:
        findings = scan(args.root)
    except (ValueError, OSError):
        parser.exit(1, "Cannot read --root.\n")
    print(json.dumps({"catalog_version": CATALOG["version"], "findings": findings}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
