from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from probe_env import MIRROR_HOSTS, URL, private, safe_url

NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "Cargo.lock"}
UPSTREAM = {"registry.npmjs.org", "pypi.org", "proxy.golang.org", "index.crates.io",
            "huggingface.co", "registry-1.docker.io"}
MIRRORS = (MIRROR_HOSTS - UPSTREAM) | {
    "registry.npm.taobao.org", "npm.taobao.org", "mirrors.tuna.tsinghua.edu.cn",
    "mirrors.tencent.com", "pypi.mirrors.ustc.edu.cn", "mirrors.cloud.tencent.com",
    "mirrors.sjtug.sjtu.edu.cn", "mirrors.huaweicloud.com", "goproxy.io",
}


def lock_lines(path, source):
    if path.name != "package-lock.json":
        return source
    # Preserve source line numbers when ignoring multiline sponsorship metadata.
    text = source.read()
    parts, start = [], 0
    decoder = json.JSONDecoder()
    for match in re.finditer(r'"funding"\s*:\s*', text):
        if match.start() < start:
            continue
        try:
            funding, end = decoder.raw_decode(text, match.end())
        except (ValueError, RecursionError):
            continue
        if isinstance(funding, dict) and "url" not in funding:
            continue
        parts.extend((text[start:match.start()], "\n" * text.count("\n", match.start(), end)))
        start = end
    return ("".join(parts) + text[start:]).splitlines()


def scan(root):
    findings = []
    for folder, dirs, files in os.walk(root, onerror=fail):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".venv", "target"})
        for name in sorted(NAMES.intersection(files)):
            path = Path(folder) / name
            if path.is_symlink() or not path.is_file():
                continue
            with path.open(encoding="utf-8-sig") as source:
                for line, value in enumerate(lock_lines(path, source), 1):
                    for url in URL.findall(value.replace("\\/", "/")):
                        url = url.rstrip("}")
                        try:
                            host = (urlsplit(url).hostname or "").rstrip(".")
                        except ValueError:
                            host = ""
                        mirror = any(host == m or host.endswith("." + m) for m in MIRRORS)
                        if mirror or private(url):
                            findings.append({"file": path.relative_to(root).as_posix(), "line": line,
                                             "url": safe_url(url), "severity": "WARNING" if mirror else "ERROR",
                                             "kind": "mirror" if mirror else "private-or-unknown"})
    return findings


def fail(error):
    raise error


def main():
    parser = argparse.ArgumentParser(description="Find nonportable URLs in six lockfile formats.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        results = scan(args.root)
    except (OSError, UnicodeError):
        parser.exit(1, "Could not read lockfiles under --root.\n")
    print(json.dumps({"findings": results}, ensure_ascii=False, indent=2))
    return 2 if results else 0


if __name__ == "__main__":
    raise SystemExit(main())
