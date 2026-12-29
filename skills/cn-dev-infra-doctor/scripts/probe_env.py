from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

REFERENCE = Path(__file__).resolve().parents[1] / "references" / "mirrors_allowlist.json"
CATALOG = json.loads(REFERENCE.read_text(encoding="utf-8"))
MIRRORS = CATALOG["mirrors"]
PROPOSALS = {tool: urls[0] for tool, urls in MIRRORS.items()} | CATALOG["config_only"]
MIRROR_HOSTS = {urlsplit(u).hostname for urls in MIRRORS.values() for u in urls}
MIRROR_HOSTS.update(urlsplit(u).hostname for u in CATALOG["config_only"].values())
PUBLIC = MIRROR_HOSTS | {
    "registry.yarnpkg.com", "registry.npmjs.com", "files.pythonhosted.org",
    "pypi.python.org", "github.com", "codeload.github.com", "raw.githubusercontent.com",
    "static.crates.io", "crates.io", "gitlab.com", "golang.org", "docker.io",
    "registry.docker.io", "index.docker.io", "hub.docker.com", "goproxy.io",
}
PATHS = {
    "npm": [".npmrc"],
    "pnpm": [".npmrc", ".config/pnpm/rc", ".pnpmrc", "Library/Preferences/pnpm/rc"],
    "pip": [".config/pip/pip.conf", ".pip/pip.conf", "pip.ini", "pip.conf",
            "AppData/Roaming/pip/pip.ini", "Library/Application Support/pip/pip.conf"],
    "uv": [".config/uv/uv.toml", "uv.toml", "AppData/Roaming/uv/uv.toml"],
    "go": [".config/go/env", "Library/Application Support/go/env", "go/env", "AppData/Roaming/go/env"],
    "cargo": [".cargo/config.toml", ".cargo/config"],
    "docker": [".docker/daemon.json", ".config/docker/daemon.json", "daemon.json"],
    "hf": [".profile"],
}
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
ENV = {"HF_ENDPOINT", "NPM_CONFIG_REGISTRY", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL",
       "UV_INDEX_URL", "UV_DEFAULT_INDEX", "GOPROXY", "CARGO_REGISTRIES_CRATES_IO_INDEX"}
URL = re.compile(r"""(?i)(?:https?|socks5h?|git|ssh)://(?:[^\s"'<>|/?#]*@)?[^\s"'<>|,;]+""")
SECRET = re.compile(r"(?i)(?:_auth|password|passwd|token|secret|api[-_]?key|credential)")
REGISTRY = re.compile(
    r"(?i)^\s*(?:export\s+)?(?:@[^:]+:)?(?:registry|index[-_]url|extra-index-url|"
    r"default-index|url|index|GOPROXY|HF_ENDPOINT|replace-with|registry-mirrors)\s*[:=]"
)


def safe_url(value):
    try:
        url = urlsplit(value)
        host = url.hostname
        if not host or any(c in host for c in "\\%$"):
            return "[REDACTED]"
        host = "[" + host + "]" if ":" in host else host
        port = f":{url.port}" if url.port else ""
        auth = "***:***@" if "@" in url.netloc else ""
        path = "/***" if SECRET.search(url.path) else url.path
        return f"{url.scheme}://{auth}{host}{port}{path}"
    except ValueError:
        return "[REDACTED]"


def redact(text):
    result = []
    for line in text.splitlines():
        if SECRET.search(re.split(r"[:=]\s*(?!//)", line, maxsplit=1)[0]) or re.search(
            r"""(?i)(?:_auth\w*|password|passwd|token|secret|api[-_]?key)["']?\s*[:=]""", line
        ):
            result.append("[REDACTED]")
        else:
            result.append(URL.sub(lambda match: safe_url(match[0]), line))
    return "\n".join(result)


def private(url):
    try:
        parts = urlsplit(url if "://" in url else "//" + url)
        host = parts.hostname
        if not host:
            return True
        host = host.lower().rstrip(".")
        if any(word in host or word in parts.path.lower().split("/") for word in ("artifactory", "nexus", "verdaccio")):
            return True
        try:
            if ipaddress.ip_address(host).is_private:
                return True
        except ValueError:
            pass
        return host not in PUBLIC
    except ValueError:
        return True


def registry_info(content, tool):
    endpoints, suspicious = [], False
    if tool == "docker":
        mirrors = json.loads(content).get("registry-mirrors", [])
        if not isinstance(mirrors, list) or not all(isinstance(u, str) for u in mirrors):
            raise ValueError("Invalid Docker mirrors")
        endpoints.extend(mirrors)
    else:
        for line in content.splitlines():
            if line.lstrip().startswith(("#", ";")):
                continue
            if tool == "hf" and not re.match(r"^\s*(export\s+)?HF_ENDPOINT\s*=", line):
                continue
            scoped = re.match(r"^\s*//([^/\s]+)/", line)
            if tool in ("npm", "pnpm") and scoped:
                endpoints.append("https://" + scoped[1])
                continue
            if REGISTRY.match(line):
                value = REGISTRY.sub("", line).split(" #", 1)[0].strip().strip("\"'")
                found = URL.findall(value)
                endpoints.extend(found)
                if not found and value and value not in ("direct", "off", "rsproxy-sparse"):
                    suspicious = True
            elif tool in ("uv", "cargo", "pip") and not SECRET.search(line):
                endpoints.extend(URL.findall(line))
    return {"endpoints": list(dict.fromkeys(safe_url(u) for u in endpoints)),
            "private_registry_detected": suspicious or any(private(u) for u in endpoints),
            "credentials_redacted": bool(SECRET.search(content) or any("@" in u for u in endpoints))}


def probe(home, env):
    configs, variables, issues = [], {}, []
    for tool, paths in PATHS.items():
        for name in paths:
            path = home / name
            if not path.exists():
                continue
            try:
                if path.resolve() != path.absolute() or not path.is_file():
                    raise ValueError("Unsafe configuration path")
                info = registry_info(path.read_text(encoding="utf-8-sig"), tool)
                configs.append({"tool": tool, "path": name, **info})
            except (OSError, ValueError, AttributeError):
                issues.append({"path": name, "issue": "Unreadable, malformed or linked configuration"})
    for key, value in sorted(env.items()):
        if key.upper() in PROXIES or key.upper() in ENV:
            if not isinstance(value, str):
                raise ValueError("Expected string environment values")
            if key.upper() in PROXIES:
                variables[key] = redact(value) if URL.fullmatch(value) else "[SET]" if value else ""
            else:
                variables[key] = registry_info("registry=" + value, "environment")
    entries = configs + [v for v in variables.values() if isinstance(v, dict)]
    return {"configs": configs, "environment": variables, "issues": issues,
            "private_registry_detected": any(c["private_registry_detected"] for c in entries)}


def main():
    parser = argparse.ArgumentParser(description="Inspect mirror endpoints without printing config bodies.")
    parser.add_argument("--home", type=Path, default=Path.home())
    parser.add_argument("--env-json", type=Path, help="Replace, never merge with, the process environment.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true")
    mode.add_argument("--markdown", action="store_true")
    args = parser.parse_args()
    try:
        env = json.loads(args.env_json.read_text(encoding="utf-8")) if args.env_json else os.environ
        if not args.home.is_dir() or not hasattr(env, "items"):
            raise ValueError
        report = probe(args.home.resolve(), env)
    except (OSError, ValueError):
        parser.error("Check --home and --env-json (expected an environment object).")
    body = json.dumps(report, indent=2, ensure_ascii=False)
    if args.markdown:
        print("# Environment probe\n\nPrivate registry detected —",
              report["private_registry_detected"], "\n\n```json\n" + body.replace("`", "\\u0060") + "\n```")
    else:
        print(body)


if __name__ == "__main__":
    main()
