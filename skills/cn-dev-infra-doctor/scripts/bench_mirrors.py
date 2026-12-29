from __future__ import annotations

import argparse
import json
import math
import socket
import time
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from probe_env import MIRRORS


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validated(value, local=False):
    data = value.get("mirrors", value) if isinstance(value, dict) else value
    if isinstance(data, list):
        data = {"test": data}
    if not isinstance(data, dict) or not data:
        raise ValueError
    result = []
    for tool, urls in data.items():
        if not isinstance(urls, list) or not urls:
            raise ValueError
        for item in urls:
            url = item.get("url") if isinstance(item, dict) else item
            if not isinstance(url, str) or not url.isascii() or any(ord(c) < 33 for c in url):
                raise ValueError
            parts = urlsplit(url)
            if local:
                if parts.scheme != "http" or parts.hostname not in ("localhost", "127.0.0.1", "::1"):
                    raise ValueError
                if not parts.port or "@" in parts.netloc or parts.query or parts.fragment or "\\" in url:
                    raise ValueError
                host = "[::1]" if parts.hostname == "::1" else "127.0.0.1"
                url = f"http://{host}:{parts.port}{parts.path}"
            elif parts.scheme != "https" or url not in MIRRORS.get(tool, []):
                raise ValueError
            result.append((tool, url))
    return result


def measure(opener, tool, url, timeout):
    start = time.monotonic()
    status = error = None
    for method in ("HEAD", "GET"):
        try:
            with opener.open(Request(url, method=method), timeout=timeout) as response:
                status = response.status
                if method == "GET":
                    response.read(1)
                break
        except HTTPError as exc:
            status = exc.code
            exc.close()
            if method == "HEAD" and status in (405, 501):
                status = None
                continue
            error = "redirect refused" if 300 <= status < 400 else f"HTTP {status}"
            break
        except (URLError, OSError, ValueError, HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            error = "timeout" if isinstance(reason, (socket.timeout, TimeoutError)) else "unreachable"
            break
    return {"tool": tool, "url": url, "method": method, "status": status,
            "reachable": error is None and 200 <= status < 300, "error": error,
            "latency_ms": round((time.monotonic() - start) * 1000, 3)}


def benchmark(mirrors, timeout=3.0, local=False):
    endpoints = validated(mirrors, local)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError
    opener = build_opener(ProxyHandler({}), NoRedirect())
    results = [measure(opener, tool, url, timeout) for tool, url in endpoints]
    return sorted(results, key=lambda row: (not row["reachable"], row["latency_ms"], row["url"]))


def main():
    parser = argparse.ArgumentParser(description="Rank exact allowlisted endpoints. No proxies or redirects.")
    parser.add_argument("--mirrors-file", type=Path, help="Subset of the packaged mirror map.")
    parser.add_argument("--allow-localhost-for-test", action="store_true")
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args()
    try:
        if args.allow_localhost_for_test and not args.mirrors_file:
            raise ValueError
        data = json.loads(args.mirrors_file.read_text(encoding="utf-8")) if args.mirrors_file else MIRRORS
        print(json.dumps({"results": benchmark(data, args.timeout, args.allow_localhost_for_test)}, indent=2))
    except (ValueError, OSError):
        parser.error("Invalid timeout, file or endpoint outside the mirror allowlist.")


if __name__ == "__main__":
    main()
