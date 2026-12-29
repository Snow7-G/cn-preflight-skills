from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import shlex
import stat
import sys
import tempfile
import uuid
from pathlib import Path

from probe_env import PATHS, PROPOSALS, redact, registry_info

TARGETS = ("npm", "pip", "uv", "go", "cargo", "hf")


def choose(home, tool):
    names = PATHS[tool]
    for name in names:
        if (home / name).exists() or (home / name).is_symlink():
            return name
    if sys.platform == "darwin" and tool == "go":
        return "Library/Application Support/go/env"
    if os.name == "nt" and tool in ("pip", "go", "uv"):
        return next(n for n in names if n.startswith("AppData/"))
    return names[0]


def checked_path(home, tool, name):
    if tool not in TARGETS or name not in PATHS[tool]:
        raise ValueError("Unexpected configuration path.")
    path = home / name
    if path.is_symlink() or path.resolve() != path or (path.exists() and not path.is_file()):
        raise ValueError("Refusing a linked or non-file configuration.")
    return path


def set_key(raw, key, value, section=None):
    lines = raw.splitlines()
    start, end = 0, len(lines)
    if section:
        headers = [i for i, line in enumerate(lines) if line.strip().startswith("[")]
        matches = [i for i in headers if lines[i].split("#")[0].strip() == f"[{section}]"]
        if len(matches) > 1:
            raise ValueError("Duplicate section. Inspect the configuration manually.")
        if matches:
            start = matches[0] + 1
            end = next((i for i in headers if i >= start), end)
        else:
            if lines and lines[-1]:
                lines.append("")
            lines.append(f"[{section}]")
            start = end = len(lines)
    pattern = re.compile(r"^\s*" + re.escape(key) + r"\s*[:=]", re.I)
    matches = [i for i in range(start, end) if pattern.match(lines[i])]
    if len(matches) > 1:
        raise ValueError("Ambiguous duplicate settings. Inspect manually.")
    replacement = key + (" = " if section or key == "url" else "=") + value
    if matches:
        lines[matches[0]] = replacement
    else:
        lines.insert(end, replacement)
    return "\n".join(lines) + ("\n" if not raw or raw.endswith("\n") else "")


def updated(tool, raw):
    url = PROPOSALS[tool]
    if tool == "npm":
        return set_key(raw, "registry", url)
    if tool == "pip":
        return set_key(raw, "index-url", url, "global")
    if tool == "go":
        return set_key(raw, "GOPROXY", url.rstrip("/") + ",direct")
    if tool == "cargo":
        raw = set_key(raw, "replace-with", '"rsproxy-sparse"', "source.crates-io")
        registry = '"sparse+' + url.removesuffix("config.json") + '"'
        return set_key(raw, "registry", registry, "source.rsproxy-sparse")
    if tool == "uv":
        if re.search(r"(?m)^\s*index-url\s*=", raw):
            if "[[index]]" in raw:
                raise ValueError("Mixed uv index formats. Inspect manually.")
            return set_key(raw, "index-url", json.dumps(url))
        blocks = re.split(r"(?m)(?=^[ \t]*\[)", raw)
        defaults = [i for i, b in enumerate(blocks)
                    if b.strip().startswith("[[index]]") and re.search(r"(?m)^\s*default\s*=\s*true\b", b)]
        if len(defaults) > 1 or re.search(r"(?m)^\s*index\s*=", raw):
            raise ValueError("Ambiguous uv index settings. Inspect manually.")
        if defaults:
            i = defaults[0]
            blocks[i] = set_key(blocks[i], "url", json.dumps(url))
            return "".join(blocks)
        return raw.rstrip() + ("\n\n" if raw else "") + f'[[index]]\nurl = "{url}"\ndefault = true\n'
    if tool == "hf":
        literal = r"""(?m)^(?:export )?HF_ENDPOINT=["']?https?://[^\s"';&|]+["']?[ \t]*\r?$"""
        assignments = re.findall(r"(?m)^[ \t]*(?:export\s+)?HF_ENDPOINT\s*=", raw)
        setting = f"export HF_ENDPOINT={url.rstrip('/')}"
        if assignments:
            if len(assignments) != 1 or not re.search(literal, raw):
                raise ValueError("Complex shell configuration. Set HF_ENDPOINT manually.")
            return re.sub(literal, setting, raw)
        return raw + ("\n" if raw and not raw.endswith("\n") else "") + setting + "\n"
    raise ValueError("Unsupported target.")


def sha(data):
    return None if data is None else hashlib.sha256(data).hexdigest()


def current(path):
    if path.is_symlink() or path.resolve() != path:
        raise ValueError("Refusing symlink.")
    return path.read_bytes() if path.exists() else None


def prepare(home, tools, force):
    changes, plan = [], []
    for tool in tools:
        name = choose(home, tool)
        path = checked_path(home, tool, name)
        old = current(path)
        data = old or b""
        if b"\0" in data:
            raise ValueError("Refusing binary configuration.")
        raw = data.decode("utf-8-sig")
        info = registry_info(raw, tool)
        if info["private_registry_detected"] and not force:
            raise ValueError(f"{tool}: private registry detected. Refusing to overwrite.")
        new_text = updated(tool, raw)
        if "\r\n" in raw:
            new_text = new_text.replace("\r\n", "\n").replace("\n", "\r\n")
        new = new_text.encode("utf-8-sig" if data.startswith(b"\xef\xbb\xbf") else "utf-8")
        diff = difflib.unified_diff(redact(raw).splitlines(), redact(new_text).splitlines(),
                                    "a/" + name, "b/" + name, n=0, lineterm="")
        plan.append({"target": tool, "path": name, "changed": old != new,
                     "private_registry_detected": info["private_registry_detected"],
                     "diff": "\n".join(diff)})
        if old != new:
            mode = stat.S_IMODE(path.stat().st_mode) & 0o777 if old is not None else 0o600
            changes.append((tool, path, old, new, mode))
    return changes, plan


def atomic(path, content, mode):
    if content is None:
        path.unlink()
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        tmp = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            tmp.chmod(mode)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def install(changes):
    completed = []
    try:
        for _, path, old, new, mode in changes:
            if current(path) != old:
                raise ValueError("Configuration changed during operation.")
            atomic(path, new, mode)
            completed.append((path, old, mode))
            if sha(current(path)) != sha(new):
                raise ValueError("Write verification failed.")
    except BaseException:
        for path, original, mode in reversed(completed):
            atomic(path, original, mode)
        raise


def backup(home, base, changes):
    backup_id = uuid.uuid4().hex
    folder = base / backup_id
    folder.mkdir(parents=True, mode=0o700)
    files = []
    for tool, path, old, new, mode in changes:
        if old is not None:
            atomic(folder / tool, old, 0o600)
            if sha(current(folder / tool)) != sha(old):
                raise ValueError("Backup verification failed.")
        files.append({"tool": tool, "path": path.relative_to(home).as_posix(), "created": old is None,
                      "sha256": sha(old), "applied_sha256": sha(new), "mode": mode})
    manifest = {"home": str(home), "backup_id": backup_id, "files": files}
    atomic(folder / "manifest.json", json.dumps(manifest, indent=2).encode(), 0o600)
    return backup_id


def rollback(home, base, backup_id):
    if not re.fullmatch("[0-9a-f]{32}", backup_id):
        raise ValueError("Invalid backup ID.")
    folder = base / backup_id
    manifest = json.loads(current(folder / "manifest.json") or b"")
    if (manifest["home"] != str(home) or manifest["backup_id"] != backup_id or
            not isinstance(manifest["files"], list) or not manifest["files"]):
        raise ValueError("Backup and target do not match.")
    changes, seen = [], set()
    for row in manifest["files"]:
        tool, mode = row["tool"], row["mode"]
        path = checked_path(home, tool, row["path"])
        if tool in seen or type(mode) is not int or not 0 <= mode <= 0o777:
            raise ValueError("Invalid backup entry.")
        seen.add(tool)
        old = current(folder / tool)
        if ((old is None) is not row["created"] or sha(old) != row["sha256"] or
                not re.fullmatch(r"[a-f0-9]{64}", row["applied_sha256"])):
            raise ValueError("Backup checksum mismatch.")
        now = current(path)
        if now == old:
            continue
        if sha(now) != row["applied_sha256"]:
            raise ValueError("Refusing to discard changes made after apply.")
        changes.append((tool, path, now, old, mode))
    install(changes)
    return {"mode": "rollback", "backup_id": backup_id, "verified_files": len(seen),
            "restored_files": len(changes)}


def main():
    parser = argparse.ArgumentParser(description="Preview, apply or restore a mirror plan.")
    parser.add_argument("--home", type=Path, default=Path.home())
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--targets", default=",".join(TARGETS))
    parser.add_argument("--force-private", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true")
    group.add_argument("--apply", action="store_true")
    group.add_argument("--rollback", metavar="ID")
    args = parser.parse_args()
    home = args.home.resolve()
    base = (args.backup_dir or home / ".cn-preflight-skills" / "backups").resolve()
    tools = list(dict.fromkeys(x.strip() for x in args.targets.split(",")))
    if not home.is_dir() or not set(tools) <= set(TARGETS):
        parser.error("Use an existing home and comma-separated targets from " + ", ".join(TARGETS))
    try:
        if args.rollback is not None:
            report = rollback(home, base, args.rollback)
        else:
            changes, plan = prepare(home, tools, args.force_private)
            report = {"mode": "apply" if args.apply else "dry-run", "plan": plan}
            if args.apply and changes:
                backup_id = backup(home, base, changes)
                command = shlex.join([sys.executable, str(Path(__file__).resolve()), "--home", str(home),
                                      "--backup-dir", str(base), "--rollback", backup_id])
                report.update(backup_id=backup_id, rollback_command=command)
                install(changes)
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, KeyError, TypeError, json.JSONDecodeError):
        parser.error("Cannot read or update configuration or backup. Check paths, encoding and permissions.")
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
