from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SECRET = re.compile(
    r"(?i)passw(?:or)?d|passwd|secret|token|access[_-]?key|private[_-]?key|api[_-]?key|"
    r"credential|authorization|connection[_-]?string|client[_-]?key|user[_-]?data"
)
AK = re.compile(r"LTAI[A-Za-z0-9]{12,}|AKID[A-Za-z0-9]{16,}")
REDACTED = "[REDACTED]"
ACTIONS = {("create",): "create", ("delete",): "delete", ("update",): "update",
           ("create", "delete"): "replace", ("delete", "create"): "replace",
           ("replace",): "replace", ("no-op",): "no-op", ("read",): "no-op"}


def clean(value, sensitive=False, unknown=False):
    if sensitive is True:
        return REDACTED
    if unknown is True:
        return None
    if isinstance(value, dict):
        mask = sensitive if isinstance(sensitive, dict) else {}
        future = unknown if isinstance(unknown, dict) else {}
        return {AK.sub(REDACTED, k): clean(v, True if SECRET.search(k) else mask.get(k), future.get(k))
                for k, v in value.items()}
    if isinstance(value, list):
        def at(mask, i):
            return mask[i] if isinstance(mask, list) and i < len(mask) else False
        return [clean(v, at(sensitive, i), at(unknown, i)) for i, v in enumerate(value)]
    if isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except ValueError:
                pass
            else:
                return json.dumps(clean(parsed), ensure_ascii=False)
        value = re.sub(r"(?i)(://)[^/\s]*@", r"\1***:***@", value)
        value = re.sub(r"(?i)((?:password|token|secret|access_key|api_key)\s*[:=]\s*)[^\s&,;]+",
                       r"\1[REDACTED]", value)
        return AK.sub(REDACTED, value)
    return value


def region_of(values):
    if not isinstance(values, dict):
        return None
    region = values.get("region") or values.get("region_id")
    if region:
        return region
    zone = str(values.get("availability_zone") or values.get("zone") or "")
    match = re.fullmatch(r"((?:ap|cn)-[a-z]+)-(?:[a-z]|\d+)", zone)
    return match[1] if match else None


def marked(mask):
    if isinstance(mask, dict):
        return any(marked(item) for item in mask.values())
    if isinstance(mask, list):
        return any(marked(item) for item in mask)
    return mask is True


def resource(row, filename, line=1, provider_region=None):
    change, kind = row["change"], row["type"]
    if not isinstance(row["address"], str) or not re.fullmatch(r"[\w-]+", kind):
        raise ValueError
    action = ACTIONS[tuple(change["actions"])]
    before, after = change.get("before"), change.get("after")
    masked, unavailable = {}, set()
    for side in ("before", "after"):
        data = change.get(side)
        if data is not None and not isinstance(data, dict):
            raise ValueError
        masked[side] = clean(data, change.get(side + "_sensitive"), change.get(side + "_unknown"))
        if data is not None:
            for suffix in ("_sensitive", "_unknown"):
                mask = change.get(side + suffix)
                if mask is True:
                    unavailable.add("*")
                elif isinstance(mask, dict):
                    unavailable.update(clean(k) for k, v in mask.items() if marked(v))
    location = row.get("source_range") or {}
    source = row.get("source_file") or location.get("filename") or filename
    number = row.get("source_line") or location.get("start", {}).get("line") or line
    if type(number) is not int or number < 1 or not isinstance(source, str):
        raise ValueError
    provider = kind.partition("_")[0]
    previous, planned = region_of(masked["before"]), region_of(masked["after"])
    region = row.get("region") or provider_region
    # A region on one side of a migration is not evidence for the other side.
    if action not in ("update", "replace") or (previous and planned):
        region = planned or previous or region
    return {"address": clean(row["address"]), "provider": provider, "type": kind, "action": action,
            "region": clean(region), **masked, "source_file": clean(source), "source_line": number,
            "contains_access_key": bool(AK.search(json.dumps(after))),
            "unavailable_fields": sorted(unavailable),
            "values_missing": (action != "delete" and after is None) or
                              (action in ("delete", "replace", "update") and before is None)}


def normalize(plan, filename="plan.json", source=""):
    config = plan.get("configuration", {})
    providers = config.get("provider_config", {})
    aliases = {r["address"]: r.get("provider_config_key") for r in config.get("root_module", {}).get("resources", [])}
    regions = {}
    for name, item in providers.items():
        expr = item.get("expressions", {}).get("region", {})
        regions[name] = expr.get("constant_value")
    lines, in_changes = {}, False
    for n, text in enumerate(source.splitlines(), 1):
        if not in_changes:
            key = re.search(r'"resource_changes"\s*:\s*\[', text)
            if not key:
                continue
            in_changes = True
            text = text[key.end():]
        for match in re.finditer(r'"address"\s*:\s*("(?:\\.|[^"\\])*")', text):
            lines.setdefault(json.loads(match[1]), n)
    rows = []
    if not isinstance(plan["resource_changes"], list) or plan.get("errored"):
        raise ValueError
    for row in plan["resource_changes"]:
        key = aliases.get(re.sub(r"\[.*?\]", "", row["address"])) or row["type"].partition("_")[0]
        rows.append(resource(row, filename, lines.get(row["address"], 1), regions.get(key)))
    result = {"input_format": "resource_changes", "resources": rows}
    if plan.get("complete") is False or plan.get("deferred_changes"):
        result["warning"] = "Partial plan. Review deferred changes before approval."
    return result


def parse_json(source, filename):
    try:
        plan = json.loads(source, parse_float=str)
    except json.JSONDecodeError:
        plan = None
    if isinstance(plan, dict) and "resource_changes" in plan:
        return normalize(plan, filename, source)
    rows, summary = [], False
    for n, line in enumerate(source.splitlines(), 1):
        if not line.strip():
            continue
        event = json.loads(line)
        if event["type"] == "diagnostic" and event.get("diagnostic", {}).get("severity") == "error":
            raise ValueError
        if event["type"] == "change_summary":
            counts = event.get("changes", {})
            summary = bool(counts) and not any(counts.get(k) for k in ("add", "change", "remove", "import"))
        if event["type"] == "planned_change":
            item = event["change"]
            obj = item["resource"]
            row = {"address": obj["addr"], "type": obj["resource_type"], "change": {"actions": [item["action"]]}}
            rows.append(resource(row, filename, n))
    if not rows and not summary:
        raise ValueError
    return {"input_format": "plan_events", "resources": rows,
            "warning": "Events omit planned values. Review a saved show -json plan before approval."}


# Literal-only HCL subset. Never resolve expressions, variables, modules or external files.
TOKEN = re.compile(
    r'(?P<skip>[ \t\r]+|#[^\n]*|//[^\n]*|/\*.*?\*/)|'
    r'(?P<heredoc><<-?(?P<tag>\w+)\s*\n.*?^[ \t]*(?P=tag)[ \t]*$)|'
    r'(?P<string>"(?:\\.|[^"\\])*")|(?P<word>[\w.-]+)|(?P<other>.)', re.S | re.M
)


class LiteralHCL:
    def __init__(self, source):
        self.tokens = []
        line = 1
        for token in TOKEN.finditer(source):
            if not token.group("skip"):
                self.tokens.append((token[0], line))
            line += token[0].count("\n")
        self.pos = 0
        self.unresolved = False

    def peek(self):
        return self.tokens[self.pos][0] if self.pos < len(self.tokens) else ""

    def take(self):
        value = self.tokens[self.pos][0]
        self.pos += 1
        return value

    def skip(self):
        while self.peek() in ("\n", ","):
            self.take()

    def value(self):
        self.skip()
        value = self.take()
        if value == "{":
            return self.body()
        if value == "[":
            items = []
            self.skip()
            while self.peek() != "]":
                items.append(self.value())
                self.skip()
            self.take()
            return items
        if value == "jsonencode" and self.peek() == "(":
            self.take()
            result = self.value()
            self.skip()
            if self.take() != ")":
                raise ValueError
            return result
        if value.startswith("<<"):
            return "\n".join(value.splitlines()[1:-1])
        if value.startswith('"') and not re.search(r"[$%]\{", value):
            return json.loads(value)
        if re.fullmatch(r"true|false|null|-?\d+(?:\.\d+)?", value):
            return json.loads(value, parse_float=str)
        self.unresolved = True
        while self.peek() not in ("", ",", "\n", "}", "]", ")"):
            self.take()
        return None

    def body(self):
        obj = {}
        self.skip()
        while self.peek() != "}":
            key = self.take().strip('"')
            op = self.take()
            if op == "{":
                obj.setdefault(key, []).append(self.body())
            elif op in ("=", ":"):
                if key in obj:
                    raise ValueError
                obj[key] = self.value()
            else:
                raise ValueError
            self.skip()
        self.take()
        return obj

    def blocks(self):
        self.skip()
        while self.peek():
            line = self.tokens[self.pos][1]
            name, labels = self.take(), []
            while self.peek() != "{":
                labels.append(self.take().strip('"'))
            self.take()
            self.unresolved = False
            if name in ("resource", "provider"):
                body = self.body()
                yield name, labels, body, line, self.unresolved
            else:
                depth = 1
                while depth:
                    token = self.take()
                    depth += int(token == "{") - int(token == "}")
            self.skip()


def from_directory(folder):
    files = sorted(folder.glob("*.tf"))
    if not files:
        raise ValueError
    providers, blocks = {}, []
    for file in files:
        if not file.is_file() or file.is_symlink():
            raise ValueError
        for name, labels, body, line, unresolved in LiteralHCL(file.read_text(encoding="utf-8")).blocks():
            if name == "provider":
                if not body.get("alias"):
                    providers[labels[0]] = body.get("region")
            else:
                kind, label = labels
                blocks.append((file.name, line, kind, label, body, unresolved))
    rows = []
    for name, line, kind, label, body, unresolved in blocks:
        change = {"actions": ["create"], "after": body}
        row = {"address": kind + "." + label, "type": kind, "change": change}
        normalized = resource(row, name, line, providers.get(kind.partition("_")[0]))
        normalized["unresolved"] = unresolved or "count" in body or "for_each" in body
        rows.append(normalized)
    return {"input_format": "literal_hcl", "resources": rows,
            "warning": "Static create-only preview. No state, module, variable or expression evaluation."}


def main():
    parser = argparse.ArgumentParser(description="Normalize a local Terraform or OpenTofu plan.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--plan", type=Path, help="Saved JSON plan or JSON event stream. Use - for stdin.")
    source.add_argument("--tf-dir", type=Path, help="Root directory of literal .tf files.")
    args = parser.parse_args()
    try:
        if args.tf_dir:
            report = from_directory(args.tf_dir)
        else:
            data = sys.stdin.read() if str(args.plan) == "-" else args.plan.read_text(encoding="utf-8-sig")
            report = parse_json(data, args.plan.name)
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError):
        parser.exit(1, "Invalid or unsupported plan. Use a successful show -json plan for full coverage.\n")


if __name__ == "__main__":
    main()
