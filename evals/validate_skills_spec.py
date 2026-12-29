from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INFRA = "cn-dev-infra-doctor"
CLOUD = "cn-cloud-iac-guard"
LAUNCH = "cn-launch-compliance-check"
NAMES = {INFRA, CLOUD, LAUNCH}
UNSAFE = re.compile(r"\b(?:eval|exec)\s*\(|\bcurl\b[^|\n]*\|\s*(?:ba)?sh\b", re.I)
CHINESE = re.compile(r"[\u4e00-\u9fff]")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def scalar(text):
    # A restricted YAML string subset avoids accepting ambiguous scalars on Python 3.9.
    if text.startswith('"'):
        value = json.loads(text)
    else:
        require(re.fullmatch(r"[a-zA-Z][\w.-]*", text) and
                text.lower() not in ("false", "true", "null", "on", "off", "yes", "no"),
                "Use double quotes for non-identifier YAML strings")
        value = text
    require(isinstance(value, str) and value.strip(), "Expected a nonempty string")
    return value


def frontmatter(text):
    lines = text.splitlines()
    require(lines and lines[0] == "---" and "---" in lines[1:], "Missing YAML boundaries")
    end = lines.index("---", 1)
    fields, nested = {}, False
    for line in lines[1:end]:
        match = re.fullmatch(r"(  )?([a-z][a-z_-]*):(?: (.+))?", line)
        require(match, "Invalid frontmatter line or indentation")
        indent, key, value = match.groups()
        require(not indent or nested, "Unexpected nested field")
        target = fields["metadata"] if indent else fields
        require(key not in target, "Duplicate frontmatter field")
        if not indent:
            nested = key == "metadata"
        if key == "metadata" and not indent:
            require(value is None, "metadata must be a map")
            target[key] = {}
        else:
            require(value, "Missing field value")
            target[key] = scalar(value)
    body = lines[end + 1:]
    require(len(lines) <= 500 and 0 < len(body) <= 250, "Instruction length out of range")
    require(1 <= sum(line.startswith("## ") for line in body) <= 3, "Expected one to three modules")
    return fields


def validate_skill(folder):
    raw = (folder / "SKILL.md").read_text(encoding="utf-8")
    fields = frontmatter(raw)
    require(set(fields) == {"name", "description", "license", "compatibility", "metadata"},
            "Invalid field set")
    name, desc = fields["name"], fields["description"]
    require(name == folder.name and len(name) <= 64 and re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name),
            "Invalid or mismatched name")
    require(len(desc) <= 1024 and desc.startswith("Use when ") and "Do NOT use when " in desc,
            "Invalid trigger description")
    require(all(CHINESE.search(part) for part in desc.split("Do NOT use when ")), "Missing Chinese contract")
    require(fields["license"] == "MIT" and len(fields["compatibility"]) <= 500, "License or compatibility")
    meta = fields["metadata"]
    require(meta.get("network") == ("allowlisted-mirrors-bench-only" if name == INFRA else "none"),
            "Unexpected network permission")
    require(meta.get("write_mode") == ("dry-run-default-with-backup-rollback" if name == INFRA else "read-only"),
            "Unexpected write mode")
    require(meta.get("version") == "0.1.0", "Unexpected version")
    for script in re.findall(r"scripts/([\w.]+\.py)", raw):
        require((folder / "scripts" / script).is_file(), "Missing referenced script")
    for ref in re.findall(r"\]\((references/[^)]+)\)", raw):
        require((folder / ref).is_file(), "Missing reference")
    return desc


def audit(descriptions, datasets):
    total, collisions, misses, counts = 0, 0, [], {}
    for name, dataset in datasets.items():
        yes, no = descriptions[name].casefold().split("do not use when ")
        siblings = [term for skill, data in datasets.items() if skill != name for term in data["terms"]]
        require(not any(term.casefold() in yes for term in siblings), f"{name}: sibling trigger in positive clause")
        for field, section in (("terms", yes), ("exclude", no)):
            words = dataset[field]
            require(words and all(word.strip() and word.casefold() in section for word in words),
                    f"{name}: trigger phrase absent from the corresponding description clause")
            require(all(any(word.casefold() in c["text"].casefold() for c in dataset["cases"]) for word in words),
                    f"{name}: unexercised phrase")
        cases = dataset["cases"]
        require(len(cases) >= 15 and len({c["text"].casefold() for c in cases}) == len(cases),
                f"{name}: too few unique trigger cases")
        counts[name] = {lang: {"positive": 0, "negative": 0} for lang in ("en", "zh")}
        for case in cases:
            text, lang, positive = case["text"].casefold(), case["lang"], case["positive"]
            require(lang in ("en", "zh") and bool(CHINESE.search(text)) == (lang == "zh")
                    and type(positive) is bool, "Invalid language or expected label")
            counts[name][lang]["positive" if positive else "negative"] += 1
            hits = {skill for skill, data in datasets.items()
                    if any(t.casefold() in text for t in data["terms"])
                    and not any(t.casefold() in text for t in data["exclude"])}
            collisions += int(len(hits) > 1)
            total += 1
            if (name in hits) != positive:
                misses.append(f"{name} case {total}")
    require(all(v > 0 for langs in counts.values() for bins in langs.values() for v in bins.values()),
            "Need positives and near-miss negatives in each language")
    require(not collisions and not misses, f"Trigger audit: {collisions} collisions, {len(misses)} mismatches")
    return {"cases": total, "collisions": collisions, "mismatches": len(misses), "counts": counts}


def validate(root=ROOT):
    skills = root / "skills"
    folders = sorted(p for p in skills.iterdir() if p.is_dir() and p.name != "__pycache__")
    require({p.name for p in folders} == NAMES, "Expected all three skills")
    descriptions = {p.name: validate_skill(p) for p in folders}
    paths = sorted(root.rglob("*.py"))
    lengths = {}
    for path in paths:
        source = path.read_text(encoding="utf-8")
        require(source.startswith("from __future__ import annotations\n"), f"{path}: future import required")
        lengths[str(path.relative_to(root))] = len(source.splitlines())
        require(len(source.splitlines()) <= 500, f"{path}: source exceeds 500 lines")
        compile(source, str(path), "exec")
    for path in skills.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts:
            source = path.read_text(encoding="utf-8")
            require(not UNSAFE.search(source.replace("\\\n", " ")), f"{path}: unsafe command or dynamic execution")
            if path.suffix == ".json":
                json.loads(source)
    datasets = {p.stem: json.loads(p.read_text(encoding="utf-8"))
                for p in sorted((root / "evals" / "triggers").glob("*.json"))}
    require(set(datasets) == NAMES, "Missing or unknown trigger dataset")
    return {"skills": len(folders), "source_files": len(paths), "max_source_lines": max(lengths.values()),
            "triggers": audit(descriptions, datasets)}


if __name__ == "__main__":
    try:
        print(json.dumps(validate(), indent=2))
    except (OSError, ValueError, TypeError, KeyError, SyntaxError) as error:
        raise SystemExit(f"Spec validation failed: {error}")
