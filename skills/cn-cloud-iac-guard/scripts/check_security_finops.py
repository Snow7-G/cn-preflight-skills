from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from estimate_delta import COMPUTE, DATABASE, DISK, EIP, TRAFFIC, DEFAULT, cap, charge, estimate, first, read
from normalize_plan import AK, clean

BUCKET = {"alicloud_oss_bucket", "tencentcloud_cos_bucket"}
PORTS = (22, 3389, 3306, 5432, 6379, 27017)
REVIEW_FIELDS = {"*", "document", "policy", "policy_document", "acl", "bucket_acl", "tags",
                 "port", "ports", "port_range", "cidr_ip", "cidr_block", "ingress", "ingress_rules",
                 "encrypted", "encryption", "encrypt", "lifecycle_rule", "instance_type", "bandwidth",
                 "internet_charge_type", "auto_release_time"}
RULES = {
    "CN-SEC-001": ("ERROR", "Restrict the policy to the necessary actions and resource identifiers."),
    "CN-SEC-002": ("ERROR", "Use a private bucket with scoped access or signed URLs."),
    "CN-SEC-003": ("ERROR", "Limit ingress to trusted networks or a managed access gateway."),
    "CN-SEC-004": ("WARNING", "Enable supported encryption at rest and verify the effective key policy."),
    "CN-SEC-005": ("ERROR", "Remove the embedded key, rotate it and use a secret reference or workload identity."),
    "CN-FIN-001": ("WARNING", "Set a justified bandwidth limit and configure traffic cost alerts."),
    "CN-FIN-002": ("WARNING", "Supply the missing cost allocation tags on this resource."),
    "CN-FIN-003": ("WARNING", "Set auto-release or document and verify a scheduled stop."),
    "CN-FIN-004": ("NOTE", "Review retention needs and set an appropriate transition or expiration rule."),
}


def objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from objects(child)
    elif isinstance(value, str) and value.strip().startswith(("{", "[")):
        try:
            yield from objects(json.loads(value))
        except ValueError:
            pass


def admin(data):
    for obj in objects(data):
        row = {key.lower(): value for key, value in obj.items()}
        if str(row.get("effect", "Allow")).lower() != "allow":
            continue
        if all(row.get(k) == "*" or (isinstance(row.get(k), list) and "*" in row[k])
               for k in ("action", "resource")):
            return True
    return False


def exposed_ports(values):
    rules = [values]
    for key in ("ingress", "ingress_rules", "ingress_rule"):
        rules.extend(objects(values.get(key)))
    found = set()
    for rule in rules:
        if str(first(rule, "type", "direction", "policy_type")).lower() in ("egress", "outbound"):
            continue
        if str(first(rule, "policy", "action")).lower() in ("drop", "deny", "reject"):
            continue
        if str(first(rule, "protocol", "ip_protocol")).lower() in ("icmp", "icmpv6", "gre"):
            continue
        cidr = first(rule, "cidr_ip", "cidr_block", "source_cidr_ip", "cidr_blocks", "source")
        if cidr != "0.0.0.0/0" and not (isinstance(cidr, list) and "0.0.0.0/0" in cidr):
            continue
        spec = first(rule, "port_range", "port", "ports", "port_range_list")
        if spec is None and "from_port" in rule:
            spec = f"{rule['from_port']}-{rule.get('to_port', rule['from_port'])}"
        if spec is None and str(first(rule, "protocol", "ip_protocol")).lower() == "all":
            spec = "ALL"
        for group in spec if isinstance(spec, list) else [spec]:
            for part in str(group).split(","):
                part = part.strip()
                if part.lower() in ("all", "-1/-1", "-1", "*"):
                    found.update(PORTS)
                match = re.fullmatch(r"(\d+)(?:[-/:](\d+))?", part)
                if match:
                    lo, hi = int(match[1]), int(match[2] or match[1])
                    found.update(port for port in PORTS if lo <= port <= hi)
    return sorted(found)


def enabled(value):
    if isinstance(value, (list, dict)):
        return bool(value)
    return str(value).lower() in ("true", "1", "yes", "enabled", "on", "aes256", "kms", "sse-kms")


def encrypted(values):
    flag = first(values, "encrypted", "encrypt", "encryption", "encryption_enabled", "storage_encrypted",
                 "disk_encrypt", "is_encrypt", "tde_status", "enable_encryption", "server_side_encryption")
    if flag is not None:
        return enabled(flag)
    return bool(first(values, "kms_key_id", "encryption_key", "server_side_encryption_rule",
                      "server_side_encryption_configuration", "server_side_encryption_rules"))


def lifecycle(values):
    for key in ("lifecycle_rule", "lifecycle_rules", "lifecycle_configuration", "lifecycle"):
        for obj in objects(values.get(key)):
            if not enabled(first(obj, "enabled", "status") if "enabled" in obj or "status" in obj else True):
                continue
            if any(v and ("transition" in k or "expiration" in k) for k, v in obj.items()):
                return True
    return False


def large_on_demand(values):
    billing = str(first(values, "instance_charge_type", "payment_type", "charge_type") or "").lower()
    if billing not in ("", "postpaid", "postpaid_by_hour", "payasyougo", "postpay", "ondemand"):
        return False
    sku = str(values.get("instance_type", "")).lower()
    match = re.search(r"\.(\d+)xlarge", sku)
    vcpu = str(first(values, "cpu", "cpu_core_count", "vcpu", "vcpu_count") or "0")
    return bool(re.search(r"(?:^|\.)(?:gn|gpu|ga\d|g[bv]\d|g[nr]\d)", sku) or
                match and int(match[1]) >= 4 or vcpu.isdecimal() and int(vcpu) >= 16 or
                values.get("gpu_count"))


def rules(row):
    kind, data = row["type"], row.get("after")
    if row["action"] == "delete" or not kind.startswith(("alicloud_", "tencentcloud_")):
        return
    if row.get("contains_access_key") or AK.search(json.dumps(data)):
        yield "CN-SEC-005", "Access key identifier pattern detected. Value withheld."
    if not isinstance(data, dict):
        return
    if ("ram_" in kind or "cam_" in kind) and admin(data):
        yield "CN-SEC-001", "An allow statement grants wildcard actions on all resources."
    if kind in BUCKET | {"alicloud_oss_bucket_acl", "tencentcloud_cos_bucket_acl"}:
        if str(first(data, "acl", "bucket_acl")).lower() in ("public-read", "public-read-write"):
            yield "CN-SEC-002", "Bucket ACL allows unauthenticated public access."
    if "security_group" in kind:
        ports = exposed_ports(data)
        if ports:
            yield "CN-SEC-003", "0.0.0.0/0 ingress includes " + ", ".join(map(str, ports)) + "."
    if kind in DISK | DATABASE | BUCKET and not encrypted(data):
        yield "CN-SEC-004", "Encryption at rest is disabled or lacks explicit evidence in the plan."
    if kind in EIP and charge(data) in TRAFFIC:
        width = str(cap(data))
        if not width.isdecimal() or not 0 < int(width) < 100:
            yield "CN-FIN-001", "Traffic billing has an absent, invalid or at least 100 Mbps cap."
    if kind in COMPUTE | DATABASE:
        tags = data.get("tags")
        tags = tags if isinstance(tags, dict) else {}
        missing = [k for k in ("Owner", "Env", "CostCenter") if not str(tags.get(k) or "").strip()]
        if missing:
            yield "CN-FIN-002", "Missing tags: " + ", ".join(missing) + "."
        schedule = any(data.get(k) for k in ("auto_release_time", "scheduled_stop", "scheduled_stop_time",
                                               "stop_schedule", "auto_shutdown_time"))
        if kind in COMPUTE and large_on_demand(data) and not (schedule or tags.get("ScheduledStop")):
            yield "CN-FIN-003", "GPU or high-spec on-demand compute lacks stop metadata."
    if kind in BUCKET and not lifecycle(data):
        yield "CN-FIN-004", "No enabled transition or expiration was found on this bucket."


def check(plan, cost=None):
    findings = []
    incomplete = []
    for row in plan["resources"]:
        if (row.get("values_missing") or row.get("unresolved") or row.get("after") == "[REDACTED]" or
                REVIEW_FIELDS.intersection(row.get("unavailable_fields", ()))):
            incomplete.append(clean(row["address"]))
        for key, evidence in rules(row):
            severity, remediation = RULES[key]
            findings.append({"rule_id": key, "severity": severity, "address": clean(row["address"]),
                             "provider": row["provider"], "evidence": evidence, "remediation": remediation,
                             "source_file": clean(row.get("source_file") or "plan.json"),
                             "source_line": row.get("source_line") or 1})
    breach = cost.get("budget_breached") if cost else None
    blocked = bool(breach or any(f["severity"] == "ERROR" for f in findings))
    return {"findings": findings, "budget_breached": breach, "blocked": blocked,
            "requires_manual_review": bool(incomplete or plan.get("warning") or
                                           (cost and cost.get("requires_manual_review"))),
            "incomplete_resources": incomplete}


def main():
    parser = argparse.ArgumentParser(description="Review planned Aliyun and Tencent resources offline.")
    parser.add_argument("--plan", required=True, type=Path, help="Normalized plan JSON")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--cost", type=Path, help="Use the budget result from estimate_delta.py")
    group.add_argument("--budget-monthly-cny")
    args = parser.parse_args()
    try:
        plan = read(args.plan)
        cost = read(args.cost) if args.cost else None
        if args.budget_monthly_cny is not None:
            cost = estimate(plan, read(DEFAULT), budget=args.budget_monthly_cny)
        result = check(plan, cost)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        parser.exit(1, "Invalid normalized plan, budget or cost report.\n")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 2 if result["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
