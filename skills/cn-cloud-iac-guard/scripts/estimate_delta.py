from __future__ import annotations

import argparse
import json
from datetime import date
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path

from normalize_plan import region_of

DEFAULT = Path(__file__).resolve().parents[1] / "references" / "pricing_snapshot.json"
TRAFFIC = {"paybytraffic", "traffic_postpaid_by_hour", "traffic_postpaid_by_day"}
BANDWIDTH = {"paybybandwidth", "bandwidth_postpaid_by_hour"}
COMPUTE = {"alicloud_instance", "tencentcloud_instance"}
DATABASE = {"alicloud_db_instance", "tencentcloud_mysql_instance"}
DISK = {"alicloud_disk", "tencentcloud_cbs_storage"}
EIP = {"alicloud_eip_address", "tencentcloud_eip"}
UNITS = {**dict.fromkeys(COMPUTE, "instance_hour"), **dict.fromkeys(DISK, "gib_hour"),
         **dict.fromkeys(EIP, "mbps_hour"), "alicloud_db_instance": "node_month",
         "tencentcloud_mysql_instance": "instance_month"}
CHARGE_FIELDS = ("internet_charge_type", "internet_charge_mode", "bandwidth_charge_type", "charge_type")
BILLING_FIELDS = ("instance_charge_type", "payment_type", "pay_type", "storage_charge_type", "disk_charge_type")
PRICE_FIELDS = {"*", *CHARGE_FIELDS, *BILLING_FIELDS, "region", "region_id", "instance_type",
                "instance_class", "spot_strategy", "category", "performance_level", "storage_type",
                "disk_type", "storage_size", "disk_size", "size", "bandwidth", "internet_max_bandwidth_out",
                "internet_max_bandwidth", "max_bandwidth_out", "bandwidth_max_out", "isp", "node_count",
                "db_node_count", "device_type", "cpu", "mem_size", "engine"}


def first(values, *keys):
    return next((values[k] for k in keys if k in values and values[k] is not None), None)


def charge(values):
    return str(first(values, *CHARGE_FIELDS)).lower()


def variable_traffic(values):
    if isinstance(values, dict):
        return any((key in CHARGE_FIELDS and str(value).lower() in TRAFFIC) or variable_traffic(value)
                   for key, value in values.items() if key != "tags")
    return isinstance(values, list) and any(variable_traffic(item) for item in values)


def cap(values):
    return first(values, "bandwidth", "internet_max_bandwidth_out", "internet_max_bandwidth",
                 "bandwidth_max_out", "max_bandwidth_out")


def number(value, *, integer=False):
    try:
        result = Decimal(str(value))
        if not result.is_finite() or result < 0 or result.adjusted() > 15 or result.as_tuple().exponent < -16:
            raise ValueError
        if integer and (not result or result != result.to_integral_value()):
            raise ValueError
        return result
    except (ValueError, InvalidOperation) as exc:
        raise ValueError("Missing or invalid rate, quantity or budget") from exc


def rate(rates, sku):
    if not isinstance(sku, str) or sku not in rates:
        raise ValueError("Missing or unsupported SKU")
    result = number(rates[sku])
    if not result:
        raise ValueError("Invalid zero rate")
    return result


def monthly(item, values, pricing):
    kind = item["type"]
    if kind not in UNITS or kind not in pricing["prices"]:
        raise ValueError("Unsupported resource type")
    if not isinstance(values, dict) or item.get("unresolved") or item.get("values_missing"):
        raise ValueError("Missing or unresolved values")
    if PRICE_FIELDS.intersection(item.get("unavailable_fields", ())):
        raise ValueError("Sensitive or unknown price input")
    if variable_traffic(values):
        raise ValueError("Variable traffic charges")
    region = region_of(values) or item.get("region")
    if region not in pricing["regions"].get(kind.partition("_")[0], []):
        raise ValueError("Missing or unsupported region")
    entry = pricing["prices"][kind]
    if entry.get("unit") != UNITS[kind]:
        raise ValueError("Unsupported rate unit")
    rates = entry["rates"]
    hours = number(pricing["hours_per_month"], integer=True)
    billing = first(values, *BILLING_FIELDS)
    if not billing and kind not in EIP:
        billing = values.get("charge_type")
    billing = str(billing or "").lower()
    if kind in COMPUTE | DISK | EIP and billing not in ("", "postpaid", "postpaid_by_hour", "postpay", "payasyougo"):
        raise ValueError("Unsupported billing mode")
    if kind in COMPUTE:
        if values.get("spot_strategy") not in (None, "NoSpot"):
            raise ValueError("Variable spot price")
        return rate(rates, values.get("instance_type")) * hours
    if kind in DISK:
        sku = first(values, "category", "storage_type", "disk_type", "type")
        if sku == "cloud_essd":
            sku += "." + str(values.get("performance_level", ""))
        size = number(first(values, "size", "storage_size", "disk_size"), integer=True)
        return rate(rates, sku) * size * hours
    if kind in EIP:
        if charge(values) not in BANDWIDTH or values.get("isp", "BGP") != "BGP":
            raise ValueError("Missing or unsupported bandwidth mode")
        width = number(cap(values), integer=True)
        return (rate(rates, "first_5") * min(width, 5) +
                rate(rates, "additional") * max(width - 5, 0)) * hours
    if billing not in ("", "prepaid", "prepay", "subscription", "monthly"):
        raise ValueError("Only monthly database compute is listed")
    if str(values.get("engine", "MySQL")).lower() != "mysql":
        raise ValueError("Only MySQL is listed")
    if kind == "alicloud_db_instance":
        nodes = number(first(values, "node_count", "db_node_count"), integer=True)
        return rate(rates, first(values, "instance_type", "instance_class")) * nodes
    sku = first(values, "instance_type", "instance_class")
    if not sku and str(values.get("device_type", "")).lower() == "general":
        sku = f"general-{values.get('cpu')}c-{values.get('mem_size')}mb"
    return rate(rates, sku)


def money(value):
    return format(value, "f") if value is not None else None


def estimate(plan, pricing, as_of=None, stale_days=90, budget=None):
    if pricing["currency"] != "CNY" or stale_days < 0 or not isinstance(plan["resources"], list):
        raise ValueError("Invalid pricing currency, age or plan")
    age = ((as_of or date.today()) - date.fromisoformat(pricing["snapshot_date"])).days
    threshold = number(budget) if budget is not None else None
    stale = age > stale_days or age < 0
    results, subtotal, unknown = [], Decimal(0), 0
    with localcontext() as ctx:
        ctx.prec = 80
        for item in plan["resources"]:
            action = item["action"]
            if action not in ("create", "delete", "replace", "update", "no-op"):
                raise ValueError("Unsupported action")
            row = {k: item[k] for k in ("address", "type", "provider", "action")}
            row["replacement"] = action == "replace"
            try:
                if action == "no-op":
                    before = after = monthly(item, item.get("after") or item.get("before"), pricing)
                else:
                    before = Decimal(0) if action == "create" else monthly(item, item.get("before"), pricing)
                    after = Decimal(0) if action == "delete" else monthly(item, item.get("after"), pricing)
                delta = after - before
                subtotal += delta
                row.update(pricing_status="KNOWN", requires_manual_review=stale,
                           before_monthly_cny=money(before), after_monthly_cny=money(after),
                           monthly_delta_cny=money(delta))
            except ValueError as exc:
                unknown += 1
                row.update(pricing_status="UNKNOWN", requires_manual_review=True,
                           monthly_delta_cny=None, reason=str(exc))
            results.append(row)
    breach = None if threshold is None or unknown else subtotal > threshold
    return {"currency": "CNY", "snapshot_date": pricing["snapshot_date"], "age_days": age,
            "snapshot_stale": stale, "pricing_status": "UNKNOWN" if unknown else "KNOWN",
            "requires_manual_review": bool(unknown or stale or plan.get("warning")),
            "known_subtotal_cny": money(subtotal), "monthly_delta_cny": None if unknown else money(subtotal),
            "unknown_count": unknown, "budget_monthly_cny": money(threshold), "budget_breached": breach,
            "scope": "Estimated monthly change in listed base components only.",
            "resources": results}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), parse_float=str)


def main():
    parser = argparse.ArgumentParser(description="Compute monthly base-cost change in CNY.")
    parser.add_argument("--plan", required=True, type=Path, help="Normalized JSON")
    parser.add_argument("--pricing", type=Path, default=DEFAULT)
    parser.add_argument("--as-of", type=date.fromisoformat)
    parser.add_argument("--stale-days", type=int, default=90)
    parser.add_argument("--budget-monthly-cny")
    args = parser.parse_args()
    try:
        result = estimate(read(args.plan), read(args.pricing), args.as_of, args.stale_days, args.budget_monthly_cny)
    except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
        parser.exit(1, "Invalid normalized plan, budget or pricing snapshot.\n")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 2 if result["budget_breached"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
