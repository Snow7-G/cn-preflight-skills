from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

from support import FIXTURES, Sandbox, cli

import check_security_finops as policy
import estimate_delta as prices
import normalize_plan as normal
import render_sarif as sarif

FIXTURE = FIXTURES / "cn-cloud-iac-guard"
TAGS = {"Owner": "dev", "Env": "staging", "CostCenter": "demo"}
CARD = prices.read(prices.DEFAULT)


def resource(kind, values, before=None, actions=None, **extra):
    change = {"actions": actions or ["create"], "after": values, "before": before, **extra}
    return normal.resource({"address": kind + ".example", "type": kind, "change": change}, "main.tf", 4)


def ids(kind, **values):
    return {key for key, _ in policy.rules(resource(kind, values))}


class NormalizeTests(Sandbox):
    def test_recursive_masks_and_key_detection_without_exposing_values(self):
        after = {"password": "HIDE1", "nested": [{"plain": "HIDE2", "keep": "visible"}],
                 "blob": '{"client_secret":"HIDE3"}', "note": "https://user:HIDE4@example.test/",
                 "access_key": "LTAIHIDE500000000000", "token": "HIDE6"}
        row = resource("alicloud_instance", after, {"db": {"name": "HIDE7"}}, ["update"],
                       before_sensitive={"db": True}, after_sensitive={"nested": [{"plain": True}]})
        self.assertNotIn("HIDE", json.dumps(row))
        self.assertEqual(row["after"]["nested"][0]["keep"], "visible")
        self.assertTrue(row["contains_access_key"])
        self.assertIn("CN-SEC-005", [k for k, _ in policy.rules(row)])
        self.assertNotIn("HIDE", json.dumps(policy.check({"resources": [row]})))

    def test_alias_constant_region_and_nested_after_unknown(self):
        plan = {"configuration": {
            "provider_config": {"alicloud.east": {"expressions": {"region": {"constant_value": "cn-shanghai"}}}},
            "root_module": {"resources": [{"address": "alicloud_instance.test",
                                          "provider_config_key": "alicloud.east"}]}},
            "resource_changes": [{"address": "alicloud_instance.test[0]", "type": "alicloud_instance",
                                  "change": {"actions": ["create"], "after": {"instance_type": "ecs.c6.large"},
                                             "after_unknown": {"instance_type": True}}}]}
        row = normal.normalize(plan)["resources"][0]
        self.assertEqual(row["region"], "cn-shanghai")
        self.assertIsNone(row["after"]["instance_type"])
        self.assertEqual(normal.region_of({"availability_zone": "ap-shanghai-2"}), "ap-shanghai")

    def test_plan_event_stream_marks_values_missing(self):
        data = '{"type":"version"}\n' + json.dumps({"type": "planned_change", "change": {
            "action": "replace", "resource": {"addr": "tencentcloud_instance.a",
                                             "resource_type": "tencentcloud_instance"}}})
        plan = normal.parse_json(data, "events.jsonl")
        self.assertEqual(plan["resources"][0]["action"], "replace")
        self.assertTrue(plan["resources"][0]["values_missing"])
        self.assertTrue(policy.check(plan)["requires_manual_review"])
        self.assertIsNone(prices.estimate(plan, CARD)["monthly_delta_cny"])

    def test_partial_saved_plans_need_review(self):
        for flag in ({"complete": False}, {"deferred_changes": [{"reason": "unknown"}]}):
            plan = normal.normalize({"resource_changes": [], **flag})
            self.assertTrue(policy.check(plan)["requires_manual_review"])
            self.assertTrue(prices.estimate(plan, CARD)["requires_manual_review"])

    def test_changed_summary_without_planned_events_is_not_an_empty_plan(self):
        with self.assertRaises(ValueError):
            normal.parse_json('{"type":"change_summary","changes":{"add":2}}', "events.jsonl")
        report = normal.parse_json('{"type":"change_summary","changes":{"add":0,"remove":0,"change":0}}',
                                   "events.jsonl")
        self.assertTrue(report["warning"])

    def test_saved_plan_origin_line_comes_from_resource_changes(self):
        row = {"address": 'alicloud_instance.host["east"]', "type": "alicloud_instance",
               "change": {"actions": ["create"], "after": {"region": "cn-hangzhou"}}}
        obj = {"planned_values": {"address": row["address"]}, "resource_changes": [row],
               "configuration": {"root_module": {"resources": [{"address": row["address"]}]}}}
        source = json.dumps(obj, indent=2)
        line = [i for i, text in enumerate(source.splitlines(), 1) if '"address":' in text][1]
        result = normal.parse_json(source, "saved.json")
        self.assertEqual(result["resources"][0]["source_line"], line)

    def test_literal_hcl_nested_blocks_comments_heredoc_and_expressions(self):
        self.write("a.tf", '''provider "alicloud" { region = "cn-beijing" }
variable "sku" { default = "ecs.g6.large" }
resource "alicloud_instance" "web" {
  # comment
  instance_type = var.sku
  tags = { Owner = "Me", Env = "dev", CostCenter = "One" }
}
resource "alicloud_ram_policy" "admin" {
  policy_document = <<POLICY
{"Statement":[{"Action":"*","Resource":"*","Effect":"Allow"}]}
POLICY
}
''')
        self.write("b.tf", '''resource "alicloud_security_group" "db" {
  ingress { cidr_ip = "0.0.0.0/0" port_range = "3306/3306" }
}
resource "alicloud_instance" "ok" {
  instance_type = "ecs.c6.large" // price this
  password = "HIDE"
}
''')
        plan = cli("normalize_plan", "--tf-dir", self.root)
        self.assertNotIn("HIDE", json.dumps(plan))
        self.assertEqual(len(plan["resources"]), 4)
        self.assertEqual(plan["resources"][0]["source_line"], 3)
        self.assertTrue(plan["resources"][0]["unresolved"])
        self.assertEqual(prices.estimate(plan, CARD)["known_subtotal_cny"], "284.70")
        self.assertEqual({f["rule_id"] for f in policy.check(plan)["findings"]},
                         {"CN-SEC-001", "CN-SEC-003", "CN-FIN-002"})

    def test_invalid_plan_and_failed_stream_rejected(self):
        for content in ('{"password":"HIDE"}', '{"resource_changes":null}', '{"type":"version"}',
                        '{"type":"diagnostic","diagnostic":{"severity":"error"}}', ""):
            err = cli("normalize_plan", "--plan", self.write("plan.json", content), code=1, raw=True)
            self.assertNotIn("HIDE", err.stderr)
        self.write("bad.tf", 'resource "bad" "missing" {')
        cli("normalize_plan", "--tf-dir", self.root, code=1, raw=True)


class PriceTests(Sandbox):
    def estimate(self, *rows, **kwargs):
        return prices.estimate({"resources": list(rows)}, CARD, **kwargs)

    def test_exact_replacement_and_budget_boundaries(self):
        a = {"region": "cn-beijing", "instance_type": "ecs.c7.large"}
        b = {"region": "cn-hangzhou", "instance_type": "ecs.g7.large"}
        for actions in (["create", "delete"], ["delete", "create"], ["update"]):
            row = resource("alicloud_instance", b, a, actions)
            report = self.estimate(row, budget="75.08278125")
            self.assertEqual(Decimal(report["monthly_delta_cny"]), Decimal("75.08278125"))
            self.assertIs(report["budget_breached"], False)
            self.assertIs(report["resources"][0]["replacement"], len(actions) == 2)
            self.assertTrue(self.estimate(row, budget="75.08")["budget_breached"])

    def test_incomplete_plans_have_no_total_or_budget_verdict(self):
        good = resource("tencentcloud_instance", {"region": "ap-guangzhou", "instance_type": "S5.MEDIUM4"})
        for kind, values in (
            ("alicloud_instance", {"instance_type": "ecs.c6.large"}),
            ("alicloud_instance", {"region": "cn-somewhere", "instance_type": "ecs.c6.large"}),
            ("alicloud_instance", {"region": "cn-hangzhou", "instance_type": "unlisted"}),
            ("alicloud_disk", {"region": "cn-hangzhou", "category": "cloud_essd", "size": 50}),
            ("alicloud_instance", {"region": "cn-shanghai", "instance_type": "ecs.c6.large",
                                   "internet_charge_type": "PayByTraffic"}),
            ("tencentcloud_cbs_storage", {"region": "ap-beijing", "storage_type": "CLOUD_SSD", "size": -10}),
            ("tencentcloud_eip", {"region": "ap-shanghai", "internet_charge_type": "PayByBandwidth"}),
            ("unsupported", {}),
        ):
            with self.subTest(kind=kind):
                result = self.estimate(good, resource(kind, values), budget=1)
                self.assertIsNone(result["budget_breached"])
                self.assertIsNone(result["monthly_delta_cny"])
                self.assertEqual(result["known_subtotal_cny"], "204.40")
                self.assertEqual(result["resources"][1]["pricing_status"], "UNKNOWN")
                self.assertTrue(result["resources"][1]["requires_manual_review"])

    def test_noop_delete_and_traffic(self):
        values = {"region": "cn-shenzhen", "instance_type": "ecs.c6.large"}
        delete = resource("alicloud_instance", None, values, ["delete"])
        noop = resource("alicloud_instance", values, values, ["no-op"])
        self.assertEqual(self.estimate(delete, noop)["monthly_delta_cny"], "-284.70")
        traffic = {"region": "cn-shenzhen", "internet_charge_type": "PayByTraffic"}
        self.assertIsNone(self.estimate(resource("alicloud_eip_address", traffic, traffic, ["no-op"]))
                          ["monthly_delta_cny"])

    def test_missing_side_region_and_unknown_billing_are_unpriced(self):
        priced = {"region": "cn-beijing", "instance_type": "ecs.c6.large"}
        no_region = {"instance_type": "ecs.c6.large"}
        rows = [
            resource("alicloud_instance", priced, no_region, ["update"]),
            resource("alicloud_instance", no_region, priced, ["delete", "create"]),
            resource("alicloud_instance", priced, after_unknown={"internet_charge_type": True}),
            resource("alicloud_instance", {**priced, "network": [{"internet_charge_type": "PayByTraffic"}]}),
            resource("tencentcloud_mysql_instance", {"region": "ap-shanghai", "charge_type": "POSTPAID",
                                                      "device_type": "GENERAL", "cpu": 2, "mem_size": 4000}),
        ]
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(self.estimate(row)["pricing_status"], "UNKNOWN")

    def test_unrelated_unknown_output_does_not_prevent_pricing(self):
        row = resource("alicloud_instance", {"region": "cn-shanghai", "instance_type": "ecs.c6.large"},
                       after_unknown={"id": True, "private_ip": True})
        self.assertEqual(self.estimate(row)["monthly_delta_cny"], "284.70")

    def test_incompatible_rate_unit_rejected(self):
        card = prices.read(prices.DEFAULT)
        card["prices"]["alicloud_instance"]["unit"] = "instance_month"
        plan = normal.normalize(prices.read(FIXTURE / "alicloud-01-create.json"))
        self.assertEqual(prices.estimate(plan, card)["pricing_status"], "UNKNOWN")

    def test_snapshot_threshold_and_cli_custom_rates(self):
        self.assertFalse(self.estimate(as_of=date(2027, 3, 29))["snapshot_stale"])
        self.assertTrue(self.estimate(as_of=date(2027, 3, 30))["snapshot_stale"])
        self.assertTrue(self.estimate(as_of=date(2026, 12, 28))["snapshot_stale"])
        card = prices.read(prices.DEFAULT)
        card["prices"]["alicloud_instance"]["rates"]["ecs.c6.large"] = "0.01234"
        plan = normal.normalize(prices.read(FIXTURE / "alicloud-01-create.json"))
        output = cli("estimate_delta", "--plan", self.write("p.json", plan), "--pricing", self.write("c.json", card),
                     "--as-of", "2027-01-01", "--stale-days", "2", "--budget-monthly-cny", "5", code=2)
        self.assertTrue(output["requires_manual_review"])
        self.assertEqual(output["monthly_delta_cny"], "9.00820")

    def test_invalid_budget(self):
        for value in ("NaN", "Infinity", "-1", "0.1x", "1e99999"):
            with self.assertRaises(ValueError):
                self.estimate(budget=value)


class RuleTests(Sandbox):
    def test_deny_mixed_wildcards_and_provider_boundaries(self):
        for provider in ("alicloud_ram_policy", "tencentcloud_cam_policy"):
            for statement in ({"Effect": "Deny", "Action": "*", "Resource": "*"},
                              {"Action": ["read"], "Resource": "*"}, {"Action": "*", "Resource": "one"}):
                self.assertEqual(ids(provider, document={"Statement": [statement]}), set())
            self.assertEqual(ids(provider, policy_document='{"Statement":{"Action":["*"],"Resource":["*"]}}'),
                             {"CN-SEC-001"})
        self.assertEqual(ids("aws_iam_policy", policy={"Action": "*", "Resource": "*"}), set())

    def test_ingress_egress_ranges_and_deny(self):
        for provider in ("alicloud", "tencentcloud"):
            kind = provider + "_security_group_rule"
            for spec in ("22/22", "3389", "3300-3400", "80,5432", "6379", "27017", "-1/-1", "ALL"):
                self.assertEqual(ids(kind, cidr_ip="0.0.0.0/0", port_range=spec), {"CN-SEC-003"})
            for settings in ({"type": "egress"}, {"action": "REJECT"}, {"policy": "drop"}, {"protocol": "icmp"}):
                self.assertFalse(ids(kind, cidr_ip="0.0.0.0/0", port="22", **settings))
            self.assertFalse(ids(kind, cidr_ip="10.0.0.0/8", port="22"))
            self.assertFalse(ids(kind, cidr_ip="0.0.0.0/0", port="443"))

    def test_bucket_encryption_lifecycle_and_public_acl(self):
        for kind in policy.BUCKET:
            safe = {"server_side_encryption_rule": [{"algorithm": "AES256"}],
                    "lifecycle_rule": [{"enabled": True, "expiration": {"days": 365}}]}
            self.assertFalse(ids(kind, acl="private", **safe))
            self.assertEqual(ids(kind, acl="public-read", **safe), {"CN-SEC-002"})
            self.assertEqual(ids(kind, encrypted=False, lifecycle_rule=[{"enabled": False, "transition": 3}]),
                             {"CN-SEC-004", "CN-FIN-004"})

    def test_secrets_redacted_and_deletes_ignored(self):
        for kind, key in (("alicloud_instance", "LTAI000000000000"), ("tencentcloud_instance", "AKID0000000000000000")):
            row = resource(kind, {"tags": TAGS, "nested": [key]})
            self.assertNotIn(key, json.dumps(row))
            result = policy.check({"resources": [row]})
            self.assertTrue(result["blocked"])
            self.assertNotIn(key, json.dumps(result))
            self.assertFalse(list(policy.rules(resource(kind, None, {"nested": [key]}, ["delete"]))))

    def test_cost_metadata_exemptions_and_caps(self):
        for kind in policy.COMPUTE:
            self.assertEqual(ids(kind, instance_type="ecs.g7.4xlarge"), {"CN-FIN-002", "CN-FIN-003"})
            self.assertFalse(ids(kind, instance_type="GN7.5XLARGE80", tags=TAGS, scheduled_stop="20:00"))
            self.assertFalse(ids(kind, instance_type="GN7.5XLARGE80", tags=TAGS, instance_charge_type="PREPAID"))
        for kind in policy.EIP:
            self.assertFalse(ids(kind, internet_charge_type="PayByTraffic", bandwidth="99"))
            self.assertEqual(ids(kind, internet_charge_type="PayByTraffic", bandwidth=100), {"CN-FIN-001"})
            self.assertEqual(ids(kind, internet_charge_type="PayByTraffic"), {"CN-FIN-001"})

    def test_incomplete_security_attributes_are_marked_for_review(self):
        row = resource("alicloud_security_group_rule", {"cidr_ip": "0.0.0.0/0"},
                       after_unknown={"port_range": True})
        result = policy.check({"resources": [row]})
        self.assertTrue(result["requires_manual_review"])
        self.assertEqual(result["incomplete_resources"], [row["address"]])
        secret = resource("tencentcloud_cam_policy", {"document": "HIDE"}, after_sensitive={"document": True})
        self.assertTrue(policy.check({"resources": [secret]})["requires_manual_review"])

    def test_cli_gate_and_sarif_roundtrip(self):
        report = cli("normalize_plan", "--plan", FIXTURE / "alicloud-01-create.json")
        plan = self.write("normalized.json", report)
        cost = cli("estimate_delta", "--plan", plan, "--budget-monthly-cny", "284.69", code=2)
        cost_file = self.write("cost.json", cost)
        guard = cli("check_security_finops", "--plan", plan, "--cost", cost_file, code=2)
        self.assertTrue(guard["blocked"])
        self.assertTrue(cli("check_security_finops", "--plan", plan, "--budget-monthly-cny", "20", code=2)["blocked"])
        findings = self.write("findings.json", guard)
        md = self.root / "review.md"
        output = cli("render_sarif", "--findings", findings, "--cost", cost_file, "--markdown-out", md)
        self.assertEqual(output["version"], "2.1.0")
        self.assertIn("exceeded", md.read_text())
        self.assertEqual(output["runs"][0]["results"], [])
        cli("render_sarif", "--findings", findings, "--markdown-out", md, raw=True, code=1)

    def test_sarif_links_rule_to_source_and_escapes_markdown(self):
        row = resource("tencentcloud_security_group_rule", {"port": "22", "cidr_ip": "0.0.0.0/0"})
        row["address"] = "bad|[link](bad) @all <img>"
        row["source_file"] = "infra/new role.tf"
        report = policy.check({"resources": [row]})
        run = sarif.render(report)["runs"][0]
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], run["results"][0]["ruleId"])
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "infra/new%20role.tf")
        self.assertEqual(location["region"]["startLine"], 4)
        self.assertNotIn("<img>", sarif.markdown(report))
        self.assertNotIn("@all", sarif.markdown(report))
        self.assertIn(r"bad\|", sarif.markdown(report))
