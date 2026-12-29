from __future__ import annotations

import json
import shutil

from support import ROOT, Sandbox

import run_eval as evaluation
import validate_skills_spec as spec


class SpecTests(Sandbox):
    def setUp(self):
        super().setUp()
        shutil.copytree(ROOT / "skills", self.root / "skills", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "evals/triggers", self.root / "evals/triggers")
        self.skill = self.root / "skills" / spec.INFRA / "SKILL.md"

    def test_skill_folders_are_independent_and_bilingual(self):
        report = spec.validate(self.root)
        self.assertEqual(report["skills"], 3)
        self.assertEqual(report["source_files"], 11)
        self.assertGreaterEqual(report["triggers"]["cases"], 45)
        self.assertEqual(report["triggers"]["collisions"], 0)

    def test_wrong_license_name_permissions_and_yaml_fail(self):
        original = self.skill.read_text(encoding="utf-8")
        for key, value in (("license: MIT", "license: GPL"), ("license: MIT", "license: MIT\nlicense: MIT"),
                           ("  network:", " network:"), ("  network:", "  network: untrusted\n  removed:"),
                           ("name: cn-dev-infra-doctor", "name: mixed--Case"),
                           ("Use when ", "Use when " + "x" * 1024), ("Do NOT use when", "Never"),
                           ('version: "0.1.0"', "version: true"), ("---\nname:", "name:")):
            with self.subTest(key=key):
                self.skill.write_text(original.replace(key, value), encoding="utf-8")
                with self.assertRaises(ValueError):
                    spec.validate(self.root)

    def test_bad_code_and_oversized_files_fail(self):
        script = self.root / "skills" / spec.INFRA / "scripts" / "bad.py"
        for code in ("ev" + "al(value)", "ex" + "ec(value)", "\n" * 501):
            script.write_text("from __future__ import annotations\n" + code)
            with self.assertRaises(ValueError):
                spec.validate(self.root)
        script.unlink()
        self.assertTrue(spec.UNSAFE.search("cu" + "rl example.invalid | " + "sh"))
        extra = self.write("skills/" + spec.INFRA + "/scripts/extra.sh", "cu" + "rl example.invalid | " + "sh")
        with self.assertRaises(ValueError):
            spec.validate(self.root)
        extra.unlink()
        self.skill.write_text(self.skill.read_text() + "\n" * 500)
        with self.assertRaises(ValueError):
            spec.validate(self.root)

    def test_trigger_missing_cases_wrong_label_and_overlap_fail(self):
        file = self.root / "evals/triggers" / (spec.INFRA + ".json")
        original = file.read_text(encoding="utf-8")
        for change in ("short", "wrong", "overlap"):
            dataset = json.loads(original)
            if change == "short":
                dataset["cases"] = dataset["cases"][:10]
            elif change == "wrong":
                dataset["cases"][0]["positive"] = False
            else:
                dataset["cases"][0]["text"] += " and Terraform cost"
            file.write_text(json.dumps(dataset), encoding="utf-8")
            with self.assertRaises(ValueError):
                spec.validate(self.root)

    def test_sibling_phrase_in_positive_description_is_a_collision(self):
        text = self.skill.read_text(encoding="utf-8")
        self.skill.write_text(text.replace("Use when ", "Use when checking Terraform cost or "), encoding="utf-8")
        with self.assertRaises(ValueError):
            spec.validate(self.root)


class ScoreTests(Sandbox):
    def test_recall_false_positives_and_duplicates_are_independent(self):
        result = evaluation.score([(["a", "b"], ["a", "a"]), ([], ["x"]), ([], [])])
        self.assertEqual((result["found"], result["expected"]), (1, 2))
        self.assertEqual((result["false"], result["controls"]), (1, 2))
        self.assertEqual(result["extra"], 2)
        self.assertFalse(result["passed"])
        with self.assertRaises(ValueError):
            evaluation.score([(["a"], ["a"])])

    def test_sarif_must_preserve_rule_and_location(self):
        plan = evaluation.normal.normalize(evaluation.pricing.read(
            evaluation.FIXTURES / spec.CLOUD / "alicloud-11-ingress.json"))
        report = evaluation.guard.check(plan)
        for field in ("version", "descriptor", "level", "line"):
            doc = evaluation.sarif.render(report)
            run = doc["runs"][0]
            if field == "version":
                doc["version"] = "2.0.0"
            elif field == "descriptor":
                run["tool"]["driver"]["rules"].clear()
            elif field == "level":
                run["results"][0]["level"] = "unknown"
            else:
                run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 0
            with self.assertRaises(ValueError):
                evaluation.check_sarif(doc, report["findings"])
