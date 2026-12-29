from __future__ import annotations

import json

from support import FIXTURES, Sandbox, cli

import audit_sdk_and_pipl as sdk
import check_beian_markup as filing
import scan_cn_network_blocks as network

FIXTURE = FIXTURES / "cn-launch-compliance-check"


class NetworkTests(Sandbox):
    def test_every_web_extension_configs_and_binary_skip(self):
        names = ["page" + ext for ext in network.WEB] + ["next.config.coffee", "vite.config.custom"]
        for name in names:
            self.write(name, "line 1\n//fonts.gstatic.com/font.woff2")
        for name in ("node_modules/pkg/index.js", ".git/x.css", "dist/bundle.js"):
            self.write(name, "https://fonts.gstatic.com")
        self.write("binary.js", b"\x00https://fonts.gstatic.com")
        self.write("invalid.html", b"\xff\xd8\xee")
        (self.root / "linked.js").symlink_to(self.root / "page.js")
        results = network.scan(self.root)
        self.assertEqual({r["file"] for r in results}, set(names))
        self.assertTrue(all(r["line"] == 2 and r["severity"] == "BLOCKED" for r in results))

    def test_domain_boundaries_paths_and_no_credential_echo(self):
        self.write("a.ts", r'''const decoys = ["fonts.googleapis.com.other.org", "notgravatar.com", "www.google.com/foo"];
const real = ["https://www.google.com/recaptcha/api.js", "https://user:DUMMY@secure.gravatar.com/photo?q=DUMMY"];
const cdn = "https:\/\/CDN.JsDelivr.NET\/npm\/demo";
''')
        results = cli("scan_cn_network_blocks", "--root", self.root / "a.ts")["findings"]
        self.assertEqual([r["matched"] for r in results],
                         ["www.google.com/recaptcha", "gravatar.com", "cdn.jsdelivr.net"])
        self.assertNotIn("DUMMY", json.dumps(results))
        self.assertTrue(all(r["replacement"] for r in results))

    def test_catalog_coverage_and_relative_paths(self):
        self.write("a/nested.html", "\n".join("https://" + domain for domain in network.CATALOG["domains"]))
        findings = network.scan(self.root)
        self.assertEqual(len(findings), len(network.CATALOG["domains"]))
        self.assertTrue(all(r["file"] == "a/nested.html" for r in findings))
        self.assertEqual({r["severity"] for r in findings}, {"BLOCKED", "DEGRADED"})

    def test_missing_root_errors(self):
        cli("scan_cn_network_blocks", "--root", self.root / "missing", code=1, raw=True)


class FilingTests(Sandbox):
    def test_valid_records_and_scoped_link(self):
        self.write("footer.tsx", '''<div>
  <a href={"https://beian.miit.gov.cn/"}><span>京ICP备26000001号-2</span></a>
  <span>京公网安备 11000002000001号</span>
</div>''')
        self.write("other.html", "<p>Content without a separate filing footer</p>")
        result = cli("check_beian_markup", "--root", self.root)
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["public_security_present"])
        self.assertTrue(result["icp_present"])
        self.assertEqual([r["line"] for r in result["records"]], [2, 3])

    def test_reject_placeholder_and_spoofed_hosts(self):
        for digits in ("00000000", "12345678", "XXXXXXXX", "xxxxxxxx"):
            self.write("site.html", f'<a href="https://beian.miit.gov.cn">沪ICP备{digits}号</a>')
            result = filing.check(self.root)
            self.assertFalse(result["icp_present"])
            self.assertEqual(result["findings"][0]["rule_id"], "ICP_PLACEHOLDER")
        for url in ("http://beian.miit.gov.cn", "https://beian.miit.gov.cn.evil.test",
                    "https://beian.miit.gov.cn@evil.test", "https://elsewhere.test"):
            self.write("site.html", f'<a href="{url}">粤ICP备26543210号</a>')
            self.assertEqual(filing.check(self.root)["findings"][0]["rule_id"], "MIIT_LINK_MISSING")

    def test_comment_script_unrelated_link_and_invalid_public_filing(self):
        self.write("site.html", '''<!--京ICP备26000001号-->
<script>const number = "京ICP备26000001号";</script>
<a href="https://beian.miit.gov.cn/">Search</a><div>沪公网安备00000000000000号</div>''')
        report = filing.check(self.root)
        self.assertEqual({f["rule_id"] for f in report["findings"]}, {"ICP_MISSING", "PUBLIC_SECURITY_PLACEHOLDER"})
        self.write("site.html", '<a href="https://beian.miit.gov.cn/">Elsewhere</a>粤ICP备26100001号')
        self.assertEqual(filing.check(self.root)["findings"][0]["rule_id"], "MIIT_LINK_MISSING")

    def test_no_template_is_not_a_filing_verdict(self):
        self.write("app.kt", "fun main() {}")
        result = filing.check(self.root)
        self.assertFalse(result["applicable"])
        self.assertEqual(result["findings"], [])


class SDKTests(Sandbox):
    def test_python_manifests_canonical_names_extras_and_comments(self):
        self.write("requirements.txt", "# stripe\nSentry_SDK[flask]>=1.0\noss2==2.0\n-r external.txt")
        self.write("pyproject.toml", '''[project]
name = "stripe"
dependencies = [
  "posthog>=2.0",
  "firebase-admin",
]
[project.optional-dependencies]
cloud = ["qiniu"]
[tool.poetry.dependencies]
wechatpy = "^1.0"
''')
        results = sdk.audit(self.root)["disclosures"]
        self.assertEqual({r["package"] for r in results},
                         {"sentry-sdk", "oss2", "posthog", "firebase-admin", "qiniu", "wechatpy"})
        self.assertTrue(all(r["ecosystem"] == "pypi" for r in results))

    def test_native_manifests_and_nonmatching_names(self):
        self.write("build.gradle.kts", '''// implementation("com.tencent.bugly:crashreport:1.0")
implementation("com.amap.api:location:1.0")
implementation("com.amap.api:location-test:1.0")
implementation(group = "cn.jiguang.sdk", name = "jpush", version = "1")
''')
        self.write("Podfile", '''pod 'Firebase/Analytics'
# pod 'Bugly'
pod "Sentry"''')
        self.write("Package.swift", '''.package(
  url: "https://github.com/firebase/firebase-ios-sdk.git", from: "11.0.0"),
.package(url: "https://github.com/posthog/posthog-ios.git", from: "3.0.0")
''')
        result = sdk.audit(self.root)
        self.assertEqual({d["package"] for d in result["disclosures"]},
                         {"com.amap.api:location", "cn.jiguang.sdk:jpush", "Firebase", "Sentry",
                          "firebase/firebase-ios-sdk", "posthog/posthog-ios"})

    def test_npm_exact_coordinates_and_catalog_metadata(self):
        self.write("package.json", {"name": "stripe", "dependencies": {"qiniu-js": "*", "@sentry/browser": "8"},
                                    "devDependencies": {"@sentry/browser": "8", "not-stripe": "1"}})
        result = sdk.audit(self.root)
        self.assertEqual(len(result["disclosures"]), 2)
        self.assertEqual({d["cross_border"] for d in result["disclosures"]}, {True, False})
        self.assertGreaterEqual(len(sdk.INDEX), 30)
        self.assertEqual(len(sdk.INDEX), sum(len(row["packages"]) for row in sdk.CATALOG["sdks"]))
        self.assertTrue(all(row["category"] and row["data_collection"] and row["vendor"]
                            for row in sdk.CATALOG["sdks"]))

    def test_heuristics_do_not_leak_source_or_telemetry_path(self):
        self.write("sample.js", r'''let phone = /^1[3-9]\d{9}$/;
let idCard = /^\d{17}[\dXx]$/;
let remote = "https://o0.ingest.sentry.io/DUMMY?secret=DUMMY"
''')
        report = cli("audit_sdk_and_pipl", "--root", self.root, "--json")
        self.assertEqual([r["rule_id"] for r in report["findings"]],
                         ["CN_MOBILE_PATTERN", "CN_ID_PATTERN", "CROSS_BORDER_TELEMETRY"])
        self.assertNotIn("DUMMY", json.dumps(report))

    def test_markdown_is_explicit_and_never_clobbers(self):
        project = FIXTURE / "ios"
        md = self.root / "review.md"
        result = cli("audit_sdk_and_pipl", "--root", project, "--markdown-out", md)
        self.assertEqual(md.read_text(), sdk.markdown(result))
        self.assertIn("NSLocationWhenInUseUsageDescription", md.read_text())
        self.assertIn("AMapLocation", md.read_text())
        self.assertIn("Podfile (line 4)", md.read_text())
        self.assertEqual(cli("audit_sdk_and_pipl", "--root", project, "--markdown", raw=True).stdout,
                         md.read_text())
        cli("audit_sdk_and_pipl", "--root", project, "--markdown-out", md, code=1, raw=True)

    def test_invalid_manifest_does_not_emit_data(self):
        for bad in ("{DUMMY", {"dependencies": ["DUMMY"]}, {"dependencies": "DUMMY"}):
            self.write("package.json", bad)
            err = cli("audit_sdk_and_pipl", "--root", self.root, code=1, raw=True)
            self.assertNotIn("DUMMY", err.stderr)

    def test_clean_vue_project(self):
        project = FIXTURE / "vue-clean"
        self.assertFalse(network.scan(project))
        self.assertFalse(filing.check(project)["findings"])
        self.assertFalse(sdk.audit(project)["findings"])
        self.assertFalse(sdk.audit(project)["disclosures"])
