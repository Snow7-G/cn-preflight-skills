from __future__ import annotations

import json
import os
from unittest.mock import patch

from support import FIXTURES, Sandbox, cli, mirror_server

import apply_plan as apply
import bench_mirrors as bench
import check_lockfile_hygiene as locks
import probe_env as probe

FIXTURE = FIXTURES / "cn-dev-infra-doctor"


class ProbeTests(Sandbox):
    def test_registry_and_proxy_redaction_in_both_outputs(self):
        args = ("--home", FIXTURE / "home", "--env-json", FIXTURE / "env.json")
        report = cli("probe_env", *args, "--json")
        self.assertEqual({r["tool"] for r in report["configs"]}, set(probe.PATHS) - {"hf"})
        self.assertFalse(report["private_registry_detected"])
        self.assertIn("https://***:***@proxy.internal:443", report["environment"].values())
        self.assertNotIn("FAKE_", json.dumps(report))
        md = cli("probe_env", *args, "--markdown", raw=True).stdout
        self.assertIn("# Environment probe", md)
        self.assertNotIn("FAKE_", md)
        self.assertIn("https://***:***@pypi.org/simple/", md)

    def test_sensitive_keys_and_signed_urls(self):
        raw = "\n".join(key + "=DUMMY" for key in ("_authToken", "password", "token", "secret", "API_KEY"))
        self.assertNotIn("DUMMY", probe.redact(raw))
        self.assertEqual(probe.safe_url("https://u:p@private.local/a?signature=DUMMY#x"),
                         "https://***:***@private.local/a")
        self.assertNotIn("DUMMY", probe.safe_url("https://example.org/token/DUMMY"))
        self.assertNotIn("DUMMY", probe.redact("registry=https://u:one,DUMMY@registry.npmjs.org/"))

    def test_registry_scoped_auth_and_cargo_replacement(self):
        auth = "//packages.company.example/team/:_authToken=FAKE_PRIVATE"
        config = probe.registry_info(auth, "npm")
        self.assertTrue(config["private_registry_detected"])
        self.assertNotIn("FAKE", json.dumps(config))
        for line in ('replace-with = "company"', 'registry = "https://github.com/artifactory/test/"'):
            self.assertTrue(probe.registry_info(line, "cargo")["private_registry_detected"])
        self.assertFalse(probe.registry_info('replace-with = "rsproxy-sparse"', "cargo")
                         ["private_registry_detected"])

    def test_private_hosts_scoped_registry_and_environment_override(self):
        for host in ("10.0.1.1", "172.18.0.8", "192.168.1.1", "a.internal", "repo.local",
                     "nexus.example.org", "verdaccio.net", "artifactory.test", "custom.example.com"):
            with self.subTest(host=host):
                self.assertTrue(probe.private("https://" + host))
        self.write(".npmrc", "@scope:registry=https://my.corp/\n")
        self.assertTrue(probe.probe(self.root, {})["private_registry_detected"])
        self.assertTrue(probe.probe(FIXTURE / "home", {"HF_ENDPOINT": "https://private.local"})
                        ["private_registry_detected"])
        with patch.dict(os.environ, {"HF_ENDPOINT": "https://host.corp"}):
            self.assertEqual(cli("probe_env", "--home", self.root,
                                 "--env-json", self.write("empty.json", {}))["environment"], {})

    def test_malformed_and_linked_config(self):
        self.write(".docker/daemon.json", "not-json")
        (self.root / ".npmrc").symlink_to(self.write("other", "registry=https://a.corp/"))
        self.assertEqual(len(probe.probe(self.root, {})["issues"]), 3)

    def test_pip_ini_uv_and_go_fallbacks(self):
        self.write("pip.ini", "[global]\nindex-url = https://private.local")
        self.write("uv.toml", '[[index]]\nurl="https://custom.host"')
        self.write("go/env", "GOPROXY=https://proxy.golang.org,https://10.10.1.2/")
        results = probe.probe(self.root, {})["configs"]
        self.assertEqual(len(results), 3)
        self.assertTrue(all(r["private_registry_detected"] for r in results))


class BenchTests(Sandbox):
    def test_allowlist_is_exact_and_validation_precedes_io(self):
        self.assertTrue(bench.validated(probe.MIRRORS))
        with self.assertRaises(ValueError):
            bench.validated({"hf": ["https://hf-mirror.com/"]})
        canonical = probe.MIRRORS["npm"][0]
        for url in ("https://elsewhere.test/", canonical + "?token=x", canonical + "path", "file:///etc/hosts",
                    "http://localhost:8000/", "https://registry.npmmirror.com.example.org/"):
            with self.subTest(url=url), patch.object(bench, "build_opener") as opener:
                with self.assertRaises(ValueError):
                    bench.benchmark({"npm": [canonical, url]})
                opener.assert_not_called()

    def test_loopback_switch_does_not_trust_arbitrary_http(self):
        with self.assertRaises(ValueError):
            bench.validated({"npm": [probe.MIRRORS["npm"][0]]}, local=True)
        for url in ("http://127.0.0.1.example.org:8000/a", "http://127.0.0.1@remote.invalid:81/",
                    "http://10.0.0.1:81", "http://localhost:80/?token=bad", "http://u:p@localhost:80/"):
            with self.assertRaises(ValueError):
                bench.validated([url], local=True)
        with self.assertRaises(ValueError):
            bench.benchmark(probe.MIRRORS, float("nan"))

    def test_head_fallback_timeout_failure_and_no_redirect(self):
        with mirror_server() as (url, seen):
            data = [url + end for end in ("/ok", "/fallback", "/slow", "/bad", "/redirect")]
            result = bench.benchmark(data, timeout=0.2, local=True)
        self.assertEqual([r["reachable"] for r in result], [True, True, False, False, False])
        self.assertLessEqual(result[0]["latency_ms"], result[1]["latency_ms"])
        self.assertIn(("GET", "/fallback"), seen)
        self.assertFalse(any(path == "/trap" for _, path in seen))
        self.assertEqual({r["error"] for r in result[2:]}, {"HTTP 503", "timeout", "redirect refused"})

    def test_cli_benchmark_requires_test_flag(self):
        with mirror_server() as (url, seen):
            file = self.write("mirrors.json", {"mirrors": {"npm": [url + "/ok"]}})
            cli("bench_mirrors", "--mirrors-file", file, code=2, raw=True)
            self.assertEqual(seen, [])
            rows = cli("bench_mirrors", "--mirrors-file", file, "--allow-localhost-for-test")["results"]
            self.assertEqual(rows[0]["status"], 200)


class ApplyTests(Sandbox):
    def run_plan(self, *args, **kwargs):
        return cli("apply_plan", "--home", self.root, "--backup-dir", self.root / "backups", *args, **kwargs)

    def test_preview_no_io_apply_preserves_config_and_idempotent_rollback(self):
        old = b"\xef\xbb\xbf[global]\r\nindex-url = https://test:private@pypi.org/simple/\r\ntimeout = 17"
        pip = self.write(".config/pip/pip.conf", old)
        pip.chmod(0o640)
        before = list(self.root.rglob("*"))
        preview = self.run_plan()
        self.assertEqual(preview, self.run_plan("--dry-run"))
        self.assertEqual(before, list(self.root.rglob("*")))
        self.assertNotIn("test:private", json.dumps(preview))
        result = self.run_plan("--apply")
        self.assertIn("timeout = 17", pip.read_text())
        self.assertEqual(pip.stat().st_mode & 0o777, 0o640)
        self.assertNotIn("backup_id", self.run_plan("--apply"))
        identifier = result["backup_id"]
        self.assertIn(identifier, result["rollback_command"])
        self.assertEqual(self.run_plan("--rollback", identifier)["verified_files"], 6)
        self.assertEqual(pip.read_bytes(), old)
        self.assertFalse((self.root / ".npmrc").exists())
        self.assertEqual(self.run_plan("--rollback", identifier)["restored_files"], 0)

    def test_private_scoped_registry_refuses_all_unless_forced(self):
        original = (FIXTURE / "private" / ".npmrc").read_bytes()
        path = self.write(".npmrc", original)
        err = self.run_plan("--targets", "go,npm", "--apply", code=2, raw=True)
        self.assertIn("private registry", err.stderr)
        self.assertEqual(list(self.root.iterdir()), [path])
        result = self.run_plan("--targets", "npm", "--force-private", "--apply")
        self.assertNotIn("FAKE", json.dumps(result))
        self.assertIn("@team:registry=", path.read_text())
        self.run_plan("--rollback", result["backup_id"])
        self.assertEqual(path.read_bytes(), original)

    def test_tamper_verification_precedes_any_restore(self):
        npm = self.write(".npmrc", "registry=https://registry.npmjs.org/")
        result = self.run_plan("--apply", "--targets", "pip,npm")
        folder = self.root / "backups" / result["backup_id"]
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual((folder / "npm").stat().st_mode & 0o777, 0o600)
        (folder / "npm").write_bytes(b"changed")
        err = self.run_plan("--rollback", result["backup_id"], code=2, raw=True)
        self.assertIn("checksum", err.stderr)
        self.assertTrue((self.root / ".config/pip/pip.conf").is_file())
        self.assertIn("npmmirror", npm.read_text())

    def test_corrupt_created_flag_cannot_delete_an_existing_configuration(self):
        npm = self.write(".npmrc", "registry=https://registry.npmjs.org/")
        result = self.run_plan("--targets", "npm", "--apply")
        path = self.root / "backups" / result["backup_id"] / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["files"][0].update(created=True, sha256=None)
        path.write_text(json.dumps(manifest))
        self.run_plan("--rollback", result["backup_id"], code=2, raw=True)
        self.assertTrue(npm.exists())

    def test_keep_local_secret_when_updating_credentialed_config(self):
        npm = self.write(".npmrc", "//private.local/:_authToken=FAKE_PRIVATE\n")
        self.run_plan("--targets", "npm", "--apply", code=2, raw=True)
        self.assertEqual(npm.read_text(), "//private.local/:_authToken=FAKE_PRIVATE\n")

    def test_refuse_traversal_symlinks_and_post_apply_edits(self):
        origin = self.write("keep", "unchanged")
        path = self.root / ".npmrc"
        path.symlink_to(origin)
        self.run_plan("--apply", "--targets", "npm", code=2, raw=True)
        path.unlink()
        result = self.run_plan("--apply", "--targets", "npm")
        path.write_text("new user entry")
        self.run_plan("--rollback", result["backup_id"], code=2, raw=True)
        self.assertEqual(path.read_text(), "new user entry")
        self.run_plan("--rollback", "../escape", code=2, raw=True)
        manifest = self.root / "backups" / result["backup_id"] / "manifest.json"
        data = json.loads(manifest.read_text())
        data["files"][0]["path"] = "../keep"
        manifest.write_text(json.dumps(data))
        self.run_plan("--rollback", result["backup_id"], code=2, raw=True)
        self.assertEqual(origin.read_text(), "unchanged")

    def test_atomic_failure_undoes_prior_write(self):
        a = self.write("one", "old")
        b = self.write("two", "old")
        changes = [("npm", p, b"old", b"new", 0o600) for p in (a, b)]
        replace = os.replace

        def fail_second(source, dest):
            if dest == b:
                raise OSError
            replace(source, dest)

        with patch.object(apply.os, "replace", side_effect=fail_second), self.assertRaises(OSError):
            apply.install(changes)
        self.assertEqual((a.read_text(), b.read_text()), ("old", "old"))
        self.assertEqual(set(self.root.iterdir()), {a, b})

    def test_ambiguous_config_refused(self):
        for tool, content in (("pip", "[global]\n[global]\n"), ("npm", "registry=a\nregistry=b"),
                              ("uv", "index = []"), ("hf", "export HF_ENDPOINT=$(command)")):
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                apply.updated(tool, content)

    def test_preview_changes_only_target_line(self):
        raw = "[global]\r\ntimeout = 18\r\nindex-url = https://pypi.org/simple/\r\n[install]\r\nquiet = true"
        self.write("pip.ini", raw.encode())
        self.run_plan("--targets", "pip", "--apply")
        expected = raw.replace("https://pypi.org/simple/", probe.MIRRORS["pip"][0])
        self.assertEqual((self.root / "pip.ini").read_bytes(), expected.encode())


class LockfileTests(Sandbox):
    def test_npm_funding_is_not_a_registry_and_inline_yaml_stops_at_brace(self):
        self.write("package-lock.json", '''{
  "packages": {
    "node_modules/demo": {
      "funding": [
        {"type": "support", "url": "https://support.example.org/demo"}
      ],
      "resolved": "https://npm.example.corp/demo.tgz"
    }
  }
}''')
        self.write("pnpm-lock.yaml", "resolution: {tarball: https://mirror.local/demo.tgz}")
        rows = locks.scan(self.root)
        self.assertEqual([(r["line"], r["url"]) for r in rows],
                         [(7, "https://npm.example.corp/demo.tgz"), (1, "https://mirror.local/demo.tgz")])

    def test_all_formats_exact_lines_and_hosts(self):
        for name in locks.NAMES:
            self.write("nested/" + name, "https://pypi.org/simple/\nhttps://user:FAKE@artifactory.corp/path")
        self.write("node_modules/yarn.lock", "https://registry.npmmirror.com/")
        self.write("package.json", "https://registry.npmmirror.com/")
        results = locks.scan(self.root)
        self.assertEqual(len(results), 6)
        self.assertNotIn("FAKE", json.dumps(results))
        self.assertTrue(all(r["line"] == 2 and r["severity"] == "ERROR" for r in results))

    def test_dirty_and_clean_exits(self):
        dirty = cli("check_lockfile_hygiene", "--root", FIXTURE / "dirty", code=2)
        self.assertEqual(len(dirty["findings"]), 3)
        self.assertNotIn("FAKE", json.dumps(dirty))
        self.assertEqual(cli("check_lockfile_hygiene", "--root", FIXTURE / "clean")["findings"], [])
