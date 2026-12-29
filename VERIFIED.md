# China Dev Pre-Flight verification

**PASS**

Started 2026-12-29T03:55:04+00:00 · Finished 2026-12-29T03:55:06+00:00

Executor CPython 3.9.6 · Offline fixtures and loopback HTTP

Unit tests ran 68 · Failures 0 · Errors 0 · Skips 0

Local Agent Skills spec checks passed for 3 skills and 18 Python sources. Longest source has 308 lines.

## Seeded fixtures

| Skill | Recall | False-positive rate | Extra findings |
|---|---:|---:|---:|
| cn-dev-infra-doctor | 4/4 (100%) | 0/4 (0%) | 0 |
| cn-cloud-iac-guard | 20/20 (100%) | 0/10 (0%) | 0 |
| cn-launch-compliance-check | 19/19 (100%) | 0/1 (0%) | 0 |

Recall counts seeded detections, including SDK inventory entries. False-positive rate counts clean controls with at least one unexpected match. Controls are registry or lockfile cases, cloud plans and a clean Vue app respectively. Extra matches also fail strict mode.

- Rollback fidelity 6/6 (100%) with byte and deletion checks. Benchmark validated 4 local endpoints and GET fallback.
- Decimal accuracy 14/14 (100%). UNKNOWN review 10/10 (100%). SARIF 2.1.0 structure and finding links 24/24 (100%).
- Launch checks covered 4 projects across Next.js, Vue, Android and iOS.

## Bilingual trigger audit

54 phrase-based cases · 0 sibling collisions · 0 label mismatches

| Skill | EN positive | EN negative | ZH positive | ZH negative |
|---|---:|---:|---:|---:|
| cn-cloud-iac-guard | 5 | 4 | 5 | 4 |
| cn-dev-infra-doctor | 5 | 4 | 5 | 4 |
| cn-launch-compliance-check | 5 | 4 | 5 | 4 |

## Reproduction and scope

Run `python3 -m unittest discover -s tests -v` and `python3 evals/run_eval.py --strict` at the repository root.
The validator checks this suite's YAML subset and emitted SARIF fields. No live model routing, external schema service, cloud billing, carrier reachability or legal status was tested.

Source SHA-256 excluding this generated report and caches — `0be6bb1a6d5fe441870fbe1c9e3f7a2c5e599e48c42e44c08d9fc7ce50a3c348`

<details><summary>File inventory (84 files)</summary>

```text
.github/workflows/ci.yml
.gitignore
LICENSE
PERMISSIONS.md
README.md
README.zh-CN.md
VERIFIED.md
evals/fixtures/cn-cloud-iac-guard/alicloud-01-create.json
evals/fixtures/cn-cloud-iac-guard/alicloud-02-update.json
evals/fixtures/cn-cloud-iac-guard/alicloud-03-delete.json
evals/fixtures/cn-cloud-iac-guard/alicloud-04-replace.json
evals/fixtures/cn-cloud-iac-guard/alicloud-05-database.json
evals/fixtures/cn-cloud-iac-guard/alicloud-06-fixed.json
evals/fixtures/cn-cloud-iac-guard/alicloud-07-variable.json
evals/fixtures/cn-cloud-iac-guard/alicloud-08-gpu.json
evals/fixtures/cn-cloud-iac-guard/alicloud-09-admin.json
evals/fixtures/cn-cloud-iac-guard/alicloud-10-bucket.json
evals/fixtures/cn-cloud-iac-guard/alicloud-11-ingress.json
evals/fixtures/cn-cloud-iac-guard/alicloud-12-noop.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-01-create.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-02-update.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-03-delete.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-04-replace.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-05-database.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-06-fixed.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-07-variable.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-08-gpu.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-09-admin.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-10-bucket.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-11-ingress.json
evals/fixtures/cn-cloud-iac-guard/tencentcloud-12-noop.json
evals/fixtures/cn-dev-infra-doctor/clean/package-lock.json
evals/fixtures/cn-dev-infra-doctor/clean/pnpm-lock.yaml
evals/fixtures/cn-dev-infra-doctor/clean/uv.lock
evals/fixtures/cn-dev-infra-doctor/dirty/package-lock.json
evals/fixtures/cn-dev-infra-doctor/dirty/pnpm-lock.yaml
evals/fixtures/cn-dev-infra-doctor/dirty/uv.lock
evals/fixtures/cn-dev-infra-doctor/env.json
evals/fixtures/cn-dev-infra-doctor/home/.cargo/config.toml
evals/fixtures/cn-dev-infra-doctor/home/.config/go/env
evals/fixtures/cn-dev-infra-doctor/home/.config/pip/pip.conf
evals/fixtures/cn-dev-infra-doctor/home/.config/uv/uv.toml
evals/fixtures/cn-dev-infra-doctor/home/.docker/daemon.json
evals/fixtures/cn-dev-infra-doctor/home/.npmrc
evals/fixtures/cn-dev-infra-doctor/private/.npmrc
evals/fixtures/cn-launch-compliance-check/android/AndroidManifest.xml
evals/fixtures/cn-launch-compliance-check/android/build.gradle
evals/fixtures/cn-launch-compliance-check/ios/Info.plist
evals/fixtures/cn-launch-compliance-check/ios/Podfile
evals/fixtures/cn-launch-compliance-check/next-dirty/app/page.tsx
evals/fixtures/cn-launch-compliance-check/next-dirty/next.config.mjs
evals/fixtures/cn-launch-compliance-check/next-dirty/package.json
evals/fixtures/cn-launch-compliance-check/vue-clean/package.json
evals/fixtures/cn-launch-compliance-check/vue-clean/src/App.vue
evals/fixtures/cn-launch-compliance-check/vue-clean/vite.config.ts
evals/run_eval.py
evals/triggers/cn-cloud-iac-guard.json
evals/triggers/cn-dev-infra-doctor.json
evals/triggers/cn-launch-compliance-check.json
evals/validate_skills_spec.py
pyproject.toml
skills/cn-cloud-iac-guard/SKILL.md
skills/cn-cloud-iac-guard/references/pricing_snapshot.json
skills/cn-cloud-iac-guard/scripts/check_security_finops.py
skills/cn-cloud-iac-guard/scripts/estimate_delta.py
skills/cn-cloud-iac-guard/scripts/normalize_plan.py
skills/cn-cloud-iac-guard/scripts/render_sarif.py
skills/cn-dev-infra-doctor/SKILL.md
skills/cn-dev-infra-doctor/references/mirrors_allowlist.json
skills/cn-dev-infra-doctor/scripts/apply_plan.py
skills/cn-dev-infra-doctor/scripts/bench_mirrors.py
skills/cn-dev-infra-doctor/scripts/check_lockfile_hygiene.py
skills/cn-dev-infra-doctor/scripts/probe_env.py
skills/cn-launch-compliance-check/SKILL.md
skills/cn-launch-compliance-check/references/cn_blocked_domains.json
skills/cn-launch-compliance-check/references/cn_sdk_catalog.json
skills/cn-launch-compliance-check/scripts/audit_sdk_and_pipl.py
skills/cn-launch-compliance-check/scripts/check_beian_markup.py
skills/cn-launch-compliance-check/scripts/scan_cn_network_blocks.py
tests/support.py
tests/test_contracts.py
tests/test_iac.py
tests/test_infra.py
tests/test_launch.py
```

</details>
