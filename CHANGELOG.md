# Changelog

All notable changes to `cn-preflight-skills` are documented here.

## [0.1.0] - 2026-12-29

### Added
- **`cn-dev-infra-doctor`**: Read-only environment & proxy probe with credential redaction and private-registry detection (`probe_env.py`), allowlisted HTTPS mirror latency bench (`bench_mirrors.py`), `--dry-run`-default atomic apply and SHA-256 verified rollback (`apply_plan.py`), and lockfile mirror-leak scanner (`check_lockfile_hygiene.py`).
- **`cn-cloud-iac-guard`**: 100% offline (`NETWORK: NONE`) Terraform/OpenTofu plan JSON and `.tf` normalizer (`normalize_plan.py`), exact `Decimal` monthly cost-delta estimator with dated Aliyun/Tencent reference snapshots and strict `UNKNOWN` manual-review gating (`estimate_delta.py`), security & FinOps policy engine (`check_security_finops.py`), and SARIF v2.1.0 + Markdown PR report renderer (`render_sarif.py`).
- **`cn-launch-compliance-check`**: 100% offline (`NETWORK: NONE`) Mainland China blocked/degraded domain scanner (`scan_cn_network_blocks.py`), ICP & Public Security filing markup validator (`check_beian_markup.py`), and multi-stack (Web/Android/iOS) PIPL third-party SDK & PII signal auditor (`audit_sdk_and_pipl.py`).
- **Verification & Governance**: `evals/validate_skills_spec.py`, `evals/run_eval.py --strict`, 68 `unittest` tests, synthetic fixtures across all three skills, 54 bilingual trigger boundary cases, `PERMISSIONS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `VERIFIED.md`, bilingual READMEs, and GitHub Actions CI.
