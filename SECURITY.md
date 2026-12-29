# Security Policy

## Design invariants

`cn-preflight-skills` is built around verifiable, offline-first guardrails:

- **Zero external Python dependencies**: every script runs on Python 3.9+ standard library only.
- **No remote dynamic execution**: `SKILL.md` and `scripts/` never instruct or run `curl | sh`, `eval`, or `exec`.
- **Offline by default**: `cn-cloud-iac-guard` and `cn-launch-compliance-check` require `NETWORK: NONE`. Only the opt-in `bench_mirrors.py` script in `cn-dev-infra-doctor` makes direct HTTPS HEAD/GET requests against the explicit allowlist in `references/mirrors_allowlist.json`.
- **Dry-run and backup safety**: `apply_plan.py` defaults to `--dry-run`, refuses to overwrite detected private registries unless explicitly overridden by an operator, and verifies SHA-256 checksums on `--rollback`.
- **Credential redaction**: probe and plan-normalization outputs suppress tokens, passwords, URL credentials, and Terraform sensitive values. Backup directories (`~/.cn-preflight-skills/backups/<id>/`) store unredacted original files for byte-exact rollback and must never be committed or uploaded.

## Reporting a vulnerability

If you discover a secret leak, unsafe write behavior, allowlist issue, or false-negative bypass in any rule:

1. Do **not** post real credentials, private Terraform plans, or proprietary URLs in public issues.
2. Open a GitHub Security Advisory on `Snow7-G/cn-preflight-skills` (preferred) or file a minimal redacted reproduction case.
3. Include the affected script, Python version, and minimal synthetic fixture needed to reproduce the issue.
