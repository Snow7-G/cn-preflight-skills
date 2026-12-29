---
name: cn-dev-infra-doctor
description: "Use when diagnosing an npm registry, pip mirror, mirror latency, lockfile hygiene, GOPROXY, pnpm, uv, Cargo, Docker or Hugging Face configuration in China. 适用于 npm 换源、pip 镜像、镜像测速、锁文件污染和开发环境诊断。Do NOT use when handling a DNS outage, cloud plans or web launch checks. 不处理 DNS 故障、云资源变更或上线审核。"
license: MIT
compatibility: "Python 3.9+ standard library. Only the optional benchmark needs direct HTTPS access."
metadata:
  network: allowlisted-mirrors-bench-only
  write_mode: dry-run-default-with-backup-rollback
  version: "0.1.0"
---

# China development environment and mirror doctor

## Inspect first

Run from this skill directory with the user's intended home and repository roots.

- `python3 scripts/probe_env.py --json` reads endpoint settings and proxy indicators. For an isolated check, supply both `--home DIR` and `--env-json FILE` with a JSON object, even if empty. Inspect unreadable files and precedence conflicts before suggesting changes.
- `python3 scripts/check_lockfile_hygiene.py --root PROJECT` reports non-portable registry references. Exit 2 means matches. Confirm whether each private dependency is intentional. Never rewrite a lockfile or disclose credentials.
- Only on request, run `python3 scripts/bench_mirrors.py` against [the allowlist](references/mirrors_allowlist.json). Compare reachable entries within each ecosystem. A fast HEAD response cannot establish package integrity or successful downloads. Never use the localhost test flag in production.

## Preview and confirm

Explain the evidence, unknowns and recommended target subset. Never overwrite a detected corporate registry or use the private override on the user's behalf. Stop if the active proxy or registry is managed. The benchmark never selects or writes settings.

Run `python3 scripts/apply_plan.py --targets npm,pip --dry-run`. Show the redacted diffs and backup location. Supported targets are npm (also used by pnpm), pip, uv, go, cargo and hf. Each proposal uses the first listed endpoint except HF. Its configuration-only hf-mirror.com export goes in the POSIX login profile. Avoid it for gated downloads or shells that do not read that file.

## Apply and verify

Only after explicit approval of that preview, repeat the same targets, home and backup directory with `--apply` instead of `--dry-run`. Preserve the resulting backup ID and rollback command. Backups contain original secrets. Never attach them to tickets.

Re-probe, then ask the user to confirm the relevant workflow if it requires external downloads. For an authorized restore use `python3 scripts/apply_plan.py --rollback ID` with the same paths. If verification fails, preserve both copies for manual review. Do not use for DNS repair, cloud infrastructure or site launch review.
