# cn-preflight-skills

**Offline-first, zero-dependency Agent Skills for shipping software in Mainland China.**

Built on the [Agent Skills open standard](https://agentskills.io/specification) — pure **Python 3.9+ standard library**, explicit **MIT License**, strict **`--dry-run` / `NETWORK: NONE`** guardrails, and a **locally runnable Eval Scorecard**.

[![Offline checks](https://github.com/Snow7-G/cn-preflight-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/Snow7-G/cn-preflight-skills/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.9+ stdlib](https://img.shields.io/badge/Python-3.9%2B%20stdlib%20only-blue.svg)](pyproject.toml)
[![Agent Skills Standard](https://img.shields.io/badge/Standard-agentskills.io-purple.svg)](https://agentskills.io/specification)

[简体中文 README](README.zh-CN.md) · [Permissions & Data Handling](PERMISSIONS.md) · [Verified Scorecard](VERIFIED.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

---

## Why This Suite Exists

Generic coding skills rarely move the needle on frontier models, while public skill marketplaces suffer from missing licenses, unverified trigger rates, and supply-chain risks. **`cn-preflight-skills`** focuses on **three deterministic, high-pain pre-flight gates** specific to building and shipping software in China — where scripts compute exact facts and agents only explain and remediate:

```text
  Stage 1: Local Dev Setup          Stage 2: Cloud IaC PR Gate         Stage 3: China Launch Gate
┌──────────────────────────┐     ┌──────────────────────────────┐     ┌──────────────────────────────┐
│  cn-dev-infra-doctor     │ ──▶ │  cn-cloud-iac-guard          │ ──▶ │  cn-launch-compliance-check  │
│  • Probe mirrors/proxies │     │  • Offline Aliyun + Tencent  │     │  • Blocked foreign CDN scan  │
│  • Dry-run + SHA256 undo │     │    Terraform plan cost delta │     │  • ICP / MIIT filing check   │
│  • Lockfile leak check   │     │  • Security/FinOps + SARIF   │     │  • PIPL 3rd-party SDK table  │
└──────────────────────────┘     └──────────────────────────────┘     └──────────────────────────────┘
```

| Stage | Skill | Network | Write Mode | What It Catches Deterministically |
| :--- | :--- | :---: | :---: | :--- |
| **1 · Dev Env** | [`cn-dev-infra-doctor`](skills/cn-dev-infra-doctor/SKILL.md) | Optional allowlist bench only | `--dry-run` default + SHA-256 rollback | Misconfigured npm/pnpm/pip/uv/Go/Cargo/Docker/HF mirrors, active proxy conflicts, private corporate registries (never overwritten), leaked CN mirror URLs in lockfiles |
| **2 · Cloud IaC** | [`cn-cloud-iac-guard`](skills/cn-cloud-iac-guard/SKILL.md) | **`NONE`** | Read-only (SARIF/MD out) | Aliyun & Tencent Cloud monthly CNY cost delta (`Decimal`), strict `UNKNOWN` manual-review trigger for variable traffic / missing SKUs, wildcard RAM/CAM admin policies, public OSS/COS ACLs, `0.0.0.0/0` sensitive ports, hardcoded AK/SK |
| **3 · Launch** | [`cn-launch-compliance-check`](skills/cn-launch-compliance-check/SKILL.md) | **`NONE`** | Read-only (MD out) | Mainland-blocked/degraded domains (`fonts.googleapis.com`, `recaptcha`, `jsdelivr`, etc.) with exact `file:line`, placeholder/unlinked ICP markup, Web/Android/iOS third-party SDK inventory & PIPL/cross-border telemetry signals |

---

## Install

### Option 1: Agent Skills CLI (Recommended — works across Claude Code, Codex, Cursor, Antigravity, Gemini CLI, etc.)

```sh
npx skills add Snow7-G/cn-preflight-skills
```

### Option 2: Manual Install (No Node required)

Copy any skill directory you want from [`skills/`](skills/) intact into your host's skill folder (e.g., `~/.agents/skills/`, `~/.claude/skills/`, or `.cursor/skills/`), keeping `SKILL.md`, `scripts/`, and `references/` together.

### Option 3: Direct CLI / CI Usage (No Agent Host required)

Every script runs directly with standard `python3` (3.9+) and zero `pip install`.

---

## What Real Output Looks Like

### Example 1 — `cn-cloud-iac-guard` (Offline Multi-Cloud PR Gate)
Given a mixed Aliyun + Tencent Cloud Terraform `plan.json` under a `500 CNY/month` budget:
- **Cost verdict**: Known subtotal `+204.40 CNY/mo` (`tencentcloud_instance` `S5.MEDIUM4`), **3 `UNKNOWN` items** (`PayByTraffic` EIP, OSS bucket, RAM policy) → budget status marked **`undetermined` (manual pricing review required — never silently treated as `0`)**.
- **Security & FinOps gate (Exit `2` — BLOCKED)**:
  - `ERROR` `CN-SEC-001` (`infra/main.tf:36`): RAM policy grants wildcard `Action: ["*"]` on `Resource: "*"`.
  - `ERROR` `CN-SEC-002` (`infra/main.tf:40`): OSS bucket ACL set to `public-read`.
  - `WARNING` `CN-FIN-001` (`infra/main.tf:28`): `PayByTraffic` EIP capped at `100 Mbps`.
- Emits GitHub Code Scanning **SARIF v2.1.0** + human-readable PR Markdown summary.

### Example 2 — `cn-launch-compliance-check` (Offline Web + Mobile Pre-Flight)
- Flags `app/page.tsx:5` (`fonts.googleapis.com`, `BLOCKED`), `app/page.tsx:7` (`www.google.com/recaptcha`, `BLOCKED`), `app/page.tsx:6` (`cdn.jsdelivr.net`, `DEGRADED`), and `next.config.mjs:3` (`s3.amazonaws.com`, `DEGRADED`).
- Flags placeholder ICP `京ICP备12345678号` and missing `<a href="https://beian.miit.gov.cn">` link at `app/page.tsx:8`.
- Extracts a ready-to-review **PIPL Third-Party SDK Disclosure Table** from `package.json`, `build.gradle`, and `Podfile` alongside Android/iOS sensitive permission signals.

---

## Quickstart

Run from the repository root using bundled synthetic fixtures (zero changes to your machine, zero network access):

```sh
# 1) Dev environment & lockfile hygiene (sandboxed dry-run)
doctor=skills/cn-dev-infra-doctor/scripts
sandbox=evals/fixtures/cn-dev-infra-doctor
python3 -B "$doctor/probe_env.py" --home "$sandbox/home" --env-json "$sandbox/env.json" --json
python3 -B "$doctor/check_lockfile_hygiene.py" --root "$sandbox/dirty"
python3 -B "$doctor/apply_plan.py" --home "$sandbox/home" --targets npm,pip,uv,go,cargo,hf --dry-run
# Optional live HTTPS mirror latency benchmark (explicit user approval required):
# python3 -B "$doctor/bench_mirrors.py" --timeout 3

# 2) Offline Aliyun / Tencent Cloud Terraform plan guard -> SARIF + Markdown
guard=skills/cn-cloud-iac-guard/scripts
plan=evals/fixtures/cn-cloud-iac-guard/alicloud-01-create.json
mkdir -p .preflight-reports && out=$(mktemp -d .preflight-reports/run.XXXXXX)
python3 -B "$guard/normalize_plan.py" --plan "$plan" > "$out/normalized.json"
python3 -B "$guard/estimate_delta.py" --plan "$out/normalized.json" --budget-monthly-cny 300 > "$out/cost.json"
gate=0
python3 -B "$guard/check_security_finops.py" --plan "$out/normalized.json" --cost "$out/cost.json" > "$out/findings.json" || gate=$?
python3 -B "$guard/render_sarif.py" --findings "$out/findings.json" --cost "$out/cost.json" --markdown-out "$out/review.md" > "$out/guard.sarif"
echo "Gate exit=$gate, outputs in $out"

# 3) Offline China web / mobile launch pre-flight
launch=skills/cn-launch-compliance-check/scripts
app=evals/fixtures/cn-launch-compliance-check/next-dirty
python3 -B "$launch/scan_cn_network_blocks.py" --root "$app"
python3 -B "$launch/check_beian_markup.py" --root "$app"
python3 -B "$launch/audit_sdk_and_pipl.py" --root "$app" --markdown
```

> **Note on exit codes**: `0` = clean/pass, `2` = policy blocker / findings / budget breach (preserve stdout JSON before stopping CI), `1` = invalid input or I/O error.

---

## Verified Scorecard (Locally Reproducible)

Unlike opaque registry badges, every claim below can be reproduced offline in ~3 seconds via `python3 evals/run_eval.py --strict` (full machine-generated report in [`VERIFIED.md`](VERIFIED.md)):

| Verification Gate | Result | Scope |
| :--- | :---: | :--- |
| **CI Matrix (GitHub Actions)** | **PASS** | Python `3.9` (`ubuntu-24.04`), `3.12` & `3.13` (`ubuntu-latest`) |
| **Unit Tests (`unittest`)** | **68 / 68** | 0 failures, 0 errors, 0 skips across all 11 scripts |
| **Seeded Fixture Recall / False Positives** | **100% / 0%** | `cn-dev-infra-doctor` (4/4), `cn-cloud-iac-guard` (20/20), `cn-launch-compliance-check` (19/19) |
| **Deterministic Invariants** | **100%** | Rollback byte-exactness `6/6` · Decimal accuracy `14/14` · `UNKNOWN` gating `10/10` · SARIF 2.1.0 `24/24` |
| **Bilingual Trigger Contract Audit** | **54 / 54** | 0 sibling collisions, 0 label mismatches (EN + ZH positive & near-miss negative) |
| **Spec & Security Hygiene** | **PASS** | All `SKILL.md` 28–32 lines, max `.py` 308 lines, zero `curl \| sh` / `eval` / `exec`, zero runtime deps |

Reproduce locally:

```sh
python3 -m unittest discover -s tests -v
python3 evals/validate_skills_spec.py
python3 evals/run_eval.py --strict
```

---

## Security & Trust Boundaries

Read [`PERMISSIONS.md`](PERMISSIONS.md) and [`SECURITY.md`](SECURITY.md) before running on production workspaces:

- **Zero cloud credentials**: `cn-cloud-iac-guard` never connects to cloud APIs or asks for AK/SK.
- **Private corporate registries protected**: `apply_plan.py` refuses to overwrite detected internal/private registries unless an operator explicitly passes `--force-private`.
- **Automatic credential redaction**: Probe and plan outputs redact `_authToken`, passwords, URL credentials, and Terraform sensitive attributes. Local rollback backups (`~/.cn-preflight-skills/backups/<id>/`) store unredacted originals and must remain local and untracked.

---

## When NOT to Use This Suite

- **Not a network/DNS troubleshooter**: `cn-dev-infra-doctor` does not fix general DNS/VPN outages or bypass managed corporate registries.
- **Not live cloud billing or formal security certification**: `cn-cloud-iac-guard` uses dated public reference snapshots ([`pricing_snapshot.json`](skills/cn-cloud-iac-guard/references/pricing_snapshot.json)); supply your team's reviewed `--pricing FILE` for negotiated enterprise rates.
- **Not legal advice or official filing verification**: `cn-launch-compliance-check` performs static technical pre-flight only; legal applicability, live carrier reachability, and formal PIPL/MIIT filings require qualified owners and legal counsel.

---

## Contributing & License

Contributions (new rules, updated pricing snapshots, blocked-domain/SDK entries, and synthetic edge-case fixtures) are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md).

Released under the [MIT License](LICENSE).
