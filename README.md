# cn-preflight-skills

[简体中文](README.zh-CN.md) · [Permissions](PERMISSIONS.md) · [Verified results](VERIFIED.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT](LICENSE)

Three independent [Agent Skills](https://agentskills.io/specification) for a China Dev Pre-Flight.
Run any script directly with **Python 3.9+**. No Python packages, cloud credentials or agent host are required.

| Stage | Skill | Decision |
|---|---|---|
| 1 · Development | [cn-dev-infra-doctor](skills/cn-dev-infra-doctor/SKILL.md) | Which endpoints are active, which registry references might leak, and what would a reversible switch change? |
| 2 · Infrastructure | [cn-cloud-iac-guard](skills/cn-cloud-iac-guard/SKILL.md) | What would an Aliyun or Tencent plan change in monthly CNY, and which rules block the PR? |
| 3 · Launch | [cn-launch-compliance-check](skills/cn-launch-compliance-check/SKILL.md) | Which network dependencies, filing markup and SDK disclosures need review? |

The workflow runs from `cn-dev-infra-doctor` → `cn-cloud-iac-guard` → `cn-launch-compliance-check`.
Each skill reads its own inputs. No service, shared state or automatic publication connects them.

## Install

Install directly with the Agent Skills CLI:

```sh
npx skills add Snow7-G/cn-preflight-skills
```

The installer requires Node and network access. No installer is needed to use this checkout.

For a manual install, copy each selected directory from `skills/` intact into the host's skill directory,
such as `~/.agents/skills/`, after checking for an existing copy. Keep its `SKILL.md`, `scripts/` and
`references/` together. For a SkillHub-compatible import, package one skill at a time with `SKILL.md` at
the archive root. No registry listing or host certification is implied.

## Quickstart

Run from this repository root. The examples use synthetic inputs. The optional live benchmark is
the only external network operation. Review [permissions](PERMISSIONS.md) before using a real home or plan.

### 1. Inspect and preview

```sh
doctor=skills/cn-dev-infra-doctor/scripts
sandbox=evals/fixtures/cn-dev-infra-doctor
python3 -B "$doctor/probe_env.py" --home "$sandbox/home" --env-json "$sandbox/env.json" --json
python3 -B "$doctor/check_lockfile_hygiene.py" --root "$sandbox/clean"
python3 -B "$doctor/apply_plan.py" --home "$sandbox/home" --targets npm,pip,uv,go,cargo,hf --dry-run
# Optional live HTTPS benchmark, only with network approval
# python3 -B "$doctor/bench_mirrors.py" --timeout 3
```

For real use, omit the sandbox arguments to inspect the user home and current proxy indicators.
A lockfile finding exits 2. Review the redacted unified diff in each plan entry. The first endpoint
in each [mirror catalog](skills/cn-dev-infra-doctor/references/mirrors_allowlist.json) group is the proposed
setting, except for HF, which uses the configuration-only hf-mirror.com proposal.
The benchmark never changes it. Never override a managed registry. With approval, repeat the same preview
on the intended home, replace `--dry-run` with `--apply`, and save the returned rollback command.
Restore with `--rollback ID` using the same home and backup directory. Post-apply edits stop rollback.

### 2. Review a cloud plan and render the PR report

```sh
guard=skills/cn-cloud-iac-guard/scripts
plan=evals/fixtures/cn-cloud-iac-guard/alicloud-01-create.json
mkdir -p .preflight-reports
out=$(mktemp -d .preflight-reports/run.XXXXXX)
python3 -B "$guard/normalize_plan.py" --plan "$plan" > "$out/normalized.json"
python3 -B "$guard/estimate_delta.py" --plan "$out/normalized.json" --budget-monthly-cny 300 > "$out/cost.json"
gate=0
python3 -B "$guard/check_security_finops.py" --plan "$out/normalized.json" --cost "$out/cost.json" > "$out/findings.json" || gate=$?
python3 -B "$guard/render_sarif.py" --findings "$out/findings.json" --cost "$out/cost.json" --markdown-out "$out/review.md" > "$out/guard.sarif"
echo "Gate exit $gate, reports in $out"
```

In CI retain the gate status after rendering. Exit 2 means an ERROR or a budget breach. The estimator
also exits 2 for a breach, so preserve its JSON before stopping. Exit 1 indicates invalid input or I/O failure.
The budget applies to the **monthly change** in listed base components. Decimal values are JSON strings.
A missing price or variable traffic makes the total and budget verdict null. Review the known subtotal and
each UNKNOWN row separately. A zero exit cannot clear manual review.

Prefer [saved plan JSON](https://developer.hashicorp.com/terraform/internals/json-format) from
`terraform show -json` or `tofu show -json`. A [Terraform event stream](https://developer.hashicorp.com/terraform/internals/machine-readable-ui)
may lack resource values. The `--tf-dir DIR` fallback parses literal root resources as creates and cannot
resolve state, modules, references or dynamic expressions. See the [pricing snapshot](skills/cn-cloud-iac-guard/references/pricing_snapshot.json)
for units, regional assumptions and sources. Supply a reviewed rate card of the same shape via `--pricing FILE`.
The default age limit is 90 days. Use `--as-of YYYY-MM-DD` and `--stale-days N` for reproducible checks.

### 3. Inspect a launch candidate

```sh
launch=skills/cn-launch-compliance-check/scripts
app=evals/fixtures/cn-launch-compliance-check/next-dirty
python3 -B "$launch/scan_cn_network_blocks.py" --root "$app"
python3 -B "$launch/check_beian_markup.py" --root "$app"
python3 -B "$launch/audit_sdk_and_pipl.py" --root "$app" --markdown
```

All three print JSON by default. The SDK audit also accepts `--markdown-out NEW_FILE`.
The filing check looks for a static link enclosing an ICP number, using a stricter markup convention
than checking the whole page for an unrelated link. Review the [MIIT filing rule, article 13](https://www.miit.gov.cn/gyhxxhb/jgsj/cyzcyfgs/bmgz/xxtxl/art/2024/art_84a0cfa0ebd049bbbe751dca9a008e56.html)
and consult the responsible owner about applicability. The scanner also inventories public security
numbers. A native-only tree has no filing verdict. Source and manifest checks cover literal UTF-8 text.
Runtime URLs, transitive packages, dynamic build logic and actual processing require separate review.

## When NOT to Use This Suite

- Do not use it to bypass corporate registries, repair general connectivity or prove supply-chain trust.
- Do not use the dated cloud examples for invoices, deployment authorization or a complete security audit.
  Storage add-ons, negotiated terms and traffic can dominate the final bill.
- Do not use a domain label as a live connectivity measurement or SDK metadata as proof of data transfers.
  These checks cannot register a site, establish legal status or certify PIPL compliance.

## Verify offline

```sh
python3 -m unittest discover -s tests -v
python3 evals/validate_skills_spec.py
python3 evals/run_eval.py --strict
```

The last command runs the tests again, exercises local fixtures and regenerates [VERIFIED.md](VERIFIED.md).
Only a loopback HTTP mock is used. See the report for coverage, limits and the exact file inventory.
