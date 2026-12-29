---
name: cn-cloud-iac-guard
description: "Use when reviewing Terraform cost, an OpenTofu plan, Aliyun IAM, a Tencent security group or an IaC budget for mainland cloud regions. 适用于 Terraform 成本、云资源账单预估、腾讯云安全组、阿里云权限和云成本门禁。Do NOT use when requesting live billing, local registry repair or website filing. 不查询在线账单，不修复本地开发配置或办理网站登记。"
license: MIT
compatibility: "Python 3.9+ standard library. Local Terraform or OpenTofu JSON or literal .tf files. No cloud account required."
metadata:
  network: none
  write_mode: read-only
  version: "0.1.0"
---

# Offline China cloud plan guard

**NETWORK: NONE.** Do not request cloud credentials, invoke providers, refresh state or deploy changes. Work from local inputs only. Run from the skill folder and keep outputs private.

## Normalize evidence

Use `python3 scripts/normalize_plan.py --plan PLAN.json > normalized.json`. Prefer a saved Terraform or OpenTofu `show -json` plan with resource changes. Terraform UI events omit values. Use `--tf-dir DIR` only for a literal, create-only approximation. Inspect incomplete, redacted and unresolved entries before drawing conclusions. Never expose the original plan.

## Estimate and check

- `python3 scripts/estimate_delta.py --plan normalized.json --budget-monthly-cny 500 > cost.json` measures monthly change in listed base components. Check [the snapshot](references/pricing_snapshot.json) for regions, units, excluded costs and dated source examples. Use an approved `--pricing FILE` for a local rate card. A stale or future-dated snapshot requires review.
- `python3 scripts/check_security_finops.py --plan normalized.json --cost cost.json > findings.json` checks planned attributes. Treat exit 2 as a blocked PR. Preserve JSON and continue to reporting. Exit 1 means invalid input.
- Keep UNKNOWN items separate. Never treat missing SKU, unsupported type, missing region or variable traffic as zero. An unknown total leaves the budget undecided. List unresolved items for a pricing owner. Do not approve a plan based on a subtotal.

## Report the gate

Use `python3 scripts/render_sarif.py --findings findings.json --cost cost.json --markdown-out review.md > guard.sarif` with a new output file. Report exact evidence and remediation, then distinguish automatic blockers, warnings and manual review. Retain the gate exit code after rendering. Verify source locations before any authorized upload. Do not use for invoice reconciliation, runtime access control, live cloud inventory or launch compliance.
