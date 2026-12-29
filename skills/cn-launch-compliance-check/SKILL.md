---
name: cn-launch-compliance-check
description: "Use when checking ICP filing markup, SDK disclosure, a blocked CDN, PIPL preflight signals or China launch readiness in web, Android and iOS source. 适用于备案号、SDK 披露、境外 CDN、个保预检和国内上线检查。Do NOT use when seeking a legal opinion, cloud cost estimate or local package setup. 不提供法律意见、不操作云资源或本地软件源。"
license: MIT
compatibility: "Python 3.9+ standard library. Works offline with local source trees and dependency manifests."
metadata:
  network: none
  write_mode: read-only
  version: "0.1.0"
---

# China web and app launch pre-flight

**NETWORK: NONE.** This is a technical review only. It cannot provide formal legal advice, certify compliance, verify an actual filing or measure live network access. Run the scripts from the skill directory.

## Check site assets and filings

Run `python3 scripts/scan_cn_network_blocks.py --root PROJECT`. Use the [domain catalog](references/cn_blocked_domains.json) to explain potential impact and locally hosted alternatives. Preserve file and line evidence. Treat reliability as an assumption until tested on the target networks.

Run `python3 scripts/check_beian_markup.py --root PROJECT`. Check shared layouts for a real ICP number inside a link to the MIIT filing system and review any public security number. A missing template is an applicability gap. A static match cannot prove registration or legal applicability.

## Inventory third parties

Run `python3 scripts/audit_sdk_and_pipl.py --root PROJECT --markdown-out sdk.md` with a new destination. The [SDK catalog](references/cn_sdk_catalog.json) maps declared coordinates to review prompts. Compare the inventory with initialization timing, consent, actual endpoint regions and disclosure text. Avoid quoting personal data, tokens or raw source snippets.

## Synthesize the handoff

Group findings by dependency impact, filing markup and privacy review. Include exact paths, lines and proposed fixes. Flag uncertain SDK configurations, dynamically constructed URLs and native permissions for human verification. Do not submit filings, contact vendors, change source, or give legal clearance.
