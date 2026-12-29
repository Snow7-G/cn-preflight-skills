# cn-preflight-skills

**面向中国大陆研发、上云与上线交付的离线确定性 Agent Skills 预检套件。**

严格遵循 [Agent Skills 开放标准](https://agentskills.io/specification) —— **100% Python 3.9+ 标准库零外部依赖**、显式 **MIT 商用友好许可**、默认 **`--dry-run` / `NETWORK: NONE`** 安全红线，并自带**可本地一键复跑的评测分数卡（Eval Scorecard）**。

[![Offline checks](https://github.com/Snow7-G/cn-preflight-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/Snow7-G/cn-preflight-skills/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.9+ stdlib](https://img.shields.io/badge/Python-3.9%2B%20stdlib%20only-blue.svg)](pyproject.toml)
[![Agent Skills Standard](https://img.shields.io/badge/Standard-agentskills.io-purple.svg)](https://agentskills.io/specification)

[English README](README.md) · [权限与数据边界](PERMISSIONS.md) · [实测评测报告](VERIFIED.md) · [安全说明](SECURITY.md) · [更新日志](CHANGELOG.md)

---

## 为什么做这套 Skill？

市面上通用提示词型 Skill 已经泛滥，但普遍存在“无开源许可、触发率不稳定、缺确定性校验、甚至暗藏供应链投毒”等问题。**`cn-preflight-skills`** 专门聚焦国内开发者从**配环境 → 买云资源 → 正式上线**最容易踩坑的三道“交卷前安检门”——**所有事实探测、算账和规则判定均由确定性 Python 脚本完成，AI 只负责解释结果与协助整改**：

```text
  阶段 1：本地开发环境              阶段 2：国内云 IaC PR 门禁         阶段 3：国内上线交付体检
┌──────────────────────────┐     ┌──────────────────────────────┐     ┌──────────────────────────────┐
│  cn-dev-infra-doctor     │ ──▶ │  cn-cloud-iac-guard          │ ──▶ │  cn-launch-compliance-check  │
│  • 诊断软件源与代理冲突  │     │  • 离线核算阿里云/腾讯云成本 │     │  • 扫描国内阻断/慢速境外 CDN │
│  • Dry-run + SHA256 回滚 │     │  • 未知 SKU 强制 UNKNOWN 复核│     │  • ICP / 公安备案格式校验    │
│  • 锁文件镜像污染扫描    │     │  • 安全/FinOps 规则 + SARIF  │     │  • 自动提取 PIPL 第三方 SDK  │
└──────────────────────────┘     └──────────────────────────────┘     └──────────────────────────────┘
```

| 阶段 | Skill | 联网要求 | 写入模式 | 脚本确定性检出的核心问题 |
| :--- | :--- | :---: | :---: | :--- |
| **1 · 开发环境** | [`cn-dev-infra-doctor`](skills/cn-dev-infra-doctor/SKILL.md) | 仅手动测速访问白名单源 | 默认 `--dry-run` + SHA-256 原子回滚 | npm/pnpm/pip/uv/Go/Cargo/Docker/HF 镜像与代理冲突、自动保护企业私有源不被误覆盖、扫描 lockfile 中意外提交的国内镜像或内网地址 |
| **2 · 国内云 IaC** | [`cn-cloud-iac-guard`](skills/cn-cloud-iac-guard/SKILL.md) | **`NONE`（完全断网）** | 只读（输出 SARIF/MD） | 阿里云与腾讯云 Terraform/OpenTofu 计划的月度费用增量（`Decimal` 精确计算）、按流量/未知规格强制标 `UNKNOWN` 人工复核、RAM/CAM 全通配 `*` 提权、OSS/COS 公开读写、`0.0.0.0/0` 高危端口、硬编码 AK/SK |
| **3 · 上线预检** | [`cn-launch-compliance-check`](skills/cn-launch-compliance-check/SKILL.md) | **`NONE`（完全断网）** | 只读（输出 MD） | 国内易白屏或降级的境外域名（`fonts.googleapis.com`、`recaptcha`、`jsdelivr` 等，精确到文件与行号）、占位假备案号与缺工信部链接、自动提取 Web/Android/iOS 第三方 SDK 清单及敏感权限/跨境遥测信号 |

---

## 安装方式

### 方式一：通过 Agent Skills CLI 一键安装（推荐，支持 Claude Code / Codex / Cursor / Antigravity / Gemini CLI 等）

```sh
npx skills add Snow7-G/cn-preflight-skills
```

### 方式二：手动安装（无需 Node）

将 [`skills/`](skills/) 下所需的技能目录完整复制到你的宿主技能目录（如 `~/.agents/skills/`、`~/.claude/skills/` 或 `.cursor/skills/`），保持目录内 `SKILL.md`、`scripts/`、`references/` 结构完整即可。

### 方式三：脱离 Agent 直接在本地或 CI 中运行

全部 11 个脚本仅依赖标准 `python3`（3.9+），无需 `pip install` 任何第三方依赖。

---

## 真实产出长什么样？

### 示例 1 —— `cn-cloud-iac-guard`（阿里云 + 腾讯云混合 PR 离线门禁）
当输入一份混合资源的 Terraform `plan.json` 且设定月预算上限 `500 元` 时：
- **费用判定**：已知基础组件小计 `+204.40 元/月`（腾讯云 `S5.MEDIUM4`），但另有 **3 项 `UNKNOWN` 资源**（按流量 EIP、OSS 桶、RAM 策略）→ 预算结论严格标为 **`undetermined`（需定价负责人复核，绝不把未知费用偷偷当 `0` 放行）**。
- **安全与 FinOps 门禁（退出码 `2` — 阻断合并）**：
  - `ERROR` `CN-SEC-001`（`infra/main.tf:36`）：RAM 策略存在 `Action: ["*"]` + `Resource: "*"` 全通配授权；
  - `ERROR` `CN-SEC-002`（`infra/main.tf:40`）：OSS 桶 ACL 设为 `public-read`；
  - `WARNING` `CN-FIN-001`（`infra/main.tf:28`）：按流量计费 EIP 带宽上限达 `100 Mbps`。
- 同步生成 GitHub Code Scanning 兼容的 **SARIF v2.1.0** 与可读 PR 评审 Markdown。

### 示例 2 —— `cn-launch-compliance-check`（国内上线前 Web + 移动端离线体检）
- 精确定位 `app/page.tsx:5`（`fonts.googleapis.com`，`BLOCKED`）、`app/page.tsx:7`（`www.google.com/recaptcha`，`BLOCKED`）、`app/page.tsx:6`（`cdn.jsdelivr.net`，`DEGRADED`）及 `next.config.mjs:3`（`s3.amazonaws.com`，`DEGRADED`）；
- 揪出 `app/page.tsx:8` 里的占位假备案号 `京ICP备12345678号` 及缺少 `https://beian.miit.gov.cn` 链接；
- 自动从 `package.json`、`build.gradle`、`Podfile` 提取可直接用于隐私政策复核的 **PIPL 第三方 SDK 披露表**与敏感权限信号。

---

## 快速试用

在仓库根目录直接用自带的合成样例试跑（零网络访问、零改动你的本机配置）：

```sh
# 1）本地开发环境体检与锁文件检查（沙箱只读预览）
doctor=skills/cn-dev-infra-doctor/scripts
sandbox=evals/fixtures/cn-dev-infra-doctor
python3 -B "$doctor/probe_env.py" --home "$sandbox/home" --env-json "$sandbox/env.json" --json
python3 -B "$doctor/check_lockfile_hygiene.py" --root "$sandbox/dirty"
python3 -B "$doctor/apply_plan.py" --home "$sandbox/home" --targets npm,pip,uv,go,cargo,hf --dry-run
# 可选：经你明确允许联网后，对白名单国内源做实时延迟测速
# python3 -B "$doctor/bench_mirrors.py" --timeout 3

# 2）离线审查国内云 Terraform 计划 -> 生成 SARIF + Markdown 评审单
guard=skills/cn-cloud-iac-guard/scripts
plan=evals/fixtures/cn-cloud-iac-guard/alicloud-01-create.json
mkdir -p .preflight-reports && out=$(mktemp -d .preflight-reports/run.XXXXXX)
python3 -B "$guard/normalize_plan.py" --plan "$plan" > "$out/normalized.json"
python3 -B "$guard/estimate_delta.py" --plan "$out/normalized.json" --budget-monthly-cny 300 > "$out/cost.json"
gate=0
python3 -B "$guard/check_security_finops.py" --plan "$out/normalized.json" --cost "$out/cost.json" > "$out/findings.json" || gate=$?
python3 -B "$guard/render_sarif.py" --findings "$out/findings.json" --cost "$out/cost.json" --markdown-out "$out/review.md" > "$out/guard.sarif"
echo "门禁退出码=$gate，报告目录：$out"

# 3）离线扫描国内上线前项目
launch=skills/cn-launch-compliance-check/scripts
app=evals/fixtures/cn-launch-compliance-check/next-dirty
python3 -B "$launch/scan_cn_network_blocks.py" --root "$app"
python3 -B "$launch/check_beian_markup.py" --root "$app"
python3 -B "$launch/audit_sdk_and_pipl.py" --root "$app" --markdown
```

> **退出码约定**：`0` 表示通过，`2` 表示命中策略阻断/锁文件污染/超预算（CI 中请先保留 stdout JSON 再阻断），`1` 表示输入或 I/O 错误。

---

## 可本地复跑的实测分数卡（Eval Scorecard）

所有指标均可通过 `python3 evals/run_eval.py --strict` 在约 3 秒内本地离线复算（完整报告与源码 SHA-256 见 [`VERIFIED.md`](VERIFIED.md)）：

| 验证项 | 实测结果 | 覆盖范围 |
| :--- | :---: | :--- |
| **GitHub Actions 远程 CI** | **PASS** | Python `3.9`（`ubuntu-24.04`）、`3.12` 与 `3.13`（`ubuntu-latest`） |
| **单元测试（`unittest`）** | **68 / 68** | 全部 11 个脚本 0 失败、0 错误、0 跳过 |
| **植入缺陷召回率 / 误报率** | **100% / 0%** | `cn-dev-infra-doctor`（4/4）、`cn-cloud-iac-guard`（20/20）、`cn-launch-compliance-check`（19/19） |
| **核心工程不变量** | **100%** | 字节级回滚还原 `6/6` · Decimal 算账 `14/14` · `UNKNOWN` 人工复核拦截 `10/10` · SARIF 2.1.0 `24/24` |
| **中英双语触发边界审计** | **54 / 54** | 0 兄弟技能碰撞、0 标签错配（含正例与近邻负例） |
| **规范与安全卫生** | **PASS** | `SKILL.md` 均 28–32 行、单 `.py` 最长 308 行、0 `curl \| sh` / `eval` / `exec`、0 第三方依赖 |

本地一键复测：

```sh
python3 -m unittest discover -s tests -v
python3 evals/validate_skills_spec.py
python3 evals/run_eval.py --strict
```

---

## 安全与权限红线

在真实环境或公司项目上使用前，请先阅读 [`PERMISSIONS.md`](PERMISSIONS.md) 与 [`SECURITY.md`](SECURITY.md)：

- **零云账号凭据**：`cn-cloud-iac-guard` 全程断网离线，不连云 API、不索要 AK/SK。
- **自动保护企业私有源**：`apply_plan.py` 检测到公司私有仓库时默认拒绝覆盖，仅允许操作者在核实归属后显式传入 `--force-private`。
- **凭据自动脱敏**：探测与计划解析输出自动屏蔽 `_authToken`、密码、URL 内嵌凭据与 Terraform 敏感属性；本地回滚备份目录（`~/.cn-preflight-skills/backups/<id>/`）保存原始未脱敏内容以保证字节级恢复，切勿提交或上传。

---

## 何时不要用这套 Skill（诚实边界）

- **不用于排查通用 DNS/VPN 断网**：`cn-dev-infra-doctor` 不处理网络链路故障，也不绕过受管的公司私服。
- **不替代真实云账单与完整渗透审计**：`cn-cloud-iac-guard` 内置的是带日期的公开参考价目（[`pricing_snapshot.json`](skills/cn-cloud-iac-guard/references/pricing_snapshot.json)），企业协议折扣请通过 `--pricing FILE` 传入团队自维护价表。
- **不构成正式法律意见或官方备案核验**：`cn-launch-compliance-check` 仅做静态技术预检；备案真实性、运营商实网可达性与 PIPL/网信合规结论须由业务负责人与专业法务确认。

---

## 参与贡献与开源协议

欢迎补充新规则、更新国内云价目快照、扩充国内阻断域名/SDK 字典与脱敏测试夹具，请见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

本项目基于 [MIT License](LICENSE) 开源。
