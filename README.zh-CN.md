# cn-preflight-skills

[English](README.md) · [权限边界](PERMISSIONS.md) · [实测结果](VERIFIED.md) · [安全说明](SECURITY.md) · [更新日志](CHANGELOG.md) · [MIT 许可证](LICENSE)

面向国内开发、云资源上线和应用发布的三阶段预检工具集。每个 [Agent Skill](https://agentskills.io/specification)
都能独立安装，脚本只依赖 Python 3.9 及以上版本的标准库，无需云账号或第三方 Python 包。

| 阶段 | Skill | 主要结果 |
|---|---|---|
| 开发环境 | [cn-dev-infra-doctor](skills/cn-dev-infra-doctor/SKILL.md) | 检查软件源和代理，发现锁文件里的镜像地址，预览可回滚的配置修改 |
| 云资源 | [cn-cloud-iac-guard](skills/cn-cloud-iac-guard/SKILL.md) | 离线估算阿里云、腾讯云计划的月成本增量，生成安全与成本治理报告 |
| 上线前 | [cn-launch-compliance-check](skills/cn-launch-compliance-check/SKILL.md) | 定位外部网络依赖、备案标记问题和需要核实的 SDK 与隐私信号 |

推荐顺序为 `cn-dev-infra-doctor` → `cn-cloud-iac-guard` → `cn-launch-compliance-check`。
三个阶段各自读取本地输入，不共享状态，不会自动提交或发布。

## 安装

发布后可直接通过 Agent Skills CLI 一键安装：

```sh
npx skills add Snow7-G/cn-preflight-skills
```

安装器需要 Node 和网络。本地运行 Python 脚本无需安装器。

手动安装时，先确认目标下没有同名目录，再将 `skills/` 下选中的完整子目录复制到宿主的技能目录，
例如 `~/.agents/skills/`。保留 `SKILL.md`、`scripts/`、`references/` 的相对位置。
兼容 SkillHub 格式的导入可按单个技能打包，让 `SKILL.md` 位于压缩包根目录。当前未声明已上架或通过平台审核。

## 快速验证

在仓库根目录运行。下面使用合成样例。操作真实配置或计划前先读[权限说明](PERMISSIONS.md)。

### 1. 检查开发环境并预览变更

```sh
doctor=skills/cn-dev-infra-doctor/scripts
sandbox=evals/fixtures/cn-dev-infra-doctor
python3 -B "$doctor/probe_env.py" --home "$sandbox/home" --env-json "$sandbox/env.json" --json
python3 -B "$doctor/check_lockfile_hygiene.py" --root "$sandbox/clean"
python3 -B "$doctor/apply_plan.py" --home "$sandbox/home" --targets npm,pip,uv,go,cargo,hf --dry-run
# 以下命令会访问白名单中的 HTTPS 服务，仅在允许联网时启用
# python3 -B "$doctor/bench_mirrors.py" --timeout 3
```

省略沙箱参数时会检查用户主目录与当前环境。锁文件命中返回 2。先审阅 JSON 里的脱敏差异。
默认建议使用[镜像清单](skills/cn-dev-infra-doctor/references/mirrors_allowlist.json)中每组的第一个地址，
HF 除外。hf-mirror.com 仅作为待确认的配置建议，测速脚本不会连接该站点。
测速不会改配置，遇到企业私服应停止。用户确认真实环境下的预览后，才能保持目录和目标不变，
将 `--dry-run` 换成 `--apply`。保存备份 ID 和回滚命令。用同一目录和 `--rollback ID` 恢复。
后续手工修改会阻止回滚，备份内含原始凭据，请勿上传。

### 2. 估算成本并生成 PR 报告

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

CI 应保留门禁退出码。发现 ERROR 或超过月增量预算时返回 2，成本脚本超预算也返回 2，需先保留 JSON。
输入或文件错误返回 1。金额以十进制字符串输出。缺少 SKU、地域或存在按流量计费等情况时，
总额和预算判断为 null，已知小计与 UNKNOWN 条目分别呈现。即使退出码为 0，仍应处理所有人工复核项。

优先使用 `terraform show -json` 或 `tofu show -json` 的完整计划。事件流可能缺少资源值。
`--tf-dir DIR` 仅读取根目录的字面量，按新建资源估算，无法求解状态、模块或动态表达式。
[价格快照](skills/cn-cloud-iac-guard/references/pricing_snapshot.json)列出来源、单位和适用假设。
可用 `--pricing FILE` 指定同结构的已审核价表。默认有效期为 90 天，可用 `--as-of YYYY-MM-DD`
和 `--stale-days N` 指定核算日期和时限。

### 3. 检查应用上线材料

```sh
launch=skills/cn-launch-compliance-check/scripts
app=evals/fixtures/cn-launch-compliance-check/next-dirty
python3 -B "$launch/scan_cn_network_blocks.py" --root "$app"
python3 -B "$launch/check_beian_markup.py" --root "$app"
python3 -B "$launch/audit_sdk_and_pipl.py" --root "$app" --markdown
```

默认输出 JSON。SDK 清单也可用 `--markdown-out 新文件` 保存。备案预检要求 ICP 编号位于指向工信部系统的
静态链接内，同时识别公安备案号。适用范围请结合[工信部管理办法第十三条](https://www.miit.gov.cn/gyhxxhb/jgsj/cyzcyfgs/bmgz/xxtxl/art/2024/art_84a0cfa0ebd049bbbe751dca9a008e56.html)
由负责人核实。没有网页模板时不作备案判断。扫描仅覆盖 UTF-8 文本、可识别的字面量和直接声明的依赖。

## When NOT to Use This Suite（不适用场景）

- 不用于绕过企业私服、解决通用网络故障或证明第三方镜像可信。
- 不用于核对真实账单、审批部署或替代完整安全审计。附加存储、带宽、优惠等可能显著改变账单。
- 目录标签不代表实时网络可达性。依赖声明不能证明 SDK 实际采集或跨境传输数据。
  本工具不提供正式法律意见、不代办备案，也不能认证个人信息保护合规。

## 离线复测

```sh
python3 -m unittest discover -s tests -v
python3 evals/validate_skills_spec.py
python3 evals/run_eval.py --strict
```

最后一条会再次执行单元测试、验证样例并重新生成 [VERIFIED.md](VERIFIED.md)。测速只使用本机回环 HTTP 模拟服务。
报告列出了指标口径、覆盖范围、局限和完整文件清单。
