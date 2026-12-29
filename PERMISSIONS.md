# Permissions and data handling

Run only the requested script. Use `python3 -B` to suppress Python bytecode caches. Redirection by
your shell, installation and CI setup are separate from the script permissions below.

| Skill | Read paths and inputs | Write paths | Network |
|---|---|---|---|
| cn-dev-infra-doctor | Selected home files below, selected environment variables or `--env-json`, six lockfile names under `--root`, packaged mirror JSON and optional `--mirrors-file` | **None by default**. `--dry-run` prints a JSON plan with redacted unified diffs. Explicit `--apply` writes selected configuration paths and a private backup. `--rollback ID` restores them. | **NONE** except an explicit benchmark of exact allowlisted HTTPS endpoints. |
| cn-cloud-iac-guard | Local plan JSON or root-level `.tf` files, normalized plan, findings, optional cost JSON and bundled or selected pricing snapshot | Read-only inputs. stdout by default. Only `render_sarif.py --markdown-out NEW_FILE` creates a user-named report. | **NONE** |
| cn-launch-compliance-check | UTF-8 source, templates and package manifests under `--root`, packaged domain and SDK catalogs | Read-only project. stdout by default. Only `audit_sdk_and_pipl.py --markdown-out NEW_FILE` creates a user-named report. | **NONE** |

## Doctor scope

Paths below are relative to `--home` (the user home by default). One existing supported path is selected
per write target. The probe inspects all listed candidates. System-wide files and registry services are outside this scope.

| Tool | Candidate paths | Apply behavior |
|---|---|---|
| npm and pnpm | `.npmrc`, `.pnpmrc`, `.config/pnpm/rc`, `Library/Preferences/pnpm/rc` | Only the npm target changes the shared `.npmrc` registry |
| pip | `.config/pip/pip.conf`, `.pip/pip.conf`, `pip.ini`, `pip.conf`, `AppData/Roaming/pip/pip.ini`, `Library/Application Support/pip/pip.conf` | Global index URL |
| uv | `.config/uv/uv.toml`, `uv.toml`, `AppData/Roaming/uv/uv.toml` | Default index or existing legacy index URL |
| Go | `.config/go/env`, `Library/Application Support/go/env`, `go/env`, `AppData/Roaming/go/env` | GOPROXY, with direct fallback |
| Cargo | `.cargo/config.toml`, `.cargo/config` | crates.io source replacement and sparse registry |
| Docker | `.docker/daemon.json`, `.config/docker/daemon.json`, `daemon.json` | Inspection only |
| Hugging Face | `.profile` and HF_ENDPOINT | Literal POSIX login profile export. Does not execute the profile or change the running process. |

The probe recognizes HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY, HF_ENDPOINT, NPM_CONFIG_REGISTRY,
PIP_INDEX_URL, PIP_EXTRA_INDEX_URL, UV_INDEX_URL, UV_DEFAULT_INDEX, GOPROXY and CARGO_REGISTRIES_CRATES_IO_INDEX,
including lowercase forms. Supplying `--env-json` replaces the environment input. The lockfile scanner
reads package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, poetry.lock and Cargo.lock.

The [allowlist](skills/cn-dev-infra-doctor/references/mirrors_allowlist.json) enumerates exact official
registry, university and mirror-service HTTPS endpoints. TUNA and USTC are university mirrors.
Aliyun, Tencent, npmmirror, goproxy.cn and rsproxy.cn are mirror operator services independent of their
upstreams. The independent hf-mirror.com proposal is configuration-only and cannot be benchmarked.
Verify operator trust before switching. A custom file can narrow the list. No redirects,
environment proxies, package uploads, auth headers or config-derived URLs are used. A HEAD request can
fall back to a GET on 405 or 501. The service sees the requesting IP and ordinary HTTP metadata.
`--allow-localhost-for-test` restricts a supplied test file to loopback HTTP URLs with explicit ports.

## Changes and rollback

Preview the exact target list before applying. Unknown registry hosts are treated as private. Agents must
stop on a private registry. The CLI exposes `--force-private` only for an authorized operator who has
checked ownership. It is never implied by approval of a public plan.

The default backup root is `~/.cn-preflight-skills/backups` under the chosen home, overridable with
`--backup-dir`. The private ID directory contains a manifest and **unredacted original bytes**.
Keep it on a trusted local volume, outside source control. Each replacement uses an adjacent temporary
file and atomic rename. An interrupted multi-file operation may require rollback. Checksum verification
precedes restoration. Rollback rejects conflicting later edits and removes files created by the plan.
New empty parent directories and backup history remain. No rollback of external package downloads is possible.

## Secret handling and limits

The probe emits selected endpoints, redaction indicators and configuration paths. URL credentials,
query strings and fragments are suppressed. Sensitive settings such as `_authToken`, passwords, tokens
and secrets are withheld. Cloud normalization recursively masks provider-sensitive fields, common secret
names and matching access key identifiers. Findings use rule evidence instead of raw matched keys, source
lines or personal data. Review local reports before sharing. Unknown secret formats, resource names,
internal hostnames, paths and unmarked plan attributes can still be confidential.

Offline tests create and remove sandboxes under this repository, listen only on 127.0.0.1 for mirror
tests and replace the generated `VERIFIED.md`. None of the scripts installs packages, invokes a cloud CLI,
publishes a comment, submits a filing or sends a report.
