# Contributing to `cn-preflight-skills`

Contributions are welcome, especially new deterministic rules, regional pricing snapshot updates, blocked-domain/SDK catalog entries, and edge-case fixtures.

## Hard engineering rules

1. **Python 3.9+ standard library only**: do not add third-party runtime dependencies.
2. **File length limit**: keep every `.py` script and `SKILL.md` at **500 lines or fewer**.
3. **Offline & deterministic first**: every new rule or script change must ship with synthetic, redistributable fixtures and `unittest` coverage.
4. **Honesty over guesswork**: unknown pricing SKUs, variable traffic charges, and non-applicable filing checks must remain explicitly `UNKNOWN` / non-applicable rather than silently returning `0` or `PASS`.
5. **Preserve trigger boundaries**: update `evals/triggers/*.json` (English + Chinese positive and near-miss negative cases) whenever modifying a skill `description`.

## Local verification gate

Before opening a pull request, run:

```sh
python3 -m unittest discover -s tests -v
python3 evals/validate_skills_spec.py
python3 evals/run_eval.py --strict
```

All tests, spec checks, fixture recall/false-positive checks, and bilingual trigger collision checks must pass with zero errors.
