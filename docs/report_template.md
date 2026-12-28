# VulnGuard-AI — Evaluation Report

> Replace every `<MEASURE>` placeholder with exact output from `eval/evaluate.py` and `run_summary.json`. Do **not** publish target KPIs or synthetic smoke-test numbers as production results.

- **Date:** `<YYYY-MM-DD>`
- **Dataset:** `<name, repo count, commit SHAs, total labeled findings (>=100)>`
- **Triage Provider / Model:** `<provider / LLM_TRIAGE_MODEL>`
- **Patch Provider / Model:** `<provider / LLM_PATCH_MODEL>`
- **Triage Mode:** `<single | adaptive | dual>`

## 1. Triage Accuracy vs. Raw Semgrep Baseline

| System | Precision | Recall | F1 | False-Positive Rate | FP Suppression Yield | Recall Retention |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Raw Semgrep (Day 2 baseline) | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `0.0000` | `1.0000` |
| VulnGuard-AI (`--mode single`) | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` |
| VulnGuard-AI (`--mode adaptive`) | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` |
| VulnGuard-AI (`--mode dual`) | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` | `<MEASURE>` |

## 2. Patch & Sandbox Verification

| Metric | Value |
| :--- | :---: |
| Confirmed `TRUE_POSITIVE` findings attempted | `<MEASURE>` |
| `git apply --check` pass rate | `<MEASURE>` |
| Python AST syntax valid rate | `<MEASURE>` |
| Semgrep re-scan resolved rate | `<MEASURE>` |
| Hardened Docker test suite `PASSED` rate | `<MEASURE>` |
| `REGRESSION_FAILED` / `FINDING_PERSISTS` / `TIMEOUT` / `ERROR` | `<MEASURE>` |

## 3. Latency & Cost Telemetry (`run_summary.json`)

| Stage | Time (ms) | Notes |
| :--- | :---: | :--- |
| `diff_scope` | `<MEASURE>` | Changed files + direct callers |
| `scan` | `<MEASURE>` | Semgrep + `--dataflow-traces` |
| `slice` | `<MEASURE>` | Truncated slices: `<MEASURE>` |
| `triage` | `<MEASURE>` | Workers: `<N>`, 2nd-pass rate: `<X/Y>`, cache hits: `<X/Y>` |
| `patch` | `<MEASURE>` | Stronger model tier |
| `sandbox` | `<MEASURE>` | Non-root, `--network=none`, `--read-only` |
| `sca` | `<MEASURE>` | OSV.dev findings (`CVSS >= 7.0`: `<MEASURE>`) |
| **Total** | `<MEASURE>` | p95 per-finding triage latency: `<MEASURE> ms` |

## 4. Security Hardening Verification
- Prompt-injection test suite (`tests/test_prompt_injection.py`): `<PASS/FAIL count>`
- Live adversarial repos tested: `<summary>`
- Anti-suppression overrides triggered on benchmark: `<MEASURE>`

## 5. Known Limits & Top 3 Failure Modes Observed
1. `<Failure mode 1 — example finding_id, why it failed, planned fix>`
2. `<Failure mode 2 — example finding_id, why it failed, planned fix>`
3. `<Failure mode 3 — example finding_id, why it failed, planned fix>`
