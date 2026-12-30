# Prompt Version Changelog

All prompt and triage changes are evaluated on the **`tune` split only** (`data/split.json`). The held-out `final` split is NEVER read during prompt tuning.

| Version | Date | Summary of Change | Tune Split Result (Real Run Artifact) |
| :--- | :--- | :--- | :--- |
| **`v1.0`** | 2026-12-30 | Baseline prompt, no `maxOutputTokens`, no `responseSchema`, no comment stripping, no `reason_code`, short 429 retries. | Live `gemini-2.5-flash` (`eval/tune_v1_baseline.json`, `n=19`): **P=0.5789, R=1.0000, FPR=1.0000, FP Supp=0.0000, Coverage=0.3684, UNSURE=0.6316**. Root cause: **12/19 cases hit HTTP 429 Too Many Requests** (free-tier burst limit); all 7 cases that reached Gemini answered correctly (`TP`). |
| **`v2.0`** | 2026-12-30 | Added `reason_code`, `VG_MAX_OUTPUT_TOKENS` (2000 triage / 3000 patch) + truncation/parse retry, Gemini `responseSchema` structured output, `Retry-After` aware HTTP 429 backoff + pacing, comment/docstring stripping (`vulnguard/evidence.py`), robust quote/whitespace evidence quote verification, effective-controls guide (no case-specific hacks), and fixed deterministic CWE→CVSS map. | *(Populated immediately after the live v2 tune run completes — see `eval/tune_v2.json`.)* |
