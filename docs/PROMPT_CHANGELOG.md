# Prompt Version Changelog

All prompt and triage changes are evaluated on the **`tune` split only** (`data/split.json`). The held-out `final` split is NEVER read during prompt tuning.

| Version | Date | Summary of Change | Tune Split Result (Real Run Artifact) |
| :--- | :--- | :--- | :--- |
| **`v1.0`** | 2026-12-30 | Baseline prompt, no `maxOutputTokens`, no `responseSchema`, no comment stripping, no `reason_code`, short 429 retries. | Live `gemini-2.5-flash` (`eval/tune_v1_baseline.json`, `n=19`): **P=0.5789, R=1.0000, FPR=1.0000, FP Supp=0.0000, Coverage=0.3684, UNSURE=0.6316**. Root cause: **12/19 cases hit HTTP 429 Too Many Requests** (free-tier burst limit); all 7 cases that reached Gemini answered correctly (`TP`). |
| **`v2.0`** | 2026-12-30 | Added `reason_code`, `VG_MAX_OUTPUT_TOKENS` (2000 triage / 3000 patch) + truncation/parse retry, Gemini `responseSchema` structured output, `Retry-After` aware HTTP 429 backoff + pacing (`--delay-sec 5.5`), comment/docstring stripping (`vulnguard/evidence.py`), robust quote/whitespace evidence verification, effective-controls guide (no case-specific hacks), and fixed deterministic CWE→CVSS map. | Live `gemini-2.5-flash` single-pass (`eval/tune_v2_gemini_single.json`, `n=19`, **author-written, small, not independent**): **P=1.0000 [0.7412–1.0000], R=1.0000 [0.7412–1.0000], FPR=0.0000 [0.0000–0.3244], FP Supp=1.0000 [0.6756–1.0000], Coverage=1.0000, UNSURE=0.0000, Reasons=`{'OK': 19}`**. *(Prompt frozen for single held-out `final` run.)* |
