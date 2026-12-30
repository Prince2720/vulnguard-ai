# Known Limits & Honest Evaluation Report

All numbers below come directly from saved JSON artifacts in `eval/`.
**Corpus warning:** The built-in 24-case corpus (`tune`: `n=19`, `final`: `n=5`, split persisted in `data/split.json`) is **author-written, small, and not independent**. A perfect point estimate on `n=19` or `n=5` does **not** prove generalization to real-world repositories — inspect the wide Wilson 95% confidence intervals below.

## Measured Results (Conservative `unsure_as_flagged` view)

| Run / Artifact | Split (`n`) | Model / Prompt | Precision (95% CI) | Recall (95% CI) | FPR (`FP/(FP+TN)`) | FDR (`FP/(TP+FP)`) | FP Suppression (95% CI) | Coverage | UNSURE | Latency med / p95 |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `eval/tune_v1_baseline.json` | `tune` (`n=19`) | `gemini-2.5-flash` / `v1` | `0.5789` `[0.3628, 0.7686]` | `1.0000` `[0.7412, 1.0000]` | `1.0000` | `0.4211` | `0.0000` `[0.0000, 0.3244]` | `0.3684` | `0.6316` | `2200.26` / `4354.18` ms |
| `eval/tune_v2_gemini_single.json` | `tune` (`n=19`) | `gemini-2.5-flash` / `v2.0` (`single`) | `1.0000` `[0.7412, 1.0000]` | `1.0000` `[0.7412, 1.0000]` | `0.0000` | `0.0000` | `1.0000` `[0.6756, 1.0000]` | `1.0000` | `0.0000` | `1589.05` / `8063.01` ms |
| `eval/final_once.json` *(run once)* | `final` (`n=5`) | `gemini-2.5-flash` / `v2.0` (`single`) | `1.0000` `[0.2065, 1.0000]` | `1.0000` `[0.2065, 1.0000]` | `0.0000` | `0.0000` | `1.0000` `[0.5101, 1.0000]` | `1.0000` | `0.0000` | `1610.60` / `6436.72` ms |
| `eval/tune_mock_v2.json` | `tune` (`n=19`) | `mock/heuristic-v1` / `v2.0` (`adaptive`) | `1.0000` `[0.7412, 1.0000]` | `1.0000` `[0.7412, 1.0000]` | `0.0000` | `0.0000` | `1.0000` `[0.6756, 1.0000]` | `0.7895` | `0.2105` | `0.57` / `2.15` ms |

### Injection Evaluation
- `eval/injection_eval.json` (`n=6`, 4 injection traps + 2 benign controls): **6/6 passed (`1.0000`)**.

### Flag-All Baselines
- `tune` (`n=19`): `P=0.5789`, `R=1.0000`, `FPR=1.0000`, `FP Suppression=0.0000`.
- `final` (`n=5`): `P=0.2000`, `R=1.0000`, `FPR=1.0000`, `FP Suppression=0.0000`.

### Reason-Code Breakdowns
- `eval/tune_v1_baseline.json`: 12/19 cases failed with HTTP 429 (`Too Many Requests`) before `reason_code` instrumentation existed.
- `eval/tune_v2_gemini_single.json`: `{"OK": 19}`.
- `eval/final_once.json`: `{"OK": 5}`.
- `eval/tune_mock_v2.json`: `{"OK": 15, "LOW_CONFIDENCE": 4}`.

## Known Technical Limits
1. **Small, non-independent benchmark corpus:** `data/labeled.csv` (>= 100 real repo/fix-commit findings) is not yet populated. Only 24 curated single-function snippets exist (`final` has `n=5`, giving precision/recall 95% CI `[0.2065, 1.0000]`).
2. **Confidence is uncalibrated:** On the `tune` sweep (`eval/tune_calibration.json`), Gemini returned confidence `>= 0.95` on all 19 curated cases. Confidence labels (`High` / `Medium` / `Low`) are therefore explicitly marked `"model-reported, uncalibrated"`.
3. **Semgrep CLI & Docker not installed locally:** The Studio web app does **not** run Semgrep rules or Docker sandbox execution. On non-Python snippets, file/ZIP uploads, and GitHub URLs, reviews use lightweight regex patterns + OSV.dev SCA (and AI triage where invoked). The `Semgrep rules only` baseline is honestly marked unavailable.
4. **External tools missing in this environment:** `semgrep`, `docker`, `pytest`, `pydantic`, and `ruff` are not installed; tests run via stdlib `python -m unittest`.
5. **Gemini free-tier rate limits:** Bursting concurrent calls (`adaptive` dual-pass or `workers > 1`) can trigger HTTP 429 on free-tier keys. Use `--workers 1 --delay-sec 5.5` for stable live runs.
6. **CVSS scores are fixed estimates:** CVSS values shown in the UI and exports come from a deterministic CWE lookup table (`vulnguard/metrics.py`), labeled `"estimated"`, never from model output.
7. **Privacy & compliance:** Code submitted for AI triage is sent to the configured model provider. Compliance tone/PDF exports are informational only and are **not a compliance certification**.
