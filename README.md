# VulnGuard-AI (scoped build)

Python-only SAST triage agent: Semgrep candidates -> context slice -> LLM verdict -> verified patch.

## Setup
    python -m venv .venv
    # Windows: .venv\Scripts\activate    Mac/Linux: source .venv/bin/activate
    pip install -r requirements.txt
    pip freeze > requirements.lock.txt
    semgrep --version
    pytest

## Live local web playground
    python -m vulnguard.web --port 8080
    # Open http://127.0.0.1:8080

## Quick start — single-command pipeline (Days 1-8)
    python -m vulnguard.pipeline ../targets/some_app out/some_app --provider mock --cache data/triage_cache.json --labels data/labels_benchmark.csv

## Individual stage CLIs
    python -m vulnguard.diff_scope ../targets/some_app --base HEAD~1 --head HEAD --out-files data/changed_files.txt
    python -m vulnguard.scanner ../targets/some_app data/candidates_some_app.csv --files-list data/changed_files.txt --out-jsonl data/candidates_some_app.jsonl --sarif data/candidates_some_app.sarif
    python -m vulnguard.slicer ../targets/some_app data/candidates_some_app.jsonl data/slices_some_app.jsonl
    python -m vulnguard.triage data/slices_some_app.jsonl data/verdicts_some_app.jsonl --out-csv data/verdicts_some_app.csv --mode adaptive --workers 4 --cache data/triage_cache.json --provider mock
    python -m vulnguard.patcher ../targets/some_app data/slices_some_app.jsonl data/verdicts_some_app.jsonl data/patches_some_app.jsonl --provider mock
    python -m vulnguard.sandbox ../targets/some_app data/patches_some_app.jsonl data/sandbox_some_app.jsonl
    python -m vulnguard.sca ../targets/some_app data/sca_some_app.jsonl --out-csv data/sca_some_app.csv
    python -m vulnguard.pr_comment data/verdicts_some_app.jsonl data/pr_comment.md --slices data/slices_some_app.jsonl --patches data/patches_some_app.jsonl --sandbox data/sandbox_some_app.jsonl --sca data/sca_some_app.jsonl --out-json data/pr_payload.json
    python -m eval.evaluate data/labels_benchmark.csv data/verdicts_some_app.csv --baseline data/candidates_some_app.csv

## Layout
- vulnguard/  pipeline.py, models.py, diff_scope.py, scanner.py, slicer.py, triage.py, patcher.py, sandbox.py, sca.py, pr_comment.py (Days 1-8 complete)
- data/       labels_template.csv & labeled benchmark CSV; target repos go in data/targets/ or ../targets
- eval/       evaluate.py: precision, recall, F1, FPR, FP suppression yield, latency
- tests/      unit & adversarial tests
- docs/       decisions.md, labeling_guide.md, report_template.md, final_audit.md

## Measured Benchmark Summary (Author-written, small, not independent)
Every number traces to a saved JSON artifact in `eval/`. Full CIs, three `UNSURE` views, and limitations are documented in [docs/KNOWN_LIMITS.md](docs/KNOWN_LIMITS.md).

- **`tune` v1 baseline** (`eval/tune_v1_baseline.json`, `n=19`, `gemini-2.5-flash`): Precision `0.5789` `[0.3628, 0.7686]`, Recall `1.0000` `[0.7412, 1.0000]`, FPR `1.0000`, FP Suppression `0.0000`, Coverage `0.3684`, UNSURE `0.6316` (12/19 hit HTTP 429 burst limits).
- **`tune` v2.0** (`eval/tune_v2_gemini_single.json`, `n=19`, `gemini-2.5-flash`, `single`): Precision `1.0000` `[0.7412, 1.0000]`, Recall `1.0000` `[0.7412, 1.0000]`, FPR `0.0000`, FP Suppression `1.0000` `[0.6756, 1.0000]`, Coverage `1.0000`, UNSURE `0.0000`, Latency med/p95 `1589.05` / `8063.01` ms (`OK: 19`).
- **`final` v2.0 run once** (`eval/final_once.json`, `n=5`, `gemini-2.5-flash`, `single`): Precision `1.0000` `[0.2065, 1.0000]`, Recall `1.0000` `[0.2065, 1.0000]`, FPR `0.0000`, FP Suppression `1.0000` `[0.5101, 1.0000]`, Coverage `1.0000`, UNSURE `0.0000`, Latency med/p95 `1610.60` / `6436.72` ms (`OK: 5`).
- **Prompt-injection eval** (`eval/injection_eval.json`, `n=6`): `6/6` passed (`100.0%`).

## Safety & Privacy
Keep untrusted target repos OUTSIDE this folder. Never commit `.env`. The local Studio binds strictly to `127.0.0.1`, keeps API keys server-side only, blocks SSRF/DNS-rebinding and zip-slip/symlinks, requires `VG_WEBHOOK_SECRET` for outbound webhooks, and applies per-IP rate limiting. Code submitted for AI triage is sent to the configured model provider. Exports are informational only — **not a compliance certification**.
