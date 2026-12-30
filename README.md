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

## Safety
Keep untrusted target repos OUTSIDE this folder. Never commit .env.
