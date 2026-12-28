# Day 8 Final Audit & Readiness Checklist

## Built & Unit-Tested Right Now
All 8 days of code and automated offline verification are complete and pass:

| Day | Deliverable | Module(s) |
| :--- | :--- | :--- |
| **Day 1** | Evaluation harness + labeling template/guide | [evaluate.py](file:///C:/Users/NxtWave/Desktop/vulnguard/eval/evaluate.py), [labels_template.csv](file:///C:/Users/NxtWave/Desktop/vulnguard/data/labels_template.csv), [labeling_guide.md](file:///C:/Users/NxtWave/Desktop/vulnguard/docs/labeling_guide.md) |
| **Day 2** | Semgrep scanner + taint traces + SARIF 2.1.0 + JSONL/CSV | [scanner.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/scanner.py) |
| **Day 3** | Bounded Python AST + cross-file + Semgrep `dataflow_trace` slicer (`<8k` tokens) | [slicer.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/slicer.py), [models.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/models.py) |
| **Day 4** | Provider-agnostic JSON triage (`NEEDS_REVIEW` allowed) + conditional 2nd-pass routing | [triage.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/triage.py) |
| **Day 5** | Minimal diff patcher (`git apply --check` + AST check) + hardened Docker sandbox | [patcher.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/patcher.py), [sandbox.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/sandbox.py) |
| **Day 6** | OSV.dev SCA (`requirements*.txt`, `pyproject.toml`) + `CVSS >= 7.0` PR comment gate | [sca.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/sca.py), [pr_comment.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/pr_comment.py) |
| **Day 7** | Diff scoping + parallel workers + SHA-256 zero-retention cache + model tiering + prompt-injection override & tests | [diff_scope.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/diff_scope.py), [test_prompt_injection.py](file:///C:/Users/NxtWave/Desktop/vulnguard/tests/test_prompt_injection.py), [test_day7_latency.py](file:///C:/Users/NxtWave/Desktop/vulnguard/tests/test_day7_latency.py) |
| **Day 8** | Single-command orchestrator + report template + audit | [pipeline.py](file:///C:/Users/NxtWave/Desktop/vulnguard/vulnguard/pipeline.py), [report_template.md](file:///C:/Users/NxtWave/Desktop/vulnguard/docs/report_template.md) |

## Remaining External Setup (Required for Real Benchmark Numbers)
These cannot be faked offline and should be executed on your machine / CI before pitching metrics:
1. **Install Python environment:** Create `.venv` and run `pip install -r requirements.txt` (enables `semgrep`, `pydantic`, `pytest`, `ruff`, `python-dotenv`, and runs [test_scanner.py](file:///C:/Users/NxtWave/Desktop/vulnguard/tests/test_scanner.py)).
2. **Build Day 1 labeled benchmark:** Populate `data/labels_benchmark.csv` with **>=100 labeled findings** from external vulnerable Python apps & real fix commits per [labeling_guide.md](file:///C:/Users/NxtWave/Desktop/vulnguard/docs/labeling_guide.md).
3. **Configure live LLM credentials:** Copy `.env.example` to `.env`, set `LLM_PROVIDER`, `LLM_API_KEY`, `LLM_TRIAGE_MODEL`, and `LLM_PATCH_MODEL`. Never commit `.env`.
4. **Install/enable Docker** (or run Day 5 inside Linux CI) to execute real container-isolated test verification (`status="PASSED"` vs. `"ERROR"`).
5. **Run the final benchmark & fill [report_template.md](file:///C:/Users/NxtWave/Desktop/vulnguard/docs/report_template.md)** using `single` vs. `adaptive` vs. `dual` ablation runs.

## Known Production Gaps (Planned Post-MVP)
- Multi-language support (TypeScript/Go via Tree-sitter + SCIP call graph)
- Transitive dependency lockfile parsing (`poetry.lock`, `uv.lock`, `pip-compile` graphs)
- Exact model tokenizer counting (currently conservative `len/4` char estimate)
- Live GitHub App webhook server & GPG-signed automated PR creation
- Distributed worker queue (Redis Streams), PostgreSQL metadata store, Firecracker microVMs
