# Day 1 Labeling Guide (Ground-Truth Benchmark)

Everything in VulnGuard-AI is judged against a **real, labeled dataset of at least 100 findings** — never vibes or synthetic "100%" claims.

## Safety Rule
Keep all untrusted target repositories **OUTSIDE** this folder (e.g. `../targets/` or `data/targets/`, which is gitignored).

## Where to Source 100+ Findings
Aim for roughly **50–60% False Positives** and **40–50% True Positives** (matching realistic CI noise) across multiple Python frameworks:
1. **Deliberately vulnerable Python apps** (e.g., Flask/Django/FastAPI training apps) — source of clean `TP`s across SQLi (`CWE-89`), command injection (`CWE-78`), SSRF (`CWE-918`), path traversal (`CWE-22`), deserialization (`CWE-502`), and XSS (`CWE-79`).
2. **Real OSS fix commits** — scan the **parent commit** (before the fix = `TP`) and the **fix commit** (if Semgrep still alerts on the fixed code = `FP`).
3. **Real safe code in the same repos** — parameterized queries, `yaml.safe_load`, `subprocess.run([...])`, `int()`-cast IDs, and test/CLI-only unreachable helpers that Semgrep flags (`FP`).

## CSV Columns (`data/labels_benchmark.csv`)
Copy [labels_template.csv](file:///C:/Users/NxtWave/Desktop/vulnguard/data/labels_template.csv) and remove the two example rows:

| Column | Required by `eval/evaluate.py` | Meaning |
| :--- | :--- | :--- |
| `finding_id` | Yes | Exact SHA-1 ID emitted by `vulnguard.scanner` |
| `repo` | No (recommended) | Target repo name |
| `commit_sha` | No (recommended) | Commit scanned |
| `path` | No (recommended) | Repo-relative POSIX path |
| `line` | No (recommended) | Start line |
| `cwe` | No (recommended) | Primary CWE (e.g. `CWE-89`) |
| `label` | Yes | `TP` (real exploitable flaw) or `FP` (mitigated / unreachable / wrong) |
| `source_type` | No (recommended) | `vuln_app`, `cve_parent`, `fix_commit`, or `oss_noise` |
| `reason` | No (recommended) | 1-sentence justification referencing reachability or defense |

## Labeling Rules
- Mark `TP` **only if** untrusted input can realistically reach the sink without an effective sanitizer/parameterization.
- Mark `FP` if the sink is parameterized, safely escaped/coerced, uses a safe API, operates strictly on constants, or is unreachable dead/test code.
- If a finding truly needs deeper inspection, resolve it manually before locking the benchmark (do not leave unlabeled rows).

## Recording Your Day 2 Baseline
```powershell
python -m vulnguard.scanner ..\targets\some_app data\candidates_some_app.csv --out-jsonl data\candidates_some_app.jsonl --sarif data\candidates_some_app.sarif
python -m eval.evaluate data\labels_benchmark.csv data\candidates_some_app.csv --json eval\baseline_semgrep.json
```
Save `eval/baseline_semgrep.json` as your immutable Day 2 baseline. Every Day 3–8 change is measured against it.
