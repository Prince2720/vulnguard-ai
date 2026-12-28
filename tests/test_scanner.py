from vulnguard.scanner import normalize

def test_normalize_basic(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    raw = {"results": [{
        "check_id": "demo.rule", "path": str(tmp_path / "a.py"),
        "start": {"line": 1}, "end": {"line": 1},
        "extra": {"severity": "ERROR", "message": "m", "metadata": {"cwe": ["CWE-89"]}}}]}
    f = normalize(raw, tmp_path)
    assert len(f) == 1 and f[0].path == "a.py" and f[0].cwe == "CWE-89"
