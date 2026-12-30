"""Code sanitization (comment/docstring stripping) and robust evidence matching.

Security property:
- Comments and docstrings are stripped before checking model-cited evidence AND
  when constructing sanitized untrusted code blocks for LLM triage, so
  instructions or fake defense claims inside comments cannot bypass checks.
- Evidence matching normalizes whitespace and quote style (``'`` vs ``"``) so
  minor formatting differences from the LLM do not cause false rejections.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from typing import Set, Tuple


def _docstring_ranges(source: str) -> Set[Tuple[int, int]]:
    """Return ``(start_line, end_line)`` spans for module/class/function docstrings."""
    ranges: Set[Tuple[int, int]] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ranges

    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", None)
            if not body:
                continue
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                start = getattr(first, "lineno", 0)
                end = getattr(first, "end_lineno", start) or start
                ranges.add((start, end))
    return ranges


def strip_python_comments_and_docstrings(source: str) -> str:
    """Remove Python ``#`` comments and docstrings while preserving line numbers."""
    if not source:
        return ""
    doc_spans = _docstring_ranges(source)
    lines = source.splitlines(keepends=True)

    # Blank out docstring line contents (keep newlines so line numbers stay aligned).
    for start, end in doc_spans:
        for ln in range(max(1, start), min(len(lines), end) + 1):
            lines[ln - 1] = "\n" if lines[ln - 1].endswith("\n") else ""

    cleaned = "".join(lines)
    # Remove `#` comments using tokenize so `#` inside real string literals is preserved.
    out_chars = list(cleaned)
    line_offsets = [0]
    for ln in cleaned.splitlines(keepends=True):
        line_offsets.append(line_offsets[-1] + len(ln))

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(cleaned).readline))
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                s_row, s_col = tok.start
                e_row, e_col = tok.end
                if s_row - 1 < len(line_offsets) and e_row - 1 < len(line_offsets):
                    abs_start = line_offsets[s_row - 1] + s_col
                    abs_end = line_offsets[e_row - 1] + e_col
                    for idx in range(abs_start, min(abs_end, len(out_chars))):
                        if out_chars[idx] != "\n":
                            out_chars[idx] = " "
    except (tokenize.TokenError, IndentationError):
        # Best-effort fallback for partial slices.
        pass

    result_lines = [ln.rstrip() for ln in "".join(out_chars).splitlines()]
    return "\n".join(result_lines)


def strip_line_numbered_prefix(code_slice: str) -> str:
    """Strip ``   4: `` line-number prefixes emitted by ``RepoSlicer``."""
    return "\n".join(re.sub(r"^\s*\d+:\s?", "", ln) for ln in (code_slice or "").splitlines())


def strip_generic_comments(source: str) -> str:
    """Best-effort comment stripping for SQL/JS/C-style snippets."""
    text = re.sub(r"/\*.*?\*/", "", source or "", flags=re.DOTALL)
    text = re.sub(r"(?m)//.*$", "", text)
    text = re.sub(r"(?m)--.*$", "", text)
    return text


def strip_comments_for_language(source: str, language: str = "python") -> str:
    raw = strip_line_numbered_prefix(source)
    if (language or "python").lower() == "python":
        return strip_python_comments_and_docstrings(raw)
    return strip_generic_comments(raw)


def normalize_for_evidence(text: str) -> str:
    """Normalize quotes and collapse whitespace for resilient substring matching."""
    t = (text or "").replace("\r\n", "\n")
    # Remove line-number prefixes if the model copied them.
    t = strip_line_numbered_prefix(t)
    # Normalize quote style, collapse whitespace, and ignore spacing around delimiters.
    t = t.replace("'", '"')
    t = re.sub(r"\s+", " ", t).strip()
    t = re.sub(r"\s*([(),:=])\s*", r"\1", t)
    return t


def verify_evidence_in_code(
    quote: str,
    code_slice: str,
    language: str = "python",
) -> bool:
    """Return True iff ``quote`` appears in comment/docstring-stripped code."""
    norm_quote = normalize_for_evidence(quote)
    if len(norm_quote) < 4:
        return False
    stripped = strip_comments_for_language(code_slice, language=language)
    norm_code = normalize_for_evidence(stripped)
    if not norm_code:
        return False
    return norm_quote in norm_code
