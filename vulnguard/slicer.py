"""Bounded Python AST context & inter-procedural taint slicer.

Takes normalized candidate findings from ``vulnguard.scanner`` and produces
token-bounded slices (default 6,000 tokens, strictly <8,000) enriched with:
- Enclosing function/method/class scope (with decorators and docstrings)
- Local import resolution and cross-file caller/callee context (up to 8 hops)
- Source-to-sink taint signals for common Python web frameworks (Flask, Django,
  FastAPI) and OWASP Top 10 sinks
- Framework sanitizer / mitigation hints (surfaced as evidence for LLM triage;
  never silently suppresses findings on heuristics alone)

Zero third-party dependencies so it runs reliably anywhere Python 3.10+ runs.
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from vulnguard.scanner import Finding

DEFAULT_MAX_HOPS = 2
MAX_ALLOWED_HOPS = 8
DEFAULT_MAX_TOKENS = 6000
HARD_TOKEN_CEILING = 7900
DEFAULT_CONTEXT_LINES = 20
DEFAULT_MAX_RELATED_SNIPPET_LINES = 45
DEFAULT_MAX_INDEXED_FILES = 500
SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
    "dist",
    "build",
    ".tox",
})

# Untrusted input source patterns (substring match on unparsed AST call/attr).
SOURCE_PATTERNS: Tuple[str, ...] = (
    "request.args",
    "request.GET",
    "request.POST",
    "request.form",
    "request.json",
    "request.get_json",
    "request.data",
    "request.values",
    "request.cookies",
    "request.headers",
    "request.files",
    "request.query_params",
    "request.path_params",
    "req.GET",
    "req.POST",
    "req.args",
    "params.get",
    "sys.argv",
    "os.environ",
    "os.getenv",
    "flask.request",
    "input(",
)

ROUTE_DECORATOR_KEYWORDS: Tuple[str, ...] = (
    ".route",
    ".get",
    ".post",
    ".put",
    ".delete",
    ".patch",
    ".api_view",
)

FASTAPI_PARAM_MARKERS: Tuple[str, ...] = (
    "Query(",
    "Body(",
    "Path(",
    "Form(",
    "Header(",
    "Cookie(",
)

SQL_SINKS: Tuple[str, ...] = (
    ".execute",
    ".executemany",
    ".raw",
    "sqlalchemy.text",
    "text",
)

CMD_SINKS: Tuple[str, ...] = (
    "os.system",
    "os.popen",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
)

CODE_AND_DESER_SINKS: Tuple[str, ...] = (
    "eval",
    "exec",
    "pickle.load",
    "pickle.loads",
    "cPickle.loads",
    "marshal.loads",
    "yaml.load",
)

PATH_SINKS: Tuple[str, ...] = (
    "open",
    "send_file",
    "send_from_directory",
    ".read_text",
    ".write_text",
    ".read_bytes",
    ".write_bytes",
)

SSRF_SINKS: Tuple[str, ...] = (
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.patch",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.request",
    "urllib.request.urlopen",
    "urlopen",
)

XSS_SINKS: Tuple[str, ...] = (
    "render_template_string",
    "mark_safe",
    "Markup",
    "HttpResponse",
)

MITIGATION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("shlex.quote", "shlex_quote"),
    ("yaml.safe_load", "yaml_safe_loader"),
    ("SafeLoader", "yaml_safe_loader"),
    ("ast.literal_eval", "ast_literal_eval"),
    ("html.escape", "html_escape"),
    ("markupsafe.escape", "html_escape"),
    ("bleach.clean", "html_escape"),
    ("os.path.basename", "path_basename"),
    ("secure_filename", "path_basename"),
    ("re.fullmatch", "regex_validation"),
    ("re.match", "regex_validation"),
    ("uuid.UUID", "strict_type_cast"),
    (".filter_by(", "orm_filter_kwargs"),
    (".filter(", "orm_filter_kwargs"),
)

IGNORE_CALL_NAMES = frozenset({
    "len", "str", "int", "float", "bool", "list", "dict", "set", "tuple",
    "print", "range", "enumerate", "zip", "sorted", "reversed", "min", "max",
    "sum", "any", "all", "isinstance", "issubclass", "type", "getattr",
    "setattr", "hasattr", "repr", "format", "append", "extend", "get", "pop",
    "update", "items", "keys", "values", "strip", "split", "join", "lower",
    "upper", "replace", "startswith", "endswith", "encode", "decode",
})


@dataclass
class TaintData:
    sources: List[str] = field(default_factory=list)
    sinks: List[str] = field(default_factory=list)
    tainted_variables: List[str] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)
    unparameterized_sink: bool = False
    confidence: str = "NONE"


@dataclass
class RelatedSymbolData:
    role: str  # "caller" | "callee"
    name: str
    path: str
    line: int
    end_line: int
    hop: int
    signature: str
    snippet: str


@dataclass
class SliceResult:
    finding_id: str
    rule_id: str
    path: str
    line: int
    end_line: int
    cwe: str
    message: str
    enclosing_symbol: str
    slice_start_line: int
    slice_end_line: int
    code_slice: str
    severity: str = ""
    imports: List[str] = field(default_factory=list)
    taint: TaintData = field(default_factory=TaintData)
    dataflow_trace: Optional[Dict[str, Any]] = None
    trace_snippets: List[Dict[str, Any]] = field(default_factory=list)
    related_symbols: List[RelatedSymbolData] = field(default_factory=list)
    estimated_tokens: int = 0
    truncated: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class _SymbolDef:
    name: str
    qualname: str
    path: str  # posix relative to repo root
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
    line: int
    end_line: int
    signature: str


@dataclass
class _ParsedFile:
    rel_path: str
    abs_path: Path
    source: str
    lines: List[str]
    tree: ast.Module
    imports: List[str]
    import_map: Dict[str, Tuple[str, Optional[str]]]  # local_name -> (module, attr_or_none)
    symbols: List[_SymbolDef]
    symbols_by_name: Dict[str, List[_SymbolDef]]


def estimate_tokens(text: str) -> int:
    """Conservative ~4 chars/token estimate for budget enforcement."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _safe_unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _format_signature(node: ast.AST) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
        args = _safe_unparse(node.args)
        ret = f" -> {_safe_unparse(node.returns)}" if node.returns else ""
        return f"{prefix} {node.name}({args}){ret}:"
    if isinstance(node, ast.ClassDef):
        bases = ", ".join(_safe_unparse(b) for b in node.bases)
        return f"class {node.name}({bases}):" if bases else f"class {node.name}:"
    return ""


def _node_span(node: ast.AST) -> Tuple[int, int]:
    start = getattr(node, "lineno", 1)
    decorators = getattr(node, "decorator_list", None)
    if decorators:
        start = min([start] + [getattr(d, "lineno", start) for d in decorators])
    end = getattr(node, "end_lineno", None) or start
    return start, max(start, end)


def _number_lines(lines: Sequence[str], start_line: int, end_line: int) -> str:
    start_idx = max(0, start_line - 1)
    end_idx = min(len(lines), end_line)
    out = []
    for idx in range(start_idx, end_idx):
        out.append(f"{idx + 1:>4}: {lines[idx]}")
    return "\n".join(out)


def _trim_to_token_window(
    lines: Sequence[str],
    start_line: int,
    end_line: int,
    focus_line: int,
    max_tokens: int,
) -> Tuple[str, int, int, bool]:
    """Return numbered code slice fitting inside max_tokens, centered on focus_line."""
    rendered = _number_lines(lines, start_line, end_line)
    if estimate_tokens(rendered) <= max_tokens:
        return rendered, start_line, end_line, False

    cur_start = max(start_line, min(focus_line, end_line))
    cur_end = cur_start
    best = _number_lines(lines, cur_start, cur_end)
    if estimate_tokens(best) > max_tokens:
        # Single huge line fallback.
        max_chars = max(16, max_tokens * 4)
        return best[:max_chars], cur_start, cur_end, True

    # Expand symmetrically around focus line until hitting token budget.
    while cur_start > start_line or cur_end < end_line:
        expanded = False
        if cur_start > start_line:
            cand = _number_lines(lines, cur_start - 1, cur_end)
            if estimate_tokens(cand) <= max_tokens:
                cur_start -= 1
                best = cand
                expanded = True
        if cur_end < end_line:
            cand = _number_lines(lines, cur_start, cur_end + 1)
            if estimate_tokens(cand) <= max_tokens:
                cur_end += 1
                best = cand
                expanded = True
        if not expanded:
            break
    return best, cur_start, cur_end, True


def _extract_imports(
    tree: ast.Module,
) -> Tuple[List[str], Dict[str, Tuple[str, Optional[str]]]]:
    lines: List[str] = []
    mapping: Dict[str, Tuple[str, Optional[str]]] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            lines.append(_safe_unparse(node))
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mapping[local] = (alias.name, None)
        elif isinstance(node, ast.ImportFrom):
            lines.append(_safe_unparse(node))
            dots = "." * (node.level or 0)
            mod = f"{dots}{node.module or ''}"
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                mapping[local] = (mod, alias.name)
    return lines, mapping


def _collect_symbols(tree: ast.Module, rel_path: str) -> List[_SymbolDef]:
    symbols: List[_SymbolDef] = []

    def walk(stmts: Sequence[ast.stmt], prefix: str = "") -> None:
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}{node.name}"
                start, end = _node_span(node)
                symbols.append(_SymbolDef(
                    name=node.name,
                    qualname=qual,
                    path=rel_path,
                    node=node,
                    line=start,
                    end_line=end,
                    signature=_format_signature(node),
                ))
                # Do not treat nested closures as top-level cross-file symbols.
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                start, end = _node_span(node)
                symbols.append(_SymbolDef(
                    name=node.name,
                    qualname=qual,
                    path=rel_path,
                    node=node,
                    line=start,
                    end_line=end,
                    signature=_format_signature(node),
                ))
                walk(node.body, f"{qual}.")

    walk(tree.body)
    return symbols


def _resolve_module_to_relpath(
    module: str,
    current_rel_path: str,
    root: Path,
    known_files: Set[str],
) -> Optional[str]:
    """Resolve an import module name to a local .py file inside ``root``."""
    if not module:
        return None

    candidates: List[Path] = []
    if module.startswith("."):
        level = len(module) - len(module.lstrip("."))
        rest = module.lstrip(".")
        base_dir = (root / current_rel_path).parent
        for _ in range(level - 1):
            base_dir = base_dir.parent
        rel_mod = Path(*rest.split(".")) if rest else Path()
        target_base = base_dir / rel_mod
        candidates.extend([
            target_base.with_suffix(".py") if rel_mod.parts else target_base / "__init__.py",
            target_base / "__init__.py",
        ])
    else:
        rel_mod = Path(*module.split("."))
        candidates.extend([
            root / rel_mod.with_suffix(".py"),
            root / rel_mod / "__init__.py",
        ])
        # Also handle src-layout or package sub-roots relative to current file's parent.
        cur_parent = (root / current_rel_path).parent
        candidates.extend([
            cur_parent / rel_mod.with_suffix(".py"),
            cur_parent / rel_mod / "__init__.py",
        ])

    for cand in candidates:
        try:
            resolved = cand.resolve()
            rel = resolved.relative_to(root).as_posix()
        except (ValueError, OSError):
            continue
        if rel in known_files:
            return rel
    return None


def _expr_references_tainted(expr: Optional[ast.AST], tainted: Set[str]) -> bool:
    if expr is None or not tainted:
        return False
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
    return False


def _expr_is_source(expr: Optional[ast.AST]) -> Optional[str]:
    if expr is None:
        return None
    text = _safe_unparse(expr)
    for pat in SOURCE_PATTERNS:
        if pat in text:
            return pat
    return None


def _target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: List[str] = []
        for elt in target.elts:
            names.extend(_target_names(elt))
        return names
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _is_dynamic_sql_arg(arg: ast.AST, tainted: Set[str]) -> Tuple[bool, bool]:
    """Return ``(is_dynamic, uses_taint)`` for a SQL query argument."""
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return False, False
    if isinstance(arg, ast.JoinedStr):
        uses_taint = any(
            isinstance(v, ast.FormattedValue) and _expr_references_tainted(v.value, tainted)
            for v in arg.values
        )
        return True, uses_taint
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True, _expr_references_tainted(arg, tainted)
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and arg.func.attr == "format"
    ):
        return True, _expr_references_tainted(arg, tainted)
    if isinstance(arg, ast.Name):
        return (arg.id in tainted), (arg.id in tainted)
    return False, False


def _has_sql_params(call: ast.Call) -> bool:
    if len(call.args) >= 2:
        return True
    return any(kw.arg in {"params", "parameters", "bindings"} for kw in call.keywords)


def _has_shell_true(call: ast.Call) -> bool:
    return any(
        kw.arg == "shell"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in call.keywords
    )


def _has_safe_yaml_loader(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            loader_txt = _safe_unparse(kw.value)
            if "SafeLoader" in loader_txt or "CSafeLoader" in loader_txt:
                return True
    return False


def _matches_sink(func_name: str, sink_list: Sequence[str]) -> bool:
    for sink in sink_list:
        if sink.startswith("."):
            if func_name.endswith(sink):
                return True
        elif func_name == sink or func_name.endswith(f".{sink}"):
            return True
    return False


def analyze_taint(node: ast.AST) -> TaintData:
    """Extract deterministic source, taint, sink, and mitigation signals from AST."""
    sources: Set[str] = set()
    sinks: Set[str] = set()
    tainted: Set[str] = set()
    mitigations: Set[str] = set()
    unparameterized_sink = False
    has_tainted_sink = False

    # 1. Detect web-framework route handler parameters as untrusted entry points.
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        is_route = False
        for dec in node.decorator_list:
            dec_txt = _safe_unparse(dec)
            if any(k in dec_txt for k in ROUTE_DECORATOR_KEYWORDS):
                is_route = True
                sources.add(f"route_decorator:{dec_txt.split('(')[0]}")
        all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        defaults_offset = len(all_args) - len(node.args.defaults)
        for idx, arg in enumerate(all_args):
            if arg.arg in {"self", "cls"}:
                continue
            default_txt = ""
            if idx >= defaults_offset and node.args.defaults:
                default_txt = _safe_unparse(node.args.defaults[idx - defaults_offset])
            if arg.arg in {"request", "req"}:
                tainted.add(arg.arg)
                sources.add(f"param:{arg.arg}")
            elif is_route or any(m in default_txt for m in FASTAPI_PARAM_MARKERS):
                tainted.add(arg.arg)
                sources.add(f"route_param:{arg.arg}")

    # 2. Fixed-point taint propagation over assignments (handles multi-hop local vars).
    assign_nodes = [
        n for n in ast.walk(node)
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))
    ]
    tainted_exprs: Dict[str, ast.AST] = {}
    for _ in range(4):
        changed = False
        for anode in assign_nodes:
            if isinstance(anode, ast.Assign):
                targets = [name for t in anode.targets for name in _target_names(t)]
                val = anode.value
            elif isinstance(anode, ast.AnnAssign) and anode.value is not None:
                targets = _target_names(anode.target)
                val = anode.value
            elif isinstance(anode, ast.AugAssign):
                targets = _target_names(anode.target)
                val = anode.value
            elif isinstance(anode, ast.NamedExpr):
                targets = _target_names(anode.target)
                val = anode.value
            else:
                continue

            src = _expr_is_source(val)
            if src:
                sources.add(src)
            if src or _expr_references_tainted(val, tainted):
                for name in targets:
                    if name not in tainted:
                        tainted.add(name)
                        tainted_exprs[name] = val
                        changed = True
        if not changed:
            break

    # Map dynamic SQL query strings stored in variables before execute(query).
    dynamic_query_vars: Dict[str, bool] = {}
    for anode in assign_nodes:
        if isinstance(anode, ast.Assign):
            targets = [name for t in anode.targets for name in _target_names(t)]
            val = anode.value
        elif isinstance(anode, ast.AnnAssign) and anode.value is not None:
            targets = _target_names(anode.target)
            val = anode.value
        else:
            continue
        is_dyn, uses_taint = _is_dynamic_sql_arg(val, tainted)
        if is_dyn:
            for name in targets:
                dynamic_query_vars[name] = dynamic_query_vars.get(name, False) or uses_taint

    # 3. Inspect calls for mitigations and dangerous sinks.
    whole_text = _safe_unparse(node)
    for pattern, label in MITIGATION_PATTERNS:
        if pattern in whole_text:
            mitigations.add(label)

    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        func_name = _safe_unparse(sub.func)
        call_text = _safe_unparse(sub)

        if func_name in {"int", "float"} and sub.args:
            if _expr_references_tainted(sub.args[0], tainted):
                mitigations.add("strict_type_cast")

        # SQL sinks
        if _matches_sink(func_name, SQL_SINKS):
            if func_name == "text" and "sqlalchemy" not in whole_text:
                continue
            if sub.args:
                arg0 = sub.args[0]
                is_dyn, uses_taint = _is_dynamic_sql_arg(arg0, tainted)
                if isinstance(arg0, ast.Name) and arg0.id in dynamic_query_vars:
                    is_dyn = True
                    uses_taint = uses_taint or dynamic_query_vars[arg0.id]
                has_params = _has_sql_params(sub)
                if not is_dyn and has_params:
                    mitigations.add("parameterized_sql_query")
                    sinks.add(f"{func_name} (parameterized)")
                elif is_dyn:
                    sinks.add(func_name)
                    unparameterized_sink = True
                    if uses_taint:
                        has_tainted_sink = True
                elif not is_dyn:
                    sinks.add(f"{func_name} (constant)")
            continue

        # Command execution sinks
        if _matches_sink(func_name, CMD_SINKS):
            shell_true = _has_shell_true(sub)
            tainted_arg = any(_expr_references_tainted(a, tainted) for a in sub.args)
            if func_name.startswith("subprocess.") and not shell_true and sub.args:
                if isinstance(sub.args[0], (ast.List, ast.Tuple)):
                    mitigations.add("subprocess_arg_list")
            if shell_true or func_name in {"os.system", "os.popen"} or tainted_arg:
                sinks.add(func_name)
                if tainted_arg:
                    has_tainted_sink = True
                    if shell_true or func_name in {"os.system", "os.popen"}:
                        unparameterized_sink = True
            continue

        # Deserialization & dynamic code execution
        if _matches_sink(func_name, CODE_AND_DESER_SINKS):
            if func_name.endswith("yaml.load") and _has_safe_yaml_loader(sub):
                mitigations.add("yaml_safe_loader")
                continue
            sinks.add(func_name)
            if any(_expr_references_tainted(a, tainted) for a in sub.args):
                has_tainted_sink = True
                unparameterized_sink = True
            continue

        # Path traversal
        if _matches_sink(func_name, PATH_SINKS):
            if any(_expr_references_tainted(a, tainted) for a in sub.args):
                sinks.add(func_name)
                has_tainted_sink = True
            continue

        # SSRF
        if _matches_sink(func_name, SSRF_SINKS):
            if any(_expr_references_tainted(a, tainted) for a in sub.args) or any(
                _expr_references_tainted(kw.value, tainted) for kw in sub.keywords
            ):
                sinks.add(func_name)
                has_tainted_sink = True
            continue

        # XSS / template injection
        if _matches_sink(func_name, XSS_SINKS):
            if any(_expr_references_tainted(a, tainted) for a in sub.args):
                sinks.add(func_name)
                has_tainted_sink = True
            elif "render_template_string" in call_text:
                sinks.add(func_name)

    if has_tainted_sink and unparameterized_sink:
        confidence = "HIGH"
    elif has_tainted_sink or unparameterized_sink:
        confidence = "MEDIUM"
    elif sources or sinks:
        confidence = "LOW"
    else:
        confidence = "NONE"

    return TaintData(
        sources=sorted(sources),
        sinks=sorted(sinks),
        tainted_variables=sorted(tainted),
        mitigations=sorted(mitigations),
        unparameterized_sink=unparameterized_sink,
        confidence=confidence,
    )


def _find_enclosing_symbol(
    symbols: Sequence[_SymbolDef],
    line: int,
    end_line: int,
) -> Optional[_SymbolDef]:
    """Return tightest enclosing function/method, or class if not inside a method."""
    containing = [s for s in symbols if s.line <= line and s.end_line >= end_line]
    if not containing:
        containing = [s for s in symbols if s.line <= line <= s.end_line]
    if not containing:
        return None
    funcs = [
        s for s in containing
        if isinstance(s.node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    pool = funcs if funcs else containing
    return min(pool, key=lambda s: s.end_line - s.line)


def _extract_called_names(node: ast.AST) -> List[str]:
    seen: Set[str] = set()
    ordered: List[str] = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        if isinstance(sub.func, ast.Name):
            name = sub.func.id
        elif isinstance(sub.func, ast.Attribute):
            name = sub.func.attr
        else:
            continue
        if name in IGNORE_CALL_NAMES or name in seen:
            continue
        seen.add(name)
        ordered.append(name)
    return ordered


def _extract_call_expressions(node: ast.AST) -> List[Tuple[Optional[str], str]]:
    """Return unique ``(qualifier_or_none, func_name)`` pairs called in ``node``."""
    seen: Set[Tuple[Optional[str], str]] = set()
    ordered: List[Tuple[Optional[str], str]] = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        if isinstance(sub.func, ast.Name):
            pair = (None, sub.func.id)
        elif isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
            pair = (sub.func.value.id, sub.func.attr)
        elif isinstance(sub.func, ast.Attribute):
            pair = (None, sub.func.attr)
        else:
            continue
        if pair[1] in IGNORE_CALL_NAMES or pair in seen:
            continue
        seen.add(pair)
        ordered.append(pair)
    return ordered


class RepoSlicer:
    """Indexes Python files in a target repo and produces bounded AST slices."""

    def __init__(
        self,
        root: str | Path,
        max_hops: int = DEFAULT_MAX_HOPS,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        context_lines: int = DEFAULT_CONTEXT_LINES,
        max_indexed_files: int = DEFAULT_MAX_INDEXED_FILES,
    ) -> None:
        self.root = Path(root).resolve()
        self.max_hops = max(0, min(max_hops, MAX_ALLOWED_HOPS))
        self.max_tokens = max(256, min(max_tokens, HARD_TOKEN_CEILING))
        self.context_lines = max(5, context_lines)
        self.max_indexed_files = max_indexed_files
        self._files: Dict[str, _ParsedFile] = {}
        self._known_relpaths: Set[str] = set()
        self._indexed = False

    def _index_repo(self) -> None:
        if self._indexed:
            return
        self._indexed = True
        if not self.root.is_dir():
            return

        py_files: List[Path] = []
        for path in self.root.rglob("*.py"):
            if any(part in SKIP_DIRS for part in path.relative_to(self.root).parts):
                continue
            py_files.append(path)
            if len(py_files) >= self.max_indexed_files:
                break

        for path in sorted(py_files):
            try:
                resolved = path.resolve()
                rel = resolved.relative_to(self.root).as_posix()
            except (ValueError, OSError):
                continue
            self._known_relpaths.add(rel)

        for rel in sorted(self._known_relpaths):
            self._parse_file(rel)

    def _parse_file(self, rel_path: str) -> Optional[_ParsedFile]:
        if rel_path in self._files:
            return self._files[rel_path]
        abs_path = (self.root / rel_path).resolve()
        try:
            abs_path.relative_to(self.root)
        except ValueError:
            return None
        if not abs_path.is_file():
            return None
        try:
            source = abs_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=rel_path)
        except (OSError, SyntaxError, ValueError):
            return None

        imports, import_map = _extract_imports(tree)
        symbols = _collect_symbols(tree, rel_path)
        by_name: Dict[str, List[_SymbolDef]] = {}
        for sym in symbols:
            by_name.setdefault(sym.name, []).append(sym)
        parsed = _ParsedFile(
            rel_path=rel_path,
            abs_path=abs_path,
            source=source,
            lines=source.splitlines(),
            tree=tree,
            imports=imports,
            import_map=import_map,
            symbols=symbols,
            symbols_by_name=by_name,
        )
        self._files[rel_path] = parsed
        return parsed

    def _resolve_callees(
        self,
        parsed: _ParsedFile,
        node: ast.AST,
        current_qualname: str,
    ) -> List[_SymbolDef]:
        results: List[_SymbolDef] = []
        seen: Set[Tuple[str, str]] = set()

        for qualifier, name in _extract_call_expressions(node):
            matched: List[_SymbolDef] = []

            if qualifier is None:
                # 1. Same file definition
                matched.extend(parsed.symbols_by_name.get(name, []))
                # 2. Direct ``from mod import name``
                if name in parsed.import_map:
                    mod, attr = parsed.import_map[name]
                    target_rel = _resolve_module_to_relpath(
                        mod, parsed.rel_path, self.root, self._known_relpaths
                    )
                    if target_rel and target_rel in self._files:
                        t_file = self._files[target_rel]
                        lookup = attr or name
                        matched.extend(t_file.symbols_by_name.get(lookup, []))
            elif qualifier == "self":
                if "." in current_qualname:
                    cls_name = current_qualname.split(".")[0]
                    for sym in parsed.symbols_by_name.get(name, []):
                        if sym.qualname == f"{cls_name}.{name}":
                            matched.append(sym)
            elif qualifier in parsed.import_map:
                # ``import helpers`` -> ``helpers.sanitize(...)``
                mod, attr = parsed.import_map[qualifier]
                target_rel = _resolve_module_to_relpath(
                    mod, parsed.rel_path, self.root, self._known_relpaths
                )
                if target_rel and target_rel in self._files:
                    t_file = self._files[target_rel]
                    matched.extend(t_file.symbols_by_name.get(name, []))
                elif attr:
                    # Handle ``from pkg import submod`` -> ``submod.fn()``
                    sub_mod = f"{mod}.{attr}" if mod else attr
                    sub_rel = _resolve_module_to_relpath(
                        sub_mod, parsed.rel_path, self.root, self._known_relpaths
                    )
                    if sub_rel and sub_rel in self._files:
                        matched.extend(self._files[sub_rel].symbols_by_name.get(name, []))

            for sym in matched:
                key = (sym.path, sym.qualname)
                if key == (parsed.rel_path, current_qualname) or key in seen:
                    continue
                if isinstance(sym.node, ast.ClassDef):
                    continue
                seen.add(key)
                results.append(sym)

        return results

    def _resolve_callers(
        self,
        target_sym: _SymbolDef,
    ) -> List[_SymbolDef]:
        callers: List[_SymbolDef] = []
        seen: Set[Tuple[str, str]] = set()
        target_name = target_sym.name
        target_module_stem = Path(target_sym.path).stem

        for rel, pfile in self._files.items():
            # Cross-file check: only inspect files that import this symbol or module.
            if rel != target_sym.path:
                imports_target = False
                for local, (mod, attr) in pfile.import_map.items():
                    resolved = _resolve_module_to_relpath(
                        mod, rel, self.root, self._known_relpaths
                    )
                    if resolved == target_sym.path and (attr is None or attr == target_name):
                        imports_target = True
                        break
                    if attr == target_module_stem:
                        imports_target = True
                        break
                if not imports_target:
                    continue

            for sym in pfile.symbols:
                if not isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                key = (sym.path, sym.qualname)
                if key == (target_sym.path, target_sym.qualname) or key in seen:
                    continue
                if target_name in _extract_called_names(sym.node):
                    seen.add(key)
                    callers.append(sym)
        return callers

    def _symbol_to_related(
        self,
        sym: _SymbolDef,
        role: str,
        hop: int,
        remaining_tokens: int,
    ) -> Optional[RelatedSymbolData]:
        pfile = self._files.get(sym.path)
        if not pfile or remaining_tokens < 40:
            return None
        max_end = min(sym.end_line, sym.line + DEFAULT_MAX_RELATED_SNIPPET_LINES - 1)
        snippet, _, _, _ = _trim_to_token_window(
            pfile.lines,
            sym.line,
            max_end,
            sym.line,
            max_tokens=remaining_tokens,
        )
        return RelatedSymbolData(
            role=role,
            name=sym.qualname,
            path=sym.path,
            line=sym.line,
            end_line=sym.end_line,
            hop=hop,
            signature=sym.signature,
            snippet=snippet,
        )

    def _extract_trace_snippets(
        self,
        trace_obj: Optional[Dict[str, Any]],
        main_rel_path: str,
        main_start: int,
        main_end: int,
        remaining_tokens: int,
    ) -> Tuple[List[Dict[str, Any]], int, bool]:
        """Pull compact source/intermediate/sink context lines from Semgrep dataflow_trace."""
        if not trace_obj:
            return [], 0, False
        steps: List[Tuple[str, Dict[str, Any]]] = []
        if isinstance(trace_obj.get("source"), dict):
            steps.append(("source", trace_obj["source"]))
        for idx, inter in enumerate(trace_obj.get("intermediates") or [], start=1):
            if isinstance(inter, dict):
                steps.append((f"intermediate_{idx}", inter))
        if isinstance(trace_obj.get("sink"), dict):
            steps.append(("sink", trace_obj["sink"]))

        snippets: List[Dict[str, Any]] = []
        seen_locs: Set[Tuple[str, int]] = set()
        used = 0
        was_truncated = False

        for role, node in steps:
            raw_path = str(node.get("path", "")).replace("\\", "/")
            line_no = max(1, int(node.get("line", 1)))
            if not raw_path:
                continue
            abs_p = (self.root / raw_path).resolve()
            try:
                rel_p = abs_p.relative_to(self.root).as_posix()
            except ValueError:
                continue
            if (rel_p, line_no) in seen_locs:
                continue
            seen_locs.add((rel_p, line_no))

            # Skip duplicating lines already fully visible inside the primary code slice.
            if rel_p == main_rel_path and main_start <= line_no <= main_end:
                continue

            budget_left = remaining_tokens - used
            if budget_left < 40:
                was_truncated = True
                break
            pfile = self._parse_file(rel_p)
            if pfile is not None:
                s_lines = pfile.lines
            elif abs_p.is_file():
                try:
                    s_lines = abs_p.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
            else:
                continue

            win_start = max(1, line_no - 3)
            win_end = min(len(s_lines) or 1, line_no + 3)
            snip, win_start, win_end, snip_trunc = _trim_to_token_window(
                s_lines, win_start, win_end, line_no, min(budget_left, 300)
            )
            cost = estimate_tokens(snip)
            if used + cost > remaining_tokens:
                was_truncated = True
                break
            snippets.append({
                "role": role,
                "path": rel_p,
                "line": line_no,
                "start_line": win_start,
                "end_line": win_end,
                "snippet": snip,
            })
            used += cost
            if snip_trunc:
                was_truncated = True

        return snippets, used, was_truncated

    def slice_finding(self, finding: Finding) -> SliceResult:
        """Build a bounded context + taint slice for a single candidate finding."""
        self._index_repo()

        trace_obj: Optional[Dict[str, Any]] = None
        if finding.dataflow_trace:
            try:
                parsed_trace = json.loads(finding.dataflow_trace)
                if isinstance(parsed_trace, dict):
                    trace_obj = parsed_trace
            except json.JSONDecodeError:
                trace_obj = None

        rel_path = finding.path.replace("\\", "/")
        abs_path = (self.root / rel_path).resolve()
        try:
            rel_path = abs_path.relative_to(self.root).as_posix()
        except ValueError:
            return SliceResult(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                path=finding.path,
                line=finding.line,
                end_line=finding.end_line,
                cwe=finding.cwe,
                message=finding.message,
                severity=finding.severity,
                enclosing_symbol="<outside_root>",
                slice_start_line=max(1, finding.line),
                slice_end_line=max(1, finding.end_line),
                code_slice="",
                dataflow_trace=trace_obj,
                error="Finding path escapes target repository root",
            )

        if not abs_path.is_file():
            return SliceResult(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                path=rel_path,
                line=finding.line,
                end_line=finding.end_line,
                cwe=finding.cwe,
                message=finding.message,
                severity=finding.severity,
                enclosing_symbol="<missing>",
                slice_start_line=max(1, finding.line),
                slice_end_line=max(1, finding.end_line),
                code_slice="",
                dataflow_trace=trace_obj,
                error=f"File not found: {rel_path}",
            )

        parsed = self._parse_file(rel_path)
        if parsed is None:
            # Graceful fallback for syntax errors: return plain line window.
            try:
                raw_lines = abs_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                return SliceResult(
                    finding_id=finding.finding_id,
                    rule_id=finding.rule_id,
                    path=rel_path,
                    line=finding.line,
                    end_line=finding.end_line,
                    cwe=finding.cwe,
                    message=finding.message,
                    severity=finding.severity,
                    enclosing_symbol="<unreadable>",
                    slice_start_line=max(1, finding.line),
                    slice_end_line=max(1, finding.end_line),
                    code_slice="",
                    dataflow_trace=trace_obj,
                    error=str(exc),
                )
            s_line = max(1, finding.line - self.context_lines)
            e_line = min(len(raw_lines) or 1, finding.end_line + self.context_lines)
            snippet, s_line, e_line, truncated = _trim_to_token_window(
                raw_lines, s_line, e_line, finding.line, self.max_tokens
            )
            return SliceResult(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                path=rel_path,
                line=finding.line,
                end_line=finding.end_line,
                cwe=finding.cwe,
                message=finding.message,
                severity=finding.severity,
                enclosing_symbol="<syntax_error_fallback>",
                slice_start_line=s_line,
                slice_end_line=e_line,
                code_slice=snippet,
                dataflow_trace=trace_obj,
                estimated_tokens=estimate_tokens(snippet),
                truncated=truncated,
                error="AST parse failed; fell back to line window",
            )

        enclosing = _find_enclosing_symbol(parsed.symbols, finding.line, finding.end_line)
        if enclosing is not None:
            symbol_name = enclosing.qualname
            raw_start, raw_end = enclosing.line, enclosing.end_line
            taint = analyze_taint(enclosing.node)
        else:
            symbol_name = "<module>"
            raw_start = max(1, finding.line - self.context_lines)
            raw_end = min(len(parsed.lines) or 1, finding.end_line + self.context_lines)
            taint = analyze_taint(parsed.tree)

        # Merge Semgrep dataflow_trace source/sink hints into taint evidence.
        if trace_obj:
            if isinstance(trace_obj.get("source"), dict) and trace_obj["source"].get("content"):
                src_tag = f"semgrep_trace:{trace_obj['source']['content'][:80]}"
                if src_tag not in taint.sources:
                    taint.sources.append(src_tag)
            if isinstance(trace_obj.get("sink"), dict) and trace_obj["sink"].get("content"):
                snk_tag = f"semgrep_trace:{trace_obj['sink']['content'][:80]}"
                if snk_tag not in taint.sinks:
                    taint.sinks.append(snk_tag)

        # Reserve headroom for imports + trace context so total payload stays inside budget.
        imports_text = "\n".join(parsed.imports)
        imports_tokens = estimate_tokens(imports_text)
        code_budget = max(200, self.max_tokens - min(imports_tokens, 600))
        code_slice, s_line, e_line, truncated = _trim_to_token_window(
            parsed.lines, raw_start, raw_end, finding.line, code_budget
        )
        used_tokens = estimate_tokens(code_slice) + imports_tokens

        # Priority 1: Semgrep dataflow_trace snippets outside the primary slice.
        trace_snippets, trace_used, trace_trunc = self._extract_trace_snippets(
            trace_obj,
            rel_path,
            s_line,
            e_line,
            max(0, self.max_tokens - used_tokens),
        )
        used_tokens += trace_used
        if trace_trunc:
            truncated = True

        # Priority 2: Inter-procedural callers/callees.
        related: List[RelatedSymbolData] = []
        if enclosing is not None and self.max_hops > 0:
            visited: Set[Tuple[str, str]] = {(enclosing.path, enclosing.qualname)}
            queue: List[Tuple[str, _SymbolDef, int]] = []

            for callee in self._resolve_callees(parsed, enclosing.node, enclosing.qualname):
                queue.append(("callee", callee, 1))
            for caller in self._resolve_callers(enclosing):
                queue.append(("caller", caller, 1))

            while queue:
                role, sym, hop = queue.pop(0)
                key = (sym.path, sym.qualname)
                if key in visited:
                    continue
                visited.add(key)

                remaining = self.max_tokens - used_tokens
                if remaining < 60:
                    truncated = True
                    break

                # Cap each related symbol so one large helper cannot starve others.
                per_symbol_cap = min(remaining, max(200, self.max_tokens // 4))
                rel_data = self._symbol_to_related(sym, role, hop, per_symbol_cap)
                if rel_data is None:
                    truncated = True
                    continue
                rel_tokens = estimate_tokens(rel_data.signature) + estimate_tokens(rel_data.snippet)
                if used_tokens + rel_tokens > self.max_tokens:
                    truncated = True
                    continue

                related.append(rel_data)
                used_tokens += rel_tokens

                if hop < self.max_hops:
                    sym_file = self._files.get(sym.path)
                    if sym_file is not None:
                        if role == "callee":
                            for next_c in self._resolve_callees(sym_file, sym.node, sym.qualname):
                                if (next_c.path, next_c.qualname) not in visited:
                                    queue.append(("callee", next_c, hop + 1))
                        else:
                            for next_caller in self._resolve_callers(sym):
                                if (next_caller.path, next_caller.qualname) not in visited:
                                    queue.append(("caller", next_caller, hop + 1))

        # Keep imports list trimmed if needed for strict token ceiling.
        kept_imports = list(parsed.imports)
        while kept_imports and used_tokens > self.max_tokens:
            removed = kept_imports.pop()
            used_tokens -= estimate_tokens(removed)
            truncated = True

        return SliceResult(
            finding_id=finding.finding_id,
            rule_id=finding.rule_id,
            path=rel_path,
            line=finding.line,
            end_line=finding.end_line,
            cwe=finding.cwe,
            message=finding.message,
            severity=finding.severity,
            enclosing_symbol=symbol_name,
            slice_start_line=s_line,
            slice_end_line=e_line,
            code_slice=code_slice,
            imports=kept_imports,
            taint=taint,
            dataflow_trace=trace_obj,
            trace_snippets=trace_snippets,
            related_symbols=related,
            estimated_tokens=used_tokens,
            truncated=truncated,
        )

    def slice_all(self, findings: Iterable[Finding]) -> List[SliceResult]:
        return [self.slice_finding(f) for f in findings]


def load_findings_csv(csv_path: str | Path) -> List[Finding]:
    """Load normalized candidates written by ``vulnguard.scanner.write_csv``."""
    out: List[Finding] = []
    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            out.append(Finding(
                finding_id=row["finding_id"],
                rule_id=row["rule_id"],
                path=row["path"],
                line=int(row["line"]),
                end_line=int(row["end_line"]),
                severity=row.get("severity", ""),
                cwe=row.get("cwe", ""),
                message=row.get("message", ""),
                dataflow_trace=row.get("dataflow_trace", ""),
            ))
    return out


def load_findings_auto(path: str | Path) -> List[Finding]:
    """Load normalized candidates from either JSONL or CSV."""
    p = Path(path)
    if p.suffix.lower() == ".jsonl":
        out: List[Finding] = []
        with open(p, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                trace_val = row.get("dataflow_trace", "")
                if isinstance(trace_val, dict):
                    trace_val = json.dumps(trace_val, separators=(",", ":"))
                out.append(Finding(
                    finding_id=row["finding_id"],
                    rule_id=row["rule_id"],
                    path=row["path"],
                    line=int(row["line"]),
                    end_line=int(row["end_line"]),
                    severity=row.get("severity", ""),
                    cwe=row.get("cwe", ""),
                    message=row.get("message", ""),
                    dataflow_trace=str(trace_val or ""),
                ))
        return out
    return load_findings_csv(p)


def write_slices_jsonl(slices: Sequence[SliceResult], out_path: str | Path) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for item in slices:
            f.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.slicer",
        description="Build bounded Python AST + call-graph slices for Semgrep candidates.",
    )
    p.add_argument("target_dir", help="Root directory of the scanned Python repository")
    p.add_argument("candidates_file", help="CSV or JSONL produced by vulnguard.scanner")
    p.add_argument("out_jsonl", help="Output JSONL file path for context slices")
    p.add_argument("--max-hops", type=int, default=DEFAULT_MAX_HOPS, help="Call-graph hop limit (0-8)")
    p.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS, help="Token budget (<8000)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    findings = load_findings_auto(args.candidates_file)
    slicer = RepoSlicer(args.target_dir, max_hops=args.max_hops, max_tokens=args.max_tokens)
    slices = slicer.slice_all(findings)
    write_slices_jsonl(slices, args.out_jsonl)
    truncated = sum(1 for s in slices if s.truncated)
    print(f"{len(slices)} slices written to {args.out_jsonl} ({truncated} truncated)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
