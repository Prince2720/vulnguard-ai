"""Versioned Pydantic v2 data contracts for the VulnGuard-AI pipeline.

Every stage (scanner -> slicer -> triage -> patcher -> sandbox -> eval) exchanges
strictly typed records defined here so storage (CSV/JSONL -> PostgreSQL 16),
orchestration (linear -> LangGraph), and sandboxing (Docker -> Firecracker) can
be swapped later without rewriting core logic.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class Verdict(str, Enum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class SandboxStatus(str, Enum):
    NOT_RUN = "NOT_RUN"
    PASSED = "PASSED"
    REGRESSION_FAILED = "REGRESSION_FAILED"
    FINDING_PERSISTS = "FINDING_PERSISTS"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"


class FindingRecord(StrictModel):
    """Normalized candidate finding produced by vulnguard.scanner."""

    finding_id: str
    rule_id: str
    path: str
    line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    severity: str = ""
    cwe: str = ""
    message: str = ""
    dataflow_trace: Optional[Dict[str, Any]] = None


class TaintEvidence(StrictModel):
    """Deterministic AST taint & sanitizer signals attached to a slice."""

    sources: List[str] = Field(default_factory=list)
    sinks: List[str] = Field(default_factory=list)
    tainted_variables: List[str] = Field(default_factory=list)
    mitigations: List[str] = Field(default_factory=list)
    unparameterized_sink: bool = False
    confidence: Literal["HIGH", "MEDIUM", "LOW", "NONE"] = "NONE"


class RelatedSymbol(StrictModel):
    """Caller or callee context pulled in by inter-procedural slicing."""

    role: Literal["caller", "callee"]
    name: str
    path: str
    line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    hop: int = Field(ge=1, le=8)
    signature: str
    snippet: str


class ContextSlice(StrictModel):
    """Bounded (<8k token) code + call-graph slice passed to LLM triage."""

    finding_id: str
    rule_id: str
    path: str
    line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    severity: str = ""
    cwe: str = ""
    message: str = ""
    enclosing_symbol: str = "<module>"
    slice_start_line: int = Field(ge=1)
    slice_end_line: int = Field(ge=1)
    code_slice: str
    imports: List[str] = Field(default_factory=list)
    taint: TaintEvidence = Field(default_factory=TaintEvidence)
    dataflow_trace: Optional[Dict[str, Any]] = None
    trace_snippets: List[Dict[str, Any]] = Field(default_factory=list)
    related_symbols: List[RelatedSymbol] = Field(default_factory=list)
    estimated_tokens: int = Field(ge=0)
    truncated: bool = False
    error: Optional[str] = None


class TriageVerdict(StrictModel):
    """Structured reachability and false-positive verdict from LLM triage."""

    finding_id: str
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    cwe: str = ""
    cvss_estimate: float = Field(default=0.0, ge=0.0, le=10.0)
    is_reachable: bool
    framework_mitigation: Optional[str] = None
    auditor_rationale: str
    defense_rationale: str = ""
    recommended_fix: str = ""
    second_pass_triggered: bool = False
    second_pass_reason: str = ""


class PatchProposal(StrictModel):
    """AST-validated unified git diff synthesized for a confirmed finding."""

    finding_id: str
    rule_id: str = ""
    path: str = ""
    cwe: str = ""
    unified_diff: str
    files_modified: List[str] = Field(default_factory=list)
    git_apply_ok: bool = False
    syntax_valid: bool = False
    summary: str = ""


class SandboxResult(StrictModel):
    """Execution result from applying a patch and running repo tests in isolation."""

    finding_id: str
    status: SandboxStatus = SandboxStatus.NOT_RUN
    git_apply_ok: bool = False
    semgrep_resolved: Optional[bool] = None
    exit_code: Optional[int] = None
    duration_sec: float = Field(default=0.0, ge=0.0)
    sandbox_mode: str = "docker"
    logs: str = ""


class VulnerabilityState(StrictModel):
    """Top-level scan/pipeline state aligned with future LangGraph orchestration."""

    repo_url: str = ""
    commit_sha: str = ""
    target_branch: str = "main"
    language: str = "python"
    raw_findings: List[FindingRecord] = Field(default_factory=list)
    slices: Dict[str, ContextSlice] = Field(default_factory=dict)
    verdicts: Dict[str, TriageVerdict] = Field(default_factory=dict)
    patches: Dict[str, PatchProposal] = Field(default_factory=dict)
    sandbox_results: Dict[str, SandboxResult] = Field(default_factory=dict)
    pr_actionable: bool = False
    final_security_report: str = ""
