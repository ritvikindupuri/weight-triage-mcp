"""Structured Pydantic schemas for model forensics, provenance, and AIBOM reports."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class RiskVerdict(str, Enum):
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    WARNING = "WARNING"
    SAFE = "SAFE"


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    title: str
    description: str
    location: str | None = None
    evidence: str | None = None
    remediation: str | None = None


class ArtifactFingerprint(BaseModel):
    path: str
    size_bytes: int
    sha256: str
    extension: str
    detected_format: str
    format_masquerade: bool = False
    magic_hex: str


class PickleCallChain(BaseModel):
    entry_name: str
    protocol: int | None = None
    module: str
    callable_name: str
    expression: str
    severity: Severity
    reason: str
    opcode_pos: int


class ArtifactReport(BaseModel):
    fingerprint: ArtifactFingerprint
    verdict: RiskVerdict
    risk_score: int = Field(ge=0, le=100)
    findings: list[Finding] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    pickle_chains: list[PickleCallChain] = Field(default_factory=list)
    summary: str = ""


class ProvenanceReport(BaseModel):
    target: str
    source_type: str  # "local_directory" | "huggingface_hub"
    verdict: RiskVerdict
    risk_score: int = Field(ge=0, le=100)
    trust_remote_code_risk: bool = False
    auto_map_entries: dict[str, str] = Field(default_factory=dict)
    python_files_scanned: list[str] = Field(default_factory=list)
    weight_files: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: str = ""


class ConversionReport(BaseModel):
    source_path: str
    output_path: str | None = None
    converted: bool
    blocked_reason: str | None = None
    source_sha256: str
    output_sha256: str | None = None
    tensor_count: int = 0
    total_tensor_bytes: int = 0
    verified_safetensors: bool = False
    findings: list[Finding] = Field(default_factory=list)
    aibom_path: str | None = None


class AIBOMComponent(BaseModel):
    name: str
    path: str
    format: str
    sha256: str
    size_bytes: int
    verdict: RiskVerdict
    tensor_count: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AIBOMDocument(BaseModel):
    bom_format: str = "WeightTriage-AIBOM"
    spec_version: str = "1.0"
    generated_at: str
    target: str
    overall_verdict: RiskVerdict
    components: list[AIBOMComponent] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
