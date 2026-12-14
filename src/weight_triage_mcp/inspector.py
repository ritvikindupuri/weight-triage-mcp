"""Unified model artifact inspector, directory scanner, and AIBOM generator."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from weight_triage_mcp.models import (
    AIBOMComponent,
    AIBOMDocument,
    ArtifactReport,
    Finding,
    RiskVerdict,
    Severity,
)
from weight_triage_mcp.scanners import (
    compute_verdict,
    fingerprint_file,
    scan_gguf,
    scan_onnx,
    scan_pickle_container,
    scan_safetensors,
)

MODEL_EXTENSIONS = {
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".ckpt",
    ".joblib",
    ".safetensors",
    ".gguf",
    ".onnx",
    ".npy",
    ".npz",
}


def inspect_artifact(path: str | Path) -> ArtifactReport:
    """Fingerprint and deeply inspect any supported ML/LLM artifact without executing untrusted code."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Artifact file not found: {p}")

    fp = fingerprint_file(p)
    findings: list[Finding] = []
    metadata: dict = {}
    chains = []

    if fp.format_masquerade:
        findings.append(
            Finding(
                rule_id="FMT-001",
                severity=Severity.HIGH,
                title="File extension masquerading detected",
                description=(
                    f"File extension is '{fp.extension}', but magic bytes identify '{fp.detected_format}'. "
                    "Attackers rename pickle payloads to .safetensors/.bin to bypass naive extension checks."
                ),
                location=p.name,
                evidence=f"extension={fp.extension}, detected={fp.detected_format}, magic={fp.magic_hex}",
            )
        )

    fmt = fp.detected_format
    if fmt in {"pickle", "pytorch_zip", "pytorch_tar", "npy", "npz", "zip"}:
        chains, p_findings, metadata = scan_pickle_container(p, fmt)
        findings.extend(p_findings)
    elif fmt == "gguf":
        g_findings, metadata = scan_gguf(p)
        findings.extend(g_findings)
    elif fmt == "safetensors":
        s_findings, metadata = scan_safetensors(p)
        findings.extend(s_findings)
    elif fmt == "onnx":
        o_findings, metadata = scan_onnx(p)
        findings.extend(o_findings)
    else:
        findings.append(
            Finding(
                rule_id="FMT-002",
                severity=Severity.LOW,
                title="Unrecognized binary model format",
                description=f"Could not match magic bytes ({fp.magic_hex}) to a supported ML weight format.",
                location=p.name,
            )
        )

    verdict, score = compute_verdict(findings)
    summary = (
        f"{p.name} ({fmt}, {fp.size_bytes} bytes): {verdict.value} "
        f"[score={score}/100, findings={len(findings)}, pickle_chains={len(chains)}]"
    )

    return ArtifactReport(
        fingerprint=fp,
        verdict=verdict,
        risk_score=score,
        findings=findings,
        metadata=metadata,
        pickle_chains=chains,
        summary=summary,
    )


def scan_directory(directory: str | Path, recursive: bool = True) -> dict:
    """Scan all model artifacts in a directory and return an aggregated risk summary."""
    root = Path(directory).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    iterator = root.rglob("*") if recursive else root.glob("*")
    files = sorted(
        p for p in iterator if p.is_file() and p.suffix.lower() in MODEL_EXTENSIONS
    )

    reports = [inspect_artifact(f) for f in files]
    counts: dict[str, int] = {v.value: 0 for v in RiskVerdict}
    for r in reports:
        counts[r.verdict.value] += 1

    overall = RiskVerdict.SAFE
    if counts["MALICIOUS"] > 0:
        overall = RiskVerdict.MALICIOUS
    elif counts["SUSPICIOUS"] > 0:
        overall = RiskVerdict.SUSPICIOUS
    elif counts["WARNING"] > 0:
        overall = RiskVerdict.WARNING

    return {
        "directory": str(root),
        "artifacts_scanned": len(reports),
        "overall_verdict": overall.value,
        "verdict_counts": counts,
        "reports": [r.model_dump() for r in reports],
    }


def generate_aibom(target_path: str | Path, output_path: str | Path | None = None) -> AIBOMDocument:
    """Generate a structured AIBOM inventory for a model file or model directory."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    files = (
        [target]
        if target.is_file()
        else sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in MODEL_EXTENSIONS
        )
    )

    components: list[AIBOMComponent] = []
    all_findings: list[Finding] = []
    worst = RiskVerdict.SAFE
    order = {RiskVerdict.SAFE: 0, RiskVerdict.WARNING: 1, RiskVerdict.SUSPICIOUS: 2, RiskVerdict.MALICIOUS: 3}

    for f in files:
        rep = inspect_artifact(f)
        if order[rep.verdict] > order[worst]:
            worst = rep.verdict
        all_findings.extend(rep.findings)
        tensor_count = rep.metadata.get("tensor_count")
        components.append(
            AIBOMComponent(
                name=f.name,
                path=str(f),
                format=rep.fingerprint.detected_format,
                sha256=rep.fingerprint.sha256,
                size_bytes=rep.fingerprint.size_bytes,
                verdict=rep.verdict,
                tensor_count=tensor_count if isinstance(tensor_count, int) else None,
                metadata={
                    "masquerade": rep.fingerprint.format_masquerade,
                    "risk_score": rep.risk_score,
                },
            )
        )

    doc = AIBOMDocument(
        generated_at=datetime.now(UTC).isoformat(),
        target=str(target),
        overall_verdict=worst,
        components=components,
        findings=all_findings,
    )

    if output_path is not None:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc.model_dump(), indent=2), encoding="utf-8")

    return doc
