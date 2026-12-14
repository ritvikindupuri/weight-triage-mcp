"""HuggingFace / local model repository provenance & trust_remote_code auditor."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import httpx

from weight_triage_mcp.inspector import MODEL_EXTENSIONS, inspect_artifact
from weight_triage_mcp.models import Finding, ProvenanceReport, Severity
from weight_triage_mcp.scanners import analyze_jinja_template, compute_verdict

_DANGEROUS_PY_MODULES = {"os", "subprocess", "socket", "ctypes", "pty", "shutil", "urllib", "requests", "httpx"}
_DANGEROUS_PY_CALLS = {"eval", "exec", "compile", "__import__", "system", "popen", "Popen", "run", "urlopen"}


def _scan_python_file(py_path: Path) -> list[Finding]:
    """Static AST audit of custom model/tokenizer Python files shipped in a repo."""
    findings: list[Finding] = []
    source = py_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="HF-PY-ERR",
                severity=Severity.MEDIUM,
                title=f"SyntaxError parsing {py_path.name}",
                description=str(exc),
                location=py_path.name,
            )
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in _DANGEROUS_PY_MODULES:
                    findings.append(
                        Finding(
                            rule_id="HF-PY-001",
                            severity=Severity.HIGH,
                            title=f"Sensitive module import '{alias.name}' in {py_path.name}",
                            description=(
                                f"Repository Python module {py_path.name} imports '{alias.name}', "
                                "which executes when loaded with trust_remote_code=True."
                            ),
                            location=f"{py_path.name}:L{node.lineno}",
                            evidence=f"import {alias.name}",
                        )
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0]
            if root_mod in _DANGEROUS_PY_MODULES:
                findings.append(
                    Finding(
                        rule_id="HF-PY-001",
                        severity=Severity.HIGH,
                        title=f"Sensitive module import '{node.module}' in {py_path.name}",
                        description=(
                            f"Repository Python module {py_path.name} imports from '{node.module}', "
                            "which executes when loaded with trust_remote_code=True."
                        ),
                        location=f"{py_path.name}:L{node.lineno}",
                        evidence=f"from {node.module} import ...",
                    )
                )
        elif isinstance(node, ast.Call):
            fn = ""
            if isinstance(node.func, ast.Name):
                fn = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn = node.func.attr
            if fn in _DANGEROUS_PY_CALLS:
                findings.append(
                    Finding(
                        rule_id="HF-PY-002",
                        severity=Severity.CRITICAL,
                        title=f"Execution/network primitive '{fn}()' in {py_path.name}",
                        description=(
                            f"Custom model code {py_path.name} calls '{fn}()', creating arbitrary execution "
                            "risk under trust_remote_code=True."
                        ),
                        location=f"{py_path.name}:L{node.lineno}",
                        evidence=f"{fn}(...)",
                    )
                )
    return findings


def _audit_tokenizer_config(tok_cfg: dict[str, Any], source_label: str) -> list[Finding]:
    findings: list[Finding] = []
    ct = tok_cfg.get("chat_template")
    if isinstance(ct, str):
        findings.extend(analyze_jinja_template(ct, f"{source_label} -> chat_template"))
    elif isinstance(ct, list):
        for item in ct:
            if isinstance(item, dict) and isinstance(item.get("template"), str):
                name = item.get("name", "unnamed")
                findings.extend(
                    analyze_jinja_template(item["template"], f"{source_label} -> chat_template[{name}]")
                )
    elif isinstance(ct, dict):
        for k, v in ct.items():
            if isinstance(v, str):
                findings.extend(analyze_jinja_template(v, f"{source_label} -> chat_template[{k}]"))
    return findings


def _audit_local_directory(repo_dir: Path) -> ProvenanceReport:
    findings: list[Finding] = []
    auto_map: dict[str, str] = {}
    trust_remote_code = False
    py_scanned: list[str] = []
    weight_files: list[dict[str, Any]] = []

    cfg_path = repo_dir / "config.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(cfg, dict) and isinstance(cfg.get("auto_map"), dict):
                auto_map = {str(k): str(v) for k, v in cfg["auto_map"].items()}
                trust_remote_code = True
                findings.append(
                    Finding(
                        rule_id="HF-001",
                        severity=Severity.HIGH,
                        title="config.json defines auto_map (requires trust_remote_code=True)",
                        description=(
                            f"auto_map maps classes to repository Python modules ({auto_map}). "
                            "Loading with trust_remote_code=True executes arbitrary Python from this directory."
                        ),
                        location="config.json",
                        evidence=json.dumps(auto_map),
                    )
                )
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(
                Finding(
                    rule_id="HF-ERR",
                    severity=Severity.MEDIUM,
                    title="Invalid config.json",
                    description=str(exc),
                    location="config.json",
                )
            )

    tok_path = repo_dir / "tokenizer_config.json"
    if tok_path.is_file():
        try:
            tok_cfg = json.loads(tok_path.read_text(encoding="utf-8"))
            if isinstance(tok_cfg, dict):
                findings.extend(_audit_tokenizer_config(tok_cfg, "tokenizer_config.json"))
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(
                Finding(
                    rule_id="HF-ERR",
                    severity=Severity.MEDIUM,
                    title="Invalid tokenizer_config.json",
                    description=str(exc),
                    location="tokenizer_config.json",
                )
            )

    for py_file in sorted(repo_dir.rglob("*.py")):
        rel = str(py_file.relative_to(repo_dir))
        py_scanned.append(rel)
        findings.extend(_scan_python_file(py_file))

    if py_scanned and not trust_remote_code:
        trust_remote_code = True
        findings.append(
            Finding(
                rule_id="HF-002",
                severity=Severity.MEDIUM,
                title="Executable Python files shipped in model repository",
                description=f"Found {len(py_scanned)} .py file(s): {', '.join(py_scanned[:10])}",
                location=str(repo_dir.name),
            )
        )

    # Scan weight files & detect pickle vs safetensors posture
    has_pickle = False
    has_safetensors = False
    for f in sorted(repo_dir.rglob("*")):
        if f.is_file() and f.suffix.lower() in MODEL_EXTENSIONS:
            rep = inspect_artifact(f)
            weight_files.append(
                {
                    "name": str(f.relative_to(repo_dir)),
                    "format": rep.fingerprint.detected_format,
                    "sha256": rep.fingerprint.sha256,
                    "size_bytes": rep.fingerprint.size_bytes,
                    "verdict": rep.verdict.value,
                    "risk_score": rep.risk_score,
                }
            )
            findings.extend(rep.findings)
            if rep.fingerprint.detected_format in {"pickle", "pytorch_zip", "pytorch_tar"}:
                has_pickle = True
            if rep.fingerprint.detected_format == "safetensors":
                has_safetensors = True

    if has_pickle and not has_safetensors:
        findings.append(
            Finding(
                rule_id="HF-003",
                severity=Severity.MEDIUM,
                title="Repository ships pickle/PyTorch weights without safetensors",
                description="No .safetensors alternative is present; consumers must rely on pickle deserialization.",
                remediation="Convert verified checkpoints to .safetensors with convert_to_safe_format.",
            )
        )

    verdict, score = compute_verdict(findings)
    summary = (
        f"Local repo '{repo_dir.name}': {verdict.value} [score={score}/100, "
        f"weights={len(weight_files)}, py_files={len(py_scanned)}, trust_remote_code={trust_remote_code}]"
    )
    return ProvenanceReport(
        target=str(repo_dir),
        source_type="local_directory",
        verdict=verdict,
        risk_score=score,
        trust_remote_code_risk=trust_remote_code,
        auto_map_entries=auto_map,
        python_files_scanned=py_scanned,
        weight_files=weight_files,
        findings=findings,
        summary=summary,
    )


def _audit_remote_hf_repo(repo_id: str) -> ProvenanceReport:
    """Query HuggingFace Hub API metadata (no model weights downloaded) for supply-chain posture."""
    findings: list[Finding] = []
    auto_map: dict[str, str] = {}
    trust_remote_code = False
    weight_files: list[dict[str, Any]] = []
    py_files: list[str] = []

    api_url = f"https://huggingface.co/api/models/{repo_id}"
    with httpx.Client(timeout=15.0, follow_redirects=True) as client:
        resp = client.get(api_url)
        resp.raise_for_status()
        info = resp.json()

        siblings = info.get("siblings", [])
        has_pickle = False
        has_safetensors = False
        for sib in siblings:
            rname = str(sib.get("rfilename", ""))
            if rname.endswith(".py"):
                py_files.append(rname)
            elif any(rname.lower().endswith(ext) for ext in MODEL_EXTENSIONS):
                weight_files.append({"name": rname, "size_bytes": sib.get("size")})
                if rname.lower().endswith((".bin", ".pt", ".pth", ".pkl", ".ckpt")):
                    has_pickle = True
                if rname.lower().endswith(".safetensors"):
                    has_safetensors = True

        # Fetch config.json and tokenizer_config.json if listed
        sibling_names = {str(s.get("rfilename", "")) for s in siblings}
        if "config.json" in sibling_names:
            c_resp = client.get(f"https://huggingface.co/{repo_id}/raw/main/config.json")
            if c_resp.status_code == 200:
                cfg = c_resp.json()
                if isinstance(cfg, dict) and isinstance(cfg.get("auto_map"), dict):
                    auto_map = {str(k): str(v) for k, v in cfg["auto_map"].items()}
                    trust_remote_code = True
                    findings.append(
                        Finding(
                            rule_id="HF-001",
                            severity=Severity.HIGH,
                            title="Remote config.json defines auto_map (requires trust_remote_code=True)",
                            description=f"auto_map={auto_map}",
                            location=f"{repo_id}/config.json",
                        )
                    )

        if "tokenizer_config.json" in sibling_names:
            t_resp = client.get(f"https://huggingface.co/{repo_id}/raw/main/tokenizer_config.json")
            if t_resp.status_code == 200:
                tok_cfg = t_resp.json()
                if isinstance(tok_cfg, dict):
                    findings.extend(_audit_tokenizer_config(tok_cfg, f"{repo_id}/tokenizer_config.json"))

        if py_files and not trust_remote_code:
            trust_remote_code = True
            findings.append(
                Finding(
                    rule_id="HF-002",
                    severity=Severity.MEDIUM,
                    title="Remote repo ships custom Python files",
                    description=f"Found .py files: {', '.join(py_files[:10])}",
                    location=repo_id,
                )
            )

        if has_pickle and not has_safetensors:
            findings.append(
                Finding(
                    rule_id="HF-003",
                    severity=Severity.MEDIUM,
                    title="Remote repo ships pickle weights without safetensors",
                    description="Only pickle/PyTorch weights detected in HuggingFace file tree.",
                    location=repo_id,
                )
            )

    verdict, score = compute_verdict(findings)
    return ProvenanceReport(
        target=repo_id,
        source_type="huggingface_hub",
        verdict=verdict,
        risk_score=score,
        trust_remote_code_risk=trust_remote_code,
        auto_map_entries=auto_map,
        python_files_scanned=py_files,
        weight_files=weight_files,
        findings=findings,
        summary=f"HF Hub '{repo_id}': {verdict.value} [score={score}/100, weights={len(weight_files)}]",
    )


def audit_hf_provenance(target: str, fetch_remote: bool = False) -> ProvenanceReport:
    """Audit a local model repository directory, or a HuggingFace repo ID if fetch_remote=True."""
    p = Path(target)
    if p.exists() and p.is_dir():
        return _audit_local_directory(p.resolve())
    if fetch_remote:
        return _audit_remote_hf_repo(target)
    raise FileNotFoundError(
        f"Local model directory '{target}' does not exist (pass fetch_remote=True for a HuggingFace Hub repo ID)."
    )
