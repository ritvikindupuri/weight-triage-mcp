"""FastMCP server exposing Weight Triage AI Supply Chain & Model Forensics tools."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from weight_triage_mcp.converter import convert_to_safe_format as _convert_to_safe_format
from weight_triage_mcp.fixtures import generate_test_fixtures as _generate_test_fixtures
from weight_triage_mcp.guide import build_overview_payload, render_overview_markdown
from weight_triage_mcp.inspector import generate_aibom as _generate_aibom
from weight_triage_mcp.inspector import inspect_artifact as _inspect_artifact
from weight_triage_mcp.inspector import scan_directory as _scan_directory
from weight_triage_mcp.provenance import audit_hf_provenance as _audit_hf_provenance
from weight_triage_mcp.redteam import run_redteam_self_test as _run_redteam_self_test
from weight_triage_mcp.scanners import fingerprint_file, scan_pickle_container

mcp = FastMCP(
    "weight-triage-mcp",
    instructions=(
        "Weight Triage MCP is an Autonomous AI Supply Chain & Model Artifact Forensics server. "
        "All artifact inspection tools are strictly static and NEVER execute untrusted model code. "
        "When the user asks what this MCP server does, what tools you have, or how to get started, "
        "call `get_weight_triage_overview` first and present: "
        "(1) a clear description of Weight Triage MCP, "
        "(2) the categorized tool list, "
        "(3) both workflows (if the user DOES have local models vs. if they DO NOT have models on their machine), and "
        "(4) the copy-and-paste Quick-Action Prompts."
    ),
)


@mcp.tool()
def inspect_model_artifact(path: str) -> dict[str, Any]:
    """Fingerprint magic bytes and perform static security forensics on a model artifact.

    Supports .pkl, .pt, .pth, .bin, .ckpt, .npy, .npz, .gguf, .onnx, and .safetensors.
    Detects file-extension masquerading, dangerous pickle call chains, GGUF Jinja2 SSTI
    in tokenizer.chat_template, ONNX external_data path traversal & custom ops,
    and safetensors offset overlaps or trailing appended payloads.
    """
    return _inspect_artifact(path).model_dump()


@mcp.tool()
def decompile_pickle_payload(path: str) -> dict[str, Any]:
    """Decompile pickle bytecode via a symbolic stack VM without executing it.

    Works on raw .pkl/.pickle streams, PyTorch ZIP archives (.pt/.pth/.bin),
    TorchScript embedded Python files, and NumPy object arrays (.npy/.npz).
    Returns reconstructed call expressions (e.g. os.system(...), builtins.eval(...))
    and nested staging payloads.
    """
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Artifact file not found: {p}")
    fp = fingerprint_file(p)
    if fp.detected_format not in {"pickle", "pytorch_zip", "pytorch_tar", "npy", "npz", "zip"}:
        return {
            "path": str(p),
            "detected_format": fp.detected_format,
            "is_pickle_container": False,
            "message": f"File format '{fp.detected_format}' is not a pickle-based container.",
            "pickle_chains": [],
            "findings": [],
        }

    chains, findings, meta = scan_pickle_container(p, fp.detected_format)
    return {
        "path": str(p),
        "detected_format": fp.detected_format,
        "format_masquerade": fp.format_masquerade,
        "is_pickle_container": True,
        "metadata": meta,
        "pickle_chains": [c.model_dump() for c in chains],
        "findings": [f.model_dump() for f in findings],
    }


@mcp.tool()
def audit_hf_model_provenance(target: str, fetch_remote: bool = False) -> dict[str, Any]:
    """Audit a local model repository directory or HuggingFace Hub repo for supply-chain risk.

    Inspects config.json auto_map (trust_remote_code=True), custom .py file ASTs,
    tokenizer_config.json chat_template SSTI/injection patterns, and weight format posture.
    Set fetch_remote=True only when auditing a remote HuggingFace repo ID (e.g. 'org/model').
    """
    return _audit_hf_provenance(target, fetch_remote=fetch_remote).model_dump()


@mcp.tool()
def convert_to_safe_format(
    source_path: str,
    output_path: str | None = None,
    generate_aibom: bool = True,
) -> dict[str, Any]:
    """Safely convert a verified PyTorch/Pickle state_dict checkpoint to .safetensors.

    Runs a pre-flight static forensic scan and blocks conversion if any malicious or
    suspicious call chains exist. Uses a closed-allowlist StrictTensorUnpickler
    (never arbitrary pickle.load), validates the output safetensors header/offsets,
    and optionally writes an AIBOM conversion receipt.
    """
    return _convert_to_safe_format(
        source_path=source_path,
        output_path=output_path,
        generate_aibom=generate_aibom,
    ).model_dump()


@mcp.tool()
def scan_directory(directory: str, recursive: bool = True) -> dict[str, Any]:
    """Scan all model artifacts in a directory and return an aggregated risk summary."""
    return _scan_directory(directory=directory, recursive=recursive)


@mcp.tool()
def generate_test_fixtures(output_dir: str | None = None) -> dict[str, Any]:
    """Generate deterministic, harmless mock-malicious & benign artifacts for safe testing.

    Creates synthetic fixtures for: trojan pickle, masqueraded .safetensors, trojan
    PyTorch ZIP, Jinja2 SSTI .gguf, path-traversal/custom-op .onnx, overlapping
    .safetensors, benign convertible .pt, and a mock HuggingFace repository directory.
    """
    return _generate_test_fixtures(output_dir=output_dir)


@mcp.tool()
def generate_aibom(target_path: str, output_path: str | None = None) -> dict[str, Any]:
    """Generate a SHA-256 WeightTriage-AIBOM inventory for a model file or directory."""
    return _generate_aibom(target_path=target_path, output_path=output_path).model_dump()


@mcp.tool()
def get_weight_triage_overview() -> dict[str, Any]:
    """Return a structured overview of Weight Triage MCP: capabilities, categorized tools, workflows (with and without local models), and copy-paste Quick-Action Prompts."""
    return build_overview_payload()


@mcp.tool()
def run_redteam_self_test() -> dict[str, Any]:
    """Run adversarial evasion tests ('break-your-own-scanner') against Weight Triage.

    Tests obfuscated pickles (operator.attrgetter, getattr chains, marshal.loads,
    zlib+base64 nested payloads, dill lambdas), alternative Jinja2 SSTI bypasses
    (request|map(attribute=...), lipsum hex/concat escapes), and ONNX Windows UNC
    external_data path traversal, reporting catch vs. miss rates.
    """
    return _run_redteam_self_test()


@mcp.resource("weighttriage://overview")
def weight_triage_overview_resource() -> str:
    """Markdown quickstart guide, workflows, and copy-paste prompts for Weight Triage MCP."""
    return render_overview_markdown()


@mcp.prompt("weight_triage_quickstart")
def weight_triage_quickstart_prompt() -> str:
    """Structured prompt introducing Weight Triage MCP tools, workflows, and quick-action prompts."""
    return (
        "Present the following Weight Triage MCP guide to the user cleanly, keeping the categorized tools, "
        "both workflows (with vs. without local models), and copy-and-paste Quick-Action Prompts:\n\n"
        + render_overview_markdown()
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Weight Triage AI Supply Chain Forensics MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (for HTTP transports)")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port (for HTTP transports)")
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run(transport="stdio", show_banner=False)
    else:
        mcp.run(transport=args.transport, show_banner=False, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
