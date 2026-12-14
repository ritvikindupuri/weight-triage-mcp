"""Tests for GGUF Jinja2 SSTI, ONNX protobuf wire parser, and Safetensors structural auditor."""

from __future__ import annotations

import struct
from pathlib import Path

import numpy as np
from safetensors.numpy import save_file as save_safetensors_numpy

from weight_triage_mcp.fixtures import _gguf_str, generate_test_fixtures
from weight_triage_mcp.inspector import inspect_artifact
from weight_triage_mcp.models import RiskVerdict


def test_gguf_ssti_chat_template_detected(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    gguf_path = Path(res["fixtures"]["ssti_gguf"])

    rep = inspect_artifact(gguf_path)
    assert rep.fingerprint.detected_format == "gguf"
    assert rep.verdict == RiskVerdict.MALICIOUS
    assert any(f.rule_id == "SSTI-001" for f in rep.findings)
    assert rep.metadata["kv"]["general.architecture"] == "llama"


def test_clean_gguf_is_safe(tmp_path: Path):
    clean_gguf = tmp_path / "clean.gguf"
    kv_key = _gguf_str("tokenizer.chat_template")
    kv_val = _gguf_str("{% for m in messages %}{{ m['role'] }}: {{ m['content'] }}\n{% endfor %}")
    buf = (
        b"GGUF"
        + struct.pack("<I", 3)
        + struct.pack("<Q", 0)
        + struct.pack("<Q", 1)
        + kv_key
        + struct.pack("<I", 8)
        + kv_val
    )
    clean_gguf.write_bytes(buf)

    rep = inspect_artifact(clean_gguf)
    assert rep.verdict == RiskVerdict.SAFE
    assert rep.risk_score == 0


def test_onnx_traversal_and_custom_op_detected(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    onnx_path = Path(res["fixtures"]["traversal_onnx"])

    rep = inspect_artifact(onnx_path)
    assert rep.fingerprint.detected_format == "onnx"
    assert rep.verdict == RiskVerdict.MALICIOUS
    rule_ids = {f.rule_id for f in rep.findings}
    assert "ONNX-001" in rule_ids
    assert "ONNX-002" in rule_ids


def test_safetensors_overlap_and_trailing_bytes_detected(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    poly_st = Path(res["fixtures"]["polyglot_safetensors"])

    rep = inspect_artifact(poly_st)
    assert rep.fingerprint.detected_format == "safetensors"
    assert rep.verdict in {RiskVerdict.SUSPICIOUS, RiskVerdict.MALICIOUS}
    rule_ids = {f.rule_id for f in rep.findings}
    assert "ST-007" in rule_ids
    assert "ST-008" in rule_ids


def test_clean_safetensors_is_safe(tmp_path: Path):
    clean_st = tmp_path / "clean.safetensors"
    save_safetensors_numpy(
        {"w": np.ones((2, 3), dtype=np.float32), "b": np.zeros((3,), dtype=np.float32)},
        str(clean_st),
        metadata={"author": "weight-triage-test"},
    )
    rep = inspect_artifact(clean_st)
    assert rep.verdict == RiskVerdict.SAFE
    assert rep.metadata["tensor_count"] == 2
