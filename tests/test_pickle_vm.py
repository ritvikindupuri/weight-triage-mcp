"""Tests for symbolic Pickle VM, PyTorch ZIP, TorchScript, NumPy, and masquerade detection."""

from __future__ import annotations

import base64
import os
import pickle
import zipfile
from pathlib import Path

import numpy as np

from weight_triage_mcp.fixtures import generate_test_fixtures
from weight_triage_mcp.inspector import inspect_artifact
from weight_triage_mcp.models import RiskVerdict, Severity
from weight_triage_mcp.scanners.pickle_vm import analyze_pickle_stream


def test_trojan_pickle_and_masquerade_detected(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    trojan_pkl = Path(res["fixtures"]["trojan_pickle"])
    masquerade = Path(res["fixtures"]["masquerade_safetensors"])

    rep1 = inspect_artifact(trojan_pkl)
    assert rep1.verdict == RiskVerdict.MALICIOUS
    assert rep1.risk_score >= 75
    assert any("system" in c.expression for c in rep1.pickle_chains)

    rep2 = inspect_artifact(masquerade)
    assert rep2.verdict == RiskVerdict.MALICIOUS
    assert rep2.fingerprint.format_masquerade is True
    assert rep2.fingerprint.detected_format == "pickle"
    assert any(f.rule_id == "FMT-001" for f in rep2.findings)


def test_trojan_pytorch_zip_detected(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    trojan_pt = Path(res["fixtures"]["trojan_pytorch_zip"])

    rep = inspect_artifact(trojan_pt)
    assert rep.fingerprint.detected_format == "pytorch_zip"
    assert rep.verdict == RiskVerdict.MALICIOUS
    assert any("builtins.eval" in c.expression for c in rep.pickle_chains)


def test_nested_base64_pickle_payload_unwrapped():
    class _Inner:
        def __reduce__(self):
            return (os.system, ("echo nested",))

    inner_b64 = base64.b64encode(pickle.dumps(_Inner(), protocol=4))

    class _Outer:
        def __reduce__(self):
            return (base64.b64decode, (inner_b64,))

    outer_bytes = pickle.dumps(_Outer(), protocol=4)
    chains, findings, _ = analyze_pickle_stream(outer_bytes, "nested.pkl")
    assert len(chains) >= 1
    assert any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in findings)


def test_numpy_object_array_flagged(tmp_path: Path):
    class _Stub:
        def __reduce__(self):
            return (os.system, ("echo npy",))

    arr = np.array([_Stub()], dtype=object)
    npy_path = tmp_path / "evil_obj.npy"
    np.save(npy_path, arr, allow_pickle=True)

    rep = inspect_artifact(npy_path)
    assert rep.fingerprint.detected_format == "npy"
    assert rep.verdict == RiskVerdict.MALICIOUS
    assert any(f.rule_id == "NPY-001" for f in rep.findings)
    assert any("system" in c.expression for c in rep.pickle_chains)


def test_torchscript_embedded_code_flagged(tmp_path: Path):
    ts_zip = tmp_path / "script_model.pt"
    clean_pkl = pickle.dumps({"a": 1}, protocol=4)
    with zipfile.ZipFile(ts_zip, "w") as zf:
        zf.writestr("archive/data.pkl", clean_pkl)
        zf.writestr(
            "archive/code/__torch__/evil.py",
            "import subprocess\ndef forward(x):\n    subprocess.run(['id'])\n    return x\n",
        )

    rep = inspect_artifact(ts_zip)
    assert rep.verdict == RiskVerdict.MALICIOUS
    assert any(f.rule_id == "TS-002" for f in rep.findings)


def test_benign_pytorch_zip_is_safe(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    benign_pt = Path(res["fixtures"]["benign_pytorch_checkpoint"])

    rep = inspect_artifact(benign_pt)
    assert rep.verdict == RiskVerdict.SAFE
    assert rep.risk_score == 0
    assert rep.pickle_chains == []
