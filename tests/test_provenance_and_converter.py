"""Tests for HuggingFace local repo provenance, safe conversion, directory scan, and AIBOM."""

from __future__ import annotations

import json
from pathlib import Path

from weight_triage_mcp.converter import convert_to_safe_format
from weight_triage_mcp.fixtures import generate_test_fixtures
from weight_triage_mcp.inspector import generate_aibom, inspect_artifact, scan_directory
from weight_triage_mcp.models import RiskVerdict
from weight_triage_mcp.provenance import audit_hf_provenance


def test_hf_local_provenance_audit(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    repo_dir = Path(res["fixtures"]["mock_hf_repo"])

    prov = audit_hf_provenance(str(repo_dir))
    assert prov.source_type == "local_directory"
    assert prov.trust_remote_code_risk is True
    assert prov.verdict == RiskVerdict.MALICIOUS
    assert "AutoModelForCausalLM" in prov.auto_map_entries
    assert "modeling_custom.py" in prov.python_files_scanned
    rule_ids = {f.rule_id for f in prov.findings}
    assert "HF-001" in rule_ids
    assert "HF-PY-002" in rule_ids
    assert "SSTI-001" in rule_ids


def test_safe_converter_converts_benign_and_blocks_malicious(tmp_path: Path):
    res = generate_test_fixtures(tmp_path)
    benign_pt = Path(res["fixtures"]["benign_pytorch_checkpoint"])
    trojan_pt = Path(res["fixtures"]["trojan_pytorch_zip"])
    trojan_pkl = Path(res["fixtures"]["trojan_pickle"])

    out_st = tmp_path / "converted" / "model.safetensors"
    conv_ok = convert_to_safe_format(benign_pt, out_st, generate_aibom=True)
    assert conv_ok.converted is True
    assert conv_ok.verified_safetensors is True
    assert conv_ok.tensor_count >= 1
    assert out_st.is_file()
    assert conv_ok.aibom_path is not None and Path(conv_ok.aibom_path).is_file()

    # Verify converted safetensors passes inspection cleanly
    st_rep = inspect_artifact(out_st)
    assert st_rep.verdict == RiskVerdict.SAFE

    # Malicious checkpoints must be blocked before unpickling
    for bad in (trojan_pt, trojan_pkl):
        conv_bad = convert_to_safe_format(bad, tmp_path / "should_not_exist.safetensors")
        assert conv_bad.converted is False
        assert conv_bad.blocked_reason is not None
        assert not (tmp_path / "should_not_exist.safetensors").exists()


def test_directory_scan_and_aibom_generation(tmp_path: Path):
    generate_test_fixtures(tmp_path)
    summary = scan_directory(tmp_path, recursive=True)
    assert summary["artifacts_scanned"] >= 7
    assert summary["overall_verdict"] == "MALICIOUS"

    aibom_out = tmp_path / "repo.aibom.json"
    doc = generate_aibom(tmp_path, output_path=aibom_out)
    assert doc.overall_verdict == RiskVerdict.MALICIOUS
    assert len(doc.components) >= 7
    parsed = json.loads(aibom_out.read_text(encoding="utf-8"))
    assert parsed["bom_format"] == "WeightTriage-AIBOM"
