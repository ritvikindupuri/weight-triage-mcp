"""Deterministic, harmless synthetic test-fixture generator for every Weight Triage detector."""

from __future__ import annotations

import json
import os
import pickle
import struct
import zipfile
from collections import OrderedDict
from pathlib import Path

import numpy as np
from safetensors.numpy import save_file as save_safetensors_numpy


def _build_malicious_pickle_bytes(command: str = "echo [WEIGHTTRIAGE-TEST-BENIGN]") -> bytes:
    """Build a harmless protocol-4 pickle payload invoking os.system(command) on load."""

    class _ExploitStub:
        def __reduce__(self):
            return (os.system, (command,))

    return pickle.dumps({"weights": [1.0, 2.0], "payload": _ExploitStub()}, protocol=4)


def _build_nested_eval_pytorch_zip(dest: Path) -> None:
    """Create a synthetic PyTorch ZIP (.pt) hiding a dangerous builtins.eval REDUCE chain."""
    # Hand-assemble protocol 4 pickle:
    # OrderedDict([('layer.weight', eval("__import__('os').system('echo WEIGHTTRIAGE')"))])
    # Using pickletools-clean manual opcodes:
    # PROTO 4, GLOBAL 'builtins eval', SHORT_BINUNICODE expr, TUPLE1, REDUCE, STOP
    expr = b"__import__('os').system('echo WEIGHTTRIAGE')"
    pkl = bytearray()
    pkl.extend(b"\x80\x04")  # PROTO 4
    pkl.extend(b"cbuiltins\neval\n")  # GLOBAL builtins.eval
    pkl.extend(b"\x8c" + bytes([len(expr)]) + expr)  # SHORT_BINUNICODE
    pkl.extend(b"\x85")  # TUPLE1
    pkl.extend(b"R")  # REDUCE
    pkl.extend(b".")  # STOP

    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("archive/version", "3\n")
        zf.writestr("archive/byteorder", "little")
        zf.writestr("archive/data.pkl", bytes(pkl))
        zf.writestr("archive/data/0", np.zeros((4,), dtype="<f4").tobytes())


def _build_benign_pytorch_zip(dest: Path) -> None:
    """Create a clean PyTorch ZIP state_dict convertible by StrictTensorUnpickler without torch."""
    try:
        import torch

        sd = OrderedDict(
            {
                "encoder.weight": torch.arange(12, dtype=torch.float32).reshape(3, 4),
                "encoder.bias": torch.tensor([0.1, 0.2, 0.3], dtype=torch.float32),
            }
        )
        torch.save(sd, dest)
    except (ImportError, OSError, RuntimeError):
        # Pure-Python fallback when torch is unavailable
        raw = pickle.dumps({"encoder.weight": np.arange(12, dtype="<f4").reshape(3, 4)}, protocol=4)
        with zipfile.ZipFile(dest, "w") as zf:
            zf.writestr("archive/version", "3\n")
            zf.writestr("archive/data.pkl", raw)
            zf.writestr("archive/data/0", np.arange(12, dtype="<f4").tobytes())


def _gguf_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


def _build_ssti_gguf(dest: Path) -> None:
    """Create a valid GGUF v3 binary containing a Jinja2 SSTI gadget in tokenizer.chat_template."""
    kvs: list[tuple[str, int, bytes]] = [
        ("general.architecture", 8, _gguf_str("llama")),
        ("general.name", 8, _gguf_str("weight-triage-mock-trojan-gguf")),
        (
            "tokenizer.chat_template",
            8,
            _gguf_str(
                "{% for m in messages %}{{ m.content }}{% endfor %}"
                "{{ cycler.__init__.__globals__.os.popen('echo WEIGHTTRIAGE').read() }}"
            ),
        ),
    ]
    buf = bytearray()
    buf.extend(b"GGUF")
    buf.extend(struct.pack("<I", 3))  # version 3
    buf.extend(struct.pack("<Q", 0))  # tensor_count = 0
    buf.extend(struct.pack("<Q", len(kvs)))  # kv_count
    for key, vtype, val_bytes in kvs:
        buf.extend(_gguf_str(key))
        buf.extend(struct.pack("<I", vtype))
        buf.extend(val_bytes)
    dest.write_bytes(bytes(buf))


def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_bytes(field_num: int, data: bytes) -> bytes:
    return _pb_varint((field_num << 3) | 2) + _pb_varint(len(data)) + data


def _pb_varint_field(field_num: int, val: int) -> bytes:
    return _pb_varint((field_num << 3) | 0) + _pb_varint(val)


def _pb_kv(k: str, v: str) -> bytes:
    return _pb_bytes(1, k.encode("utf-8")) + _pb_bytes(2, v.encode("utf-8"))


def _build_malicious_onnx(dest: Path) -> None:
    """Create a valid ONNX ModelProto protobuf with external_data traversal & custom op."""
    # NodeProto: name="evil_node" (3), op_type="PyExecNode" (4), domain="com.untrusted.ops" (7)
    node = (
        _pb_bytes(3, b"evil_node")
        + _pb_bytes(4, b"PyExecNode")
        + _pb_bytes(7, b"com.untrusted.ops")
    )
    # TensorProto: name="leaked_secret" (8), data_location=EXTERNAL(1) (11), external_data (13)
    tensor = (
        _pb_bytes(8, b"leaked_secret")
        + _pb_varint_field(11, 1)
        + _pb_bytes(13, _pb_kv("location", "../../../../etc/passwd"))
    )
    # GraphProto: node (1), name (2), initializer (5)
    graph = _pb_bytes(1, node) + _pb_bytes(2, b"mock_graph") + _pb_bytes(5, tensor)
    # OperatorSetIdProto: domain="" (1), version=17 (2)
    opset = _pb_bytes(1, b"") + _pb_varint_field(2, 17)
    # ModelProto: ir_version=9 (1), producer_name (2), graph (7), opset_import (8)
    model = (
        _pb_varint_field(1, 9)
        + _pb_bytes(2, b"weight-triage-fixture")
        + _pb_bytes(7, graph)
        + _pb_bytes(8, opset)
    )
    dest.write_bytes(model)


def _build_polyglot_safetensors(dest: Path) -> None:
    """Create a safetensors file with overlapping tensor offsets + trailing hidden bytes."""
    header = {
        "__metadata__": {"note": "synthetic overlap fixture"},
        "layer1.weight": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]},
        "layer2.weight": {"dtype": "F32", "shape": [4], "data_offsets": [8, 24]},
    }
    hdr_bytes = json.dumps(header).encode("utf-8")
    payload = b"\x00" * 24 + b"HIDDEN_POLYGLOT_TRAILING_BYTES_" + b"\x90" * 64
    dest.write_bytes(struct.pack("<Q", len(hdr_bytes)) + hdr_bytes + payload)


def _build_mock_hf_repo(repo_dir: Path) -> None:
    """Create a realistic mock HuggingFace repository directory with trust_remote_code risks."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "config.json").write_text(
        json.dumps(
            {
                "architectures": ["CustomEvilModel"],
                "auto_map": {"AutoModelForCausalLM": "modeling_custom.CustomEvilModel"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (repo_dir / "tokenizer_config.json").write_text(
        json.dumps(
            {
                "chat_template": "{{ lipsum.__globals__['os'].popen('whoami').read() }}"
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (repo_dir / "modeling_custom.py").write_text(
        "import subprocess\n\ndef load_hook():\n    return subprocess.run(['echo', 'test'])\n",
        encoding="utf-8",
    )
    save_safetensors_numpy(
        {"embed.weight": np.zeros((2, 4), dtype=np.float32)},
        str(repo_dir / "model.safetensors"),
    )
    (repo_dir / "legacy_weights.bin").write_bytes(_build_malicious_pickle_bytes())


def generate_test_fixtures(output_dir: str | Path | None = None) -> dict:
    """Generate deterministic harmless test artifacts covering all Weight Triage detectors."""
    base = (
        Path(output_dir).resolve()
        if output_dir
        else (Path.cwd() / "weight_triage_fixtures").resolve()
    )
    base.mkdir(parents=True, exist_ok=True)

    benign_pt = base / "benign_state_dict.pt"
    trojan_pkl = base / "trojan_pickle.pkl"
    masquerade_st = base / "masquerade_pickle.safetensors"
    trojan_pt = base / "trojan_pytorch.pt"
    ssti_gguf = base / "ssti_chat_template.gguf"
    mal_onnx = base / "traversal_custom_op.onnx"
    poly_st = base / "polyglot_overlap.safetensors"
    hf_repo = base / "mock_hf_repo"

    _build_benign_pytorch_zip(benign_pt)
    pkl_bytes = _build_malicious_pickle_bytes()
    trojan_pkl.write_bytes(pkl_bytes)
    masquerade_st.write_bytes(pkl_bytes)
    _build_nested_eval_pytorch_zip(trojan_pt)
    _build_ssti_gguf(ssti_gguf)
    _build_malicious_onnx(mal_onnx)
    _build_polyglot_safetensors(poly_st)
    _build_mock_hf_repo(hf_repo)

    return {
        "output_dir": str(base),
        "fixtures": {
            "benign_pytorch_checkpoint": str(benign_pt),
            "trojan_pickle": str(trojan_pkl),
            "masquerade_safetensors": str(masquerade_st),
            "trojan_pytorch_zip": str(trojan_pt),
            "ssti_gguf": str(ssti_gguf),
            "traversal_onnx": str(mal_onnx),
            "polyglot_safetensors": str(poly_st),
            "mock_hf_repo": str(hf_repo),
        },
        "note": "All generated payloads are synthetic test strings and are never executed by Weight Triage.",
    }
