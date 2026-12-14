"""Magic-byte fingerprinting, SHA-256 hashing, and risk aggregation."""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path

from weight_triage_mcp.models import ArtifactFingerprint, Finding, RiskVerdict, Severity

EXPECTED_EXTENSIONS: dict[str, set[str]] = {
    "gguf": {".gguf"},
    "safetensors": {".safetensors"},
    "pickle": {".pkl", ".pickle", ".pt", ".pth", ".bin", ".joblib", ".ckpt"},
    "pytorch_zip": {".pt", ".pth", ".bin", ".ckpt", ".zip"},
    "npy": {".npy"},
    "npz": {".npz"},
    "onnx": {".onnx"},
    "pytorch_tar": {".pt", ".pth", ".tar"},
}

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 45,
    Severity.HIGH: 25,
    Severity.MEDIUM: 12,
    Severity.LOW: 4,
    Severity.INFO: 0,
}


def sha256_file(path: Path) -> str:
    """Compute streaming SHA-256 digest for a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _looks_like_safetensors(header_bytes: bytes, file_size: int) -> bool:
    if len(header_bytes) < 10:
        return False
    header_len = struct.unpack("<Q", header_bytes[:8])[0]
    if header_len == 0 or header_len > 100 * 1024 * 1024 or 8 + header_len > file_size:
        return False
    # Header starts with JSON object '{' (allowing optional leading whitespace)
    rest = header_bytes[8:].lstrip()
    return rest.startswith(b"{")


def _looks_like_pickle(head: bytes) -> bool:
    if not head:
        return False
    # Protocol 2..5 start with \x80 <proto 2..5>
    if len(head) >= 2 and head[0] == 0x80 and head[1] in (2, 3, 4, 5):
        return True
    # Protocol 0/1 common leading opcodes: MARK '(' , GLOBAL 'c', DICT '}', LIST ']', TUPLE ')'
    return head[0] in (ord("("), ord("c"), ord("}"), ord("]"), ord(")"))


def _looks_like_onnx_protobuf(head: bytes, ext: str) -> bool:
    if ext == ".onnx":
        return True
    # ONNX ModelProto typically begins with field 1 (ir_version, varint tag 0x08)
    # or field 2 (producer_name, len-delimited tag 0x12)
    return len(head) >= 2 and head[0] in (0x08, 0x12, 0x3A)


def fingerprint_file(path: Path) -> ArtifactFingerprint:
    """Identify true artifact format from magic bytes and compare with extension."""
    size_bytes = path.stat().st_size
    ext = path.suffix.lower()
    with path.open("rb") as f:
        head = f.read(512)

    magic_hex = head[:16].hex()
    detected = "unknown"

    if head.startswith(b"GGUF"):
        detected = "gguf"
    elif head.startswith(b"\x93NUMPY"):
        detected = "npy"
    elif head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        # Distinguish PyTorch ZIP vs NPZ vs generic ZIP
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                if any(n.endswith(".pkl") for n in names) or any(
                    "/data.pkl" in n or n == "data.pkl" for n in names
                ):
                    detected = "pytorch_zip"
                elif names and all(n.endswith(".npy") for n in names):
                    detected = "npz"
                else:
                    detected = "zip"
        except zipfile.BadZipFile:
            detected = "corrupt_zip"
    elif len(head) > 265 and head[257:262] == b"ustar":
        detected = "pytorch_tar"
    elif _looks_like_safetensors(head, size_bytes):
        # Verify first bytes parse as JSON if header fits in small read
        try:
            header_len = struct.unpack("<Q", head[:8])[0]
            if header_len <= 10 * 1024 * 1024:
                with path.open("rb") as f:
                    f.seek(8)
                    raw_hdr = f.read(header_len)
                parsed = json.loads(raw_hdr.decode("utf-8"))
                if isinstance(parsed, dict):
                    detected = "safetensors"
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError, struct.error):
            detected = "unknown"
    if detected == "unknown" and _looks_like_pickle(head):
        detected = "pickle"
    if detected == "unknown" and _looks_like_onnx_protobuf(head, ext):
        detected = "onnx"

    expected = EXPECTED_EXTENSIONS.get(detected, set())
    masquerade = bool(expected and ext and ext not in expected)

    return ArtifactFingerprint(
        path=str(path),
        size_bytes=size_bytes,
        sha256=sha256_file(path),
        extension=ext,
        detected_format=detected,
        format_masquerade=masquerade,
        magic_hex=magic_hex,
    )


def compute_verdict(findings: list[Finding]) -> tuple[RiskVerdict, int]:
    """Compute bounded 0-100 risk score and categorical verdict from findings."""
    if not findings:
        return RiskVerdict.SAFE, 0

    raw = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    score = min(100, raw)
    severities = {f.severity for f in findings}

    if Severity.CRITICAL in severities or score >= 70:
        return RiskVerdict.MALICIOUS, max(score, 75) if Severity.CRITICAL in severities else score
    if Severity.HIGH in severities or score >= 35:
        return RiskVerdict.SUSPICIOUS, max(score, 40) if Severity.HIGH in severities else score
    if Severity.MEDIUM in severities or Severity.LOW in severities:
        return RiskVerdict.WARNING, max(score, 10)
    return RiskVerdict.SAFE, 0
