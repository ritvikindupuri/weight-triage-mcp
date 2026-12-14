"""Zero-copy Safetensors header, byte-offset, overlap, and trailing-data auditor."""

from __future__ import annotations

import json
import math
import re
import struct
from pathlib import Path
from typing import Any

from weight_triage_mcp.models import Finding, Severity

_DTYPE_BYTES: dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
    "U16": 2,
    "I16": 2,
    "F16": 2,
    "BF16": 2,
    "U32": 4,
    "I32": 4,
    "F32": 4,
    "U64": 8,
    "I64": 8,
    "F64": 8,
}

_SUSPICIOUS_META_RE = re.compile(
    r"(<script|eval\(|exec\(|os\.system|subprocess|powershell|curl\s+|wget\s+|ignore\s+previous\s+instructions)",
    re.IGNORECASE,
)


def scan_safetensors(path: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Validate safetensors header length, JSON schema, tensor offset bounds, overlaps, and trailing bytes."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {"tensor_count": 0, "user_metadata": {}}
    file_size = path.stat().st_size

    if file_size < 8:
        findings.append(
            Finding(
                rule_id="ST-ERR",
                severity=Severity.HIGH,
                title="Truncated safetensors file",
                description=f"File is only {file_size} bytes (< 8 byte header length).",
                location=path.name,
            )
        )
        return findings, meta

    with path.open("rb") as f:
        header_len = struct.unpack("<Q", f.read(8))[0]
        if header_len == 0 or 8 + header_len > file_size or header_len > 100 * 1024 * 1024:
            findings.append(
                Finding(
                    rule_id="ST-001",
                    severity=Severity.HIGH,
                    title="Invalid safetensors header length",
                    description=f"Declared header_len={header_len} for file_size={file_size}.",
                    location=path.name,
                )
            )
            return findings, meta

        raw_header = f.read(header_len)

    try:
        header = json.loads(raw_header.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        findings.append(
            Finding(
                rule_id="ST-002",
                severity=Severity.HIGH,
                title="Invalid UTF-8/JSON in safetensors header",
                description=f"JSON parse failed: {exc}",
                location=path.name,
            )
        )
        return findings, meta

    if not isinstance(header, dict):
        findings.append(
            Finding(
                rule_id="ST-002",
                severity=Severity.HIGH,
                title="Safetensors header is not a JSON object",
                description="Top-level header JSON must be an object.",
                location=path.name,
            )
        )
        return findings, meta

    data_len = file_size - 8 - header_len
    intervals: list[tuple[int, int, str]] = []
    max_end = 0

    for key, val in header.items():
        if key == "__metadata__":
            if isinstance(val, dict):
                meta["user_metadata"] = val
                for mk, mv in val.items():
                    m = _SUSPICIOUS_META_RE.search(str(mv))
                    if m:
                        findings.append(
                            Finding(
                                rule_id="ST-006",
                                severity=Severity.MEDIUM,
                                title=f"Suspicious pattern in __metadata__['{mk}']",
                                description=f"Matched suspicious string '{m.group(0)}' in safetensors metadata.",
                                location=f"{path.name} -> __metadata__.{mk}",
                                evidence=str(mv)[:200],
                            )
                        )
            continue

        if not isinstance(val, dict):
            findings.append(
                Finding(
                    rule_id="ST-003",
                    severity=Severity.HIGH,
                    title=f"Malformed tensor entry '{key}'",
                    description="Tensor metadata entry is not a JSON object.",
                    location=f"{path.name} -> {key}",
                )
            )
            continue

        meta["tensor_count"] += 1
        dtype = str(val.get("dtype", ""))
        shape = val.get("shape", [])
        offsets = val.get("data_offsets", [])

        if not (isinstance(offsets, list) and len(offsets) == 2 and all(isinstance(x, int) for x in offsets)):
            findings.append(
                Finding(
                    rule_id="ST-003",
                    severity=Severity.HIGH,
                    title=f"Invalid data_offsets for '{key}'",
                    description=f"Expected [start, end], got {offsets!r}.",
                    location=f"{path.name} -> {key}",
                )
            )
            continue

        start, end = offsets
        if start < 0 or end < start or end > data_len:
            findings.append(
                Finding(
                    rule_id="ST-004",
                    severity=Severity.CRITICAL,
                    title=f"Out-of-bounds tensor data_offsets for '{key}'",
                    description=f"Offsets [{start}, {end}] exceed payload buffer size {data_len}.",
                    location=f"{path.name} -> {key}",
                )
            )
            continue

        if dtype in _DTYPE_BYTES and isinstance(shape, list) and all(isinstance(d, int) and d >= 0 for d in shape):
            expected_bytes = math.prod(shape) * _DTYPE_BYTES[dtype]
            if expected_bytes != (end - start):
                findings.append(
                    Finding(
                        rule_id="ST-005",
                        severity=Severity.HIGH,
                        title=f"Tensor size mismatch for '{key}'",
                        description=f"shape={shape} * {dtype} expects {expected_bytes} bytes, offsets span {end - start} bytes.",
                        location=f"{path.name} -> {key}",
                    )
                )

        intervals.append((start, end, key))
        max_end = max(max_end, end)

    # Detect overlapping tensor byte spans (common in crafted polyglots / weight smuggling)
    intervals.sort(key=lambda item: (item[0], item[1]))
    for idx in range(1, len(intervals)):
        prev_s, prev_e, prev_k = intervals[idx - 1]
        cur_s, cur_e, cur_k = intervals[idx]
        if cur_s < prev_e:
            findings.append(
                Finding(
                    rule_id="ST-007",
                    severity=Severity.HIGH,
                    title="Overlapping tensor byte offsets (polyglot/smuggling indicator)",
                    description=f"Tensor '{prev_k}' [{prev_s}, {prev_e}] overlaps '{cur_k}' [{cur_s}, {cur_e}].",
                    location=path.name,
                )
            )

    # Detect unreferenced trailing bytes appended after declared tensor buffer
    if max_end < data_len:
        trailing = data_len - max_end
        findings.append(
            Finding(
                rule_id="ST-008",
                severity=Severity.MEDIUM if trailing < 4096 else Severity.HIGH,
                title="Unreferenced trailing bytes in safetensors payload",
                description=(
                    f"{trailing} trailing bytes exist beyond the last declared tensor offset ({max_end}/{data_len}), "
                    "which can hide appended polyglot payloads."
                ),
                location=path.name,
                evidence=f"trailing_bytes={trailing}",
            )
        )

    meta["data_buffer_bytes"] = data_len
    return findings, meta
