"""Pure-Python Protobuf wire parser for ONNX ModelProto security forensics."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

from weight_triage_mcp.models import Finding, Severity

_STANDARD_ONNX_DOMAINS = {"", "ai.onnx", "ai.onnx.ml", "ai.onnx.preview.training"}
_SUSPICIOUS_OP_RE = re.compile(r"(pyfunc|python|exec|shell|eval|system|script|popen)", re.IGNORECASE)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("Varint overflow")
    raise EOFError("Truncated protobuf varint")


def _iter_fields(buf: bytes):
    """Yield (field_number, wire_type, raw_value) from a protobuf message buffer."""
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:  # varint
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 1:  # 64-bit
            if pos + 8 > n:
                raise EOFError("Truncated 64-bit field")
            yield field_num, wire_type, buf[pos : pos + 8]
            pos += 8
        elif wire_type == 2:  # length-delimited
            length, pos = _read_varint(buf, pos)
            if pos + length > n:
                raise EOFError("Truncated length-delimited field")
            yield field_num, wire_type, buf[pos : pos + length]
            pos += length
        elif wire_type == 5:  # 32-bit
            if pos + 4 > n:
                raise EOFError("Truncated 32-bit field")
            yield field_num, wire_type, buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire_type={wire_type}")


def _parse_string_string_entry(buf: bytes) -> tuple[str, str]:
    key, value = "", ""
    for fn, wt, val in _iter_fields(buf):
        if wt == 2:
            s = val.decode("utf-8", errors="replace")
            if fn == 1:
                key = s
            elif fn == 2:
                value = s
    return key, value


def _is_unsafe_external_location(loc: str) -> str | None:
    """Return reason string if external_data location escapes model directory."""
    if not loc:
        return None
    norm_slash = loc.replace("\\", "/")
    if norm_slash.startswith(("//", "/")) or re.match(r"^[A-Za-z]:[/\\]", loc):
        return "Absolute or UNC path in external_data location"
    if ".." in norm_slash.split("/") or ".." in posixpath.normpath(norm_slash).split("/"):
        return "Parent-directory traversal ('..') in external_data location"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", loc):
        return "URI scheme in external_data location"
    return None


def _scan_tensor_proto(buf: bytes, model_name: str, findings: list[Finding], external_refs: list[dict[str, str]]) -> None:
    tensor_name = "<unnamed>"
    ext_entries: dict[str, str] = {}
    for fn, wt, val in _iter_fields(buf):
        if fn == 8 and wt == 2:  # name
            tensor_name = val.decode("utf-8", errors="replace")
        elif fn == 13 and wt == 2:  # external_data (repeated StringStringEntryProto)
            k, v = _parse_string_string_entry(val)
            if k:
                ext_entries[k] = v

    if ext_entries:
        external_refs.append({"tensor": tensor_name, **ext_entries})
        loc = ext_entries.get("location", "")
        reason = _is_unsafe_external_location(loc)
        if reason:
            findings.append(
                Finding(
                    rule_id="ONNX-001",
                    severity=Severity.CRITICAL,
                    title=f"External data path traversal in ONNX tensor '{tensor_name}'",
                    description=f"{reason}: '{loc}'. Loading this ONNX model can read arbitrary files outside the model directory.",
                    location=f"{model_name} -> initializer.{tensor_name}",
                    evidence=f"location={loc}",
                    remediation="Reject or rewrite external_data.location to a relative filename within the model directory.",
                )
            )


def _scan_node_proto(buf: bytes, model_name: str, findings: list[Finding], custom_ops: list[dict[str, str]]) -> None:
    op_type = ""
    node_name = ""
    domain = ""
    for fn, wt, val in _iter_fields(buf):
        if wt == 2:
            if fn == 3:
                node_name = val.decode("utf-8", errors="replace")
            elif fn == 4:
                op_type = val.decode("utf-8", errors="replace")
            elif fn == 7:
                domain = val.decode("utf-8", errors="replace")

    if domain not in _STANDARD_ONNX_DOMAINS or _SUSPICIOUS_OP_RE.search(op_type):
        custom_ops.append({"op_type": op_type, "domain": domain, "name": node_name})
        sev = Severity.HIGH if _SUSPICIOUS_OP_RE.search(op_type) or _SUSPICIOUS_OP_RE.search(domain) else Severity.MEDIUM
        findings.append(
            Finding(
                rule_id="ONNX-002",
                severity=sev,
                title=f"Non-standard / custom ONNX operator: {domain or 'default'}::{op_type}",
                description=(
                    f"Node '{node_name or op_type}' uses custom domain '{domain}' and op '{op_type}', "
                    "which may invoke native C++/Python custom operator plugins at runtime."
                ),
                location=f"{model_name} -> node.{node_name or op_type}",
                evidence=f"domain={domain!r}, op_type={op_type!r}",
            )
        )


def _scan_graph_proto(buf: bytes, model_name: str, findings: list[Finding], meta: dict[str, Any]) -> None:
    node_count = 0
    init_count = 0
    for fn, wt, val in _iter_fields(buf):
        if fn == 1 and wt == 2:  # node
            node_count += 1
            _scan_node_proto(val, model_name, findings, meta["custom_ops"])
        elif fn == 5 and wt == 2:  # initializer
            init_count += 1
            _scan_tensor_proto(val, model_name, findings, meta["external_data"])
    meta["node_count"] = node_count
    meta["initializer_count"] = init_count


def scan_onnx(path: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Parse ONNX ModelProto wire bytes and flag path traversal, custom ops, and metadata anomalies."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {
        "ir_version": None,
        "producer_name": None,
        "producer_version": None,
        "opset_imports": [],
        "metadata_props": {},
        "custom_ops": [],
        "external_data": [],
    }

    data = path.read_bytes()
    try:
        for fn, wt, val in _iter_fields(data):
            if fn == 1 and wt == 0:
                meta["ir_version"] = val
            elif fn == 2 and wt == 2:
                meta["producer_name"] = val.decode("utf-8", errors="replace")
            elif fn == 3 and wt == 2:
                meta["producer_version"] = val.decode("utf-8", errors="replace")
            elif fn == 6 and wt == 2:  # doc_string
                doc = val.decode("utf-8", errors="replace")
                if doc:
                    meta["doc_string"] = doc[:256]
            elif fn == 7 and wt == 2:  # graph
                _scan_graph_proto(val, path.name, findings, meta)
            elif fn == 8 and wt == 2:  # opset_import
                dom, ver = "", None
                for ofn, owt, oval in _iter_fields(val):
                    if ofn == 1 and owt == 2:
                        dom = oval.decode("utf-8", errors="replace")
                    elif ofn == 2 and owt == 0:
                        ver = oval
                meta["opset_imports"].append({"domain": dom, "version": ver})
            elif fn == 14 and wt == 2:  # metadata_props
                k, v = _parse_string_string_entry(val)
                if k:
                    meta["metadata_props"][k] = v
                    if re.search(r"(<script|eval\(|os\.system|subprocess)", v, re.IGNORECASE):
                        findings.append(
                            Finding(
                                rule_id="ONNX-003",
                                severity=Severity.MEDIUM,
                                title=f"Suspicious ONNX metadata_props['{k}']",
                                description="Suspicious script/command pattern embedded in ONNX metadata.",
                                location=f"{path.name} -> metadata_props.{k}",
                                evidence=v[:200],
                            )
                        )
    except (EOFError, ValueError, UnicodeDecodeError) as exc:
        findings.append(
            Finding(
                rule_id="ONNX-ERR",
                severity=Severity.HIGH,
                title="Malformed ONNX protobuf stream",
                description=f"Wire parser failed on {path.name}: {exc}",
                location=path.name,
            )
        )

    return findings, meta
