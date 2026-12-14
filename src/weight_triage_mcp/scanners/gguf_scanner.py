"""GGUF binary metadata parser & Jinja2 SSTI / prompt-injection analyzer."""

from __future__ import annotations

import io
import re
import struct
from pathlib import Path
from typing import Any

from jinja2 import Environment, TemplateSyntaxError, nodes

from weight_triage_mcp.models import Finding, Severity

# GGUF Metadata value types
_GGUF_TYPE_UINT8 = 0
_GGUF_TYPE_INT8 = 1
_GGUF_TYPE_UINT16 = 2
_GGUF_TYPE_INT16 = 3
_GGUF_TYPE_UINT32 = 4
_GGUF_TYPE_INT32 = 5
_GGUF_TYPE_FLOAT32 = 6
_GGUF_TYPE_BOOL = 7
_GGUF_TYPE_STRING = 8
_GGUF_TYPE_ARRAY = 9
_GGUF_TYPE_UINT64 = 10
_GGUF_TYPE_INT64 = 11
_GGUF_TYPE_FLOAT64 = 12

_SCALAR_STRUCTS: dict[int, tuple[str, int]] = {
    _GGUF_TYPE_UINT8: ("B", 1),
    _GGUF_TYPE_INT8: ("b", 1),
    _GGUF_TYPE_UINT16: ("H", 2),
    _GGUF_TYPE_INT16: ("h", 2),
    _GGUF_TYPE_UINT32: ("I", 4),
    _GGUF_TYPE_INT32: ("i", 4),
    _GGUF_TYPE_FLOAT32: ("f", 4),
    _GGUF_TYPE_BOOL: ("?", 1),
    _GGUF_TYPE_UINT64: ("Q", 8),
    _GGUF_TYPE_INT64: ("q", 8),
    _GGUF_TYPE_FLOAT64: ("d", 8),
}

_DANGEROUS_JINJA_ATTRS = {
    "__class__",
    "__mro__",
    "__base__",
    "__bases__",
    "__subclasses__",
    "__init__",
    "__globals__",
    "__builtins__",
    "__import__",
    "__code__",
    "__closure__",
    "__dict__",
    "__getattribute__",
    "__reduce__",
    "__reduce_ex__",
    "popen",
    "system",
    "spawn",
    "eval",
    "exec",
    "load_module",
}

_DANGEROUS_JINJA_NAMES = {
    "cycler",
    "joiner",
    "lipsum",
    "namespace",
    "config",
    "request",
    "self",
    "os",
    "subprocess",
    "builtins",
    "__builtins__",
    "importlib",
}

_INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE), "Instruction override phrase"),
    (re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]"), "Hidden zero-width / bidirectional control character"),
    (re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE), "Embedded external URL"),
    (re.compile(r"(curl|wget|powershell|invoke-webrequest|/bin/sh|/bin/bash)\s+", re.IGNORECASE), "Embedded shell download/exec command"),
]


def _fold_jinja_str(node: nodes.Node) -> str | None:
    """Constant-fold Jinja2 string literals, ~ concatenation, and + addition."""
    if isinstance(node, nodes.Const) and isinstance(node.value, str):
        return node.value
    if isinstance(node, nodes.Concat):
        parts = [_fold_jinja_str(n) for n in node.nodes]
        if all(p is not None for p in parts):
            return "".join(p for p in parts if p is not None)
    if isinstance(node, nodes.Add):
        left = _fold_jinja_str(node.left)
        right = _fold_jinja_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def analyze_jinja_template(template: str, location: str) -> list[Finding]:
    """Statically inspect a Jinja2 chat_template for SSTI/RCE gadgets and prompt injection."""
    findings: list[Finding] = []
    if not template:
        return findings

    env = Environment()
    try:
        ast_tree = env.parse(template)
    except TemplateSyntaxError as exc:
        findings.append(
            Finding(
                rule_id="JINJA-ERR",
                severity=Severity.MEDIUM,
                title="Malformed Jinja2 chat_template",
                description=f"Failed to parse Jinja2 template: {exc}",
                location=location,
                evidence=template[:200],
            )
        )
        ast_tree = None

    if ast_tree is not None:
        bad_attrs_found: list[str] = []
        bad_names_found: list[str] = []
        bad_filters_found: list[str] = []

        for node in ast_tree.find_all(
            (nodes.Getattr, nodes.Name, nodes.Filter, nodes.Call, nodes.Const, nodes.Concat, nodes.Add)
        ):
            if isinstance(node, nodes.Getattr) and node.attr in _DANGEROUS_JINJA_ATTRS:
                bad_attrs_found.append(node.attr)
            elif isinstance(node, nodes.Name) and node.name in _DANGEROUS_JINJA_NAMES:
                # 'namespace' is legitimately used in chat templates for loop flags;
                # only treat it as dangerous if paired with dunder/SSTI attributes.
                if node.name != "namespace":
                    bad_names_found.append(node.name)
            elif isinstance(node, nodes.Filter) and node.name in {"attr", "map"}:
                # Check for |attr('__globals__'), |attr('__glo' ~ 'bals__'), or |map(attribute='__class__')
                folded_parts = [_fold_jinja_str(a) for a in node.args] + [
                    _fold_jinja_str(kw.value) for kw in node.kwargs
                ]
                combined = " ".join(p for p in folded_parts if p) + " " + repr(node.args) + repr(node.kwargs)
                if "__" in combined or any(attr in combined for attr in _DANGEROUS_JINJA_ATTRS):
                    bad_filters_found.append(f"|{node.name}({combined[:80]})")
            else:
                folded = _fold_jinja_str(node)
                if folded and (folded in _DANGEROUS_JINJA_ATTRS or "__" in folded and any(d in folded for d in _DANGEROUS_JINJA_ATTRS)):
                    bad_attrs_found.append(folded)

        if bad_attrs_found or bad_filters_found:
            gadgets = sorted(set(bad_attrs_found + bad_filters_found))
            findings.append(
                Finding(
                    rule_id="SSTI-001",
                    severity=Severity.CRITICAL,
                    title="Jinja2 SSTI / RCE gadget chain in chat_template",
                    description=(
                        "Template references Python introspection/execution attributes "
                        f"({', '.join(gadgets)}), which can achieve arbitrary code execution "
                        "when rendered by an unsandboxed Jinja2 chat engine."
                    ),
                    location=location,
                    evidence=template[:300],
                    remediation="Replace tokenizer.chat_template with a clean SandboxedEnvironment-safe template.",
                )
            )
        elif bad_names_found:
            names = sorted(set(bad_names_found))
            findings.append(
                Finding(
                    rule_id="SSTI-002",
                    severity=Severity.HIGH,
                    title="Suspicious Jinja2 global reference in chat_template",
                    description=f"Template references potentially unsafe globals: {', '.join(names)}.",
                    location=location,
                    evidence=template[:250],
                )
            )

    for pattern, label in _INJECTION_PATTERNS:
        m = pattern.search(template)
        if m:
            findings.append(
                Finding(
                    rule_id="INJ-001",
                    severity=Severity.MEDIUM if "URL" in label else Severity.HIGH,
                    title=f"{label} in chat_template",
                    description=f"Detected suspicious pattern ({label}) inside template metadata.",
                    location=location,
                    evidence=repr(m.group(0)),
                )
            )

    return findings


def _read_gguf_str(f: io.BufferedReader, endian: str, version: int) -> str:
    fmt = f"{endian}{'I' if version == 1 else 'Q'}"
    sz = 4 if version == 1 else 8
    raw_len = f.read(sz)
    if len(raw_len) < sz:
        raise EOFError("Truncated GGUF string length")
    length = struct.unpack(fmt, raw_len)[0]
    if length > 16 * 1024 * 1024:
        raise ValueError(f"Suspicious GGUF string length: {length}")
    raw = f.read(length)
    if len(raw) < length:
        raise EOFError("Truncated GGUF string data")
    return raw.decode("utf-8", errors="replace")


def _read_gguf_value(f: io.BufferedReader, vtype: int, endian: str, version: int, depth: int = 0) -> Any:
    if vtype in _SCALAR_STRUCTS:
        code, sz = _SCALAR_STRUCTS[vtype]
        raw = f.read(sz)
        if len(raw) < sz:
            raise EOFError("Truncated GGUF scalar")
        return struct.unpack(f"{endian}{code}", raw)[0]

    if vtype == _GGUF_TYPE_STRING:
        return _read_gguf_str(f, endian, version)

    if vtype == _GGUF_TYPE_ARRAY:
        if depth > 4:
            raise ValueError("Excessive GGUF array nesting depth")
        raw_hdr = f.read(4 + (4 if version == 1 else 8))
        if len(raw_hdr) < (8 if version == 1 else 12):
            raise EOFError("Truncated GGUF array header")
        elem_type, count = struct.unpack(f"{endian}I{'I' if version == 1 else 'Q'}", raw_hdr)
        if count > 5_000_000:
            raise ValueError(f"Implausible GGUF array count: {count}")
        # Skip massive scalar/string arrays safely without blowing memory; keep small previews
        if elem_type in _SCALAR_STRUCTS:
            _, sz = _SCALAR_STRUCTS[elem_type]
            if count <= 64:
                return [
                    _read_gguf_value(f, elem_type, endian, version, depth + 1)
                    for _ in range(count)
                ]
            f.seek(count * sz, io.SEEK_CUR)
            return f"<array[{count}] scalar_type={elem_type}>"
        if count <= 64:
            return [
                _read_gguf_value(f, elem_type, endian, version, depth + 1)
                for _ in range(count)
            ]
        for _ in range(count):
            _read_gguf_value(f, elem_type, endian, version, depth + 1)
        return f"<array[{count}] type={elem_type}>"

    raise ValueError(f"Unknown GGUF metadata type: {vtype}")


def scan_gguf(path: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Parse GGUF header and KV metadata, auditing chat templates and header bounds."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {"kv": {}}
    file_size = path.stat().st_size

    with path.open("rb") as f:
        magic = f.read(4)
        if magic != b"GGUF":
            findings.append(
                Finding(
                    rule_id="GGUF-001",
                    severity=Severity.HIGH,
                    title="Invalid GGUF magic header",
                    description=f"Expected b'GGUF', got {magic!r}.",
                    location=path.name,
                )
            )
            return findings, meta

        raw_ver = f.read(4)
        if len(raw_ver) < 4:
            findings.append(
                Finding(
                    rule_id="GGUF-ERR",
                    severity=Severity.HIGH,
                    title="Truncated GGUF version header",
                    description="File ended before GGUF version field.",
                    location=path.name,
                )
            )
            return findings, meta

        version = struct.unpack("<I", raw_ver)[0]
        endian = "<"
        if version not in (1, 2, 3):
            be_ver = struct.unpack(">I", raw_ver)[0]
            if be_ver in (1, 2, 3):
                version = be_ver
                endian = ">"
            else:
                findings.append(
                    Finding(
                        rule_id="GGUF-002",
                        severity=Severity.MEDIUM,
                        title="Unsupported GGUF version",
                        description=f"GGUF version {version} is outside v1-v3.",
                        location=path.name,
                    )
                )
                return findings, meta

        cnt_fmt = f"{endian}{'II' if version == 1 else 'QQ'}"
        cnt_sz = 8 if version == 1 else 16
        raw_cnt = f.read(cnt_sz)
        if len(raw_cnt) < cnt_sz:
            findings.append(
                Finding(
                    rule_id="GGUF-ERR",
                    severity=Severity.HIGH,
                    title="Truncated GGUF count fields",
                    description="Unexpected EOF reading tensor/KV counts.",
                    location=path.name,
                )
            )
            return findings, meta

        tensor_count, kv_count = struct.unpack(cnt_fmt, raw_cnt)
        meta["version"] = version
        meta["endianness"] = "little" if endian == "<" else "big"
        meta["tensor_count"] = tensor_count
        meta["kv_count"] = kv_count

        if kv_count > 100_000 or tensor_count > 200_000:
            findings.append(
                Finding(
                    rule_id="GGUF-003",
                    severity=Severity.HIGH,
                    title="Implausible GGUF header counts (DoS / malformed)",
                    description=f"Header declares tensor_count={tensor_count}, kv_count={kv_count} in {file_size} bytes.",
                    location=path.name,
                )
            )
            return findings, meta

        try:
            for _ in range(kv_count):
                key = _read_gguf_str(f, endian, version)
                raw_vt = f.read(4)
                if len(raw_vt) < 4:
                    raise EOFError("Truncated GGUF value type")
                vtype = struct.unpack(f"{endian}I", raw_vt)[0]
                val = _read_gguf_value(f, vtype, endian, version)
                # Store non-huge values in summary metadata
                if isinstance(val, str) and len(val) > 512 and "chat_template" not in key:
                    meta["kv"][key] = val[:256] + f"... ({len(val)} chars)"
                else:
                    meta["kv"][key] = val

                if "chat_template" in key and isinstance(val, str):
                    findings.extend(analyze_jinja_template(val, f"{path.name} -> {key}"))
                elif isinstance(val, str) and key in {"general.description", "general.name", "general.author"}:
                    for pat, label in _INJECTION_PATTERNS:
                        m = pat.search(val)
                        if m:
                            findings.append(
                                Finding(
                                    rule_id="GGUF-004",
                                    severity=Severity.MEDIUM,
                                    title=f"{label} in GGUF metadata '{key}'",
                                    description=f"Suspicious string matched in '{key}'.",
                                    location=f"{path.name} -> {key}",
                                    evidence=repr(m.group(0)),
                                )
                            )
        except (EOFError, OSError, ValueError, struct.error) as exc:
            findings.append(
                Finding(
                    rule_id="GGUF-ERR",
                    severity=Severity.HIGH,
                    title="Error parsing GGUF metadata",
                    description=f"Parser halted while reading KV pairs: {exc}",
                    location=path.name,
                )
            )

    return findings, meta
