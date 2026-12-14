"""Pure-Python symbolic stack VM for static Pickle, PyTorch ZIP/Tar, and NumPy forensics."""

from __future__ import annotations

import ast
import base64
import bz2
import codecs
import gzip
import lzma
import pickletools
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from weight_triage_mcp.models import Finding, PickleCallChain, Severity

_MARK = object()


@dataclass(frozen=True)
class GlobalRef:
    module: str
    name: str

    @property
    def fqname(self) -> str:
        return f"{self.module}.{self.name}" if self.module else self.name


@dataclass
class CallExpr:
    target: Any
    args: tuple[Any, ...] = ()
    kwargs: dict[str, Any] | None = None

    def render(self, depth: int = 0) -> str:
        if depth > 4:
            return "..."
        if isinstance(self.target, GlobalRef):
            head = self.target.fqname
        else:
            head = _render_val(self.target, depth + 1)
        arg_parts = [_render_val(a, depth + 1) for a in self.args]
        if self.kwargs:
            arg_parts.extend(f"{k}={_render_val(v, depth + 1)}" for k, v in self.kwargs.items())
        joined = ", ".join(arg_parts)
        if len(joined) > 160:
            joined = joined[:157] + "..."
        return f"{head}({joined})"


def _render_val(val: Any, depth: int = 0) -> str:
    if depth > 4:
        return "..."
    if isinstance(val, GlobalRef):
        return val.fqname
    if isinstance(val, CallExpr):
        return val.render(depth + 1)
    if isinstance(val, bytes):
        preview = repr(val[:48])
        return f"{preview}..." if len(val) > 48 else preview
    if isinstance(val, str):
        return repr(val[:80] + "..." if len(val) > 80 else val)
    if isinstance(val, (tuple, list)):
        if len(val) > 6:
            inner = ", ".join(_render_val(x, depth + 1) for x in val[:4]) + f", ... ({len(val)} items)"
        else:
            inner = ", ".join(_render_val(x, depth + 1) for x in val)
        return f"({inner})" if isinstance(val, tuple) else f"[{inner}]"
    if isinstance(val, dict):
        return f"{{...{len(val)} keys...}}"
    return repr(val)


# Strict allowlist for safe ML checkpoint tensor reconstruction
SAFE_ML_GLOBALS: set[tuple[str, str]] = {
    ("collections", "OrderedDict"),
    ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_tensor_v3"),
    ("torch._utils", "_rebuild_tensor"),
    ("torch._utils", "_rebuild_parameter"),
    ("torch._utils", "_rebuild_sparse_tensor"),
    ("torch._utils", "_rebuild_device_tensor_from_numpy"),
    ("torch", "Size"),
    ("torch", "FloatStorage"),
    ("torch", "DoubleStorage"),
    ("torch", "HalfStorage"),
    ("torch", "BFloat16Storage"),
    ("torch", "IntStorage"),
    ("torch", "LongStorage"),
    ("torch", "ShortStorage"),
    ("torch", "CharStorage"),
    ("torch", "ByteStorage"),
    ("torch", "BoolStorage"),
    ("torch", "ComplexFloatStorage"),
    ("torch", "ComplexDoubleStorage"),
    ("torch.storage", "_TypedStorage"),
    ("numpy.core.multiarray", "_reconstruct"),
    ("numpy._core.multiarray", "_reconstruct"),
    ("numpy", "ndarray"),
    ("numpy", "dtype"),
    ("builtins", "slice"),
    ("builtins", "set"),
    ("builtins", "frozenset"),
    ("_codecs", "encode"),
}

CRITICAL_MODULES: set[str] = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "pty",
    "commands",
    "ctypes",
    "runpy",
    "socket",
    "http.client",
    "urllib.request",
    "urllib2",
    "requests",
    "webbrowser",
    "shutil",
    "marshal",
    "pickle",
    "_pickle",
    "cPickle",
    "dill",
    "cloudpickle",
    "asyncio.subprocess",
}

CRITICAL_BUILTINS: set[str] = {"eval", "exec", "compile", "__import__", "open", "breakpoint"}

HIGH_RISK_CALLABLES: set[tuple[str, str]] = {
    ("builtins", "getattr"),
    ("operator", "attrgetter"),
    ("operator", "methodcaller"),
    ("importlib", "import_module"),
    ("types", "CodeType"),
    ("types", "FunctionType"),
    ("codecs", "decode"),
    ("base64", "b64decode"),
    ("zlib", "decompress"),
    ("bz2", "decompress"),
    ("lzma", "decompress"),
    ("gzip", "decompress"),
    ("torch.serialization", "_load_from_bytes"),
    ("torch", "load"),
}


def classify_global(module: str, name: str) -> tuple[Severity, str]:
    """Classify a pickle global reference into severity + rationale."""
    if (module, name) in SAFE_ML_GLOBALS:
        return Severity.INFO, "Standard ML tensor/container reconstruction primitive"

    root_mod = module.split(".")[0]
    if module in CRITICAL_MODULES or root_mod in {
        "os",
        "posix",
        "nt",
        "subprocess",
        "ctypes",
        "pty",
        "dill",
        "cloudpickle",
        "marshal",
    }:
        return Severity.CRITICAL, f"Direct OS/process/network/code-execution module '{module}.{name}'"

    if module in {"builtins", "__builtin__"} and name in CRITICAL_BUILTINS:
        return Severity.CRITICAL, f"Arbitrary Python code/file primitive 'builtins.{name}'"

    if (module, name) in HIGH_RISK_CALLABLES:
        if module in {"torch.serialization", "codecs", "base64", "zlib", "bz2", "lzma", "gzip"}:
            return Severity.HIGH, f"Staging/deserialization primitive '{module}.{name}' often used to hide nested payloads"
        return Severity.HIGH, f"Dynamic reflection/import gadget '{module}.{name}'"

    # Suspicious torch.* helpers outside allowlist
    if module == "torch" and name in {"load", "hub", "jit"}:
        return Severity.HIGH, f"Dynamic PyTorch loader '{module}.{name}'"

    return Severity.MEDIUM, f"Non-allowlisted callable '{module}.{name}' instantiated during unpickling"


_MAX_UNWRAP_BYTES = 8 * 1024 * 1024


def _eval_bytes_expr(val: Any, depth: int = 0) -> bytes | None:
    """Safely evaluate nested decoding/decompression CallExprs up to a strict size cap."""
    if depth > 4:
        return None
    if isinstance(val, bytes):
        return val if len(val) <= _MAX_UNWRAP_BYTES else None
    if not isinstance(val, CallExpr) or not isinstance(val.target, GlobalRef) or not val.args:
        return None

    fq = val.target.fqname
    arg0 = val.args[0]

    if fq == "base64.b64decode" and isinstance(arg0, (bytes, str)):
        try:
            out = base64.b64decode(arg0)
            return out if len(out) <= _MAX_UNWRAP_BYTES else None
        except (ValueError, TypeError):
            return None

    if fq == "codecs.decode" and isinstance(arg0, (bytes, str)) and len(val.args) >= 2:
        try:
            raw = arg0.encode("latin1") if isinstance(arg0, str) else arg0
            out = codecs.decode(raw, str(val.args[1]))
            return out if isinstance(out, bytes) and len(out) <= _MAX_UNWRAP_BYTES else None
        except (ValueError, LookupError, TypeError):
            return None

    inner = _eval_bytes_expr(arg0, depth + 1)
    if inner is None:
        return None

    try:
        if fq == "zlib.decompress":
            return zlib.decompressobj().decompress(inner, _MAX_UNWRAP_BYTES)
        if fq == "bz2.decompress":
            out = bz2.decompress(inner)
            return out if len(out) <= _MAX_UNWRAP_BYTES else None
        if fq == "lzma.decompress":
            out = lzma.decompress(inner)
            return out if len(out) <= _MAX_UNWRAP_BYTES else None
        if fq == "gzip.decompress":
            out = gzip.decompress(inner)
            return out if len(out) <= _MAX_UNWRAP_BYTES else None
        if fq in {"torch.serialization._load_from_bytes", "pickle.loads", "_pickle.loads", "dill.loads"}:
            return inner
    except (zlib.error, EOFError, OSError, lzma.LZMAError):
        return None
    return None


def _maybe_extract_nested_pickle(call: CallExpr) -> bytes | None:
    """Detect and unwrap nested pickle payloads across base64, codecs, and zlib/bz2/lzma/gzip chains."""
    if not isinstance(call.target, GlobalRef) or not call.args:
        return None
    fq = call.target.fqname
    if fq in {
        "base64.b64decode",
        "codecs.decode",
        "zlib.decompress",
        "bz2.decompress",
        "lzma.decompress",
        "gzip.decompress",
        "torch.serialization._load_from_bytes",
        "pickle.loads",
        "_pickle.loads",
        "dill.loads",
    }:
        return _eval_bytes_expr(call)
    return None


def analyze_pickle_stream(
    data: bytes,
    entry_name: str = "stream.pkl",
    depth: int = 0,
) -> tuple[list[PickleCallChain], list[Finding], dict[str, Any]]:
    """Run symbolic stack-VM analysis over pickle bytecode without executing anything."""
    chains: list[PickleCallChain] = []
    findings: list[Finding] = []
    meta: dict[str, Any] = {"protocol": 0, "opcode_count": 0, "globals_seen": []}

    stack: list[Any] = []
    memo: dict[int | str, Any] = {}
    globals_seen: list[str] = []

    def pop_to_mark() -> list[Any]:
        for idx in range(len(stack) - 1, -1, -1):
            if stack[idx] is _MARK:
                items = stack[idx + 1 :]
                del stack[idx:]
                return items
        return []

    def record_call(target: Any, args: tuple[Any, ...], pos: int, kwargs: dict[str, Any] | None = None) -> CallExpr:
        call = CallExpr(target=target, args=args, kwargs=kwargs)
        if isinstance(target, GlobalRef):
            sev, reason = classify_global(target.module, target.name)
            if sev != Severity.INFO:
                expr = call.render()
                chains.append(
                    PickleCallChain(
                        entry_name=entry_name,
                        protocol=meta["protocol"],
                        module=target.module,
                        callable_name=target.name,
                        expression=expr,
                        severity=sev,
                        reason=reason,
                        opcode_pos=pos,
                    )
                )
                findings.append(
                    Finding(
                        rule_id="PKL-001" if sev == Severity.CRITICAL else "PKL-002",
                        severity=sev,
                        title=f"Dangerous pickle call: {target.fqname}",
                        description=f"{reason}. Reconstructed call: `{expr}`",
                        location=f"{entry_name} @ offset {pos}",
                        evidence=expr,
                        remediation="Do not load this checkpoint with pickle/torch.load; quarantine and re-export from clean source weights to .safetensors.",
                    )
                )
                nested = _maybe_extract_nested_pickle(call)
                if nested and depth < 2 and len(nested) > 4:
                    sub_chains, sub_findings, _ = analyze_pickle_stream(
                        nested, entry_name=f"{entry_name}->nested@{pos}", depth=depth + 1
                    )
                    chains.extend(sub_chains)
                    findings.extend(sub_findings)
        elif isinstance(target, CallExpr):
            # Chained attribute/callable invocation e.g. getattr(builtins, 'eval')(...)
            expr = call.render()
            chains.append(
                PickleCallChain(
                    entry_name=entry_name,
                    protocol=meta["protocol"],
                    module="<dynamic>",
                    callable_name=target.render(),
                    expression=expr,
                    severity=Severity.HIGH,
                    reason="Chained dynamic callable invocation in pickle stream",
                    opcode_pos=pos,
                )
            )
            findings.append(
                Finding(
                    rule_id="PKL-003",
                    severity=Severity.HIGH,
                    title="Chained dynamic call in pickle stream",
                    description=f"Dynamic callable invocation reconstructed: `{expr}`",
                    location=f"{entry_name} @ offset {pos}",
                    evidence=expr,
                    remediation="Inspect and reject dynamic call chains in serialized checkpoints.",
                )
            )
        return call

    try:
        for opcode, arg, pos in pickletools.genops(data):
            meta["opcode_count"] += 1
            name = opcode.name
            pos_int = pos if pos is not None else 0

            if name == "PROTO":
                meta["protocol"] = int(arg)
            elif name in {
                "INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
                "NONE", "NEWTRUE", "NEWFALSE", "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE",
                "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "BYTES", "BINBYTES", "SHORT_BINBYTES",
                "BINBYTES8", "BYTEARRAY8",
            }:
                stack.append(arg)
            elif name == "MARK":
                stack.append(_MARK)
            elif name == "POP":
                if stack:
                    stack.pop()
            elif name == "POP_MARK":
                pop_to_mark()
            elif name == "DUP":
                if stack:
                    stack.append(stack[-1])
            elif name in {"PUT", "BINPUT", "LONG_BINPUT", "MEMOIZE"}:
                key = len(memo) if name == "MEMOIZE" else arg
                if stack:
                    memo[key] = stack[-1]
            elif name in {"GET", "BINGET", "LONG_BINGET"}:
                stack.append(memo.get(arg, f"<memo:{arg}>"))
            elif name == "EMPTY_TUPLE":
                stack.append(())
            elif name == "TUPLE1":
                a = stack.pop() if stack else None
                stack.append((a,))
            elif name == "TUPLE2":
                b = stack.pop() if stack else None
                a = stack.pop() if stack else None
                stack.append((a, b))
            elif name == "TUPLE3":
                c = stack.pop() if stack else None
                b = stack.pop() if stack else None
                a = stack.pop() if stack else None
                stack.append((a, b, c))
            elif name == "TUPLE":
                stack.append(tuple(pop_to_mark()))
            elif name == "EMPTY_LIST":
                stack.append([])
            elif name == "LIST":
                stack.append(pop_to_mark())
            elif name == "APPEND":
                val = stack.pop() if stack else None
                if stack and isinstance(stack[-1], list):
                    stack[-1].append(val)
            elif name == "APPENDS":
                items = pop_to_mark()
                if stack and isinstance(stack[-1], list):
                    stack[-1].extend(items)
            elif name == "EMPTY_DICT":
                stack.append({})
            elif name == "DICT":
                items = pop_to_mark()
                d: dict[Any, Any] = {}
                for i in range(0, len(items) - 1, 2):
                    k = items[i] if isinstance(items[i], (str, int, float, bytes, tuple)) else _render_val(items[i])
                    d[k] = items[i + 1]
                stack.append(d)
            elif name == "SETITEM":
                v = stack.pop() if stack else None
                k = stack.pop() if stack else None
                if stack and isinstance(stack[-1], dict):
                    key_safe = k if isinstance(k, (str, int, float, bytes, tuple)) else _render_val(k)
                    stack[-1][key_safe] = v
            elif name == "SETITEMS":
                items = pop_to_mark()
                if stack and isinstance(stack[-1], dict):
                    for i in range(0, len(items) - 1, 2):
                        k = items[i]
                        key_safe = k if isinstance(k, (str, int, float, bytes, tuple)) else _render_val(k)
                        stack[-1][key_safe] = items[i + 1]
            elif name == "GLOBAL":
                mod, cls_name = str(arg).split(" ", 1) if " " in str(arg) else ("", str(arg))
                ref = GlobalRef(mod, cls_name)
                globals_seen.append(ref.fqname)
                stack.append(ref)
            elif name == "STACK_GLOBAL":
                cls_name = str(stack.pop()) if stack else ""
                mod = str(stack.pop()) if stack else ""
                ref = GlobalRef(mod, cls_name)
                globals_seen.append(ref.fqname)
                stack.append(ref)
            elif name == "INST":
                mod, cls_name = str(arg).split(" ", 1) if " " in str(arg) else ("", str(arg))
                ref = GlobalRef(mod, cls_name)
                globals_seen.append(ref.fqname)
                args = tuple(pop_to_mark())
                stack.append(record_call(ref, args, pos_int))
            elif name == "OBJ":
                items = pop_to_mark()
                target = items[0] if items else None
                args = tuple(items[1:])
                stack.append(record_call(target, args, pos_int))
            elif name in {"REDUCE", "NEWOBJ"}:
                args_val = stack.pop() if stack else ()
                target = stack.pop() if stack else None
                args_tuple = args_val if isinstance(args_val, tuple) else (args_val,)
                stack.append(record_call(target, args_tuple, pos_int))
            elif name == "NEWOBJ_EX":
                kwargs_val = stack.pop() if stack else {}
                args_val = stack.pop() if stack else ()
                target = stack.pop() if stack else None
                args_tuple = args_val if isinstance(args_val, tuple) else (args_val,)
                kw = kwargs_val if isinstance(kwargs_val, dict) else None
                stack.append(record_call(target, args_tuple, pos_int, kwargs=kw))
            elif name == "BUILD":
                state = stack.pop() if stack else None
                obj = stack[-1] if stack else None
                if isinstance(obj, GlobalRef) or (isinstance(obj, CallExpr) and isinstance(obj.target, GlobalRef)):
                    ref = obj if isinstance(obj, GlobalRef) else obj.target
                    sev, reason = classify_global(ref.module, ref.name)
                    if sev != Severity.INFO:
                        findings.append(
                            Finding(
                                rule_id="PKL-004",
                                severity=sev,
                                title=f"BUILD state applied to {ref.fqname}",
                                description=f"BUILD opcode mutates {ref.fqname} with state {_render_val(state)} ({reason})",
                                location=f"{entry_name} @ offset {pos_int}",
                                evidence=f"BUILD({ref.fqname}, {_render_val(state)})",
                            )
                        )
            elif name in {"PERSID", "BINPERSID"}:
                pid = arg if name == "PERSID" else (stack.pop() if stack else None)
                stack.append(f"<persid:{_render_val(pid)}>")
            elif name == "STOP":
                break
    except (ValueError, EOFError, IndexError) as exc:
        findings.append(
            Finding(
                rule_id="PKL-ERR",
                severity=Severity.HIGH,
                title="Malformed or truncated pickle bytecode",
                description=f"pickletools halted on {entry_name}: {exc}",
                location=entry_name,
            )
        )

    # Also catch any dangerous globals that were referenced even without REDUCE/INST
    reducted_fq = {f"{c.module}.{c.callable_name}" for c in chains}
    for g in sorted(set(globals_seen)):
        if g not in reducted_fq:
            mod, _, nm = g.rpartition(".")
            sev, reason = classify_global(mod, nm)
            if sev != Severity.INFO:
                findings.append(
                    Finding(
                        rule_id="PKL-005",
                        severity=sev,
                        title=f"Uninvoked suspicious global in pickle: {g}",
                        description=f"{reason}. Global symbol imported by pickle stream.",
                        location=entry_name,
                        evidence=g,
                    )
                )

    meta["globals_seen"] = sorted(set(globals_seen))
    return chains, findings, meta


def _scan_torchscript_python(code: str, entry_name: str) -> list[Finding]:
    """Static AST check on embedded TorchScript code/*.py files inside PyTorch ZIP archives."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    dangerous_calls = {"eval", "exec", "compile", "__import__", "system", "popen", "Popen", "run"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in {"os", "subprocess", "socket", "urllib", "requests", "ctypes"}:
                    findings.append(
                        Finding(
                            rule_id="TS-001",
                            severity=Severity.HIGH,
                            title=f"Suspicious import in TorchScript archive: {alias.name}",
                            description=f"Embedded TorchScript file {entry_name} imports '{alias.name}'.",
                            location=f"{entry_name}:L{node.lineno}",
                        )
                    )
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name in dangerous_calls:
                findings.append(
                    Finding(
                        rule_id="TS-002",
                        severity=Severity.CRITICAL,
                        title=f"Dangerous call in TorchScript code: {fn_name}()",
                        description=f"Embedded TorchScript source {entry_name} invokes '{fn_name}()'.",
                        location=f"{entry_name}:L{node.lineno}",
                    )
                )
    return findings


def _scan_npy_bytes(data: bytes, entry_name: str) -> tuple[list[PickleCallChain], list[Finding], dict[str, Any]]:
    """Inspect .npy header for object dtype (which executes pickle when allow_pickle=True)."""
    findings: list[Finding] = []
    chains: list[PickleCallChain] = []
    meta: dict[str, Any] = {}
    if not data.startswith(b"\x93NUMPY") or len(data) < 10:
        return chains, findings, meta

    major, minor = data[6], data[7]
    if major == 1:
        hdr_len = struct.unpack("<H", data[8:10])[0]
        hdr_start = 10
    else:
        hdr_len = struct.unpack("<I", data[8:12])[0]
        hdr_start = 12

    header_str = data[hdr_start : hdr_start + hdr_len].decode("latin1", errors="replace").strip()
    meta["npy_version"] = f"{major}.{minor}"
    meta["npy_header"] = header_str

    try:
        hdr = ast.literal_eval(header_str)
        descr = str(hdr.get("descr", ""))
        if "O" in descr:
            findings.append(
                Finding(
                    rule_id="NPY-001",
                    severity=Severity.HIGH,
                    title="NumPy object-dtype array contains embedded pickle stream",
                    description=f"Array {entry_name} uses dtype '{descr}', requiring allow_pickle=True to load.",
                    location=entry_name,
                    evidence=header_str,
                    remediation="Re-save numeric arrays without object dtype or inspect the embedded pickle stream.",
                )
            )
            payload = data[hdr_start + hdr_len :]
            c, f, _ = analyze_pickle_stream(payload, entry_name=f"{entry_name}[object-pickle]")
            chains.extend(c)
            findings.extend(f)
    except (ValueError, SyntaxError, TypeError) as exc:
        meta["npy_header_parse_error"] = str(exc)
    return chains, findings, meta


def scan_pickle_container(path: Path, detected_format: str) -> tuple[list[PickleCallChain], list[Finding], dict[str, Any]]:
    """Scan raw pickle, PyTorch ZIP/Tar archives, or NPY/NPZ containers."""
    all_chains: list[PickleCallChain] = []
    all_findings: list[Finding] = []
    meta: dict[str, Any] = {"entries_scanned": []}

    if detected_format == "pickle":
        data = path.read_bytes()
        chains, findings, pmeta = analyze_pickle_stream(data, entry_name=path.name)
        all_chains.extend(chains)
        all_findings.extend(findings)
        meta["entries_scanned"].append({"name": path.name, **pmeta})
        return all_chains, all_findings, meta

    if detected_format == "npy":
        chains, findings, nmeta = _scan_npy_bytes(path.read_bytes(), path.name)
        return chains, findings, {**meta, **nmeta}

    if detected_format in {"pytorch_zip", "npz", "zip"}:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            meta["archive_entries"] = len(names)
            for name in names:
                if name.endswith((".pkl", "/data.pkl")) or name == "data.pkl":
                    pdata = zf.read(name)
                    chains, findings, pmeta = analyze_pickle_stream(pdata, entry_name=name)
                    all_chains.extend(chains)
                    all_findings.extend(findings)
                    meta["entries_scanned"].append({"name": name, **pmeta})
                elif name.endswith(".npy"):
                    ndata = zf.read(name)
                    chains, findings, _ = _scan_npy_bytes(ndata, name)
                    all_chains.extend(chains)
                    all_findings.extend(findings)
                elif "/code/" in name and name.endswith(".py"):
                    code = zf.read(name).decode("utf-8", errors="replace")
                    all_findings.extend(_scan_torchscript_python(code, name))
        return all_chains, all_findings, meta

    if detected_format == "pytorch_tar":
        with tarfile.open(path, "r:*") as tf:
            for member in tf.getmembers():
                if member.isfile() and member.name.endswith((".pkl", "pickle", "storages", "tensors")):
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        pdata = fobj.read()
                        if pdata[:1] == b"\x80" or member.name.endswith(".pkl"):
                            chains, findings, pmeta = analyze_pickle_stream(pdata, entry_name=member.name)
                            all_chains.extend(chains)
                            all_findings.extend(findings)
                            meta["entries_scanned"].append({"name": member.name, **pmeta})
        return all_chains, all_findings, meta

    return all_chains, all_findings, meta
