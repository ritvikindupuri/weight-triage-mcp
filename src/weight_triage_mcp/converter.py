"""Allowlist-only safe checkpoint converter (PyTorch/Pickle -> verified .safetensors) + AIBOM receipt."""

from __future__ import annotations

import codecs
import io
import json
import pickle
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
from safetensors.numpy import save_file as save_safetensors_numpy

from weight_triage_mcp.inspector import inspect_artifact
from weight_triage_mcp.models import ConversionReport, Finding, RiskVerdict, Severity
from weight_triage_mcp.scanners.magic import sha256_file
from weight_triage_mcp.scanners.pickle_vm import SAFE_ML_GLOBALS
from weight_triage_mcp.scanners.safetensors_scanner import scan_safetensors


class UnsafePickleError(RuntimeError):
    """Raised when a pickle stream requests any global outside the strict tensor allowlist."""


_STORAGE_DTYPES: dict[str, np.dtype] = {
    "FloatStorage": np.dtype("<f4"),
    "DoubleStorage": np.dtype("<f8"),
    "HalfStorage": np.dtype("<f2"),
    "IntStorage": np.dtype("<i4"),
    "LongStorage": np.dtype("<i8"),
    "ShortStorage": np.dtype("<i2"),
    "CharStorage": np.dtype("i1"),
    "ByteStorage": np.dtype("u1"),
    "BoolStorage": np.dtype("?"),
}


class _StorageProxy:
    """Lightweight representation of a PyTorch typed storage backed by a NumPy 1D buffer."""

    def __init__(self, array: np.ndarray):
        self.array = array


def _make_storage_class(name: str):
    class _TypedProxy(_StorageProxy):
        storage_name = name

    _TypedProxy.__name__ = name
    return _TypedProxy


def _rebuild_tensor_v2(
    storage: _StorageProxy,
    storage_offset: int,
    size: tuple[int, ...],
    stride: tuple[int, ...],
    requires_grad: bool = False,
    backward_hooks: Any = None,
    metadata: Any = None,
) -> np.ndarray:
    del requires_grad, backward_hooks, metadata
    arr = storage.array
    itemsize = arr.dtype.itemsize
    if not size:
        return np.array(arr[storage_offset], dtype=arr.dtype).reshape(())
    byte_offset = storage_offset * itemsize
    byte_strides = tuple(s * itemsize for s in stride)
    view = np.lib.stride_tricks.as_strided(
        arr[storage_offset:],
        shape=tuple(size),
        strides=byte_strides,
        writeable=False,
    )
    del byte_offset
    return np.ascontiguousarray(view)


def _rebuild_tensor_v3(
    storage: _StorageProxy,
    storage_offset: int,
    size: tuple[int, ...],
    stride: tuple[int, ...],
    requires_grad: bool = False,
    backward_hooks: Any = None,
    dtype: Any = None,
) -> np.ndarray:
    del dtype
    return _rebuild_tensor_v2(storage, storage_offset, size, stride, requires_grad, backward_hooks)


def _rebuild_parameter(data: np.ndarray, requires_grad: bool = False, backward_hooks: Any = None) -> np.ndarray:
    del requires_grad, backward_hooks
    return data


def _resolve_safe_symbol(module: str, name: str) -> Any:
    """Resolve ONLY closed-allowlist symbols without importing arbitrary user modules."""
    if (module, name) not in SAFE_ML_GLOBALS:
        raise UnsafePickleError(f"Blocked non-allowlisted global during safe conversion: {module}.{name}")

    if (module, name) == ("collections", "OrderedDict"):
        from collections import OrderedDict

        return OrderedDict
    if (module, name) == ("torch", "Size"):
        return tuple
    if (module, name) == ("torch._utils", "_rebuild_tensor_v2"):
        return _rebuild_tensor_v2
    if (module, name) == ("torch._utils", "_rebuild_tensor_v3"):
        return _rebuild_tensor_v3
    if (module, name) == ("torch._utils", "_rebuild_tensor"):
        return _rebuild_tensor_v2
    if (module, name) == ("torch._utils", "_rebuild_parameter"):
        return _rebuild_parameter
    if module == "torch" and name in _STORAGE_DTYPES:
        return _make_storage_class(name)
    if (module, name) == ("_codecs", "encode"):
        return codecs.encode
    if (module, name) == ("builtins", "slice"):
        return slice
    if (module, name) == ("builtins", "set"):
        return set
    if (module, name) == ("builtins", "frozenset"):
        return frozenset
    if module in {"numpy.core.multiarray", "numpy._core.multiarray"} and name == "_reconstruct":
        return np.core.multiarray._reconstruct if hasattr(np, "core") else np._core.multiarray._reconstruct
    if (module, name) == ("numpy", "ndarray"):
        return np.ndarray
    if (module, name) == ("numpy", "dtype"):
        return np.dtype

    raise UnsafePickleError(f"Allowlisted symbol '{module}.{name}' is not supported by pure-numpy safe converter")


class StrictTensorUnpickler(pickle.Unpickler):
    """Restricted Unpickler that resolves only safe tensor/container primitives."""

    def __init__(self, file_obj: io.BytesIO, zip_archive: zipfile.ZipFile | None = None, prefix: str = ""):
        super().__init__(file_obj)
        self._zip = zip_archive
        self._prefix = prefix
        self._storages: dict[str, _StorageProxy] = {}

    def find_class(self, module: str, name: str) -> Any:
        return _resolve_safe_symbol(module, name)

    def persistent_load(self, saved_id: Any) -> Any:
        if not isinstance(saved_id, tuple) or len(saved_id) < 5 or saved_id[0] != "storage":
            raise UnsafePickleError(f"Unsupported persistent_id in checkpoint: {saved_id!r}")
        _, storage_cls, key, _location, numel = saved_id[:5]
        sname = getattr(storage_cls, "storage_name", None)
        if sname not in _STORAGE_DTYPES:
            raise UnsafePickleError(f"Unsupported storage type for pure-numpy conversion: {sname!r}")

        key_str = str(key)
        if key_str in self._storages:
            return self._storages[key_str]

        if self._zip is None:
            raise UnsafePickleError("Persistent storage reference found outside PyTorch ZIP archive")

        entry_path = f"{self._prefix}data/{key_str}" if self._prefix else f"data/{key_str}"
        if entry_path not in self._zip.namelist():
            # Fallback search for */data/<key>
            matches = [n for n in self._zip.namelist() if n.endswith(f"/data/{key_str}") or n == f"data/{key_str}"]
            if not matches:
                raise FileNotFoundError(f"Missing tensor storage entry '{entry_path}' in ZIP")
            entry_path = matches[0]

        raw = self._zip.read(entry_path)
        dtype = _STORAGE_DTYPES[sname]
        arr = np.frombuffer(raw, dtype=dtype, count=int(numel)).copy()
        proxy = _StorageProxy(arr)
        self._storages[key_str] = proxy
        return proxy


def _flatten_state_dict(obj: Any, prefix: str = "") -> dict[str, np.ndarray]:
    tensors: dict[str, np.ndarray] = {}
    if isinstance(obj, np.ndarray):
        key = prefix or "tensor"
        tensors[key] = np.ascontiguousarray(obj)
        return tensors
    if isinstance(obj, dict):
        # Unwrap common {"state_dict": ...} or {"model": ...} wrappers if all leaves are tensors
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, np.ndarray):
                tensors[full_key] = np.ascontiguousarray(v)
            elif isinstance(v, dict):
                tensors.update(_flatten_state_dict(v, full_key))
            else:
                raise UnsafePickleError(
                    f"Non-tensor value at key '{full_key}' ({type(v).__name__}) cannot be stored in safetensors"
                )
        return tensors
    raise UnsafePickleError(f"Top-level object type '{type(obj).__name__}' is not a tensor dict")


def convert_to_safe_format(
    source_path: str | Path,
    output_path: str | Path | None = None,
    generate_aibom: bool = True,
) -> ConversionReport:
    """Safely convert a clean pickle/PyTorch state_dict into verified .safetensors."""
    src = Path(source_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Source checkpoint not found: {src}")

    src_sha = sha256_file(src)
    pre_report = inspect_artifact(src)

    if pre_report.verdict in {RiskVerdict.MALICIOUS, RiskVerdict.SUSPICIOUS} or pre_report.pickle_chains:
        return ConversionReport(
            source_path=str(src),
            converted=False,
            blocked_reason=(
                f"Blocked conversion: pre-flight forensic scan classified '{src.name}' as "
                f"{pre_report.verdict.value} (score={pre_report.risk_score}/100)."
            ),
            source_sha256=src_sha,
            findings=pre_report.findings,
        )

    fmt = pre_report.fingerprint.detected_format
    if fmt not in {"pickle", "pytorch_zip"}:
        return ConversionReport(
            source_path=str(src),
            converted=False,
            blocked_reason=f"Format '{fmt}' does not require pickle-to-safetensors conversion.",
            source_sha256=src_sha,
            findings=pre_report.findings,
        )

    out = Path(output_path).resolve() if output_path else src.with_suffix(".safetensors")
    out.parent.mkdir(parents=True, exist_ok=True)

    try:
        if fmt == "pytorch_zip":
            with zipfile.ZipFile(src, "r") as zf:
                pkl_entries = [n for n in zf.namelist() if n.endswith("/data.pkl") or n == "data.pkl"]
                if not pkl_entries:
                    raise UnsafePickleError("No data.pkl found inside PyTorch ZIP archive")
                pkl_name = pkl_entries[0]
                prefix = pkl_name[: -len("data.pkl")]
                pdata = zf.read(pkl_name)
                unpickler = StrictTensorUnpickler(io.BytesIO(pdata), zip_archive=zf, prefix=prefix)
                loaded = unpickler.load()
        else:
            pdata = src.read_bytes()
            unpickler = StrictTensorUnpickler(io.BytesIO(pdata))
            loaded = unpickler.load()

        flat_tensors = _flatten_state_dict(loaded)
        if not flat_tensors:
            raise UnsafePickleError("Checkpoint contained zero convertible tensors")

        metadata = {
            "converted_by": "weight-triage-mcp",
            "source_sha256": src_sha,
            "source_format": fmt,
        }
        save_safetensors_numpy(flat_tensors, str(out), metadata=metadata)
    except (UnsafePickleError, OSError, ValueError, KeyError, pickle.UnpicklingError, zipfile.BadZipFile) as exc:
        return ConversionReport(
            source_path=str(src),
            converted=False,
            blocked_reason=f"Safe conversion aborted: {exc}",
            source_sha256=src_sha,
            findings=[
                *pre_report.findings,
                Finding(
                    rule_id="CONV-001",
                    severity=Severity.HIGH,
                    title="Safe conversion rejected checkpoint",
                    description=str(exc),
                    location=src.name,
                ),
            ],
        )

    out_sha = sha256_file(out)
    verify_findings, _ = scan_safetensors(out)
    verified = not any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in verify_findings)
    total_bytes = sum(t.nbytes for t in flat_tensors.values())

    aibom_path_str: str | None = None
    if generate_aibom:
        aibom_file = out.with_suffix(".aibom.json")
        receipt = {
            "bom_format": "WeightTriage-Conversion-AIBOM",
            "generated_at": datetime.now(UTC).isoformat(),
            "source": {"path": str(src), "format": fmt, "sha256": src_sha},
            "target": {"path": str(out), "format": "safetensors", "sha256": out_sha},
            "tensor_count": len(flat_tensors),
            "total_tensor_bytes": total_bytes,
            "verified_safetensors": verified,
        }
        aibom_file.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        aibom_path_str = str(aibom_file)

    return ConversionReport(
        source_path=str(src),
        output_path=str(out),
        converted=True,
        source_sha256=src_sha,
        output_sha256=out_sha,
        tensor_count=len(flat_tensors),
        total_tensor_bytes=total_bytes,
        verified_safetensors=verified,
        findings=verify_findings,
        aibom_path=aibom_path_str,
    )
