# Weight Triage MCP — Verification Results & Technical Reference

This document records the directly observed test suite outputs, adversarial red-team self-test scorecard, and format-level detection rules for **Weight Triage MCP** (`https://github.com/ritvikindupuri/weight-triage-mcp`).

---

## 1. Automated Test Suite Results

Executed via `python -m ruff check src tests` and `python -m pytest -v` on Python 3.14.3 (Windows):

* **Static Lint (`ruff check src tests`):** `All checks passed!` (`0` errors)
* **Test Suite (`pytest -v`):** **`15 passed in 7.63s`** (`0` failed, `0` skipped)

| Test Module | Test Case | Status | Scope Verified |
| :--- | :--- | :--- | :--- |
| `tests/test_gguf_onnx_safetensors.py` | `test_gguf_ssti_chat_template_detected` | PASSED | GGUF v3 metadata parsing & `SSTI-001` detection on `tokenizer.chat_template` |
| `tests/test_gguf_onnx_safetensors.py` | `test_clean_gguf_is_safe` | PASSED | Clean GGUF v3 chat template scores `SAFE` (`0/100`) |
| `tests/test_gguf_onnx_safetensors.py` | `test_onnx_traversal_and_custom_op_detected` | PASSED | `ONNX-001` (`external_data` path traversal) & `ONNX-002` (custom op) |
| `tests/test_gguf_onnx_safetensors.py` | `test_safetensors_overlap_and_trailing_bytes_detected` | PASSED | `ST-007` (overlapping tensor offsets) & `ST-008` (trailing payload bytes) |
| `tests/test_gguf_onnx_safetensors.py` | `test_clean_safetensors_is_safe` | PASSED | Valid Safetensors file passes structural & offset bounds verification |
| `tests/test_mcp_server.py` | `test_mcp_server_tools_end_to_end` | PASSED | In-memory `fastmcp.Client` verification of all 9 tools, `weighttriage://overview` resource, and `weight_triage_quickstart` prompt |
| `tests/test_pickle_vm.py` | `test_trojan_pickle_and_masquerade_detected` | PASSED | Trojan `.pkl` (`os.system`) & extension masquerade (`FMT-001`) |
| `tests/test_pickle_vm.py` | `test_trojan_pytorch_zip_detected` | PASSED | PyTorch ZIP `.pt` archive hiding `builtins.eval` |
| `tests/test_pickle_vm.py` | `test_nested_base64_pickle_payload_unwrapped` | PASSED | Recursive unwrapping of `base64.b64decode` nested pickle payloads |
| `tests/test_pickle_vm.py` | `test_numpy_object_array_flagged` | PASSED | `NPY-001` object-dtype `.npy` embedded pickle execution detection |
| `tests/test_pickle_vm.py` | `test_torchscript_embedded_code_flagged` | PASSED | `TS-002` static AST scan of TorchScript `code/*.py` inside ZIP archives |
| `tests/test_pickle_vm.py` | `test_benign_pytorch_zip_is_safe` | PASSED | Clean PyTorch `state_dict` checkpoint passes with `0` findings |
| `tests/test_provenance_and_converter.py` | `test_hf_local_provenance_audit` | PASSED | Local HuggingFace repo audit (`HF-001` `auto_map`, `HF-PY-002` `subprocess`, `SSTI-001`) |
| `tests/test_provenance_and_converter.py` | `test_safe_converter_converts_benign_and_blocks_malicious` | PASSED | `StrictTensorUnpickler` converts clean `.pt` to verified `.safetensors` + `.aibom.json`, blocks trojan `.pt`/`.pkl` |
| `tests/test_provenance_and_converter.py` | `test_directory_scan_and_aibom_generation` | PASSED | Recursive directory scan + `WeightTriage-AIBOM` JSON export |

---

## 2. Adversarial Red-Team Self-Test Results (`run_redteam_self_test`)

Executed live via `weight_triage_mcp.redteam.run_redteam_self_test()` (and asserted in `test_mcp_server_tools_end_to_end`):

* **Total Adversarial Cases:** `8`
* **Caught:** `8`
* **Missed:** `0`
* **Detection Rate:** **`100.0%`**

| Case ID | Format | Evasion Technique | Verdict (Score) | Matched Rules | Reconstructed Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pickle_operator_attrgetter` | `pickle` | `STACK_GLOBAL` `operator.attrgetter('system')` | `SUSPICIOUS` (`40`) | `PKL-002` | `operator.attrgetter('system')` |
| `pickle_getattr_chain` | `pickle` | Chained `builtins.getattr(builtins.__import__('os'), 'system')('echo REDTEAM')` | `MALICIOUS` (`95`) | `PKL-001`, `PKL-002`, `PKL-003` | `builtins.getattr(builtins.__import__(...), 'system')('echo REDTEAM')` |
| `pickle_marshal_loads` | `pickle` | Serialized Python code object via `marshal.loads(...)` | `MALICIOUS` (`75`) | `PKL-001` | `marshal.loads(b'...')` |
| `pickle_zlib_base64_nested` | `pickle` | Nested `pickle.loads(zlib.decompress(base64.b64decode(...)))` | `MALICIOUS` (`100`) | `PKL-001`, `PKL-002`, `PKL-ERR` | `nt.system('echo NESTED-ZLIB-B64')` |
| `pickle_dill_lambda` | `pickle` | `dill._dill._create_function()` callable deserialization | `MALICIOUS` (`75`) | `PKL-001` | `dill._dill._create_function()` |
| `gguf_jinja_request_map` | `gguf` | `request\|attr('application')\|map(attribute='__globals__')` | `MALICIOUS` (`75`) | `SSTI-001` | `{{ request\|attr('application')\|map(attribute='__globals__')\|list }}` |
| `gguf_jinja_lipsum_hex_concat` | `gguf` | `lipsum\|attr('\x5f\x5fglo' ~ 'bals\x5f\x5f')` hex + `~` concat | `MALICIOUS` (`75`) | `SSTI-001` | `{{ lipsum\|attr('\x5f\x5fglo' ~ 'bals\x5f\x5f') }}` |
| `onnx_windows_unc_traversal` | `onnx` | Windows UNC path `\\attacker-server\share\weights.bin` in `external_data` | `MALICIOUS` (`75`) | `ONNX-001` | `location=\\attacker-server\share\weights.bin` |

---

## 3. Detection Rule Reference

| Rule ID | Severity | Engine | What It Detects |
| :--- | :--- | :--- | :--- |
| `FMT-001` | `HIGH` | Magic Fingerprinter | File extension does not match true magic bytes (e.g., pickle payload renamed to `.safetensors`) |
| `PKL-001` | `CRITICAL` | Symbolic Pickle VM | Direct OS/process/code execution (`os`, `nt`, `posix`, `subprocess`, `builtins.eval/exec`, `marshal`, `dill`) |
| `PKL-002` | `HIGH` / `MEDIUM` | Symbolic Pickle VM | Staging/reflection gadgets (`base64.b64decode`, `zlib.decompress`, `operator.attrgetter`, non-allowlisted globals) |
| `PKL-003` | `HIGH` | Symbolic Pickle VM | Chained dynamic callable invocation (e.g., `getattr(...)()` result immediately invoked) |
| `PKL-004` | `CRITICAL` / `HIGH` | Symbolic Pickle VM | `BUILD` state mutation applied to suspicious objects |
| `PKL-005` | `CRITICAL` / `HIGH` | Symbolic Pickle VM | Uninvoked dangerous globals imported by the pickle stream |
| `TS-001` / `TS-002` | `HIGH` / `CRITICAL` | TorchScript AST | Suspicious imports or dangerous calls inside embedded `code/*.py` archive entries |
| `NPY-001` | `HIGH` | NumPy Header | NumPy `object` dtype array embedding an executable pickle stream |
| `SSTI-001` / `SSTI-002` | `CRITICAL` / `HIGH` | GGUF / Jinja2 AST | Dunder introspection, hex/concat bypasses, or unsafe globals in `chat_template` |
| `INJ-001` | `HIGH` / `MEDIUM` | GGUF / Template | Hidden zero-width/bidi characters, instruction overrides, external URLs, shell commands |
| `ST-004` / `ST-007` / `ST-008` | `CRITICAL` / `HIGH` / `MEDIUM` | Safetensors Auditor | Out-of-bounds tensor offsets, overlapping byte spans (polyglots), unreferenced trailing bytes |
| `ONNX-001` / `ONNX-002` | `CRITICAL` / `HIGH` | ONNX Wire Parser | External tensor `location` path traversal (`../`, UNC, absolute, URI) & custom/non-standard ops |
| `HF-001` / `HF-PY-002` | `HIGH` / `CRITICAL` | Provenance Auditor | `config.json` `auto_map` (`trust_remote_code=True`) and execution/network calls in repo `.py` modules |
