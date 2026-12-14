<p align="center">
  <img src="docs/assets/logo.png" alt="Weight Triage MCP Official Icon" width="112" />
</p>

<h1 align="center">Weight Triage MCP</h1>

<p align="center">
  <strong>Zero-Execution AI Supply Chain &amp; Model Artifact Forensics over the Model Context Protocol</strong>
</p>

<p align="center">
  <a href="docs/RESULTS.md">Verification Results &amp; Technical Reference</a> •
  <a href="#system-architecture">System Architecture</a> •
  <a href="#setup-instructions">Setup Instructions</a> •
  <a href="#usage-guide">Usage Guide</a>
</p>

---

## Overview

**Weight Triage MCP** is a static security forensics, provenance auditing, and safe checkpoint remediation server built for AI coding assistants and security agents via the **Model Context Protocol (MCP)**. Modern ML/LLM model artifacts—PyTorch checkpoints, raw pickle files, GGUF quantized models, ONNX graphs, and HuggingFace repositories—frequently hide arbitrary code execution, Jinja2 Server-Side Template Injection (SSTI), path traversal, and polyglot payload smuggling behind seemingly inert weight files.

Unlike naive scanners that dump raw JSON warnings or unsafe loaders that deserialize weights into memory, Weight Triage MCP performs **strictly static bytecode, binary, AST, and wire-level analysis without ever executing untrusted model code**. It reconstructs exact call chains, audits repository `trust_remote_code` hooks, safely migrates verified clean checkpoints to `.safetensors` via a closed-allowlist unpickler, generates SHA-256 AI Bills of Materials (AIBOMs), and includes a built-in adversarial self-test suite.

> For full test suite outcomes, detection rules, and live red-team evasion benchmarks (`100.0%` detection across 8 evasion cases), see **[Results & Technical Reference](docs/RESULTS.md)**.

---

## Key Features

* **Magic-Byte Fingerprinting & Masquerade Detection:** Identifies true binary formats regardless of file extension, catching attackers who rename pickle payloads to `.safetensors` or `.bin` (`FMT-001`), and inspects extensionless local Ollama GGUF blobs directly.
* **Symbolic Pickle & Archive Stack VM:** Disassembles pickle opcodes (`PROTO` 0–5), PyTorch ZIP/Tar archives (`.pt`, `.pth`, `.bin`, `.ckpt`), embedded TorchScript `code/*.py` scripts, and NumPy `object`-dtype arrays (`.npy`, `.npz`) to reconstruct full call chains (`os.system`, `builtins.eval`, `operator.attrgetter`, `getattr` chains, `marshal.loads`, `dill`).
* **Multi-Stage Payload Unwrapping:** Safely evaluates and unwraps nested `base64`, `codecs`, `zlib`, `bz2`, `lzma`, `gzip`, and `_load_from_bytes` staging chains up to strict memory bounds.
* **GGUF Binary & Chat-Template SSTI Auditor:** Parses GGUF v1/v2/v3 metadata headers and runs AST-level Jinja2 analysis (including hex/unicode escape and `~`/`+` string-concatenation constant folding) on `tokenizer.chat_template` for SSTI gadgets and hidden prompt-injection / zero-width characters.
* **Safetensors Structural Integrity Verifier:** Validates 64-bit header bounds, JSON schemas, tensor dtype/shape byte counts, overlapping `data_offsets` (polyglot smuggling), and unreferenced trailing bytes.
* **ONNX Wire-Level Graph Inspector:** Parses ONNX protobuf wire streams to flag `external_data.location` path traversal (`../`, absolute paths, Windows UNC `\\server\share`, URI schemes) and non-standard/custom operators.
* **HuggingFace & Local Repo Provenance Auditor:** Inspects local model directories or remote HuggingFace Hub metadata (`fetch_remote=True`, zero weight downloads) for `config.json` `auto_map` (`trust_remote_code=True`), custom module AST risks, `tokenizer_config.json` SSTI, and pickle-only weight posture.
* **Allowlist-Only Safe Converter & AIBOM Emitter:** Pre-scans checkpoints, blocks suspicious/malicious artifacts, and migrates verified clean PyTorch/Pickle `state_dict` files into post-verified `.safetensors` alongside cryptographic SHA-256 `WeightTriage-AIBOM` receipts.
* **Zero-Model Synthetic Lab & Adversarial Red-Team Suite:** Ships `generate_test_fixtures` (8 harmless mock-malicious & benign targets) and `run_redteam_self_test` (8 evasion vectors) for instant offline testing and verification.

---

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="System Architecture: Weight Triage MCP — Zero-Execution AI Artifact Forensics" width="100%" />
</p>

### Step-by-Step Architecture Flow

1. **[1] Operator Request:** The **Security Team** initiates an inspection, repository audit, or checkpoint migration request through their **AI Agent** inside the local **MCP Host & Workspace**.
2. **[2] Static Guardrail & Local Artifacts:** Before touching any model weights, the agent operates under the **Static Guardrail** (enforcing zero untrusted execution) and resolves local files from containers, Ollama blobs, or checkpoint directories.
3. **[3] Format Fingerprinting:** Raw file headers are inspected by the **Format Fingerprinter** to verify true binary magic bytes and catch file-extension masquerading (such as pickle payloads renamed to `.safetensors`).
4. **[4] Registry Provenance Audit:** For full model repositories or remote HuggingFace identifiers, the **Model Registry** check inspects configuration mappings, `trust_remote_code` hooks, and chat templates without downloading full model weights.
5. **[5] MCP Control Plane Dispatch:** Tool calls enter the **Weight Triage Gateway**, which acts as the single validated control plane routing triage, directory scanning, and remediation requests.
6. **[6] Adversarial Self-Verification:** The gateway continuously validates its own detection coverage against the **Red-Team Evasion Suite** (`run_redteam_self_test`), testing obfuscated call chains, template bypasses, and UNC path traversals.
7. **[7] Static Forensic Analyzers:** The gateway dispatches byte streams in parallel to four zero-execution engines—**Symbolic Bytecode VM** (call-chain & nested payload reconstruction), **GGUF & Template Audit** (SSTI & injection scanning), **Safetensors Auditor** (offset bounds & overlap verification), and **ONNX Wire Inspector** (external path traversal & custom operator checks).
8. **[8] Triage Findings & Inventory Emission:** Analyzer results flow down into **Triage & Call Chains** (decompiled evidence and matched rule IDs), **AIBOM Inventory** (SHA-256 component manifests), and **Synthetic Test Lab** outputs.
9. **[9] Isolated Allowlist Conversion:** When migrating clean legacy checkpoints, the **AI Agent** routes verified-safe targets into the **Allowlist Conversion Sandbox**, where the **Closed-Allowlist Unpickler** strips all non-tensor primitives before serialization.
10. **[10] Hardened Output & Policy Gate:** Unsafe artifacts are halted at the **Pre-Flight Policy Gate**, while verified clean checkpoints emit post-validated **Verified Safetensors** paired with their cryptographic **AIBOM Inventory**.

---

## Tech Stack

| Layer | Technology / Component | Role |
| :--- | :--- | :--- |
| **Protocol & Server** | Model Context Protocol (MCP), `fastmcp`, `mcp` | Exposes 9 tools, `weighttriage://overview` resource, and `weight_triage_quickstart` prompt over `stdio` / `streamable-http` / `sse` |
| **Schemas & Validation** | `pydantic` v2 | Strictly typed models (`ArtifactReport`, `ProvenanceReport`, `ConversionReport`, `AIBOMDocument`) |
| **Bytecode & Static AST** | Python `pickletools`, `ast`, `zipfile`, `tarfile`, `zlib`/`bz2`/`lzma`/`gzip` | Symbolic stack VM, archive inspection, TorchScript code scanning, nested payload unwrapping |
| **Template Forensics** | `Jinja2` (`Environment.parse` AST) | Static AST traversal & constant folding (`Concat`/`Add`) for `chat_template` SSTI detection |
| **Binary & Wire Parsers** | `struct`, Pure-Python Protobuf Wire Decoder | Zero-dependency GGUF v1–v3, Safetensors header, NumPy `.npy`, and ONNX `ModelProto` parsing |
| **Tensor Remediation** | `numpy`, `safetensors` (`safetensors.numpy`), `torch` (optional for fixtures) | Closed-allowlist `StrictTensorUnpickler` checkpoint migration & verification |
| **Remote Provenance** | `httpx` | Lightweight HuggingFace Hub API & config/tokenizer metadata auditing |
| **Testing & Linting** | `pytest`, `pytest-asyncio`, `ruff` | End-to-end MCP client verification, adversarial self-tests, and code quality checks |

---

## Setup Instructions

### Prerequisites
* **Python 3.11+** (tested on Python 3.14.3)
* `git` and `pip` (or `uv`)

### 1. Clone the Repository

```bash
git clone https://github.com/ritvikindupuri/weight-triage-mcp.git
cd weight-triage-mcp
```

### 2. Create a Virtual Environment & Install Dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -e ".[dev]"
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

### 3. Verify Installation & Run the Test Suite

```bash
python -m ruff check src tests
python -m pytest -v
```

### 4. Register in Your MCP Client

Add `weight-triage` to your MCP client configuration (`claude_desktop_config.json`, Cursor `.cursor/mcp.json`, VS Code, or Antigravity `mcp_config.json`):

**Option A — Installed CLI Entrypoint (with active venv):**
```json
{
  "mcpServers": {
    "weight-triage": {
      "command": "C:/path/to/weight-triage-mcp/.venv/Scripts/weight-triage-mcp.exe"
    }
  }
}
```
*(On macOS/Linux, point `command` to `/path/to/weight-triage-mcp/.venv/bin/weight-triage-mcp`.)*

**Option B — Direct Module Launch (No Package Install Required):**
```json
{
  "mcpServers": {
    "weight-triage": {
      "command": "python",
      "args": ["-m", "weight_triage_mcp"],
      "env": {
        "PYTHONPATH": "C:/path/to/weight-triage-mcp/src"
      }
    }
  }
}
```

**Option C — Streamable HTTP Transport (Optional Daemon Mode):**
```bash
python -m weight_triage_mcp --transport streamable-http --host 127.0.0.1 --port 8765
```

---

## Usage Guide

Once connected in your MCP client, interact in plain English. Below is a complete step-by-step walkthrough for every feature and workflow.

### Workflow 1: Server Discovery & Interactive Guide
1. Open your MCP client chat pane and paste:
   > *"What does the Weight Triage MCP server do, what tools do you have access to, and how do I test it with or without local models?"*
2. The client calls `get_weight_triage_overview` (or reads `weighttriage://overview`).
3. You receive a categorized tool breakdown, both workflows (with vs. without local models), and copy-paste Quick-Action Prompts.

### Workflow 2: Testing Without Local Models (30-Second Offline Lab)
1. **Generate synthetic targets:** Prompt your agent:
   > *"Run `generate_test_fixtures` to create the test lab, then scan the folder with `scan_directory`."*
2. **Inspect the generated artifacts:** The tool creates 8 harmless synthetic fixtures (`trojan_pickle.pkl`, `masquerade_pickle.safetensors`, `trojan_pytorch.pt`, `ssti_chat_template.gguf`, `traversal_custom_op.onnx`, `polyglot_overlap.safetensors`, `benign_state_dict.pt`, and `mock_hf_repo/`).
3. **Decompile the pickle payloads:** Prompt:
   > *"Call `decompile_pickle_payload` on `trojan_pickle.pkl` and `trojan_pytorch.pt` and show the exact reconstructed call expressions."*
4. **Verify blocked vs. allowed conversion:** Prompt:
   > *"Run `convert_to_safe_format` on both `benign_state_dict.pt` and `trojan_pytorch.pt`."*
   * `benign_state_dict.pt` converts cleanly into verified `.safetensors` + `.aibom.json`.
   * `trojan_pytorch.pt` is blocked pre-flight before unpickling.

### Workflow 3: Auditing Local Models, Ollama Blobs & HuggingFace Cache
1. **Scan a local model directory or HF snapshot** (e.g., `C:\Users\<you>\.cache\huggingface\hub\models--...\snapshots\<hash>`):
   > *"Run `scan_directory` and `audit_hf_model_provenance` on `<PATH_TO_MODEL_DIR>` and flag any `trust_remote_code`, `.py` execution risks, or pickle-only weights."*
2. **Inspect an extensionless Ollama GGUF blob** (e.g., `C:\Users\<you>\.ollama\models\blobs\sha256-...`):
   > *"Run `inspect_model_artifact` on `<PATH_TO_OLLAMA_BLOB>` and audit `tokenizer.chat_template` for Jinja2 SSTI or prompt injection."*
3. **Migrate legacy PyTorch weights to Safetensors:**
   > *"Run `convert_to_safe_format` on `<PATH_TO_MODEL.pt>` and return the verification status and `.aibom.json` path."*

### Workflow 4: Auditing Remote HuggingFace Repos (Zero Weight Downloads)
1. Prompt your agent with any public HuggingFace repo ID (`<org>/<model>`):
   > *"Run `audit_hf_model_provenance` on `<org>/<model>` with `fetch_remote=True`."*
2. Weight Triage fetches only the Hub file tree, `config.json`, and `tokenizer_config.json`—flagging `auto_map` (`trust_remote_code=True`), custom `.py` scripts, `chat_template` SSTI, and repos lacking `.safetensors` without downloading gigabytes of weights.

### Workflow 5: Exporting an AI Bill of Materials (AIBOM)
1. Prompt:
   > *"Run `generate_aibom` on `<PATH_TO_MODEL_OR_DIR>` and save the output to `model.aibom.json`."*
2. Produces a `WeightTriage-AIBOM` JSON document containing per-component SHA-256 hashes, detected formats, tensor counts, masquerade flags, and risk verdicts.

### Workflow 6: Running the Adversarial Red-Team Self-Test
1. Stress-test the scanners against obfuscated bypasses anytime by prompting:
   > *"Run `run_redteam_self_test` and show me the catch rate and reconstructed evidence across all 8 evasion cases."*
2. Exercises `operator.attrgetter`, `builtins.getattr` chains, `marshal.loads`, `zlib + base64` nested pickles, `dill._dill._create_function`, Jinja2 `request|map(attribute=...)`, hex/concat `lipsum` bypasses, and Windows UNC ONNX `external_data` paths.

---

## Results & Technical Documentation

Full pytest verification logs, detection rule tables, and the 8-case adversarial red-team scorecard are documented in **[docs/RESULTS.md](docs/RESULTS.md)**.
