"""Structured capability overview, workflows, and copy-paste quick-action prompts."""

from __future__ import annotations

from typing import Any


def build_overview_payload() -> dict[str, Any]:
    """Return structured overview, tool catalog, workflows (with/without local models), and prompts."""
    return {
        "server_name": "weight-triage-mcp",
        "title": "Weight Triage MCP — Autonomous AI Supply Chain & Model Artifact Forensics",
        "description": (
            "Static ML/LLM artifact forensics, provenance auditing, and safe checkpoint conversion "
            "MCP server. Every inspection runs purely statically (symbolic Pickle stack VM, binary GGUF/Safetensors, "
            "and Protobuf ONNX wire parsing) and NEVER executes untrusted model code."
        ),
        "tool_categories": {
            "Forensics & Decompilation": [
                {
                    "name": "inspect_model_artifact",
                    "purpose": "Fingerprint magic bytes vs. extension (catches masquerading) and run format-specific static forensics on .pkl, .pt, .pth, .bin, .gguf, .onnx, .safetensors, .npy, .npz.",
                },
                {
                    "name": "decompile_pickle_payload",
                    "purpose": "Run a symbolic stack VM over pickletools bytecode (including PyTorch ZIPs, TorchScript code/*.py, and nested base64/codecs payloads) to reconstruct exact call chains.",
                },
                {
                    "name": "scan_directory",
                    "purpose": "Recursively scan a folder of model artifacts and summarize verdicts and risk scores.",
                },
            ],
            "Supply Chain & Provenance": [
                {
                    "name": "audit_hf_model_provenance",
                    "purpose": "Audit a local model repo directory (or remote HuggingFace repo when fetch_remote=True) for config.json auto_map / trust_remote_code=True hooks, custom .py AST risks, tokenizer_config.json chat_template SSTI, and pickle-only weight posture.",
                },
                {
                    "name": "generate_aibom",
                    "purpose": "Generate a SHA-256 WeightTriage-AIBOM inventory across a model file or directory.",
                },
            ],
            "Safe Remediation & Lab Sandbox": [
                {
                    "name": "convert_to_safe_format",
                    "purpose": "Pre-scan and safely convert verified PyTorch/Pickle state_dict checkpoints into .safetensors using a closed-allowlist StrictTensorUnpickler + emit an AIBOM conversion receipt.",
                },
                {
                    "name": "generate_test_fixtures",
                    "purpose": "Generate 8 harmless mock-malicious & benign test artifacts locally (trojan pickle, masqueraded .safetensors, trojan PyTorch ZIP, SSTI GGUF, traversal ONNX, overlapping safetensors, benign .pt, mock HF repo).",
                },
                {
                    "name": "run_redteam_self_test",
                    "purpose": "Run the adversarial 'break-your-own-scanner' evasion suite (attrgetter, getattr chains, marshal.loads, zlib+base64 nested pickles, dill lambdas, Jinja2 request/lipsum hex+concat SSTI, ONNX Windows UNC traversal) and report catch/bypass rates.",
                },
                {
                    "name": "get_weight_triage_overview",
                    "purpose": "Return this structured capability overview, workflows, and copy-paste Quick-Action Prompts.",
                },
            ],
        },
        "workflows": {
            "if_you_have_local_models": {
                "summary": "Audit & harden checkpoints, Ollama GGUFs, or cached HuggingFace models already on your machine.",
                "steps": [
                    "1. Scan a single file (`inspect_model_artifact`) or an entire model folder (`scan_directory`).",
                    "2. If a `.pt`/`.pkl`/`.bin` flags suspicious globals, call `decompile_pickle_payload` to trace exact call chains.",
                    "3. For full HuggingFace snapshot directories, run `audit_hf_model_provenance` to catch `auto_map` (`trust_remote_code=True`), custom `.py` scripts, and `chat_template` SSTI.",
                    "4. Migrate clean legacy PyTorch/Pickle checkpoints with `convert_to_safe_format` -> verified `.safetensors` + `.aibom.json` receipt.",
                    "5. Export a full inventory with `generate_aibom`.",
                ],
            },
            "if_you_do_not_have_local_models": {
                "summary": "Test every detector offline with synthetic fixtures OR audit public HuggingFace repos remotely without downloading weights.",
                "option_a_offline_synthetic_lab": [
                    "1. Call `generate_test_fixtures` to create 8 harmless mock-malicious & benign artifacts in a local folder.",
                    "2. Call `scan_directory` on that folder to see verdicts across all formats.",
                    "3. Call `decompile_pickle_payload` on `trojan_pickle.pkl` / `trojan_pytorch.pt` and `inspect_model_artifact` on `ssti_chat_template.gguf` & `traversal_custom_op.onnx`.",
                    "4. Call `convert_to_safe_format` on both `benign_state_dict.pt` (succeeds + verifies) and `trojan_pytorch.pt` (blocked pre-flight).",
                    "5. Optional: Call `run_redteam_self_test` to stress-test the scanner against obfuscated pickles, Jinja2 bypasses, and Windows UNC ONNX traversal.",
                ],
                "option_b_remote_huggingface_audit": [
                    "1. Call `audit_hf_model_provenance` with `target='<org>/<repo>'` and `fetch_remote=True` (fetches only Hub file tree, `config.json`, and `tokenizer_config.json`—no gigabyte weight downloads).",
                    "2. Inspect whether the repo relies on `trust_remote_code=True`, custom `.py` files, unsafe `chat_template` Jinja2, or pickle-only `.bin` weights.",
                ],
            },
        },
        "quick_action_prompts": [
            {
                "label": "Server & Tools Discovery",
                "prompt": "What does the Weight Triage MCP server do, what tools do you have access to, and how do I test it with or without local models?",
            },
            {
                "label": "Zero-Model Offline Lab (Start Here)",
                "prompt": "Generate synthetic test fixtures using generate_test_fixtures, scan the folder with scan_directory, decompile the trojan pickle payload, and test convert_to_safe_format on both the benign and trojan checkpoints.",
            },
            {
                "label": "Audit a Local Model Folder / HF Cache",
                "prompt": "Scan my local model directory at <PATH_TO_MODEL_DIR> with scan_directory and audit_hf_model_provenance, summarize any trust_remote_code or pickle risks, and generate an AIBOM.",
            },
            {
                "label": "Inspect an Ollama GGUF Blob for SSTI",
                "prompt": "Run inspect_model_artifact on <PATH_TO_GGUF_OR_OLLAMA_BLOB> and check tokenizer.chat_template for Jinja2 SSTI gadgets or hidden prompt-injection patterns.",
            },
            {
                "label": "Remote HuggingFace Repo Audit (No Weight Download)",
                "prompt": "Run audit_hf_model_provenance on <org/model-name> with fetch_remote=True to check for auto_map trust_remote_code hooks, chat_template SSTI, and whether it ships safetensors.",
            },
            {
                "label": "Safely Migrate Legacy PyTorch Checkpoints",
                "prompt": "Inspect <PATH_TO_MODEL.pt> first; if no malicious pickle call chains exist, convert it to verified .safetensors with convert_to_safe_format and save the AIBOM receipt.",
            },
            {
                "label": "Break-Your-Own-Scanner Red-Team Stress Test",
                "prompt": "Run run_redteam_self_test to test Weight Triage against obfuscated pickles (attrgetter, getattr chains, marshal.loads, zlib+base64, dill), Jinja2 request/lipsum SSTI bypasses, and ONNX Windows UNC traversal, and report any misses.",
            },
        ],
    }


def render_overview_markdown() -> str:
    """Render the structured Weight Triage overview as clean copy-ready Markdown."""
    data = build_overview_payload()
    lines: list[str] = [
        f"# {data['title']}",
        "",
        data["description"],
        "",
        "## Categorized Tools",
    ]
    for category, tools in data["tool_categories"].items():
        lines.append(f"### {category}")
        for t in tools:
            lines.append(f"* **`{t['name']}`** — {t['purpose']}")
        lines.append("")

    lines.append("## Workflows")
    wf_local = data["workflows"]["if_you_have_local_models"]
    lines.append(f"### A. If You DO Have Models on Your Computer\n{wf_local['summary']}")
    lines.extend(wf_local["steps"])
    lines.append("")

    wf_none = data["workflows"]["if_you_do_not_have_local_models"]
    lines.append(f"### B. If You DON'T Have Models on Your Computer\n{wf_none['summary']}")
    lines.append("**Option 1 — Offline Synthetic Lab (30 seconds):**")
    lines.extend(wf_none["option_a_offline_synthetic_lab"])
    lines.append("")
    lines.append("**Option 2 — Remote HuggingFace Metadata Audit (No Weight Downloads):**")
    lines.extend(wf_none["option_b_remote_huggingface_audit"])
    lines.append("")

    lines.append("## Quick-Action Prompts (Copy & Paste)")
    for item in data["quick_action_prompts"]:
        lines.append(f"* **{item['label']}:** `\"{item['prompt']}\"`")

    return "\n".join(lines)
