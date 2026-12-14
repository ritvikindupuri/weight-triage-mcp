---
name: weight-triage
description: Inspect ML/LLM checkpoints (.pkl, .pt, .gguf, .onnx, .safetensors), audit HuggingFace repos for trust_remote_code/SSTI risks, and safely convert clean PyTorch checkpoints to .safetensors.
---

# Weight Triage Model Forensics Workflow

1. **Discover capabilities**: Call `get_weight_triage_overview` when the user asks what Weight Triage MCP does or how to test it (with or without local models).
2. **Triage artifacts statically**: Run `inspect_model_artifact` (single file) or `scan_directory` (folder). For pickle/PyTorch containers with findings, call `decompile_pickle_payload` to extract reconstructed call chains.
3. **Audit repositories**: Run `audit_hf_model_provenance` on a local directory (`fetch_remote=False`) or remote HuggingFace repo ID (`fetch_remote=True`).
4. **Remediate safely**: Use `convert_to_safe_format` to migrate verified-clean PyTorch/Pickle `state_dict` checkpoints to `.safetensors` and emit `.aibom.json`.
5. **No local models?** Call `generate_test_fixtures` to create 8 harmless synthetic targets and walk through detection, decompilation, and blocked vs. successful conversion.
