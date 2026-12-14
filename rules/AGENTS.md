# Weight Triage AI Supply Chain & Model Forensics Rules

When assisting with ML/LLM model artifact security, pickle/GGUF/ONNX/safetensors inspection, HuggingFace repository audits, or safe checkpoint conversion, follow these guidelines:

## 1. Never Execute Untrusted Model Artifacts
* NEVER run `pickle.load()`, `torch.load(..., weights_only=False)`, `onnxruntime.InferenceSession()`, or `transformers.AutoModel.from_pretrained(..., trust_remote_code=True)` on unverified files.
* Always start with static analysis (`inspect_model_artifact`, `decompile_pickle_payload`, or `audit_hf_model_provenance`).

## 2. Pre-Flight Before Conversion
* Never attempt to convert a `.pkl`, `.pt`, `.pth`, or `.bin` file to `.safetensors` unless `convert_to_safe_format` performs its pre-flight static forensic check and `StrictTensorUnpickler` allowlist check.

## 3. Standard MCP Server & Tool Overview Response
When the user asks what the Weight Triage MCP server does, what tools you have access to, or how to test/use it, call `get_weight_triage_overview` and provide:
1. Clear description of what **Weight Triage MCP** does (Autonomous AI Supply Chain & Model Artifact Forensics with zero untrusted code execution).
2. The exact categorized tool list:
   * **Forensics & Decompilation**: `inspect_model_artifact`, `decompile_pickle_payload`, `scan_directory`
   * **Supply Chain & Provenance**: `audit_hf_model_provenance`, `generate_aibom`
   * **Safe Remediation & Lab Sandbox**: `convert_to_safe_format`, `generate_test_fixtures`, `run_redteam_self_test`, `get_weight_triage_overview`
3. Both actionable workflows:
   * **If you DO have models on your computer**: Scan local files/folders (Ollama blobs, HuggingFace cache, PyTorch `.pt`/`.pkl`/`.onnx`/`.safetensors`) -> trace any pickle call chains or repo `trust_remote_code` hooks -> convert clean legacy checkpoints to verified `.safetensors` -> export AIBOM.
   * **If you DON'T have models on your computer**: Either run the offline synthetic lab (`generate_test_fixtures` -> `scan_directory` -> `decompile_pickle_payload` -> `convert_to_safe_format`) OR audit any public HuggingFace repo remotely (`audit_hf_model_provenance("<org>/<model>", fetch_remote=True)`) with zero weight downloads.
4. A dedicated **Quick-Action Prompts** copy-and-paste section:
   * **Server & Tools Discovery**: `"What does the Weight Triage MCP server do, what tools do you have access to, and how do I test it with or without local models?"`
   * **Zero-Model Offline Lab**: `"Generate synthetic test fixtures using generate_test_fixtures, scan the folder with scan_directory, decompile the trojan pickle payload, and test convert_to_safe_format on both the benign and trojan checkpoints."`
   * **Local Model Folder / HF Cache Audit**: `"Scan my local model directory at <PATH_TO_MODEL_DIR> with scan_directory and audit_hf_model_provenance, summarize any trust_remote_code or pickle risks, and generate an AIBOM."`
   * **Ollama GGUF SSTI Inspection**: `"Run inspect_model_artifact on <PATH_TO_GGUF_OR_OLLAMA_BLOB> and check tokenizer.chat_template for Jinja2 SSTI gadgets or hidden prompt-injection patterns."`
   * **Remote HuggingFace Repo Audit**: `"Run audit_hf_model_provenance on <org/model-name> with fetch_remote=True to check for auto_map trust_remote_code hooks, chat_template SSTI, and whether it ships safetensors."`
   * **Safe PyTorch-to-Safetensors Migration**: `"Inspect <PATH_TO_MODEL.pt> first; if no malicious pickle call chains exist, convert it to verified .safetensors with convert_to_safe_format and save the AIBOM receipt."`
   * **Break-Your-Own-Scanner Red-Team Self-Test**: `"Run run_redteam_self_test to test Weight Triage against obfuscated pickles (attrgetter, getattr chains, marshal.loads, zlib+base64, dill), Jinja2 request/lipsum SSTI bypasses, and ONNX Windows UNC traversal, and report any misses."`
