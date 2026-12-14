"""End-to-end tests invoking Weight Triage MCP tools through FastMCP Client."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastmcp import Client

from weight_triage_mcp.server import mcp


def _extract_payload(tool_result) -> dict:
    if getattr(tool_result, "structured_content", None):
        return tool_result.structured_content
    if getattr(tool_result, "data", None) is not None and isinstance(tool_result.data, dict):
        return tool_result.data
    text = tool_result.content[0].text
    return json.loads(text)


@pytest.mark.asyncio
async def test_mcp_server_tools_end_to_end(tmp_path: Path):
    async with Client(mcp) as client:
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        assert {
            "inspect_model_artifact",
            "decompile_pickle_payload",
            "audit_hf_model_provenance",
            "convert_to_safe_format",
            "scan_directory",
            "generate_test_fixtures",
            "generate_aibom",
            "get_weight_triage_overview",
            "run_redteam_self_test",
        }.issubset(tool_names)

        # 0. Overview tool, resource, and prompt + Red-team self-test
        rt_res = _extract_payload(await client.call_tool("run_redteam_self_test", {}))
        assert rt_res["total_cases"] == 8
        assert rt_res["missed_count"] == 0, f"Missed red-team cases: {rt_res}"
        assert rt_res["detection_rate_pct"] == 100.0
        ov_res = _extract_payload(await client.call_tool("get_weight_triage_overview", {}))
        assert "if_you_have_local_models" in ov_res["workflows"]
        assert "if_you_do_not_have_local_models" in ov_res["workflows"]
        assert len(ov_res["quick_action_prompts"]) >= 5

        res_items = await client.read_resource("weighttriage://overview")
        assert any("Quick-Action Prompts" in str(item) for item in res_items)

        prompts = await client.list_prompts()
        assert "weight_triage_quickstart" in {p.name for p in prompts}

        # 1. Generate fixtures via MCP tool
        fix_res = _extract_payload(
            await client.call_tool("generate_test_fixtures", {"output_dir": str(tmp_path)})
        )
        fixtures = fix_res["fixtures"]

        # 2. Inspect trojan GGUF via MCP tool
        gguf_res = _extract_payload(
            await client.call_tool("inspect_model_artifact", {"path": fixtures["ssti_gguf"]})
        )
        assert gguf_res["verdict"] == "MALICIOUS"

        # 3. Decompile trojan pickle via MCP tool
        pkl_res = _extract_payload(
            await client.call_tool("decompile_pickle_payload", {"path": fixtures["trojan_pickle"]})
        )
        assert pkl_res["is_pickle_container"] is True
        assert len(pkl_res["pickle_chains"]) >= 1

        # 4. Audit mock HF repo via MCP tool
        hf_res = _extract_payload(
            await client.call_tool("audit_hf_model_provenance", {"target": fixtures["mock_hf_repo"]})
        )
        assert hf_res["trust_remote_code_risk"] is True
        assert hf_res["verdict"] == "MALICIOUS"

        # 5. Convert benign checkpoint safely via MCP tool
        out_st = tmp_path / "safe_out.safetensors"
        conv_res = _extract_payload(
            await client.call_tool(
                "convert_to_safe_format",
                {"source_path": fixtures["benign_pytorch_checkpoint"], "output_path": str(out_st)},
            )
        )
        assert conv_res["converted"] is True
        assert conv_res["verified_safetensors"] is True
