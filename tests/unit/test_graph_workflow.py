from pathlib import Path

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier
from privacyproof.evaluation.milestone5 import _metadata_for_case
from privacyproof.graph.builder import build_privacy_graph


def test_oracle_workflow_reaches_closure_and_preserves_lineage() -> None:
    root = Path("data/benchmark_v1")
    case = BenchmarkLoader(root).load_by_tier(BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)[0]
    result = build_privacy_graph(checkpointer=False).invoke({"image_path": str(root / case.image_ref), "image_id": case.case_id, "metadata": _metadata_for_case(root, case), "oracle_mode": True, "oracle_case": case}, config={"recursion_limit": 100})
    privacy = result["privacy"]

    assert privacy.closure_status == "ACHIEVED"
    assert len(privacy.artifact_lineage) == 2
    assert len(privacy.closure_history) == 1
    assert "blind_privacy_verification" in privacy.latency_by_stage
    assert not result.get("errors")


def test_unavailable_vlm_keeps_deterministic_path() -> None:
    root = Path("data/benchmark_v1")
    case = BenchmarkLoader(root).load_by_tier(BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)[0]
    result = build_privacy_graph(discoverer=None, checkpointer=False).invoke({"image_path": str(root / case.image_ref), "image_id": case.case_id, "metadata": _metadata_for_case(root, case)}, config={"recursion_limit": 100})

    assert result["provider_status"] == "unavailable"
    assert result["privacy"].raw_findings
    assert result["privacy"].closure_status in {"ACHIEVED", "BLOCKED"}
