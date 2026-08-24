from __future__ import annotations

from typing import Callable

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from privacyproof.multimodal.discovery import VLMDiscovery
from .nodes import (
    blind_privacy_verification,
    bidirectional_critic,
    adversarial_privacy_attack,
    build_redaction_plan_node,
    contextual_reasoning,
    corrective_policy_decision,
    corrective_redaction,
    coverage_verification,
    detect_pii_deterministic,
    detect_pii_multimodal,
    evaluate_closure_node,
    fuse_evidence,
    ingest_image,
    initialize_context,
    policy_decision,
    preserve_artifact,
    review_escalation,
    reverify_privacy,
    sanitize_artifact_node,
    utility_verification,
)
from .routing import route_after_closure, route_after_policy
from .state import GraphState


def build_privacy_graph(discoverer: VLMDiscovery | None = None, *, checkpointer: bool = True):
    graph = StateGraph(GraphState)
    graph.add_node("ingest_image", ingest_image)
    graph.add_node("initialize_context", initialize_context)
    graph.add_node("detect_pii_deterministic", detect_pii_deterministic)
    graph.add_node("detect_pii_multimodal", lambda state: detect_pii_multimodal(state, discoverer))
    graph.add_node("fuse_evidence", fuse_evidence)
    graph.add_node("contextual_reasoning", contextual_reasoning)
    graph.add_node("policy_decision", policy_decision)
    graph.add_node("review_escalation", review_escalation)
    graph.add_node("build_redaction_plan", build_redaction_plan_node)
    graph.add_node("sanitize_artifact", sanitize_artifact_node)
    graph.add_node("preserve_artifact", preserve_artifact)
    graph.add_node("blind_privacy_verification", blind_privacy_verification)
    graph.add_node("coverage_verification", coverage_verification)
    graph.add_node("utility_verification", utility_verification)
    graph.add_node("bidirectional_critic", bidirectional_critic)
    graph.add_node("adversarial_privacy_attack", adversarial_privacy_attack)
    graph.add_node("evaluate_closure", evaluate_closure_node)
    graph.add_node("corrective_policy_decision", corrective_policy_decision)
    graph.add_node("corrective_redaction", corrective_redaction)
    graph.add_node("reverify_privacy", reverify_privacy)

    graph.add_edge(START, "ingest_image")
    graph.add_edge("ingest_image", "initialize_context")
    graph.add_edge("initialize_context", "detect_pii_deterministic")
    graph.add_edge("detect_pii_deterministic", "detect_pii_multimodal")
    graph.add_edge("detect_pii_multimodal", "fuse_evidence")
    graph.add_edge("fuse_evidence", "contextual_reasoning")
    graph.add_edge("contextual_reasoning", "policy_decision")
    graph.add_conditional_edges("policy_decision", route_after_policy, {"protect": "build_redaction_plan", "preserve": "preserve_artifact", "review": "review_escalation", "verify": "blind_privacy_verification"})
    graph.add_edge("review_escalation", "policy_decision")
    graph.add_edge("build_redaction_plan", "sanitize_artifact")
    graph.add_edge("sanitize_artifact", "blind_privacy_verification")
    graph.add_edge("preserve_artifact", "blind_privacy_verification")
    graph.add_edge("blind_privacy_verification", "coverage_verification")
    graph.add_edge("coverage_verification", "utility_verification")
    graph.add_edge("utility_verification", "bidirectional_critic")
    graph.add_edge("bidirectional_critic", "adversarial_privacy_attack")
    graph.add_edge("adversarial_privacy_attack", "evaluate_closure")
    graph.add_conditional_edges("evaluate_closure", route_after_closure, {"correct": "corrective_policy_decision", "end": END})
    graph.add_edge("corrective_policy_decision", "build_redaction_plan")
    graph.add_edge("corrective_redaction", "reverify_privacy")
    graph.add_edge("reverify_privacy", "coverage_verification")
    return graph.compile(checkpointer=MemorySaver() if checkpointer else None)
