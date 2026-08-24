from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

from PIL import Image, ImageDraw
from pydantic import BaseModel, ConfigDict, Field

from privacyproof.domain.models import ArtifactVersion, RedactionAction
from .lineage import create_artifact_version, sha256_bytes, sha256_file
from .planner import RedactionPlan


class ActionExecution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    status: str
    action_type: str
    error: str | None = None


class SanitizationTrace(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_artifact_id: str
    source_artifact_hash: str
    output_artifact_id: str | None = None
    output_artifact_hash: str | None = None
    decision_ids: list[str] = Field(default_factory=list)
    action_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    action_types: list[str] = Field(default_factory=list)
    regions: list[tuple[float, float, float, float]] = Field(default_factory=list)
    padding_by_action: dict[str, int] = Field(default_factory=dict)
    metadata_keys_removed: list[str] = Field(default_factory=list)
    original_filename: str
    sanitized_filename: str
    execution_success: bool
    unresolved_review_ids: list[str] = Field(default_factory=list)
    actions: list[ActionExecution] = Field(default_factory=list)
    timestamp: str


class SanitizationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    output_path: str | None = None
    artifact_version: ArtifactVersion | None = None
    trace: SanitizationTrace
    action_results: list[ActionExecution] = Field(default_factory=list)
    latency_ms: float = 0.0
    metadata_sanitized: bool = False
    qr_neutralized: int = 0
    filename_sanitized: bool = False


def _clip_box(box, width: int, height: int) -> tuple[int, int, int, int] | None:
    if box is None or len(box) != 4:
        return None
    x1, y1, x2, y2 = (int(value) for value in box)
    clipped = (max(0, x1), max(0, y1), min(width, x2), min(height, y2))
    if clipped[2] <= clipped[0] or clipped[3] <= clipped[1]:
        return None
    return clipped


def _safe_filename(source: Path, actions: list[RedactionAction], source_hash: str) -> str:
    if any(action.action_type == "sanitize_filename" for action in actions):
        return f"sanitized-{source_hash[:12]}{source.suffix}"
    return source.name


def sanitize_artifact(source_path: Path, source_version: ArtifactVersion, plan: RedactionPlan, output_dir: Path, *, metadata: dict | None = None, sensitive_metadata_keys: set[str] | None = None) -> SanitizationResult:
    started = perf_counter()
    source_path = Path(source_path)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    source_hash = sha256_file(source_path)
    output_path = output_dir / _safe_filename(source_path, plan.actions, source_hash)
    image_actions = [action for action in plan.actions if action.action_type in {"mask_region", "mask_face", "mask_signature", "neutralize_code"}]
    action_results: list[ActionExecution] = []
    try:
        image = Image.open(source_path).convert("RGB")
        draw = ImageDraw.Draw(image)
        qr_count = 0
        for action in image_actions:
            box = _clip_box(action.bbox, image.width, image.height)
            if box is not None and action.padding:
                box = (max(0, box[0] - action.padding), max(0, box[1] - action.padding), min(image.width, box[2] + action.padding), min(image.height, box[3] + action.padding))
            if box is None:
                action_results.append(ActionExecution(action_id=action.id or "unknown", status="invalid", action_type=action.action_type, error="missing or out-of-bounds region"))
                continue
            draw.rectangle(box, fill="black")
            if action.action_type == "neutralize_code":
                qr_count += 1
            action_results.append(ActionExecution(action_id=action.id or "unknown", status="succeeded", action_type=action.action_type))
        image.save(output_path, format="PNG")
    except Exception as exc:
        trace = SanitizationTrace(source_artifact_id=source_version.version_id, source_artifact_hash=source_version.asset_hash or source_version.hash, original_filename=source_path.name, sanitized_filename=output_path.name, execution_success=False, unresolved_review_ids=plan.unresolved_review_ids, actions=[ActionExecution(action_id=action.id or "unknown", status="failed", action_type=action.action_type, error=str(exc)) for action in plan.actions], timestamp=datetime.now(timezone.utc).isoformat())
        return SanitizationResult(trace=trace, action_results=trace.actions, latency_ms=(perf_counter() - started) * 1000)

    metadata = metadata or {}
    sensitive_metadata_keys = {key.casefold() for key in (sensitive_metadata_keys or {"gpscoordinates", "author", "creator", "comment", "hidden_text", "deviceuserid", "userid"})}
    kept_metadata = {key: value for key, value in metadata.items() if key.casefold() not in sensitive_metadata_keys}
    metadata_path = output_path.with_suffix(".metadata.json")
    metadata_path.write_text(json.dumps(kept_metadata, indent=2) + "\n", encoding="utf-8")
    removed_keys = sorted(set(metadata) - set(kept_metadata))
    metadata_hash = sha256_bytes(json.dumps(kept_metadata, sort_keys=True).encode())
    artifact_version = create_artifact_version(source_version, output_path, reason="deterministic Milestone 5 sanitization", metadata_hash=metadata_hash)
    succeeded = [result for result in action_results if result.status == "succeeded"]
    trace = SanitizationTrace(source_artifact_id=source_version.version_id, source_artifact_hash=source_version.asset_hash or source_version.hash, output_artifact_id=artifact_version.version_id, output_artifact_hash=artifact_version.asset_hash, decision_ids=plan.decision_ids, action_ids=[action.id or "" for action in plan.actions], finding_ids=[action.region_id or "" for action in plan.actions], action_types=[action.action_type for action in plan.actions], regions=[action.bbox for action in plan.actions if action.bbox], padding_by_action={action.id or "": action.padding for action in plan.actions}, metadata_keys_removed=removed_keys, original_filename=source_path.name, sanitized_filename=output_path.name, execution_success=len(succeeded) == len(plan.actions), unresolved_review_ids=plan.unresolved_review_ids, actions=action_results, timestamp=datetime.now(timezone.utc).isoformat())
    special_results = []
    for action in plan.actions:
        if action.action_type == "strip_metadata":
            special_results.append(ActionExecution(action_id=action.id or "unknown", status="succeeded", action_type=action.action_type))
        elif action.action_type == "sanitize_filename":
            special_results.append(ActionExecution(action_id=action.id or "unknown", status="succeeded", action_type=action.action_type))
    action_results.extend(special_results)
    results_by_id = {result.action_id: result for result in action_results}
    action_results = [results_by_id[action.id or "unknown"] for action in plan.actions]
    trace.actions = action_results
    trace.execution_success = all(result.status == "succeeded" for result in action_results)
    return SanitizationResult(output_path=str(output_path), artifact_version=artifact_version, trace=trace, action_results=action_results, latency_ms=(perf_counter() - started) * 1000, metadata_sanitized=bool(removed_keys), qr_neutralized=sum(result.action_type == "neutralize_code" and result.status == "succeeded" for result in action_results), filename_sanitized=output_path.name != source_path.name)
