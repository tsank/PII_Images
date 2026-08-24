from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_artifact_version(original: ArtifactVersion, output_path: Path, *, reason: str, metadata_hash: str) -> ArtifactVersion:
    content_hash = sha256_file(output_path)
    return ArtifactVersion(
        version_id=f"{original.version_id}-sanitized-{original.version_number + 1}",
        asset_id=original.asset_id,
        artifact_ref=str(output_path),
        parent_version_id=original.version_id,
        version_number=original.version_number + 1,
        artifact_type=ArtifactType.SANITIZED,
        asset_hash=content_hash,
        hash=content_hash,
        metadata_hash=metadata_hash,
        created_by_stage="sanitize_artifact",
        reason=reason,
        timestamp=datetime.now(timezone.utc),
    )
