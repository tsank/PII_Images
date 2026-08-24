from __future__ import annotations


def remove_sensitive_metadata(metadata: dict, sensitive_keys: set[str] | None = None) -> tuple[dict, list[str]]:
    sensitive = {key.casefold() for key in (sensitive_keys or {"gpscoordinates", "author", "creator", "comment", "hidden_text", "deviceuserid", "userid"})}
    kept = {key: value for key, value in metadata.items() if key.casefold() not in sensitive}
    return kept, sorted(set(metadata) - set(kept))
