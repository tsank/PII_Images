from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class GraphError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: str
    error_type: str
    message: str


def add_error(state: dict, stage: str, error_type: str, message: str) -> dict:
    errors = list(state.get("errors", []))
    errors.append(GraphError(stage=stage, error_type=error_type, message=message).model_dump())
    return {"errors": errors}