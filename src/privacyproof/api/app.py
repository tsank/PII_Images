from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from .models import AnalyzeOptions, AnalyzeResponse
from .service import PrivacyProofService

app = FastAPI(title="PrivacyProof AI Demo", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["*"])
service = PrivacyProofService()


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/fixtures")
def fixtures() -> list[dict[str, str]]:
    return service.fixtures()


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze(image: UploadFile = File(...), mode: str = Form("protected"), task_profile: str = Form("expense_claim_verification"), policy_profile: str = Form("benchmark_v1")) -> AnalyzeResponse:
    try:
        run_id, path = service.save_upload(image.file, image.filename or "upload.png", image.content_type)
        options = AnalyzeOptions(mode=mode, task_profile=task_profile, policy_profile=policy_profile)
        return service.analyze(run_id, path, options)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/artifacts/{artifact_id}")
def artifact(artifact_id: str) -> FileResponse:
    path = service.get_artifact(artifact_id)
    if path is None:
        raise HTTPException(status_code=404, detail="artifact not found")
    return FileResponse(path, media_type="image/" + path.suffix.removeprefix("."))


@app.get("/api/privacyproof/{run_id}")
def privacyproof(run_id: str) -> dict:
    record = service.get_privacyproof(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="PrivacyProof record not found")
    return record.model_dump(mode="json")


@app.get("/api/privacyproof/{run_id}/download")
def privacyproof_download(run_id: str) -> FileResponse:
    record = service.get_privacyproof(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="PrivacyProof record not found")
    path = service.storage / run_id / f"privacyproof-{record.certificate_id}.json"
    return FileResponse(path, media_type="application/json", filename=path.name)


@app.get("/api/release-artifacts/{run_id}")
def release_artifact(run_id: str) -> FileResponse:
    path = service.get_releasable_artifact(run_id)
    if path is None:
        raise HTTPException(status_code=403, detail="sanitized artifact is not approved for release")
    return FileResponse(path, media_type="image/" + path.suffix.removeprefix("."), filename=path.name)
