from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from privacyproof.api.app import app, service

client = TestClient(app)


def image_bytes() -> bytes:
    stream = BytesIO()
    Image.new("RGB", (80, 60), "white").save(stream, format="PNG")
    return stream.getvalue()


def test_health() -> None:
    assert client.get("/api/health").json() == {"status": "ok"}


def test_invalid_image_rejected() -> None:
    response = client.post("/api/analyze", files={"image": ("notes.txt", b"not image", "text/plain")})
    assert response.status_code == 400


def test_base_mode_returns_original_artifact() -> None:
    response = client.post("/api/analyze", data={"mode": "base"}, files={"image": ("demo.png", image_bytes(), "image/png")})
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "base"
    assert payload["sanitized_image_url"] is None
    assert client.get(payload["original_image_url"]).status_code == 200


def test_protected_mode_returns_graph_result() -> None:
    response = client.post("/api/analyze", data={"mode": "protected"}, files={"image": ("demo.png", image_bytes(), "image/png")})
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "protected"
    assert payload["status"] in {"completed", "failed"}
    assert "closure" in payload
    assert payload["release_decision"] in {"APPROVED", "DENIED", "REVIEW_REQUIRED"}
    assert payload["certificate_status"] in {"ISSUED", "NOT_ISSUED"}
    assert isinstance(payload["capability_envelope"], str)
    assert isinstance(payload["capability_assurance"], list)
    assert isinstance(payload["verification"]["known_finding_coverage"], (int, float))


def test_artifact_ids_do_not_expose_arbitrary_paths() -> None:
    assert client.get("/api/artifacts/../../.env").status_code == 404


def test_fixture_listing_uses_safe_artifact_ids() -> None:
    response = client.get("/api/fixtures")
    assert response.status_code == 200
    assert all(item["id"].startswith("fixture-") for item in response.json())
