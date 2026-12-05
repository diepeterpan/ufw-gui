import os
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import ufw_router
from backend.services.auth_service import get_current_user


def test_raw_ufw_presets_and_execution():
    app = FastAPI()
    app.include_router(ufw_router.router)
    app.dependency_overrides[get_current_user] = lambda: {"username": "viewer", "role": "admin"}

    mock_run = AsyncMock(return_value="Status: active\nLogging: on (low)\nDefault: deny (incoming)")
    with patch.object(ufw_router, "run_ufw", mock_run):
        client = TestClient(app)

        presets_res = client.get("/api/ufw/raw-presets")
        assert presets_res.status_code == 200
        ids = [p["id"] for p in presets_res.json()["presets"]]
        assert "status_verbose" in ids
        assert "show_raw" in ids

        run_res = client.post("/api/ufw/raw", json={"preset": "status_verbose"})
        assert run_res.status_code == 200
        data = run_res.json()
        assert data["command"] == "ufw status verbose"
        assert "Status: active" in data["output"]
        assert "duration_ms" in data
        mock_run.assert_awaited_once_with("status", "verbose")

        bad_res = client.post("/api/ufw/raw", json={"preset": "enable"})
        assert bad_res.status_code == 400
