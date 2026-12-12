from __future__ import annotations

import io

from fastapi.testclient import TestClient

from app import main


client = TestClient(main.app)
AUTH = {"X-Internal-Analyzer-Key": "test-analyzer-token"}


def test_scan_endpoint_returns_normalized_findings(monkeypatch) -> None:
    monkeypatch.setenv("ANALYZER_SHARED_TOKEN", "test-analyzer-token")
    monkeypatch.setattr(
        main,
        "_scan_archive",
        lambda _path: (
            {"files_extracted": 1, "files_skipped": 0},
            [{
                "rule_id": "test.rule",
                "path": "app.py",
                "start_line": 3,
                "end_line": 3,
                "severity": "WARNING",
                "message": "Test finding",
                "source": "semgrep",
            }],
        ),
    )
    response = client.post(
        "/api/v1/scans",
        files={"file": ("sample.zip", io.BytesIO(b"fake zip content"), "application/zip")},
        headers=AUTH,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "completed"
    assert payload["finding_count"] == 1
    assert payload["findings"][0]["rule_id"] == "test.rule"


def test_scan_endpoint_rejects_non_zip_filename(monkeypatch) -> None:
    monkeypatch.setenv("ANALYZER_SHARED_TOKEN", "test-analyzer-token")
    response = client.post(
        "/api/v1/scans",
        files={"file": ("source.py", io.BytesIO(b"print('hello')"), "text/plain")},
        headers=AUTH,
    )
    assert response.status_code == 415


def test_scan_endpoint_rejects_missing_internal_token(monkeypatch) -> None:
    monkeypatch.setenv("ANALYZER_SHARED_TOKEN", "test-analyzer-token")
    response = client.post(
        "/api/v1/scans",
        files={"file": ("sample.zip", io.BytesIO(b"not a zip"), "application/zip")},
    )
    assert response.status_code == 401
