from __future__ import annotations

from fastapi.testclient import TestClient
from pydantic import ValidationError
from app import main

client = TestClient(main.app)
AUTH = {"X-Internal-Analyzer-Key": "test-analyzer-token"}
SAMPLE = {"rule_id":"python.lang.security.audit.eval-detected","file_path":"src/app.py","start_line":12,"end_line":12,"severity":"ERROR","message":"Use of eval detected","source":"semgrep"}

def test_ai_analysis_requires_internal_token(monkeypatch):
    monkeypatch.setenv("ANALYZER_SHARED_TOKEN", "test-analyzer-token")
    monkeypatch.setenv("AI_PROVIDER", "disabled")
    assert client.post("/api/v1/analyze-finding", json=SAMPLE).status_code == 401

def test_ai_analysis_disabled_by_default(monkeypatch):
    monkeypatch.setenv("ANALYZER_SHARED_TOKEN", "test-analyzer-token")
    monkeypatch.delenv("AI_PROVIDER", raising=False)
    assert client.post("/api/v1/analyze-finding", json=SAMPLE, headers=AUTH).status_code == 503

def test_secret_redaction():
    redacted = main._redact("api_key=abc123 Bearer eyJhbGciOi.test")
    assert "abc123" not in redacted
    assert "eyJhbGciOi.test" not in redacted

def test_ai_response_schema_rejects_unknown_risk():
    payload = {"provider":"openai-compatible","model":"test","summary":"Summary","risk":"guaranteed-safe","explanation":"Evidence-based explanation","remediation":"Review the call site","limitations":"No source code was inspected"}
    try:
        main.FindingAnalysisOutput.model_validate(payload)
        assert False, "Invalid risk value should be rejected"
    except ValidationError as exc:
        assert "risk" in str(exc)
