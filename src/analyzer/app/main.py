from __future__ import annotations

import asyncio
import logging
import os
import secrets
import tempfile
import uuid
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile, status
from pydantic import BaseModel

from app.archive_safety import MAX_ARCHIVE_BYTES, UnsafeArchiveError, extract_source_archive
from app.scanner import ScannerExecutionError, ScannerUnavailableError, run_semgrep

logger = logging.getLogger(__name__)
app = FastAPI(title="AI Security Code Reviewer Analyzer", version="0.3.0", docs_url=None, redoc_url=None)


class HealthResponse(BaseModel):
    status: str
    service: str


def _scan_archive(archive_path: Path) -> tuple[dict[str, int], list[dict[str, Any]]]:
    with tempfile.TemporaryDirectory(prefix="code-review-workspace-") as directory:
        workspace = Path(directory) / "source"
        intake = extract_source_archive(archive_path, workspace)
        findings = run_semgrep(workspace)
        return intake, findings


@app.get("/health/live", response_model=HealthResponse, include_in_schema=False)
async def liveness() -> HealthResponse:
    return HealthResponse(status="ok", service="analyzer")


@app.get("/health/ready", response_model=HealthResponse, include_in_schema=False)
async def readiness() -> HealthResponse:
    return HealthResponse(status="ok", service="analyzer")


@app.get("/api/v1", tags=["system"])
async def root() -> dict[str, str]:
    return {"service": "analyzer", "version": "v1", "status": "scaffold"}


async def require_internal_token(x_internal_analyzer_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("ANALYZER_SHARED_TOKEN")
    if not expected:
        raise HTTPException(status_code=503, detail="Analyzer service authentication is not configured.")
    if not x_internal_analyzer_key or not secrets.compare_digest(x_internal_analyzer_key, expected):
        raise HTTPException(status_code=401, detail="Unauthorized analyzer caller.")


@app.post("/api/v1/scans", status_code=status.HTTP_200_OK, tags=["scans"])
async def scan_source_archive(
    file: UploadFile = File(...),
    _authorized: None = Depends(require_internal_token),
) -> dict[str, Any]:
    if not file.filename or Path(file.filename).suffix.lower() != ".zip":
        raise HTTPException(status_code=415, detail="Upload a ZIP archive.")

    try:
        with tempfile.TemporaryDirectory(prefix="code-review-upload-") as directory:
            archive_path = Path(directory) / "upload.zip"
            total = 0
            with archive_path.open("xb") as output:
                while chunk := await file.read(64 * 1024):
                    total += len(chunk)
                    if total > MAX_ARCHIVE_BYTES:
                        raise HTTPException(status_code=413, detail="Archive exceeds the upload size limit.")
                    output.write(chunk)

            try:
                intake, findings = await asyncio.to_thread(_scan_archive, archive_path)
            except UnsafeArchiveError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except ScannerUnavailableError as exc:
                raise HTTPException(status_code=503, detail="Static analysis is temporarily unavailable.") from exc
            except ScannerExecutionError as exc:
                logger.warning("Static analysis failed: %s", exc)
                raise HTTPException(status_code=502, detail="Static analysis failed; no successful scan was recorded.") from exc

            return {
                "scan_id": str(uuid.uuid4()),
                "status": "completed",
                "engine": "semgrep",
                "intake": intake,
                "finding_count": len(findings),
                "findings": findings,
                "disclaimer": "Static analysis findings require human validation. A clean scan does not prove that code is secure.",
            }
    finally:
        await file.close()
