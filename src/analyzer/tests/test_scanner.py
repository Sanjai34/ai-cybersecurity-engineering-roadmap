from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from app import scanner


def test_scanner_normalizes_semgrep_output(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: "/usr/bin/semgrep")
    monkeypatch.setenv("SEMGREP_RULES_PATH", str(tmp_path))
    payload = {
        "results": [{
            "check_id": "python.security.test",
            "path": "src/app.py",
            "start": {"line": 4},
            "end": {"line": 6},
            "extra": {"severity": "WARNING", "message": "Unsafe call"},
        }]
    }
    monkeypatch.setattr(
        scanner.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 1, json.dumps(payload), ""),
    )

    findings = scanner.run_semgrep(tmp_path)

    assert findings == [{
        "rule_id": "python.security.test",
        "path": "src/app.py",
        "start_line": 4,
        "end_line": 6,
        "severity": "WARNING",
        "message": "Unsafe call",
        "source": "semgrep",
    }]


def test_scanner_fails_closed_on_nonzero_engine_error(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: "/usr/bin/semgrep")
    monkeypatch.setenv("SEMGREP_RULES_PATH", str(tmp_path))
    monkeypatch.setattr(
        scanner.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 2, "", "sensitive stderr"),
    )

    with pytest.raises(scanner.ScannerExecutionError, match="no successful scan"):
        scanner.run_semgrep(tmp_path)


def test_scanner_rejects_invalid_json(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: "/usr/bin/semgrep")
    monkeypatch.setenv("SEMGREP_RULES_PATH", str(tmp_path))
    monkeypatch.setattr(
        scanner.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "not-json", ""),
    )

    with pytest.raises(scanner.ScannerExecutionError, match="invalid result"):
        scanner.run_semgrep(tmp_path)


def test_scanner_reports_missing_executable(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: None)

    with pytest.raises(scanner.ScannerUnavailableError):
        scanner.run_semgrep(tmp_path)
