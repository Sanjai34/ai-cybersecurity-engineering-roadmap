from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


class ScannerUnavailableError(RuntimeError):
    pass


class ScannerExecutionError(RuntimeError):
    pass


def run_semgrep(workspace: Path) -> list[dict[str, Any]]:
    executable = shutil.which("semgrep")
    if executable is None:
        raise ScannerUnavailableError("Static analysis engine is unavailable.")

    config_dir = Path(os.getenv("SEMGREP_RULES_PATH", "/app/rules"))
    if not config_dir.is_dir():
        raise ScannerUnavailableError("Static analysis rules are unavailable.")

    with tempfile.TemporaryDirectory(prefix="semgrep-home-") as home:
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": home,
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "NO_COLOR": "1",
        }
        command = [
            executable, "scan", "--json", "--config", str(config_dir),
            "--metrics=off", "--disable-version-check", "--timeout", "10",
            "--max-target-bytes", "1000000", "--jobs", "1",
        ]
        try:
            completed = subprocess.run(
                command,
                cwd=workspace,
                env=environment,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerExecutionError("Static analysis exceeded its execution deadline.") from exc
        except OSError as exc:
            raise ScannerExecutionError("Static analysis could not be started.") from exc

    if completed.returncode not in (0, 1):
        # Do not return raw stderr: it may contain source excerpts or sensitive data.
        raise ScannerExecutionError("Static analysis failed; no successful scan result was produced.")

    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError("Static analysis returned an invalid result.") from exc

    normalized: list[dict[str, Any]] = []
    for item in payload.get("results", []):
        extra = item.get("extra") or {}
        start = item.get("start") or {}
        end = item.get("end") or {}
        normalized.append({
            "rule_id": str(item.get("check_id", "unknown"))[:200],
            "path": str(item.get("path", ""))[:500],
            "start_line": max(1, int(start.get("line", 1))),
            "end_line": max(1, int(end.get("line", start.get("line", 1)))),
            "severity": str(extra.get("severity", "INFO")).upper()[:20],
            "message": str(extra.get("message", "Static analysis finding"))[:2000],
            "source": "semgrep",
        })
    return normalized[:1000]
