from __future__ import annotations

import stat
import zipfile
from pathlib import Path

import pytest

from app.archive_safety import UnsafeArchiveError, extract_source_archive


def make_zip(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return path


def test_extracts_source_file_only(tmp_path: Path) -> None:
    archive = make_zip(tmp_path / "source.zip", [
        ("src/app.py", b"print('safe')"),
        ("notes.txt", b"not scanned"),
    ])
    result = extract_source_archive(archive, tmp_path / "out")
    assert result == {"files_extracted": 1, "files_skipped": 1}
    assert (tmp_path / "out/src/app.py").read_bytes() == b"print('safe')"


@pytest.mark.parametrize("name", ["../escape.py", "/absolute.py", "C:/drive.py", r"..\\escape.py"])
def test_rejects_traversal_paths(tmp_path: Path, name: str) -> None:
    archive = make_zip(tmp_path / "bad.zip", [(name, b"bad")])
    with pytest.raises(UnsafeArchiveError):
        extract_source_archive(archive, tmp_path / "out")


def test_rejects_symlink_entries(tmp_path: Path) -> None:
    archive_path = tmp_path / "link.zip"
    info = zipfile.ZipInfo("link.py")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(info, "target.py")
    with pytest.raises(UnsafeArchiveError):
        extract_source_archive(archive_path, tmp_path / "out")


def test_rejects_archive_with_no_supported_source(tmp_path: Path) -> None:
    archive = make_zip(tmp_path / "notes.zip", [("readme.txt", b"hello")])
    with pytest.raises(UnsafeArchiveError):
        extract_source_archive(archive, tmp_path / "out")
