from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path, PurePosixPath

MAX_ARCHIVE_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 250
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_EXPANDED_BYTES = 25 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
MAX_PATH_DEPTH = 12

SOURCE_SUFFIXES = {
    ".py", ".pyi", ".cs", ".js", ".jsx", ".ts", ".tsx", ".java",
    ".go", ".rb", ".php", ".html", ".htm", ".xml", ".json",
    ".yaml", ".yml", ".toml", ".ini", ".sql", ".sh", ".ps1",
    ".tf", ".dockerfile", ".vue", ".kt", ".swift",
}


class UnsafeArchiveError(ValueError):
    """The archive violates an intake safety policy."""


def _validated_relative_path(name: str) -> PurePosixPath:
    if not name or "\x00" in name or "\\" in name:
        raise UnsafeArchiveError("Archive contains an invalid path.")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise UnsafeArchiveError("Archive contains an unsafe path.")
    if path.parts and ":" in path.parts[0]:
        raise UnsafeArchiveError("Archive contains a drive-qualified path.")
    if len(path.parts) > MAX_PATH_DEPTH:
        raise UnsafeArchiveError("Archive path nesting exceeds the limit.")
    return path


def extract_source_archive(archive_path: Path, destination: Path) -> dict[str, int]:
    if archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise UnsafeArchiveError("Archive exceeds the upload size limit.")

    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    seen: set[str] = set()
    total_expanded = 0
    extracted = 0
    skipped = 0

    try:
        with zipfile.ZipFile(archive_path) as archive:
            entries = archive.infolist()
            if not entries or len(entries) > MAX_ENTRIES:
                raise UnsafeArchiveError("Archive is empty or contains too many entries.")

            for info in entries:
                relative = _validated_relative_path(info.filename.rstrip("/"))
                normalized = relative.as_posix().casefold()
                if normalized in seen:
                    raise UnsafeArchiveError("Archive contains duplicate paths.")
                seen.add(normalized)

                unix_mode = (info.external_attr >> 16) & 0xFFFF
                file_type = stat.S_IFMT(unix_mode)
                if file_type == stat.S_IFLNK:
                    raise UnsafeArchiveError("Symbolic links are not allowed.")
                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise UnsafeArchiveError("Special files are not allowed.")

                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    raise UnsafeArchiveError("Encrypted archive entries are not supported.")
                if info.file_size > MAX_FILE_BYTES:
                    raise UnsafeArchiveError("An archive entry exceeds the file size limit.")
                total_expanded += info.file_size
                if total_expanded > MAX_EXPANDED_BYTES:
                    raise UnsafeArchiveError("Expanded archive exceeds the size limit.")
                if info.file_size and info.file_size / max(info.compress_size, 1) > MAX_COMPRESSION_RATIO:
                    raise UnsafeArchiveError("Archive compression ratio exceeds the limit.")

                if relative.suffix.lower() not in SOURCE_SUFFIXES:
                    skipped += 1
                    continue

                target = destination.joinpath(*relative.parts)
                resolved_root = destination.resolve()
                resolved_target = target.resolve()
                if os.path.commonpath((str(resolved_root), str(resolved_target))) != str(resolved_root):
                    raise UnsafeArchiveError("Archive path escapes the extraction directory.")

                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                written = 0
                with archive.open(info, "r") as source, target.open("xb") as output:
                    while chunk := source.read(64 * 1024):
                        written += len(chunk)
                        if written > MAX_FILE_BYTES:
                            raise UnsafeArchiveError("An archive entry exceeded its expanded size limit.")
                        output.write(chunk)
                if written != info.file_size:
                    raise UnsafeArchiveError("Archive entry size did not match its directory metadata.")
                extracted += 1
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        if isinstance(exc, UnsafeArchiveError):
            raise
        raise UnsafeArchiveError("Archive is invalid or could not be safely extracted.") from exc

    if extracted == 0:
        raise UnsafeArchiveError("Archive contains no supported source files.")
    return {"files_extracted": extracted, "files_skipped": skipped}
