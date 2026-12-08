"""
Text-or-path evidence loader with .gz support, UTF-16 BOM detection, ANSI stripping,
and bounded reverse tailing.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import gzip
import os
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from java_incident_triage_mcp.safety import MAX_ARCHIVE_TOTAL_BYTES, SafetyError, resolve_allowed

if TYPE_CHECKING:
    from java_incident_triage_mcp.context import TriageContext

_ALLOWED_TEXT_EXTENSIONS = frozenset({"", ".log", ".txt", ".out", ".gz", ".json"})
_TAIL_BLOCK_BYTES = 1024 * 1024  # 1 MB blocks

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class Evidence:
    """Loaded, normalized evidence text paired with provenance metadata."""

    text: str
    source: str  # "text" or str(resolved_path)
    lines: int
    truncated: bool
    note: str


def strip_ansi(text: str) -> str:
    """Remove ANSI escape and OSC sequences."""
    return _ANSI_RE.sub("", text)


def _decode_bytes(raw: bytes) -> str:
    """Decode bytes handling UTF-16 LE/BE BOM, UTF-8 BOM, and UTF-8 with replacement."""
    if raw.startswith(b"\xff\xfe"):
        trimmed = raw[2:]
        if len(trimmed) % 2:
            trimmed = trimmed[:-1]
        return trimmed.decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        trimmed = raw[2:]
        if len(trimmed) % 2:
            trimmed = trimmed[:-1]
        return trimmed.decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _looks_like_path_candidate(single_line: str) -> bool:
    """Return True if a single-line input looks like a filesystem path or names an existing file."""
    if not single_line:
        return False
    if single_line.startswith(("/", "./", "../", "~/", "~\\", "\\\\")):
        return True
    if _WINDOWS_DRIVE_RE.match(single_line):
        return True
    try:
        p = Path(single_line).expanduser()
        if p.exists():
            return True
    except OSError:
        pass
    # Also treat simple relative paths with a known file/archive extension and no spaces
    if ("/" in single_line or "\\" in single_line) and "\n" not in single_line and " " not in single_line:
        return True
    return False


def _read_plain_tail(path: Path, max_bytes: int) -> tuple[bytes, bool]:
    """Read up to `max_bytes` from the end of `path` in 1 MB blocks."""
    size = path.stat().st_size
    if size <= max_bytes:
        return path.read_bytes(), False

    chunks: list[bytes] = []
    remaining = max_bytes
    offset = size
    with path.open("rb") as fh:
        while remaining > 0 and offset > 0:
            to_read = min(_TAIL_BLOCK_BYTES, remaining, offset)
            offset -= to_read
            fh.seek(offset)
            chunks.append(fh.read(to_read))
            remaining -= to_read
    chunks.reverse()
    data = b"".join(chunks)
    return data, True


def _read_gzip_tail(path: Path, max_bytes: int) -> tuple[bytes, bool]:
    """Stream-decompress a .gz file keeping at most the trailing `max_bytes` (with zip-bomb guard)."""
    total_decompressed = 0
    tail_chunks: deque[bytes] = deque()
    tail_len = 0
    truncated = False

    with gzip.open(path, "rb") as gz:
        while True:
            chunk = gz.read(_TAIL_BLOCK_BYTES)
            if not chunk:
                break
            total_decompressed += len(chunk)
            if total_decompressed > MAX_ARCHIVE_TOTAL_BYTES:
                raise SafetyError(
                    f"❌ Refusing to read gzip '{path}': uncompressed stream exceeded "
                    f"{MAX_ARCHIVE_TOTAL_BYTES // (1024 * 1024)} MB safety budget."
                )
            tail_chunks.append(chunk)
            tail_len += len(chunk)
            while tail_len > max_bytes and tail_chunks:
                truncated = True
                excess = tail_len - max_bytes
                head = tail_chunks[0]
                if len(head) <= excess:
                    tail_chunks.popleft()
                    tail_len -= len(head)
                else:
                    tail_chunks[0] = head[excess:]
                    tail_len -= excess
    return b"".join(tail_chunks), truncated


def _normalize_text(raw_text: str, drop_first_partial_line: bool) -> str:
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = strip_ansi(normalized)
    if drop_first_partial_line:
        nl = normalized.find("\n")
        if nl != -1:
            normalized = normalized[nl + 1 :]
    return normalized


def _validate_evidence_extension(path: Path) -> None:
    suffix = path.suffix.lower()
    if suffix == ".zip":
        raise SafetyError("❌ Unzip it first, or pass the file inside it.")
    if suffix not in _ALLOWED_TEXT_EXTENSIONS:
        raise SafetyError(
            f"❌ Unsupported evidence file extension {suffix!r} for '{path.name}'. "
            "Supported: .log, .txt, .out, .gz, .json, or files without an extension."
        )


def load_evidence(value: str, ctx: "TriageContext") -> Evidence:
    """Load evidence from either a file path inside TRIAGE_ALLOWED_ROOTS or inline text."""
    if value is None:
        raise SafetyError("❌ Evidence must not be empty.")
    stripped = value.strip()
    if not stripped:
        raise SafetyError("❌ Evidence must not be empty.")

    is_single_line = "\n" not in stripped and "\r" not in stripped
    if is_single_line and _looks_like_path_candidate(stripped):
        resolved = resolve_allowed(stripped, ctx.settings.allowed_roots)
        if not resolved.exists():
            raise SafetyError(f"❌ File not found: {resolved}")
        if not resolved.is_file():
            raise SafetyError(f"❌ Path is not a regular file: {resolved}")
        _validate_evidence_extension(resolved)

        max_bytes = ctx.settings.max_file_mb * 1024 * 1024
        if resolved.suffix.lower() == ".gz":
            raw_bytes, truncated = _read_gzip_tail(resolved, max_bytes)
        else:
            raw_bytes, truncated = _read_plain_tail(resolved, max_bytes)

        text = _normalize_text(_decode_bytes(raw_bytes), drop_first_partial_line=truncated)
        line_count = len(text.splitlines())
        note = f"ℹ️ Read {line_count:,} {'line' if line_count == 1 else 'lines'} from {resolved}"
        if truncated:
            note += f" (⚠️ truncated from start; kept trailing {ctx.settings.max_file_mb} MB)"
        return Evidence(
            text=text,
            source=str(resolved),
            lines=line_count,
            truncated=truncated,
            note=note,
        )

    text = _normalize_text(value, drop_first_partial_line=False)
    line_count = len(text.splitlines())
    return Evidence(
        text=text,
        source="text",
        lines=line_count,
        truncated=False,
        note=f"ℹ️ Read {line_count:,} {'line' if line_count == 1 else 'lines'} from pasted text",
    )


def detect_evidence_type(text: str) -> str:
    """Auto-detect evidence kind in section 12 order: hs_err, thread_dump, gc_log, log, stack_trace."""
    from java_incident_triage_mcp.logs import parse_log_timestamp

    sample = text or ""
    if "# A fatal error has been detected by the Java Runtime Environment" in sample:
        return "hs_err"

    if (
        "Full thread dump" in sample
        or "0SECTION       TITLE" in sample
        or ('"threadDump"' in sample and sample.lstrip().startswith("{"))
    ):
        return "thread_dump"

    from java_incident_triage_mcp.gclog import looks_like_unified_gc

    if looks_like_unified_gc(sample) or (("[GC (" in sample or "[Full GC (" in sample) and "secs]" in sample):
        return "gc_log"

    non_empty = [ln for ln in sample.splitlines() if ln.strip()]
    if len(non_empty) >= 20:
        ts_hits = 0
        for ln in non_empty[:200]:
            s = ln.lstrip()
            if parse_log_timestamp(ln) is not None:
                ts_hits += 1
            elif s.startswith("{") and ("@timestamp" in s or '"timestamp"' in s):
                ts_hits += 1
        checked = min(len(non_empty), 200)
        if checked > 0 and (ts_hits / checked) >= 0.30:
            return "log"

    return "stack_trace"

