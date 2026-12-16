"""Pure-domain host-side strict UTF-8 SRT verifier and canonical CDR re-emitter."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from torrent_quarantine.domain.errors import SubtitleVerificationError
from torrent_quarantine.domain.models import DEFAULT_MAX_SRT_BYTES
from torrent_quarantine.domain.paths import contains_bidi_control

_INDEX_RE = re.compile(r"^[0-9]+$")
_TIMING_RE = re.compile(
    r"^([0-9]{2}):([0-9]{2}):([0-9]{2}),([0-9]{3}) --> "
    r"([0-9]{2}):([0-9]{2}):([0-9]{2}),([0-9]{3})$"
)


@dataclass(frozen=True)
class SrtCue:
    """Validated SRT subtitle cue."""

    index: int
    start_ms: int
    end_ms: int
    lines: tuple[str, ...]


def format_srt_timestamp(ms: int) -> str:
    """Format non-negative milliseconds as canonical SRT HH:MM:SS,mmm."""
    if isinstance(ms, bool) or ms < 0:
        raise SubtitleVerificationError(
            f"SRT timestamp milliseconds must be >= 0, got {ms!r}",
            code="srt_invalid_timestamp",
        )
    total_seconds, millis = divmod(ms, 1000)
    total_minutes, seconds = divmod(total_seconds, 60)
    hours, minutes = divmod(total_minutes, 60)
    if hours > 99:
        raise SubtitleVerificationError(
            f"SRT timestamp hours {hours} exceed 2-digit canonical limit 99",
            code="srt_invalid_timestamp",
        )
    return f"{hours:02d}:{minutes:02d}:{seconds:02d},{millis:03d}"


def _parse_timestamp_parts(
    hh_s: str,
    mm_s: str,
    ss_s: str,
    ms_s: str,
    *,
    cue_number: int,
) -> int:
    hh = int(hh_s)
    mm = int(mm_s)
    ss = int(ss_s)
    ms = int(ms_s)
    if not (0 <= mm <= 59 and 0 <= ss <= 59):
        raise SubtitleVerificationError(
            f"SRT cue {cue_number} has out-of-range minutes/seconds ({mm:02d}:{ss:02d})",
            code="srt_invalid_timestamp",
            details={"cue_number": cue_number, "minutes": mm, "seconds": ss},
        )
    return ((hh * 60 + mm) * 60 + ss) * 1000 + ms


def _validate_srt_text_hygiene(text: str) -> None:
    if "\x00" in text:
        raise SubtitleVerificationError(
            "SRT contains forbidden NUL byte",
            code="srt_nul_byte",
        )
    for ch in text:
        code = ord(ch)
        if code in (0x09, 0x0A, 0x0D):
            continue
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            raise SubtitleVerificationError(
                f"SRT contains forbidden control character U+{code:04X}",
                code="srt_control_chars",
                details={"codepoint": f"U+{code:04X}"},
            )
    if contains_bidi_control(text):
        raise SubtitleVerificationError(
            "SRT contains forbidden Unicode BiDi control characters",
            code="srt_bidi_control",
        )


def parse_srt_bytes(
    raw: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_SRT_BYTES,
) -> tuple[SrtCue, ...]:
    """Strictly validate raw SRT bytes and parse into immutable SrtCue records."""
    if not isinstance(raw, bytes):
        raise SubtitleVerificationError(
            "SRT input must be bytes",
            code="srt_invalid_type",
        )
    if len(raw) == 0:
        raise SubtitleVerificationError(
            "SRT file must not be empty",
            code="srt_empty",
        )
    if len(raw) > max_bytes:
        raise SubtitleVerificationError(
            f"SRT size {len(raw)} exceeds limit {max_bytes}",
            code="srt_too_large",
            details={"size_bytes": len(raw), "max_bytes": max_bytes},
        )

    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SubtitleVerificationError(
            "SRT is not valid UTF-8",
            code="srt_invalid_utf8",
        ) from exc

    if text.startswith("\ufeff"):
        text = text[1:]

    _validate_srt_text_hygiene(text)

    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        raise SubtitleVerificationError(
            "SRT contains bare carriage return without LF",
            code="srt_control_chars",
        )

    blocks: list[list[str]] = []
    current: list[str] = []
    for line in normalized.split("\n"):
        if line.strip() == "":
            if current:
                blocks.append(current)
                current = []
        else:
            current.append(line)
    if current:
        blocks.append(current)

    if not blocks:
        raise SubtitleVerificationError(
            "SRT contains no subtitle cues",
            code="srt_no_cues",
        )

    cues: list[SrtCue] = []
    for cue_num, block in enumerate(blocks, start=1):
        if len(block) < 3:
            raise SubtitleVerificationError(
                f"SRT cue {cue_num} is incomplete (expected index, timing, and text)",
                code="srt_malformed_cue",
                details={"cue_number": cue_num},
            )
        index_line = block[0].strip()
        if not _INDEX_RE.fullmatch(index_line):
            raise SubtitleVerificationError(
                f"SRT cue {cue_num} has non-numeric index line",
                code="srt_invalid_index",
                details={"cue_number": cue_num},
            )
        timing_match = _TIMING_RE.fullmatch(block[1])
        if timing_match is None:
            raise SubtitleVerificationError(
                f"SRT cue {cue_num} has malformed timestamp line",
                code="srt_invalid_timestamp",
                details={"cue_number": cue_num},
            )
        start_ms = _parse_timestamp_parts(
            timing_match.group(1),
            timing_match.group(2),
            timing_match.group(3),
            timing_match.group(4),
            cue_number=cue_num,
        )
        end_ms = _parse_timestamp_parts(
            timing_match.group(5),
            timing_match.group(6),
            timing_match.group(7),
            timing_match.group(8),
            cue_number=cue_num,
        )
        if start_ms > end_ms:
            raise SubtitleVerificationError(
                f"SRT cue {cue_num} has start timestamp after end timestamp",
                code="srt_invalid_timestamp_order",
                details={"cue_number": cue_num, "start_ms": start_ms, "end_ms": end_ms},
            )
        text_lines = tuple(block[2:])
        cues.append(
            SrtCue(
                index=cue_num,
                start_ms=start_ms,
                end_ms=end_ms,
                lines=text_lines,
            )
        )

    return tuple(cues)


def render_canonical_srt(cues: Sequence[SrtCue]) -> str:
    """Re-emit cues canonically with sequential 1..N indices and LF line endings."""
    if not cues:
        raise SubtitleVerificationError(
            "cannot render empty SRT cue sequence",
            code="srt_no_cues",
        )
    rendered_blocks: list[str] = []
    for seq_idx, cue in enumerate(cues, start=1):
        if not cue.lines or all(line.strip() == "" for line in cue.lines):
            raise SubtitleVerificationError(
                f"SRT cue {seq_idx} has no non-empty text lines",
                code="srt_malformed_cue",
                details={"cue_number": seq_idx},
            )
        start_ts = format_srt_timestamp(cue.start_ms)
        end_ts = format_srt_timestamp(cue.end_ms)
        block_lines = [str(seq_idx), f"{start_ts} --> {end_ts}", *cue.lines]
        rendered_blocks.append("\n".join(block_lines))
    return "\n\n".join(rendered_blocks) + "\n"


def sanitize_srt_bytes(
    raw: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_SRT_BYTES,
) -> bytes:
    """Verify raw SRT bytes and return canonically re-emitted UTF-8 LF bytes."""
    cues = parse_srt_bytes(raw, max_bytes=max_bytes)
    return render_canonical_srt(cues).encode("utf-8")
