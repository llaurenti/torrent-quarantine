"""Strict, resource-capped canonical bencode decoder/encoder and torrent extractor."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import Any

from torrent_quarantine.domain.errors import BencodeError
from torrent_quarantine.domain.models import (
    DEFAULT_MAX_BENCODE_DEPTH,
    DEFAULT_MAX_BENCODE_ITEMS,
    DEFAULT_MAX_TORRENT_BYTES,
    ParsedTorrent,
)

BencodeValue = int | bytes | list["BencodeValue"] | dict[bytes, "BencodeValue"]

_DIGIT_ZERO = ord("0")
_DIGIT_NINE = ord("9")
_CHAR_MINUS = ord("-")
_CHAR_I = ord("i")
_CHAR_L = ord("l")
_CHAR_D = ord("d")
_CHAR_E = ord("e")


def _is_ascii_digits(buf: bytes) -> bool:
    return bool(buf) and all(_DIGIT_ZERO <= byte <= _DIGIT_NINE for byte in buf)


class _BencodeDecoder:
    """Single-pass strict canonical bencode parser with depth/item/size caps."""

    def __init__(
        self,
        data: bytes,
        *,
        max_bytes: int,
        max_depth: int,
        max_items: int,
        capture_top_info_span: bool = False,
    ) -> None:
        if not isinstance(data, bytes):
            raise BencodeError("bencode input must be bytes", code="bencode_invalid_type")
        if max_bytes < 1 or max_depth < 1 or max_items < 1:
            raise BencodeError("bencode limits must be positive", code="bencode_invalid_limits")
        if not data:
            raise BencodeError("empty bencode input", code="bencode_truncated")
        if len(data) > max_bytes:
            raise BencodeError(
                f"bencode payload size {len(data)} exceeds limit {max_bytes}",
                code="bencode_size_exceeded",
                details={"size": len(data), "max_bytes": max_bytes},
            )
        self._data = data
        self._len = len(data)
        self._pos = 0
        self._max_depth = max_depth
        self._max_items = max_items
        self._items = 0
        self._capture_top_info_span = capture_top_info_span
        self.info_span: tuple[int, int] | None = None

    def decode(self) -> BencodeValue:
        value = self._parse_value(depth=0)
        if self._pos != self._len:
            raise BencodeError(
                f"trailing bytes after bencode value at offset {self._pos}",
                code="bencode_trailing_bytes",
                details={"offset": self._pos, "total_bytes": self._len},
            )
        return value

    def _consume_item(self) -> None:
        self._items += 1
        if self._items > self._max_items:
            raise BencodeError(
                f"bencode item count exceeds limit {self._max_items}",
                code="bencode_item_limit_exceeded",
                details={"max_items": self._max_items},
            )

    def _parse_value(self, depth: int) -> BencodeValue:
        if self._pos >= self._len:
            raise BencodeError(
                "unexpected end of bencode input",
                code="bencode_truncated",
                details={"offset": self._pos},
            )
        token = self._data[self._pos]
        if token == _CHAR_I:
            return self._parse_int()
        if token == _CHAR_L:
            return self._parse_list(depth + 1)
        if token == _CHAR_D:
            return self._parse_dict(depth + 1)
        if _DIGIT_ZERO <= token <= _DIGIT_NINE:
            return self._parse_bytes()
        raise BencodeError(
            f"unexpected bencode token 0x{token:02x} at offset {self._pos}",
            code="bencode_invalid_token",
            details={"offset": self._pos, "token": token},
        )

    def _parse_int(self) -> int:
        self._consume_item()
        end = self._data.find(b"e", self._pos + 1)
        if end == -1:
            raise BencodeError("unterminated bencode integer", code="bencode_truncated")
        raw = self._data[self._pos + 1 : end]
        if not raw:
            raise BencodeError("empty bencode integer", code="bencode_invalid_int")
        if raw == b"0":
            self._pos = end + 1
            return 0
        if raw[0] == _CHAR_MINUS:
            digits = raw[1:]
            if not digits or digits[0] == _DIGIT_ZERO:
                raise BencodeError("non-canonical negative integer", code="bencode_non_canonical_int")
        else:
            digits = raw
            if digits[0] == _DIGIT_ZERO:
                raise BencodeError("leading zero in bencode integer", code="bencode_non_canonical_int")
        if not _is_ascii_digits(digits):
            raise BencodeError("invalid digit in bencode integer", code="bencode_invalid_int")
        try:
            value = int(raw.decode("ascii"))
        except ValueError as exc:
            raise BencodeError("integer exceeds parser digit limit", code="bencode_invalid_int") from exc
        self._pos = end + 1
        return value

    def _parse_bytes(self) -> bytes:
        self._consume_item()
        colon = self._data.find(b":", self._pos)
        if colon == -1:
            raise BencodeError("unterminated byte string length", code="bencode_truncated")
        len_raw = self._data[self._pos : colon]
        if not _is_ascii_digits(len_raw):
            raise BencodeError("invalid byte string length", code="bencode_invalid_length")
        if len(len_raw) > 1 and len_raw[0] == _DIGIT_ZERO:
            raise BencodeError("leading zero in byte string length", code="bencode_non_canonical_length")
        try:
            length = int(len_raw.decode("ascii"))
        except ValueError as exc:
            raise BencodeError("byte string length exceeds digit limit", code="bencode_invalid_length") from exc
        start = colon + 1
        end = start + length
        if end > self._len:
            raise BencodeError(
                "truncated bencode byte string",
                code="bencode_truncated",
                details={"offset": self._pos, "declared_length": length},
            )
        self._pos = end
        return self._data[start:end]

    def _parse_list(self, depth: int) -> list[BencodeValue]:
        if depth > self._max_depth:
            raise BencodeError(
                f"bencode nesting depth exceeds limit {self._max_depth}",
                code="bencode_depth_exceeded",
                details={"max_depth": self._max_depth},
            )
        self._consume_item()
        self._pos += 1
        result: list[BencodeValue] = []
        while self._pos < self._len and self._data[self._pos] != _CHAR_E:
            result.append(self._parse_value(depth))
        if self._pos >= self._len:
            raise BencodeError("unterminated bencode list", code="bencode_truncated")
        self._pos += 1
        return result

    def _parse_dict(self, depth: int) -> dict[bytes, BencodeValue]:
        if depth > self._max_depth:
            raise BencodeError(
                f"bencode nesting depth exceeds limit {self._max_depth}",
                code="bencode_depth_exceeded",
                details={"max_depth": self._max_depth},
            )
        self._consume_item()
        self._pos += 1
        result: dict[bytes, BencodeValue] = {}
        prev_key: bytes | None = None
        while self._pos < self._len and self._data[self._pos] != _CHAR_E:
            key_token = self._data[self._pos]
            if not (_DIGIT_ZERO <= key_token <= _DIGIT_NINE):
                raise BencodeError(
                    "bencode dictionary keys must be byte strings",
                    code="bencode_non_byte_key",
                    details={"offset": self._pos, "token": key_token},
                )
            key = self._parse_bytes()
            if prev_key is not None:
                if key == prev_key:
                    raise BencodeError("duplicate key in bencode dictionary", code="bencode_duplicate_key")
                if key < prev_key:
                    raise BencodeError("unsorted keys in bencode dictionary", code="bencode_unsorted_keys")
            prev_key = key
            if self._pos >= self._len:
                raise BencodeError("missing value for dictionary key", code="bencode_truncated")
            val_start = self._pos
            val = self._parse_value(depth)
            val_end = self._pos
            if self._capture_top_info_span and depth == 1 and key == b"info":
                self.info_span = (val_start, val_end)
            result[key] = val
        if self._pos >= self._len:
            raise BencodeError("unterminated bencode dictionary", code="bencode_truncated")
        self._pos += 1
        return result


def bdecode(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_TORRENT_BYTES,
    max_depth: int = DEFAULT_MAX_BENCODE_DEPTH,
    max_items: int = DEFAULT_MAX_BENCODE_ITEMS,
) -> BencodeValue:
    """Strictly decode a canonical bencode payload with resource caps."""
    decoder = _BencodeDecoder(
        data,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_items=max_items,
    )
    return decoder.decode()


def _encode_into(value: Any, out: bytearray, *, depth: int, max_depth: int) -> None:
    if isinstance(value, bool):
        raise BencodeError("booleans are not valid bencode values", code="bencode_encode_type")
    if isinstance(value, int):
        out.extend(f"i{value}e".encode("ascii"))
        return
    if isinstance(value, bytes):
        out.extend(f"{len(value)}:".encode("ascii"))
        out.extend(value)
        return
    if isinstance(value, (list, tuple)):
        next_depth = depth + 1
        if next_depth > max_depth:
            raise BencodeError(
                f"bencode nesting depth exceeds limit {max_depth}",
                code="bencode_depth_exceeded",
                details={"max_depth": max_depth},
            )
        out.append(_CHAR_L)
        for item in value:
            _encode_into(item, out, depth=next_depth, max_depth=max_depth)
        out.append(_CHAR_E)
        return
    if isinstance(value, dict):
        next_depth = depth + 1
        if next_depth > max_depth:
            raise BencodeError(
                f"bencode nesting depth exceeds limit {max_depth}",
                code="bencode_depth_exceeded",
                details={"max_depth": max_depth},
            )
        for key in value:
            if not isinstance(key, bytes):
                raise BencodeError("bencode dictionary keys must be bytes", code="bencode_non_byte_key")
        out.append(_CHAR_D)
        for key in sorted(value.keys()):
            out.extend(f"{len(key)}:".encode("ascii"))
            out.extend(key)
            _encode_into(value[key], out, depth=next_depth, max_depth=max_depth)
        out.append(_CHAR_E)
        return
    raise BencodeError(f"unsupported bencode type: {type(value).__name__}", code="bencode_encode_type")


def bencode(value: Any, *, max_depth: int = DEFAULT_MAX_BENCODE_DEPTH) -> bytes:
    """Deterministically encode a Python value into canonical bencode bytes."""
    if max_depth < 1:
        raise BencodeError("bencode max_depth must be positive", code="bencode_invalid_limits")
    out = bytearray()
    _encode_into(value, out, depth=0, max_depth=max_depth)
    return bytes(out)


def _extract_raw_announce_list(root: dict[bytes, Any]) -> tuple[tuple[bytes, ...], ...]:
    raw_list = root.get(b"announce-list")
    if not isinstance(raw_list, list):
        return ()
    tiers: list[tuple[bytes, ...]] = []
    for tier in raw_list:
        if not isinstance(tier, list):
            continue
        urls = tuple(item for item in tier if isinstance(item, bytes))
        if urls:
            tiers.append(urls)
    return tuple(tiers)


def parse_torrent_bytes(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_TORRENT_BYTES,
    max_depth: int = DEFAULT_MAX_BENCODE_DEPTH,
    max_items: int = DEFAULT_MAX_BENCODE_ITEMS,
) -> ParsedTorrent:
    """Decode a .torrent file and compute SHA-1 over the exact raw info dict slice."""
    decoder = _BencodeDecoder(
        data,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_items=max_items,
        capture_top_info_span=True,
    )
    decoded = decoder.decode()
    if not isinstance(decoded, dict):
        raise BencodeError("torrent top-level value must be a dict", code="bencode_invalid_torrent")
    info = decoded.get(b"info")
    if not isinstance(info, dict) or decoder.info_span is None:
        raise BencodeError("torrent is missing a valid 'info' dict", code="bencode_missing_info")
    info_start, info_end = decoder.info_span
    raw_info_bytes = data[info_start:info_end]
    infohash_hex = hashlib.sha1(raw_info_bytes).hexdigest()
    raw_announce = decoded.get(b"announce")
    announce_bytes = raw_announce if isinstance(raw_announce, bytes) else None
    return ParsedTorrent(
        root=decoded,
        info=info,
        raw_info_bytes=raw_info_bytes,
        infohash_hex=infohash_hex,
        raw_announce=announce_bytes,
        raw_announce_list=_extract_raw_announce_list(decoded),
    )


def _normalize_announce_tiers(
    announce_list: Sequence[Sequence[str | bytes] | str | bytes],
) -> list[list[bytes]]:
    tiers: list[list[bytes]] = []
    for entry in announce_list:
        if isinstance(entry, bytes):
            if entry:
                tiers.append([entry])
        elif isinstance(entry, str):
            if entry:
                tiers.append([entry.encode("utf-8")])
        elif isinstance(entry, (list, tuple)):
            tier: list[bytes] = []
            for item in entry:
                if isinstance(item, bytes):
                    if item:
                        tier.append(item)
                elif isinstance(item, str):
                    if item:
                        tier.append(item.encode("utf-8"))
                else:
                    raise BencodeError(
                        "announce-list tier entries must be str or bytes",
                        code="bencode_encode_type",
                    )
            if tier:
                tiers.append(tier)
        else:
            raise BencodeError(
                "announce-list entries must be tracker URLs or tiers",
                code="bencode_encode_type",
            )
    return tiers


def build_minimal_torrent(
    raw_info_bytes: bytes,
    announce_list: Sequence[Sequence[str | bytes] | str | bytes] = (),
    *,
    max_bytes: int = DEFAULT_MAX_TORRENT_BYTES,
    max_depth: int = DEFAULT_MAX_BENCODE_DEPTH,
    max_items: int = DEFAULT_MAX_BENCODE_ITEMS,
) -> bytes:
    """Build a minimal deterministic {announce-list, info} torrent preserving raw SHA-1(info)."""
    decoded_info = bdecode(
        raw_info_bytes,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_items=max_items,
    )
    if not isinstance(decoded_info, dict):
        raise BencodeError("raw_info_bytes must decode to a dict", code="bencode_invalid_info")
    tiers = _normalize_announce_tiers(announce_list)
    encoded_tiers = bencode(tiers, max_depth=max_depth)
    # Canonical key order: b"announce-list" < b"info".
    payload = (
        b"d"
        + bencode(b"announce-list")
        + encoded_tiers
        + bencode(b"info")
        + raw_info_bytes
        + b"e"
    )
    if len(payload) > max_bytes:
        raise BencodeError(
            f"minimal torrent size {len(payload)} exceeds limit {max_bytes}",
            code="bencode_size_exceeded",
            details={"size": len(payload), "max_bytes": max_bytes},
        )
    return payload
