"""Strict BitTorrent v1 magnet URI parser, tracker validator, and canonical builder."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from urllib.parse import parse_qsl, quote, urlsplit

from torrent_quarantine.domain.errors import MagnetError
from torrent_quarantine.domain.models import ParsedMagnet

ALLOWED_TRACKER_SCHEMES: frozenset[str] = frozenset({"http", "https", "udp"})
MAX_TRACKER_URL_LENGTH = 2048
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_BASE32_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def _has_control_chars(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
    return False


def validate_tracker_url(url: str) -> str | None:
    """Validate an http/https/udp tracker URL; return normalized URL or None if unsafe."""
    if not isinstance(url, str) or not url or len(url) > MAX_TRACKER_URL_LENGTH:
        return None
    if _has_control_chars(url) or any(ch.isspace() for ch in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_TRACKER_SCHEMES:
        return None
    if not parts.netloc or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return url


def _decode_btih(raw_hash: str) -> str:
    if len(raw_hash) == 40 and all(ch in _HEX_CHARS for ch in raw_hash):
        return raw_hash.lower()
    if len(raw_hash) == 32:
        upper = raw_hash.upper()
        if all(ch in _BASE32_CHARS for ch in upper):
            try:
                decoded = base64.b32decode(upper, casefold=False)
            except ValueError as exc:
                raise MagnetError(
                    "invalid base32 btih infohash",
                    code="magnet_invalid_btih",
                ) from exc
            if len(decoded) == 20:
                return decoded.hex()
    raise MagnetError(
        "btih infohash must be 40 hex or 32 base32 characters",
        code="magnet_invalid_btih",
        details={"length": len(raw_hash)},
    )


def build_canonical_magnet(infohash_hex: str, trackers: Sequence[str] = ()) -> str:
    """Build a canonical magnet:?xt=urn:btih:<hex>[&tr=<urlencoded>...] URI."""
    normalized_hash = _decode_btih(infohash_hex)
    parts = [f"xt=urn:btih:{normalized_hash}"]
    seen: set[str] = set()
    for raw_tracker in trackers:
        validated = validate_tracker_url(raw_tracker)
        if validated is None or validated in seen:
            continue
        seen.add(validated)
        parts.append(f"tr={quote(validated, safe='')}")
    return "magnet:?" + "&".join(parts)


def parse_magnet(uri: str) -> ParsedMagnet:
    """Strictly parse a BitTorrent v1 magnet URI and rebuild a canonical URI."""
    if not isinstance(uri, str) or not uri:
        raise MagnetError("magnet URI must be a non-empty string", code="magnet_empty")
    if _has_control_chars(uri):
        raise MagnetError(
            "magnet URI contains forbidden control characters",
            code="magnet_control_chars",
        )
    try:
        split = urlsplit(uri)
    except ValueError as exc:
        raise MagnetError("malformed magnet URI", code="magnet_malformed") from exc
    if split.scheme.lower() != "magnet" or split.netloc != "" or split.path != "":
        raise MagnetError("URI must use the magnet:? scheme", code="magnet_invalid_scheme")
    if not split.query:
        raise MagnetError("magnet URI has no query parameters", code="magnet_missing_query")

    btih_hex: str | None = None
    saw_btmh = False
    display_name: str | None = None
    trackers: list[str] = []
    seen_trackers: set[str] = set()
    stripped_params: list[str] = []
    seen_stripped: set[str] = set()

    for raw_key, raw_val in parse_qsl(split.query, keep_blank_values=True, strict_parsing=False):
        key = raw_key.lower()
        if key == "xt":
            lower_val = raw_val.lower()
            if lower_val.startswith("urn:btih:"):
                candidate = _decode_btih(raw_val[9:])
                if btih_hex is not None and btih_hex != candidate:
                    raise MagnetError(
                        "magnet URI contains conflicting btih infohashes",
                        code="magnet_conflicting_btih",
                    )
                btih_hex = candidate
            elif lower_val.startswith("urn:btmh:"):
                saw_btmh = True
            else:
                if "xt" not in seen_stripped:
                    seen_stripped.add("xt")
                    stripped_params.append("xt")
        elif key == "tr":
            validated = validate_tracker_url(raw_val)
            if validated is not None and validated not in seen_trackers:
                seen_trackers.add(validated)
                trackers.append(validated)
        elif key == "dn":
            if _has_control_chars(raw_val):
                raise MagnetError(
                    "magnet display name contains forbidden control characters",
                    code="magnet_control_chars",
                )
            if display_name is None and raw_val:
                display_name = raw_val
        else:
            if key and key not in seen_stripped:
                seen_stripped.add(key)
                stripped_params.append(key)

    if btih_hex is None:
        if saw_btmh:
            raise MagnetError(
                "BitTorrent v2 (btmh-only) magnets are not supported",
                code="magnet_btmh_unsupported",
            )
        raise MagnetError(
            "magnet URI is missing a valid xt=urn:btih parameter",
            code="magnet_missing_btih",
        )

    canonical_uri = build_canonical_magnet(btih_hex, trackers)
    return ParsedMagnet(
        infohash_hex=btih_hex,
        display_name=display_name,
        trackers=tuple(trackers),
        canonical_uri=canonical_uri,
        stripped_params=tuple(stripped_params),
    )
