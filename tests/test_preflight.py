"""Unit tests for magnet parsing, path hygiene, and preflight policy gate (S3..S6)."""

from __future__ import annotations

import base64
import unittest

from torrent_quarantine.domain import (
    MAX_PATH_DEPTH,
    MAX_PROMOTED_FILENAME_LENGTH,
    MAX_SEGMENT_LENGTH,
    MAX_TOTAL_PATH_LENGTH,
    SUSPICIOUS_EXTENSIONS,
    MagnetError,
    PathSecurityError,
    PolicyConfig,
    PreflightPolicyError,
    bencode,
    build_canonical_magnet,
    collect_torrent_trackers,
    disambiguate_flat_filenames,
    evaluate_preflight,
    parse_magnet,
    parse_torrent_bytes,
    sanitize_flat_filename,
    validate_path_segment,
    validate_relative_path_segments,
    validate_tracker_url,
)


def _make_torrent(info: dict[bytes, object], **extra: object) -> bytes:
    root: dict[bytes, object] = {b"info": info}
    for key, value in extra.items():
        root[key.encode("utf-8")] = value
    return bencode(root)


def _base_multi_file_info(files: list[dict[bytes, object]], name: bytes = b"Release.2026") -> dict[bytes, object]:
    return {
        b"files": files,
        b"name": name,
        b"piece length": 262_144,
        b"pieces": b"\x11" * 20,
    }


class TestMagnetS3(unittest.TestCase):
    """S3: Strict btih magnet parser, tracker validator, and canonical builder."""

    def test_accepts_hex_and_base32_btih_and_rebuilds_canonical_uri(self) -> None:
        raw_digest = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
        hex_upper = raw_digest.hex().upper()
        b32_hash = base64.b32encode(raw_digest).decode("ascii")

        uri_hex = (
            f"magnet:?xt=urn:btih:{hex_upper}"
            "&dn=My+%22Great%22+Movie+%5B2026%5D+1080p"
            "&tr=https%3A%2F%2Ftracker1.example%2Fannounce"
            "&tr=udp%3A%2F%2Ftracker2.example%3A6969%2Fannounce"
            "&tr=http%3A%2F%2Ftracker3.example%3A80%2Fann"
            "&tr=https%3A%2F%2Ftracker1.example%2Fannounce"
            "&xs=https%3A%2F%2Fevil.example%2Fmeta.torrent"
            "&as=https%3A%2F%2Fevil.example%2Fdirect.mkv"
            "&ws=https%3A%2F%2Fevil.example%2Fwebseed"
            "&kt=untrusted"
        )
        parsed_hex = parse_magnet(uri_hex)
        self.assertEqual(parsed_hex.infohash_hex, raw_digest.hex())
        self.assertEqual(parsed_hex.display_name, 'My "Great" Movie [2026] 1080p')
        self.assertEqual(
            parsed_hex.trackers,
            (
                "https://tracker1.example/announce",
                "udp://tracker2.example:6969/announce",
                "http://tracker3.example:80/ann",
            ),
        )
        self.assertEqual(parsed_hex.stripped_params, ("xs", "as", "ws", "kt"))
        self.assertNotIn("xs=", parsed_hex.canonical_uri)
        self.assertNotIn("as=", parsed_hex.canonical_uri)
        self.assertNotIn("ws=", parsed_hex.canonical_uri)
        self.assertNotIn("dn=", parsed_hex.canonical_uri)
        self.assertEqual(
            parsed_hex.canonical_uri,
            build_canonical_magnet(raw_digest.hex(), parsed_hex.trackers),
        )

        # Round-trip canonical URI and verify base32 produces the exact same hash.
        reparsed = parse_magnet(parsed_hex.canonical_uri)
        self.assertEqual(reparsed.infohash_hex, parsed_hex.infohash_hex)
        self.assertEqual(reparsed.trackers, parsed_hex.trackers)

        uri_b32 = f'magnet:?xt=urn:btih:{b32_hash.lower()}&dn=Quote "Test" File'
        parsed_b32 = parse_magnet(uri_b32)
        self.assertEqual(parsed_b32.infohash_hex, raw_digest.hex())
        self.assertEqual(parsed_b32.display_name, 'Quote "Test" File')
        self.assertEqual(parsed_b32.canonical_uri, f"magnet:?xt=urn:btih:{raw_digest.hex()}")

    def test_rejects_btmh_only_and_accepts_hybrid_v1_v2(self) -> None:
        btmh_only = "magnet:?xt=urn:btmh:1220" + ("ab" * 32)
        with self.assertRaises(MagnetError) as ctx:
            parse_magnet(btmh_only)
        self.assertEqual(ctx.exception.code, "magnet_btmh_unsupported")

        btih = "a" * 40
        hybrid = f"magnet:?xt=urn:btih:{btih}&xt=urn:btmh:1220{'cd' * 32}"
        parsed = parse_magnet(hybrid)
        self.assertEqual(parsed.infohash_hex, btih)
        self.assertEqual(parsed.canonical_uri, f"magnet:?xt=urn:btih:{btih}")

    def test_drops_invalid_trackers_and_rejects_malformed_magnets(self) -> None:
        btih = "b" * 40
        uri = (
            f"magnet:?xt=urn:btih:{btih}"
            "&tr=ftp%3A%2F%2Fbad.example%2Fann"
            "&tr=file%3A%2F%2F%2Fetc%2Fpasswd"
            "&tr=javascript%3Aalert(1)"
            "&tr=http%3A%2F%2F%2Fmissing-host"
            "&tr=https%3A%2F%2Fbad.example%3A99999%2Fann"
            "&tr=https%3A%2F%2Fbad.example%2Fann%0Ainjected"
            "&tr=https%3A%2F%2Fgood.example%2Fannounce"
        )
        parsed = parse_magnet(uri)
        self.assertEqual(parsed.trackers, ("https://good.example/announce",))
        self.assertIsNone(validate_tracker_url("udp://:6969/announce"))
        self.assertIsNone(validate_tracker_url("https://has space.example/ann"))

        bad_uris = [
            "",
            "https://example.com/?xt=urn:btih:" + btih,
            "magnet:?",
            "magnet:?dn=nohash",
            "magnet:?xt=urn:btih:nothex",
            f"magnet:?xt=urn:btih:{btih}&xt=urn:btih:{'c' * 40}",
            f"magnet:?xt=urn:btih:{btih}\n",
            f"magnet:?xt=urn:btih:{btih}&dn=bad%00name",
        ]
        for bad in bad_uris:
            with self.subTest(bad=bad):
                with self.assertRaises(MagnetError):
                    parse_magnet(bad)


class TestPathsS4(unittest.TestCase):
    """S4: Path/.utf-8 validation, traversal/BiDi/control/duplicate rejection, flat sanitizer."""

    def test_accepts_matching_utf8_fields_and_rejects_mismatches(self) -> None:
        matching_info = _base_multi_file_info(
            [
                {
                    b"length": 1_000,
                    b"path": [b"Subs", b"Film.mkv"],
                    b"path.utf-8": [b"Subs", b"Film.mkv"],
                }
            ],
            name=b"Release.2026",
        )
        matching_info[b"name.utf-8"] = b"Release.2026"
        decision = evaluate_preflight(parse_torrent_bytes(_make_torrent(matching_info)))
        self.assertEqual(decision.torrent_name, "Release.2026")
        self.assertEqual(decision.selected_files[0].rel_path, "Release.2026/Subs/Film.mkv")

        bad_name_utf8 = dict(matching_info)
        bad_name_utf8[b"name.utf-8"] = b"Different.Name"
        with self.assertRaises(PathSecurityError) as ctx_name:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(bad_name_utf8)))
        self.assertEqual(ctx_name.exception.code, "path_utf8_mismatch")

        bad_path_utf8 = _base_multi_file_info(
            [
                {
                    b"length": 1_000,
                    b"path": [b"Innocent.mkv"],
                    b"path.utf-8": [b"Evil.exe"],
                }
            ]
        )
        with self.assertRaises(PathSecurityError) as ctx_path:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(bad_path_utf8)))
        self.assertEqual(ctx_path.exception.code, "path_utf8_mismatch")

        bad_raw_utf8 = _base_multi_file_info([{b"length": 1_000, b"path": [b"\xff\xfe.mkv"]}])
        with self.assertRaises(PathSecurityError) as ctx_utf8:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(bad_raw_utf8)))
        self.assertEqual(ctx_utf8.exception.code, "path_invalid_utf8")

    def test_rejects_traversal_separators_drives_control_and_bidi_chars(self) -> None:
        bad_segments = [
            "",
            ".",
            "..",
            "/etc/passwd",
            "dir/file.mkv",
            "dir\\file.mkv",
            "C:evil.mkv",
            "d:",
            "null\x00byte.mkv",
            "newline\n.mkv",
            "tab\t.mkv",
            "del\x7f.mkv",
            "c1\x85.mkv",
        ]
        # Every Unicode BiDi override and isolate code point from I4.1.
        for codepoint in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)):
            bad_segments.append(f"movie{chr(codepoint)}vkm.mkv")

        for seg in bad_segments:
            with self.subTest(seg=seg):
                with self.assertRaises(PathSecurityError):
                    validate_path_segment(seg)

    def test_enforces_segment_length_depth_and_total_length_limits(self) -> None:
        self.assertEqual(validate_path_segment("a" * MAX_SEGMENT_LENGTH), "a" * MAX_SEGMENT_LENGTH)
        with self.assertRaises(PathSecurityError) as ctx_seg:
            validate_path_segment("a" * (MAX_SEGMENT_LENGTH + 1))
        self.assertEqual(ctx_seg.exception.code, "path_segment_too_long")

        at_depth = [f"d{i}" for i in range(MAX_PATH_DEPTH)]
        self.assertEqual(validate_relative_path_segments(at_depth), "/".join(at_depth))
        with self.assertRaises(PathSecurityError) as ctx_depth:
            validate_relative_path_segments([f"d{i}" for i in range(MAX_PATH_DEPTH + 1)])
        self.assertEqual(ctx_depth.exception.code, "path_depth_exceeded")

        # 3 segments totaling 512 chars (200 + 1 + 200 + 1 + 110 = 512) passes; 513 fails.
        at_total = ["a" * 200, "b" * 200, "c" * (MAX_TOTAL_PATH_LENGTH - 402)]
        self.assertEqual(len(validate_relative_path_segments(at_total)), MAX_TOTAL_PATH_LENGTH)
        over_total = ["a" * 200, "b" * 200, "c" * (MAX_TOTAL_PATH_LENGTH - 401)]
        with self.assertRaises(PathSecurityError) as ctx_total:
            validate_relative_path_segments(over_total)
        self.assertEqual(ctx_total.exception.code, "path_length_exceeded")

    def test_rejects_case_folded_and_unicode_normalized_duplicate_paths(self) -> None:
        case_dup = _base_multi_file_info(
            [
                {b"length": 1_000, b"path": [b"Subs", b"English.srt"]},
                {b"length": 1_000, b"path": [b"subs", b"english.srt"]},
                {b"length": 5_000, b"path": [b"Movie.mkv"]},
            ]
        )
        with self.assertRaises(PathSecurityError) as ctx_case:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(case_dup)))
        self.assertEqual(ctx_case.exception.code, "path_duplicate")

        nfc_nfd_dup = _base_multi_file_info(
            [
                {b"length": 5_000, b"path": ["Caf\u00e9.mkv".encode("utf-8")]},
                {b"length": 5_000, b"path": ["Cafe\u0301.mkv".encode("utf-8")]},
            ]
        )
        with self.assertRaises(PathSecurityError) as ctx_norm:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(nfc_nfd_dup)))
        self.assertEqual(ctx_norm.exception.code, "path_duplicate")

    def test_flat_ascii_sanitizer_and_collision_disambiguation(self) -> None:
        self.assertEqual(
            sanitize_flat_filename("Folder/..-My Movie (2026)!.MKV"),
            "My_Movie_2026.mkv",
        )
        self.assertEqual(sanitize_flat_filename("...---.srt"), "file.srt")
        long_name = "a" * 250 + ".mkv"
        sanitized_long = sanitize_flat_filename(long_name)
        self.assertLessEqual(len(sanitized_long), MAX_PROMOTED_FILENAME_LENGTH)
        self.assertTrue(sanitized_long.endswith(".mkv"))

        disambiguated = disambiguate_flat_filenames(
            [
                "Disc1/Movie.mkv",
                "Disc2/Movie.mkv",
                "Disc3/movie.mkv",
                "Disc1/Subs/English.srt",
                "Disc2/Subs/English.srt",
            ]
        )
        self.assertEqual(
            disambiguated,
            (
                "Movie.mkv",
                "Movie__02.mkv",
                "movie__03.mkv",
                "English.srt",
                "English__02.srt",
            ),
        )

        # Collision near the 180-char boundary still stays <= 180 chars.
        long_pair = disambiguate_flat_filenames(["x" * 220 + ".mkv", "x" * 220 + ".mkv"])
        self.assertEqual(len(set(long_pair)), 2)
        for name in long_pair:
            self.assertLessEqual(len(name), MAX_PROMOTED_FILENAME_LENGTH)
            self.assertTrue(name.endswith(".mkv"))


class TestSuspiciousSiblingsS5(unittest.TestCase):
    """S5: Hard-reject every suspicious extension by default; allow with explicit override."""

    def test_hard_rejects_every_suspicious_extension_case_insensitive_and_double_ext(self) -> None:
        expected_blocklist = {
            ".exe", ".scr", ".bat", ".cmd", ".com", ".msi", ".ps1", ".vbs", ".vbe",
            ".js", ".jse", ".wsf", ".hta", ".lnk", ".pif", ".sh", ".bash", ".zsh",
            ".bin", ".run", ".appimage", ".elf", ".dll", ".so", ".dylib", ".dmg",
            ".pkg", ".iso", ".img", ".jar", ".apk", ".deb", ".rpm", ".py", ".pl", ".rb",
        }
        self.assertEqual(SUSPICIOUS_EXTENSIONS, expected_blocklist)

        for ext in sorted(expected_blocklist):
            for variant in (f"payload{ext}", f"movie.mkv{ext.upper()}"):
                with self.subTest(ext=ext, variant=variant):
                    info = _base_multi_file_info(
                        [
                            {b"length": 10_000, b"path": [b"Movie.2026.mkv"]},
                            {b"length": 512, b"path": [variant.encode("utf-8")]},
                        ]
                    )
                    parsed = parse_torrent_bytes(_make_torrent(info))
                    with self.assertRaises(PreflightPolicyError) as ctx:
                        evaluate_preflight(parsed, PolicyConfig())
                    self.assertEqual(ctx.exception.code, "preflight_suspicious_siblings")
                    self.assertIn(f"Release.2026/{variant}", ctx.exception.details["suspicious_files"])

    def test_allow_suspicious_siblings_override_selects_only_media_never_executable(self) -> None:
        info = _base_multi_file_info(
            [
                {b"length": 10_000, b"path": [b"Movie.2026.mkv"]},
                {b"length": 200, b"path": [b"Movie.2026.srt"]},
                {b"length": 512, b"path": [b"Codec.Installer.mkv.EXE"]},
            ]
        )
        parsed = parse_torrent_bytes(_make_torrent(info))
        decision = evaluate_preflight(parsed, PolicyConfig(allow_suspicious_siblings=True))
        self.assertEqual(decision.selected_indices, (1, 2))
        self.assertEqual(decision.suspicious_files, ("Release.2026/Codec.Installer.mkv.EXE",))
        self.assertEqual(len(decision.skipped_files), 1)
        self.assertFalse(decision.skipped_files[0].selected)
        self.assertIsNone(decision.skipped_files[0].promoted_name)


class TestPreflightSelectionS6(unittest.TestCase):
    """S6: .mkv/.srt allowlist, budgets, btih binding, v2-only fail-closed, tracker collection."""

    def test_selects_only_mkv_and_srt_skipping_benign_siblings(self) -> None:
        info = _base_multi_file_info(
            [
                {b"length": 500, b"path": [b"README.nfo"]},
                {b"length": 100_000, b"path": [b"Feature.Film.MKV"]},
                {b"length": 4_000, b"path": [b"Subs", b"English.SRT"]},
                {b"length": 1_200, b"path": [b"notes.txt"]},
                {b"length": 8_000, b"path": [b"cover.jpg"]},
                {b"length": 9_000, b"path": [b"poster.png"]},
            ]
        )
        parsed = parse_torrent_bytes(_make_torrent(info))
        decision = evaluate_preflight(
            parsed,
            PolicyConfig(),
            expected_infohash_hex=parsed.infohash_hex.upper(),
        )
        self.assertTrue(decision.is_multi_file)
        self.assertEqual(decision.selected_indices, (2, 3))
        self.assertEqual(decision.mkv_count, 1)
        self.assertEqual(decision.srt_count, 1)
        self.assertEqual(decision.selected_total_bytes, 104_000)
        self.assertEqual(
            [entry.promoted_name for entry in decision.selected_files],
            ["Feature.Film.mkv", "English.srt"],
        )
        self.assertEqual(len(decision.skipped_files), 4)
        serialized = decision.to_dict()
        self.assertEqual(serialized["selected_indices"], [2, 3])
        self.assertEqual(serialized["mkv_count"], 1)

    def test_single_file_mkv_torrent_succeeds(self) -> None:
        info = {
            b"length": 50_000,
            b"name": b"Single.Movie.mkv",
            b"piece length": 262_144,
            b"pieces": b"\x22" * 20,
        }
        parsed = parse_torrent_bytes(_make_torrent(info))
        decision = evaluate_preflight(parsed, PolicyConfig(), expected_infohash_hex=parsed.infohash_hex)
        self.assertFalse(decision.is_multi_file)
        self.assertEqual(decision.selected_indices, (1,))
        self.assertEqual(decision.selected_files[0].rel_path, "Single.Movie.mkv")
        self.assertEqual(decision.selected_files[0].promoted_name, "Single.Movie.mkv")

    def test_fails_closed_on_zero_mkv_max_files_max_bytes_and_btih_mismatch(self) -> None:
        srt_only = _base_multi_file_info(
            [
                {b"length": 500, b"path": [b"English.srt"]},
                {b"length": 200, b"path": [b"info.nfo"]},
            ]
        )
        with self.assertRaises(PreflightPolicyError) as ctx_no_mkv:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(srt_only)), PolicyConfig())
        self.assertEqual(ctx_no_mkv.exception.code, "preflight_no_mkv_files")

        many_files = _base_multi_file_info(
            [{b"length": 1_000, b"path": [f"ep{i:02d}.mkv".encode("ascii")]} for i in range(4)]
        )
        parsed_many = parse_torrent_bytes(_make_torrent(many_files))
        with self.assertRaises(PreflightPolicyError) as ctx_max_files:
            evaluate_preflight(parsed_many, PolicyConfig(max_files=3))
        self.assertEqual(ctx_max_files.exception.code, "preflight_max_files_exceeded")

        with self.assertRaises(PreflightPolicyError) as ctx_total_bytes:
            evaluate_preflight(parsed_many, PolicyConfig(max_total_bytes=3_500))
        self.assertEqual(ctx_total_bytes.exception.code, "preflight_max_total_bytes_exceeded")

        with self.assertRaises(PreflightPolicyError) as ctx_file_bytes:
            evaluate_preflight(parsed_many, PolicyConfig(max_file_bytes=500))
        self.assertEqual(ctx_file_bytes.exception.code, "preflight_max_file_bytes_exceeded")

        with self.assertRaises(PreflightPolicyError) as ctx_btih:
            evaluate_preflight(parsed_many, PolicyConfig(), expected_infohash_hex="0" * 40)
        self.assertEqual(ctx_btih.exception.code, "preflight_infohash_mismatch")

    def test_v2_only_fails_closed_while_hybrid_v1_v2_uses_v1_files(self) -> None:
        v2_only_info: dict[bytes, object] = {
            b"file tree": {b"Movie.mkv": {b"": {b"length": 10_000, b"pieces root": b"\xaa" * 32}}},
            b"meta version": 2,
            b"name": b"V2.Only.Release",
            b"piece length": 262_144,
        }
        with self.assertRaises(PreflightPolicyError) as ctx_v2:
            evaluate_preflight(parse_torrent_bytes(_make_torrent(v2_only_info)), PolicyConfig())
        self.assertEqual(ctx_v2.exception.code, "preflight_v2_only_unsupported")

        hybrid_info = _base_multi_file_info(
            [
                {b"length": 10_000, b"path": [b"Movie.mkv"]},
                {b"attr": b"p", b"length": 128, b"path": [b".pad", b"128"]},
            ],
            name=b"Hybrid.Release",
        )
        hybrid_info[b"meta version"] = 2
        hybrid_info[b"file tree"] = {b"Movie.mkv": {b"": {b"length": 10_000}}}
        decision = evaluate_preflight(parse_torrent_bytes(_make_torrent(hybrid_info)), PolicyConfig())
        self.assertEqual(decision.selected_indices, (1,))
        self.assertEqual(decision.mkv_count, 1)

    def test_collect_torrent_trackers_validates_and_deduplicates(self) -> None:
        info = _base_multi_file_info([{b"length": 1_000, b"path": [b"Movie.mkv"]}])
        torrent_bytes = bencode(
            {
                b"announce": b"https://outer.example/announce",
                b"announce-list": [
                    [b"udp://tier1.example:6969/announce", b"ftp://evil.example/bad"],
                    [b"https://magnet.example/announce", b"\xff\xfe"],
                ],
                b"info": info,
            }
        )
        parsed = parse_torrent_bytes(torrent_bytes)
        trackers = collect_torrent_trackers(
            ["https://magnet.example/announce", "file:///etc/passwd"],
            parsed,
        )
        self.assertEqual(
            trackers,
            (
                "https://magnet.example/announce",
                "https://outer.example/announce",
                "udp://tier1.example:6969/announce",
            ),
        )


if __name__ == "__main__":
    unittest.main()
