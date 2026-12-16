"""Unit tests for strict bencode decoder/encoder and torrent extraction (S1, S2)."""

from __future__ import annotations

import hashlib
import unittest

from torrent_quarantine.domain import (
    SCHEMA_VERSION,
    BencodeError,
    FileReportEntry,
    PolicyConfig,
    QuarantineReport,
    bdecode,
    bencode,
    build_minimal_torrent,
    parse_torrent_bytes,
)


def _sample_single_file_info() -> dict[bytes, object]:
    return {
        b"length": 1_048_576,
        b"name": b"Sample.Movie.2026.1080p.mkv",
        b"piece length": 262_144,
        b"pieces": b"\xab" * 20,
    }


def _sample_multi_file_info() -> dict[bytes, object]:
    return {
        b"files": [
            {b"length": 734_003_200, b"path": [b"Movie.2026.mkv"]},
            {b"length": 48_120, b"path": [b"Subs", b"English.srt"]},
            {b"length": 1_024, b"path": [b"README.nfo"]},
        ],
        b"name": b"Movie.Release.2026",
        b"piece length": 524_288,
        b"pieces": b"\xcd" * 40,
    }


class TestBencodeS1ValidAndMinimalRebuild(unittest.TestCase):
    """S1: Valid single/multi-file torrent decoding, SHA-1(info), minimal rebuild."""

    def test_decode_and_encode_canonical_primitives(self) -> None:
        payload = {
            b"bin": b"\x00\x01\xff",
            b"empty_bytes": b"",
            b"empty_dict": {},
            b"empty_list": [],
            b"neg": -42,
            b"nested": [0, 1, -1, [b"a", {b"k": 99}]],
            b"zero": 0,
        }
        encoded = bencode(payload)
        self.assertEqual(bdecode(encoded), payload)

    def test_single_file_torrent_infohash_and_minimal_rebuild(self) -> None:
        info = _sample_single_file_info()
        expected_raw_info = bencode(info)
        expected_btih = hashlib.sha1(expected_raw_info).hexdigest()

        outer = {
            b"announce": b"https://evil-unvalidated.example/announce",
            b"announce-list": [
                [b"https://tracker1.example/announce"],
                [b"udp://tracker2.example:6969/announce"],
            ],
            b"comment": b"untrusted comment",
            b"httpseeds": [b"http://127.0.0.1/seed"],
            b"info": info,
            b"nodes": [[b"10.0.0.1", 6881]],
            b"url-list": [b"http://169.254.169.254/latest/meta-data/"],
        }
        torrent_bytes = bencode(outer)

        parsed = parse_torrent_bytes(torrent_bytes)
        self.assertEqual(parsed.info, info)
        self.assertEqual(parsed.raw_info_bytes, expected_raw_info)
        self.assertEqual(parsed.infohash_hex, expected_btih)
        self.assertEqual(parsed.raw_announce, b"https://evil-unvalidated.example/announce")
        self.assertEqual(
            parsed.raw_announce_list,
            (
                (b"https://tracker1.example/announce",),
                (b"udp://tracker2.example:6969/announce",),
            ),
        )

        clean_trackers = [
            "https://tracker1.example/announce",
            "udp://tracker2.example:6969/announce",
        ]
        minimal_a = build_minimal_torrent(parsed.raw_info_bytes, clean_trackers)
        minimal_b = build_minimal_torrent(parsed.raw_info_bytes, clean_trackers)
        self.assertEqual(minimal_a, minimal_b)

        reparsed = parse_torrent_bytes(minimal_a)
        self.assertEqual(set(reparsed.root.keys()), {b"announce-list", b"info"})
        self.assertEqual(reparsed.raw_info_bytes, expected_raw_info)
        self.assertEqual(reparsed.infohash_hex, expected_btih)
        self.assertNotIn(b"url-list", reparsed.root)
        self.assertNotIn(b"httpseeds", reparsed.root)
        self.assertNotIn(b"nodes", reparsed.root)
        self.assertNotIn(b"announce", reparsed.root)
        self.assertEqual(
            reparsed.raw_announce_list,
            (
                (b"https://tracker1.example/announce",),
                (b"udp://tracker2.example:6969/announce",),
            ),
        )

    def test_multi_file_torrent_and_tiered_or_empty_announce_list(self) -> None:
        info = _sample_multi_file_info()
        expected_raw_info = bencode(info)
        expected_btih = hashlib.sha1(expected_raw_info).hexdigest()

        torrent_bytes = bencode({b"info": info})
        parsed = parse_torrent_bytes(torrent_bytes)
        self.assertEqual(parsed.infohash_hex, expected_btih)
        self.assertEqual(parsed.raw_info_bytes, expected_raw_info)
        self.assertIsNone(parsed.raw_announce)
        self.assertEqual(parsed.raw_announce_list, ())

        minimal_empty = build_minimal_torrent(parsed.raw_info_bytes, ())
        reparsed_empty = parse_torrent_bytes(minimal_empty)
        self.assertEqual(reparsed_empty.infohash_hex, expected_btih)
        self.assertEqual(reparsed_empty.root[b"announce-list"], [])

        minimal_tiered = build_minimal_torrent(
            parsed.raw_info_bytes,
            [[b"https://a.example/ann", "https://b.example/ann"], []],
        )
        reparsed_tiered = parse_torrent_bytes(minimal_tiered)
        self.assertEqual(reparsed_tiered.infohash_hex, expected_btih)
        self.assertEqual(
            reparsed_tiered.raw_announce_list,
            ((b"https://a.example/ann", b"https://b.example/ann"),),
        )

    def test_error_and_report_serialization_envelopes(self) -> None:
        err = BencodeError("bad input", code="bencode_test", details={"offset": 4})
        self.assertEqual(
            err.to_dict(),
            {"code": "bencode_test", "message": "bad input", "details": {"offset": 4}},
        )

        policy = PolicyConfig()
        report = QuarantineReport(
            schema_version=SCHEMA_VERSION,
            job_id="tq-0123456789ab",
            mode="verify-local",
            created_at_utc="2026-01-01T00:00:00Z",
            policy=policy.to_dict(),
            files=(
                FileReportEntry(
                    kind="mkv",
                    promoted_filename="sample.mkv",
                    raw_sha256="a" * 64,
                    clean_sha256="b" * 64,
                    raw_size_bytes=100,
                    clean_size_bytes=90,
                    decode_probes=(0.0, 5.0),
                ),
            ),
        )
        serialized = report.to_dict()
        self.assertEqual(serialized["schema_version"], 1)
        self.assertEqual(serialized["job_id"], "tq-0123456789ab")
        self.assertNotIn("preflight", serialized)
        self.assertEqual(serialized["files"][0]["decode_probes"], [0.0, 5.0])


class TestBencodeS2StrictRejections(unittest.TestCase):
    """S2: Resource caps, canonical int/length rules, truncation, key order."""

    def test_depth_cap_exact_and_exceeded(self) -> None:
        at_limit = b"l" * 32 + b"e" * 32
        decoded = bdecode(at_limit)
        self.assertIsInstance(decoded, list)

        over_limit_list = b"l" * 33 + b"e" * 33
        with self.assertRaises(BencodeError) as ctx:
            bdecode(over_limit_list)
        self.assertEqual(ctx.exception.code, "bencode_depth_exceeded")

        over_limit_dict = b"d1:a" * 33 + b"i1e" + b"e" * 33
        with self.assertRaises(BencodeError) as ctx2:
            bdecode(over_limit_dict)
        self.assertEqual(ctx2.exception.code, "bencode_depth_exceeded")

    def test_item_count_cap_exact_and_exceeded(self) -> None:
        # 1 list + 4 integers = 5 items
        payload = b"li1ei2ei3ei4ee"
        self.assertEqual(bdecode(payload, max_items=5), [1, 2, 3, 4])

        with self.assertRaises(BencodeError) as ctx:
            bdecode(payload, max_items=4)
        self.assertEqual(ctx.exception.code, "bencode_item_limit_exceeded")

    def test_size_cap_exact_and_exceeded(self) -> None:
        payload = b"4:test"
        self.assertEqual(bdecode(payload, max_bytes=len(payload)), b"test")

        with self.assertRaises(BencodeError) as ctx:
            bdecode(payload, max_bytes=len(payload) - 1)
        self.assertEqual(ctx.exception.code, "bencode_size_exceeded")

    def test_rejects_non_canonical_and_malformed_integers(self) -> None:
        bad_ints = [
            b"i01e",
            b"i00e",
            b"i-0e",
            b"i-01e",
            b"ie",
            b"i-e",
            b"i+1e",
            b"i1ae",
            b"i 1e",
            b"i1.0e",
        ]
        for raw in bad_ints:
            with self.subTest(raw=raw):
                with self.assertRaises(BencodeError):
                    bdecode(raw)

    def test_rejects_non_canonical_byte_string_lengths(self) -> None:
        for raw in (b"00:", b"01:a", b"05:hello", b"-1:a"):
            with self.subTest(raw=raw):
                with self.assertRaises(BencodeError):
                    bdecode(raw)

    def test_rejects_trailing_garbage(self) -> None:
        for raw in (b"i1eextra", b"de0:", b"2:ab ", b"le\x00"):
            with self.subTest(raw=raw):
                with self.assertRaises(BencodeError) as ctx:
                    bdecode(raw)
                self.assertEqual(ctx.exception.code, "bencode_trailing_bytes")

    def test_rejects_truncated_inputs(self) -> None:
        truncated = [
            b"",
            b"i123",
            b"5:abc",
            b"5",
            b"li1e",
            b"d1:ai1e",
            b"d1:a",
            b"d1:ae",
        ]
        for raw in truncated:
            with self.subTest(raw=raw):
                with self.assertRaises(BencodeError):
                    bdecode(raw)

    def test_rejects_unsorted_duplicate_and_non_byte_dict_keys(self) -> None:
        with self.assertRaises(BencodeError) as ctx_unsorted:
            bdecode(b"d1:bi1e1:ai2ee")
        self.assertEqual(ctx_unsorted.exception.code, "bencode_unsorted_keys")

        with self.assertRaises(BencodeError) as ctx_dup:
            bdecode(b"d1:ai1e1:ai2ee")
        self.assertEqual(ctx_dup.exception.code, "bencode_duplicate_key")

        for raw in (b"di1ei2ee", b"dle1:ae", b"dde1:ae"):
            with self.subTest(raw=raw):
                with self.assertRaises(BencodeError) as ctx_non_byte:
                    bdecode(raw)
                self.assertEqual(ctx_non_byte.exception.code, "bencode_non_byte_key")

    def test_parse_torrent_rejects_missing_or_non_dict_info(self) -> None:
        with self.assertRaises(BencodeError):
            parse_torrent_bytes(b"li1ee")
        with self.assertRaises(BencodeError):
            parse_torrent_bytes(b"d8:announce1:ae")
        with self.assertRaises(BencodeError):
            parse_torrent_bytes(b"d4:infoi1ee")

    def test_encode_and_minimal_builder_reject_invalid_inputs(self) -> None:
        for bad_val in (True, False, "str", 1.5, None, {"non_bytes_key": 1}):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(BencodeError):
                    bencode(bad_val)

        with self.assertRaises(BencodeError):
            build_minimal_torrent(b"li1ee", ())
        with self.assertRaises(BencodeError):
            build_minimal_torrent(b"d1:bi1e1:ai2ee", ())
        with self.assertRaises(BencodeError):
            build_minimal_torrent(b"d4:name1:ae", ["https://t.example/ann"], max_bytes=16)


if __name__ == "__main__":
    unittest.main()
