"""Identity-bound review records; unreviewed content stays fail-closed."""
import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.intake_acceptance import classify_report
from scripts.intake_approval import approval_payload
from scripts.intake_budgets import MAX_BLOB_BYTES, MAX_TOTAL_BYTES
from scripts.intake_review import review_inventory
from scripts.intake_review_equivalence import source_review_equivalent
from scripts.intake_review_records import (
    load_binary_reviews, load_privacy_reviews, matching_binary_review,
    matching_privacy_review)
from scripts.intake_summary import public_summary

PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR"
    b"\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde"
)
FIXTURE = (
    "await assert.rejects(check(send,null,{localOrigin:"
    "'http://user:fixture@127.0.0.1/report'}));\n"
)


def blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def reviewed(raw, path="examples/after.png"):
    sha = blob_sha(raw)
    return review_inventory("example/sample", [{
        "path": path, "blob": sha, "size": len(raw),
    }], lambda _: {"sha": sha, "size": len(raw), "encoding": "base64",
                    "content": base64.b64encode(raw).decode()})


def report(static):
    return {
        "status": "human_review_required",
        "base_sha": "a" * 40,
        "head_sha": "b" * 40,
        "reviews": [{
            "skill_id": "example/sample@skill",
            "licenses": {"status": "human_review_required",
                         "candidates": [{"path": "LICENSE"}]},
            "static": static,
        }],
    }


class ReviewRecordTests(unittest.TestCase):
    def test_budgets_cover_blocked_cases_without_removing_hard_limits(self):
        self.assertGreaterEqual(MAX_BLOB_BYTES, 641719)
        self.assertGreaterEqual(MAX_TOTAL_BYTES, 2571682)
        self.assertEqual(MAX_BLOB_BYTES, 640 * 1024)
        self.assertEqual(MAX_TOTAL_BYTES, 3 * 1024 * 1024)
        self.assertLessEqual(MAX_BLOB_BYTES, 1024 * 1024)
        self.assertLessEqual(MAX_TOTAL_BYTES, 4 * 1024 * 1024)

    def test_committed_registries_are_valid_and_unmatched_binaries_fail_closed(self):
        binaries = load_binary_reviews()
        privacy = load_privacy_reviews()
        self.assertGreaterEqual(len(binaries), 2)
        self.assertGreaterEqual(len(privacy), 2)
        self.assertTrue(all(record["security_certified"] is False for record in binaries))
        static = reviewed(PNG_1X1)
        self.assertEqual(static["files"][0]["status"], "unreviewed_binary")

    def test_matching_image_review_is_complete_but_not_certified(self):
        sha = blob_sha(PNG_1X1)
        record = {
            "git_blob": sha,
            "sha256": hashlib.sha256(PNG_1X1).hexdigest(),
            "size": len(PNG_1X1),
            "detected_type": "png",
            "inspection_status": "header_parsed",
            "source_repository": "example/sample",
            "source_commit": "c" * 40,
            "path": "examples/after.png",
            "reviewer": "MertGedik35",
            "method": "bounded-header-inspection",
            "findings": "PNG header parsed; content was not executed",
            "decision": "reviewed_non_executable",
            "security_certified": False,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reviewed-binaries.json"
            path.write_text(json.dumps({"schema_version": "1.0.0", "records": [record]}),
                            encoding="utf-8")
            records = load_binary_reviews(path)
        with patch("scripts.intake_review.matching_binary_review",
                   side_effect=lambda entry, evidence: matching_binary_review(
                       entry, evidence, records)):
            static = reviewed(PNG_1X1)
        item = static["files"][0]
        self.assertEqual(item["status"], "reviewed_binary")
        self.assertFalse(item["binary_review"]["security_certified"])
        classified = classify_report(report(static))
        self.assertEqual(classified["acceptance_class"], "routine")
        self.assertEqual(item["signals"], [])
        summary = public_summary({"report": dict(report(static), status="blocked")})
        self.assertNotIn("examples/after.png", json.dumps(summary))

    def test_executable_or_unknown_binary_cannot_use_image_review(self):
        evidence = {
            "sha256": "a" * 64, "size": 18, "detected_type": "pe",
            "inspection_status": "magic_recognized", "executable_magic": True,
        }
        self.assertIsNone(matching_binary_review({"blob": "b" * 40}, evidence, [{
            "git_blob": "b" * 40, "sha256": "a" * 64, "size": 18,
            "detected_type": "png", "inspection_status": "header_parsed",
        }]))
        static = reviewed(b"MZ" + b"\x00" * 16, path="tool.exe")
        self.assertEqual(static["files"][0]["status"], "unreviewed_binary")

    def test_privacy_review_requires_exact_blob_and_never_trusts_path(self):
        raw = FIXTURE.encode()
        sha = blob_sha(raw)
        blocked = reviewed(raw, path="scripts/check.test.mjs")
        self.assertEqual(blocked["files"][0]["status"], "privacy_review_required")
        record = {
            "git_blob": sha,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "rules": ["credential-url"],
            "finding_count": 1,
            "context_labels": ["finding-retained", "loopback-host", "userinfo-present"],
            "provenance": "synthetic negative fixture with loopback userinfo",
            "redacted_evidence": "credential-url on one fixture line; matched value omitted",
            "source_repository": "example/sample",
            "source_commit": "c" * 40,
            "path": "scripts/check.test.mjs",
            "reviewer": "MertGedik35",
            "method": "contextual-privacy-review",
            "decision": "synthetic_non_sensitive",
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reviewed-privacy.json"
            path.write_text(json.dumps({"schema_version": "1.0.0", "records": [record]}),
                            encoding="utf-8")
            records = load_privacy_reviews(path)
        with patch("scripts.intake_review.matching_privacy_review",
                   side_effect=lambda entry, content, findings, context: matching_privacy_review(
                       entry, content, findings, context, records)):
            static = reviewed(raw, path="scripts/check.test.mjs")
        self.assertEqual(static["files"][0]["status"], "privacy_reviewed")
        classified = classify_report(report(static))
        self.assertEqual(classified["acceptance_class"], "routine")
        approval_payload(report(static), {"skills.json": "{}"})
        leaked = reviewed(b"Use https://alice:s3cret-value@payments.example.net/v1\n",
                          path="scripts/check.test.mjs")
        self.assertEqual(leaked["files"][0]["status"], "privacy_review_required")
        self.assertNotIn("s3cret-value", json.dumps(static))

    def test_review_record_rejects_matched_secret_text(self):
        record = {
            "git_blob": "a" * 40,
            "sha256": "b" * 64,
            "rules": ["credential-url"],
            "finding_count": 1,
            "context_labels": ["finding-retained"],
            "provenance": "synthetic",
            "redacted_evidence": "https://user:secret@example.invalid/x",
            "source_repository": "example/sample",
            "source_commit": "c" * 40,
            "path": "scripts/check.test.mjs",
            "reviewer": "MertGedik35",
            "method": "contextual-privacy-review",
            "decision": "synthetic_non_sensitive",
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reviewed-privacy.json"
            path.write_text(json.dumps({"schema_version": "1.0.0", "records": [record]}),
                            encoding="utf-8")
            with self.assertRaises(ValueError):
                load_privacy_reviews(path)

    def test_unchanged_blob_identities_are_equivalent(self):
        files = [{"path": "SKILL.md", "blob": "a" * 40, "size": 12}]
        self.assertTrue(source_review_equivalent(files, list(files)))
        changed = [{"path": "SKILL.md", "blob": "b" * 40, "size": 12}]
        self.assertFalse(source_review_equivalent(files, changed))


if __name__ == "__main__":
    unittest.main()
