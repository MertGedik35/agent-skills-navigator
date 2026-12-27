"""Identity-bound binary and privacy review records. Never execute content."""
import hashlib
import json
import re
from pathlib import Path

from .revision_source import checked_sha

ROOT = Path(__file__).resolve().parents[1]
BINARY_PATH = ROOT / "governance" / "reviewed-binaries.json"
PRIVACY_PATH = ROOT / "governance" / "reviewed-privacy.json"
SCHEMA_VERSION = "1.0.0"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_TYPES = frozenset({"png", "jpeg", "gif", "webp"})
BINARY_DECISION = "reviewed_non_executable"
PRIVACY_DECISIONS = frozenset({"contextual_false_positive", "synthetic_non_sensitive"})
SECRETISH = re.compile(
    r"(?:https?://[^\s/@:]+:[^\s/@]+@)|(?:gh[pousr]_[A-Za-z0-9]{20,})|"
    r"(?:-----BEGIN )|(?:AKIA[A-Z0-9]{16})",
    re.I,
)
MAX_RECORDS = 256
MAX_TEXT = 500


def _load(path):
    raw = Path(path).read_bytes()
    if not raw or len(raw) > 64 * 1024:
        raise ValueError("Review registry exceeds budget")
    payload = json.loads(raw.decode("utf-8"))
    if (not isinstance(payload, dict) or set(payload) != {"schema_version", "records"}
            or payload["schema_version"] != SCHEMA_VERSION
            or not isinstance(payload["records"], list)
            or len(payload["records"]) > MAX_RECORDS):
        raise ValueError("Invalid review registry")
    return payload["records"]


def _text(value, field):
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT:
        raise ValueError("Invalid review " + field)
    if SECRETISH.search(value):
        raise ValueError("Review record must not contain matched sensitive values")
    return value


def _sha256(value):
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError("Invalid review content hash")
    return value


def load_binary_reviews(path=BINARY_PATH):
    records = []
    seen = set()
    expected = {
        "git_blob", "sha256", "size", "detected_type", "inspection_status",
        "source_repository", "source_commit", "path", "reviewer", "method",
        "findings", "decision", "security_certified",
    }
    for record in _load(path):
        if not isinstance(record, dict) or set(record) != expected:
            raise ValueError("Invalid binary review record")
        blob = checked_sha(record["git_blob"])
        digest = _sha256(record["sha256"])
        if blob in seen:
            raise ValueError("Duplicate binary review identity")
        seen.add(blob)
        if (type(record["size"]) is not int or record["size"] < 1
                or record["detected_type"] not in IMAGE_TYPES
                or record["inspection_status"] != "header_parsed"
                or record["decision"] != BINARY_DECISION
                or record["security_certified"] is not False):
            raise ValueError("Binary review is incomplete or certified")
        records.append({
            "git_blob": blob,
            "sha256": digest,
            "size": record["size"],
            "detected_type": record["detected_type"],
            "inspection_status": record["inspection_status"],
            "source_repository": _text(record["source_repository"], "source"),
            "source_commit": checked_sha(record["source_commit"]),
            "path": _text(record["path"], "path"),
            "reviewer": _text(record["reviewer"], "reviewer"),
            "method": _text(record["method"], "method"),
            "findings": _text(record["findings"], "findings"),
            "decision": BINARY_DECISION,
            "security_certified": False,
        })
    return records


def load_privacy_reviews(path=PRIVACY_PATH):
    records = []
    seen = set()
    expected = {
        "git_blob", "sha256", "rules", "finding_count", "context_labels",
        "provenance", "redacted_evidence", "source_repository", "source_commit",
        "path", "reviewer", "method", "decision",
    }
    for record in _load(path):
        if not isinstance(record, dict) or set(record) != expected:
            raise ValueError("Invalid privacy review record")
        blob = checked_sha(record["git_blob"])
        digest = _sha256(record["sha256"])
        if blob in seen:
            raise ValueError("Duplicate privacy review identity")
        seen.add(blob)
        rules = record["rules"]
        labels = record["context_labels"]
        if (not isinstance(rules, list) or not rules or len(rules) > 16
                or any(not isinstance(rule, str) or not rule for rule in rules)
                or len(rules) != len(set(rules))
                or type(record["finding_count"]) is not int
                or record["finding_count"] < 1
                or not isinstance(labels, list) or not labels
                or any(not isinstance(label, str) or not label for label in labels)
                or record["decision"] not in PRIVACY_DECISIONS):
            raise ValueError("Privacy review is incomplete")
        records.append({
            "git_blob": blob,
            "sha256": digest,
            "rules": sorted(rules),
            "finding_count": record["finding_count"],
            "context_labels": sorted(labels),
            "provenance": _text(record["provenance"], "provenance"),
            "redacted_evidence": _text(record["redacted_evidence"], "evidence"),
            "source_repository": _text(record["source_repository"], "source"),
            "source_commit": checked_sha(record["source_commit"]),
            "path": _text(record["path"], "path"),
            "reviewer": _text(record["reviewer"], "reviewer"),
            "method": _text(record["method"], "method"),
            "decision": record["decision"],
        })
    return records


def content_sha256(raw):
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("Review identity requires bytes")
    return hashlib.sha256(bytes(raw)).hexdigest()


def matching_binary_review(entry, evidence, records=None):
    if records is None:
        records = load_binary_reviews()
    if (not isinstance(evidence, dict) or evidence.get("executable_magic") is True
            or evidence.get("detected_type") not in IMAGE_TYPES
            or evidence.get("inspection_status") != "header_parsed"
            or "sha256" not in evidence):
        return None
    blob = entry.get("blob")
    for record in records:
        if (record["git_blob"] == blob
                and record["sha256"] == evidence["sha256"]
                and record["size"] == evidence.get("size")
                and record["detected_type"] == evidence["detected_type"]
                and record["inspection_status"] == evidence["inspection_status"]):
            return record
    return None


def matching_privacy_review(entry, raw, findings, context, records=None):
    if records is None:
        records = load_privacy_reviews()
    if not findings or not isinstance(context, dict):
        return None
    digest = content_sha256(raw)
    rules = sorted({item["rule"] for item in findings if isinstance(item, dict)})
    labels = sorted({
        label
        for finding in context.get("findings") or []
        if isinstance(finding, dict)
        for label in finding.get("context_labels") or []
        if isinstance(label, str)
    })
    blob = entry.get("blob")
    for record in records:
        if (record["git_blob"] == blob
                and record["sha256"] == digest
                and record["finding_count"] == len(findings)
                and record["rules"] == rules
                and set(record["context_labels"]) <= set(labels)):
            return record
    return None


def public_binary_review(record):
    return {
        "decision": record["decision"],
        "method": record["method"],
        "reviewer": record["reviewer"],
        "security_certified": False,
        "publication_authorized": False,
        "acceptance_effect": "reviewed_not_certified",
    }


def public_privacy_review(record):
    return {
        "decision": record["decision"],
        "method": record["method"],
        "reviewer": record["reviewer"],
        "provenance": record["provenance"],
        "redacted_evidence": record["redacted_evidence"],
        "publication_authorized": False,
        "acceptance_effect": "reviewed_not_certified",
    }
