"""Read-only blob verification and static review for intake inventory."""
import base64
import hashlib
from .revision_source import checked_sha, source_location
from .review_public_evidence import review_text
from .intake_static_signals import (
    descriptive_mentions, operational_signals, inspection_disclaimer)
from .intake_binary_evidence import budget_evidence, inspect_binary_bytes
from .intake_privacy_context import privacy_finding_context
from .intake_budgets import MAX_BLOB_BYTES, MAX_TOTAL_BYTES
from .intake_review_records import (
    matching_binary_review, matching_privacy_review,
    public_binary_review, public_privacy_review)

# Re-export the bounded limits used by existing callers and tests.
__all__ = ["MAX_BLOB_BYTES", "MAX_TOTAL_BYTES", "verified_blob", "review_inventory"]


def verified_blob(repository, sha, request, *, limit=MAX_BLOB_BYTES):
    repo, _ = source_location(repository, "inventory")
    sha = checked_sha(sha)
    obj = request("/repos/" + repo + "/git/blobs/" + sha)
    size = obj.get("size")
    if (obj.get("sha") != sha or obj.get("encoding") != "base64"
            or type(size) is not int or not 0 <= size <= limit):
        raise ValueError("Invalid or oversized blob response")
    encoded = obj["content"]
    if not isinstance(encoded, str) or len(encoded) > limit * 2 + 1024:
        raise ValueError("Oversized encoded blob")
    raw = base64.b64decode(encoded.replace("\n", "").replace("\r", ""), validate=True)
    header = ("blob %d\0" % len(raw)).encode("ascii")
    if len(raw) != size or hashlib.sha1(header + raw).hexdigest() != sha:
        raise ValueError("Blob content identity mismatch")
    return raw


def review_inventory(repository, files, request):
    """Report observed bytes and heuristic signals, not a safety certification."""
    results = []
    remaining = MAX_TOTAL_BYTES
    for entry in files:
        item = {"path": entry["path"], "blob": entry["blob"]}
        limit = min(MAX_BLOB_BYTES, remaining)
        if entry["size"] > limit:
            item["status"] = "unreviewed_budget"
            item["binary_evidence"] = budget_evidence(entry["size"], limit)
        else:
            raw = verified_blob(repository, entry["blob"], request, limit=limit)
            if len(raw) != entry["size"]:
                raise ValueError("Inventory size mismatch")
            remaining -= len(raw)
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                _binary_item(item, entry, raw)
            else:
                if "\x00" in decoded:
                    _binary_item(item, entry, raw)
                else:
                    privacy = review_text(decoded)
                    item["signals"] = (privacy + operational_signals(decoded, path=entry["path"])
                                       + descriptive_mentions(decoded))
                    if privacy:
                        item["privacy_context"] = privacy_finding_context(decoded)
                        review = matching_privacy_review(
                            entry, raw, privacy, item["privacy_context"])
                        if review is None:
                            item["status"] = "privacy_review_required"
                        else:
                            item["status"] = "privacy_reviewed"
                            item["privacy_review"] = public_privacy_review(review)
                    else:
                        item["status"] = "static_review"
                    if entry.get("executable_bit") is True:
                        item["signals"].append({"rule": "executable-file",
                                                "channel": "operational",
                                                "line": None, "pointer": None,
                                                "context": ["finding-retained",
                                                            "operational-requirement"]})
        results.append(item)
    result = inspection_disclaimer()
    result.update(files=results, bytes_reviewed=MAX_TOTAL_BYTES - remaining)
    return result


def _binary_item(item, entry, raw):
    evidence = inspect_binary_bytes(raw, declared_path=entry["path"])
    item["binary_evidence"] = evidence
    item["signals"] = []
    review = matching_binary_review(entry, evidence)
    if review is None:
        item["status"] = "unreviewed_binary"
        return
    item["status"] = "reviewed_binary"
    item["binary_review"] = public_binary_review(review)
