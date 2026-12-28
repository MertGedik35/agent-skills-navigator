"""File-review completion statuses. Reviewed is not a security certification."""

COMPLETE_FILE_STATUSES = frozenset({
    "static_review",
    "reviewed_binary",
    "privacy_reviewed",
})


def file_review_complete(item):
    return isinstance(item, dict) and item.get("status") in COMPLETE_FILE_STATUSES
