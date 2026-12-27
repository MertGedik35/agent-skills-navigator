"""Compare reviewed source identities without reusing stale publication digests."""
from .revision_source import checked_sha


def inventory_identity(files):
    if not isinstance(files, list):
        raise ValueError("Inventory identity requires a file list")
    identity = []
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("Invalid inventory entry")
        identity.append((entry.get("path"), checked_sha(entry.get("blob")), entry.get("size")))
    return tuple(identity)


def source_review_equivalent(previous_files, current_files):
    """True when blob identities are unchanged. Catalog publication still rebinds main."""
    return inventory_identity(previous_files) == inventory_identity(current_files)
