"""Bounded intake inspection limits. Hard caps remain fail-closed."""

# Smallest sufficient increases for currently blocked legitimate inventories:
# #95 before.png is 300,304 bytes; #174 index.json is 641,719 bytes and the
# root inventory is 2,571,682 bytes. Aggregate 16 MiB and request/time limits
# are unchanged.
MAX_BLOB_BYTES = 640 * 1024
MAX_TOTAL_BYTES = 3 * 1024 * 1024
MAX_INSPECT_BYTES = MAX_BLOB_BYTES
MAX_INTAKE_REVIEW_BYTES = 16 * 1024 * 1024
MAX_INTAKE_ENTRIES = 16384
