# Binary review evidence

Trusted intake currently fails closed when a skill inventory contains a non-UTF-8 blob, a NUL-bearing blob, or a file above the 256 KiB per-blob review limit. Those outcomes remain `unreviewed_binary` or `unreviewed_budget`. This document describes additional review evidence only. It does not change acceptance class, publication or merge authority.

## What the evidence records

`scripts.intake_binary_evidence` inspects already-fetched, Git-identity-verified bytes. It records:

- SHA-256 and size
- content magic type (`png`, `jpeg`, `gif`, `webp`, `pe`, `elf`, `macho` or `unknown`)
- optional image header dimensions when a bounded parser succeeds
- declared filename extension as an untrusted hint, plus whether that hint matches the magic type
- inspection status: `header_parsed`, `magic_recognized`, `truncated_header`, `unknown_type`, `empty`, `over_budget`, `size_changed` or `truncated_read`

The inspector never executes the blob, never trusts the file extension as the type, and never treats a recognized image header as a safety certification. `publication_authorized` stays false and `acceptance_effect` stays `none`.

Oversized inventory entries are not fetched. Intake records size and the applicable limit only. Local file inspection checks size before reading content, never loads unbounded input, and omits SHA-256 when the complete bounded bytes were not read.

## Current real-world cases

These observations are review evidence, not acceptance:

- Contribution `#106` later moved to pin `37606bfa26c98c8729c207f325f52c15b2658908` and no longer contains `pup.webp`. That inventory is now text-only. The earlier pin `cdd3eca985614877cfb59f0d41da35d06836da11` remains the historical binary case: `skills/itwalks/examples/pup/pup.webp` blob `7feb01a7fddbbeb3824075eb1508ce9ec575c05b` (8,010 bytes). Bounded inspection could identify WebP magic and header fields, but intake stayed blocked by `unreviewed_binary`. Removing the unused image was a contributor source change, not a policy change.
- Contribution `#95` pin `1fcaf35c5401d758d25f25d970d9588fcc489ee6` contains `examples/after.png` blob `e6895b3f0e552718941c4f8f00ea6863cb7d758f` (93,591 bytes) and `examples/before.png` blob `b87ee51de0a9045fda7fde0a55bd340e7977de2b` (300,304 bytes). The second file exceeds the 256 KiB review limit. Binary evidence cannot complete that inventory while the budget rule remains in force.
- Contribution `#174` pin `bd67db19ff0a5db48775593187c5254c8e90874e` uses repository-root `skill_path: "."`. The pinned tree has 67 blobs totaling 2,571,682 bytes. `index.json` (641,719 bytes) and `index.html` (557,599 bytes) each exceed the 256 KiB per-blob limit, and the inventory also exceeds the 2 MiB skill budget. Oversized blobs are not fetched. Root layout alone does not authorize acceptance.

## Policy boundary

Changing `unreviewed_binary` or `unreviewed_budget` from fail-closed blockers into a reviewed or exceptional path would be a new acceptance authority. That requires an explicit owner-approved policy amendment, migration notes, regression tests and revocation rules. Until then, recognized image evidence must not publish or merge a contribution.

## Maintainer command

```sh
python -m scripts.intake_binary_evidence PATH --declared-path examples/after.png
```

The command stats a local regular file, returns over-budget evidence without reading oversized content, and prints structural evidence only after a complete bounded read. It does not fetch upstream content.
