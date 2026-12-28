# Binary review evidence

Trusted intake fails closed when a skill inventory contains a non-UTF-8 blob, a NUL-bearing blob, or a file above the per-blob review limit, unless an identity-bound review record matches a completely inspected non-executable image. Unknown formats, executable magic, truncated headers and incomplete inspections remain `unreviewed_binary` or `unreviewed_budget`.

Reviewed is not security-certified. Recognition of an image header never authorizes installation or execution.

## What the evidence records

`scripts.intake_binary_evidence` inspects already-fetched, Git-identity-verified bytes. It records:

- SHA-256 and size
- content magic type (`png`, `jpeg`, `gif`, `webp`, `pe`, `elf`, `macho` or `unknown`)
- optional image header dimensions when a bounded parser succeeds
- declared filename extension as an untrusted hint, plus whether that hint matches the magic type
- inspection status: `header_parsed`, `magic_recognized`, `truncated_header`, `unknown_type`, `empty`, `over_budget`, `size_changed` or `truncated_read`

The inspector never executes the blob, never trusts the file extension as the type, and never treats a recognized image header as a safety certification.

Oversized inventory entries are not fetched. Intake records size and the applicable limit only. Local file inspection checks size before reading content, never loads unbounded input, and omits SHA-256 when the complete bounded bytes were not read.

## Reviewed binary path

`governance/reviewed-binaries.json` stores identity-bound reviews. A record matches only when all of the following are true:

- exact Git blob identity and SHA-256 of the inspected bytes
- recorded size, detected type and `header_parsed` status
- immutable source repository, commit and path
- reviewer identity, method, findings and decision `reviewed_non_executable`
- `security_certified` is false

The current inspection must independently reproduce a complete non-executable image header. A matching record changes the file status to `reviewed_binary`. That status completes static inspection. It is not a certification and does not by itself authorize publication or merge.

If the blob, content hash, format or inspection result changes, the record no longer matches and intake fails closed again.

## Inspection budgets

The standing limits are 640 KiB per reviewed blob, 3 MiB per skill inventory, 16 MiB aggregate inventory, 200 requests, a cooperative 120-second deadline and 16,384 aggregate file entries. These are the smallest sufficient increases for the previously blocked `#95` 300,304-byte PNG and `#174` 641,719-byte blob / 2,571,682-byte root inventory. Hard limits, bounded reads and fail-closed over-budget handling remain. Unlimited inspection is prohibited.

## Current real-world cases

- Contribution `#106` later moved to pin `37606bfa26c98c8729c207f325f52c15b2658908` and no longer contains `pup.webp`. That inventory is now text-only.
- Contribution `#95` pin `1fcaf35c5401d758d25f25d970d9588fcc489ee6` contains `examples/after.png` blob `e6895b3f0e552718941c4f8f00ea6863cb7d758f` (93,591 bytes, SHA-256 `f21f2dc3a1bc816e699482c8f91567991a633dfeb14945b28c86bfa3f28d78e5`) and `examples/before.png` blob `b87ee51de0a9045fda7fde0a55bd340e7977de2b` (300,304 bytes, SHA-256 `375d3bc5550e57051084994efdffc2bcb137445365342f6fdb9412cc91b36234`). Both PNG headers parsed at 1280x900. Identity-bound reviews are recorded in `governance/reviewed-binaries.json`. The assets are reviewed, not certified.
- Contribution `#174` pin `bd67db19ff0a5db48775593187c5254c8e90874e` uses repository-root `skill_path: "."`. The pinned tree has 67 blobs totaling 2,571,682 bytes. `index.json` (641,719 bytes) and `index.html` (557,599 bytes) are within the updated per-blob and per-skill budgets. Root layout alone does not authorize acceptance.

## Maintainer command

```sh
python -m scripts.intake_binary_evidence PATH --declared-path examples/after.png
```

The command stats a local regular file, returns over-budget evidence without reading oversized content, and prints structural evidence only after a complete bounded read. It does not fetch upstream content.
