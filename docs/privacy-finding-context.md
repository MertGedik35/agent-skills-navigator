# Privacy finding context

Recognized privacy signals in skill inventory remain fail-closed until an identity-bound contextual review matches the exact blob. Catalog metadata privacy checks stay fail-closed. Context labels do not suppress findings, add path exemptions, or authorize publication or merge.

## What the context records

`scripts.intake_privacy_context` reuses the existing privacy scanner and, for `credential-url` findings, adds public-safe host-class labels:

- `finding-retained`
- `userinfo-present`
- `loopback-host` for validated IPv4 or IPv6 loopback literals
- `localhost-host` for the DNS name `localhost`
- `reserved-documentation-host`
- `non-reserved-host`
- `userinfo-loopback-literal` or `userinfo-localhost-literal`
- `unparsed-credential-url` or `unparsed-host`

Host classification uses validated IP parsing. DNS names that merely contain a loopback-looking prefix, such as `127.0.0.1.attacker.com`, are not treated as IP literals.

The report never includes the matched URL, userinfo, password or file path. A `*.test.mjs` or `tests/` path is not treated as trusted. The same credential-shaped URL remains a privacy finding in a skill manifest and in a test fixture.

Loopback or reserved documentation hosts can indicate a synthetic negative test. They can also hide a reused real secret in fixture text. Context labels are investigation aids. Clearance requires a recorded human review of the exact blob.

## Reviewed privacy path

`governance/reviewed-privacy.json` stores identity-bound reviews. A record matches only when all of the following are true:

- exact Git blob identity and SHA-256 of the current bytes
- the same privacy rule IDs and finding count
- recorded context labels still present
- documented synthetic or non-sensitive provenance
- redacted evidence that omits matched values
- reviewer identity, method and decision `synthetic_non_sensitive` or `contextual_false_positive`

A matching record changes the file status to `privacy_reviewed`. Findings stay attached to the private inspection report. Public receipts still omit paths and payloads. Genuine credentials, private data, non-reserved hosts without documented non-sensitive provenance, and any content change remain blocked.

Never automatically trust test directories, filenames, reserved hosts or fixture labels. Never publish matched credential-shaped values.

## Current real-world cases

Contribution `#113` remains a draft. Pin `3d859ac421ee480e67b221dde5582ca0cf659fba` contains `scripts/check.test.mjs` blob `1d416e7dc0c53e86db140897cb542f256f82affc` (SHA-256 `ac36815ebe170386949051358c084f1d2823b80af7cd3034e6c8fcb0b1dee5f9`). Line 13 matches `credential-url`. Context labels include `reserved-documentation-host`, `userinfo-loopback-literal` and `userinfo-present`. The fixture is a negative reject-path test. An identity-bound review is recorded in `governance/reviewed-privacy.json`. The matched value is not published. Line 17 remains an operational `unapproved-transmission` signal, not a privacy-rule ID. Draft status still blocks merge.

Contribution `#174` pin `bd67db19ff0a5db48775593187c5254c8e90874e` contains `test/pages.test.mjs` blob `632abc3fd7c93b8a1a37fa3bed36b299c6c49517` (SHA-256 `18ca5853dca36ca050dda0942cb8235b2f289dedc05679b61b4fbaa04d47ff50`). Context labels include `reserved-documentation-host` and `userinfo-present`. The fixture asserts that credential-bearing URLs are rejected. An identity-bound review is recorded. The matched value is not published. The corrected UTC verification date is not a privacy finding.

## Maintainer command

```sh
python -m scripts.intake_privacy_context PATH
```

The command reads a local UTF-8 file and prints redacted context. It does not fetch upstream content.
