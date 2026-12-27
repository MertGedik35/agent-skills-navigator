# Privacy finding context

Recognized privacy signals in skill inventory or catalog metadata remain fail-closed. A privacy block is not eligible for the owner digest exception. This document describes additional review context only. It does not suppress findings, add path exemptions, or authorize publication or merge.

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

Loopback or reserved documentation hosts can indicate a synthetic negative test. They can also hide a reused real secret in fixture text. Context labels are investigation aids, not a determination that the finding is a false positive.

## Current real-world case

Contribution `#113` remains a draft. Pin `3d859ac421ee480e67b221dde5582ca0cf659fba` and later source `00dfa4a57529c31b68f4822221813be49f9d9927` still contain `scripts/check.test.mjs` blob `1d416e7dc0c53e86db140897cb542f256f82affc`. Line 13 matches `credential-url`. The fixture uses a quoted URL trick: userinfo contains a loopback literal and the parsed host is the reserved documentation name `example.invalid`. Line 17 is an operational `unapproved-transmission` signal, not a privacy-rule ID. Intake remains blocked by `privacy_review_required`.

Contribution `#174` pin `bd67db19ff0a5db48775593187c5254c8e90874e` is a separate root-manifest inventory. Independent scanning found one `credential-url` match in a test fixture. Context labels include `reserved-documentation-host` and `userinfo-present`. The matched value is not published. A reserved documentation host is investigation context, not clearance. The same pin also fails `unreviewed_budget`. Privacy blocks remain ineligible for owner digest exception.

## Policy boundary

Automatically clearing privacy findings, exempting test paths, or allowing an owner digest to override a privacy block would weaken the current fail-closed rule in `docs/acceptance-policy.md` and `docs/supply-chain-threat-model.md`. Any such change requires explicit owner approval, threat-model revision, regression tests and a migration plan. Until then, context evidence must not publish or merge `#113`.

## Maintainer command

```sh
python -m scripts.intake_privacy_context PATH
```

The command reads a local UTF-8 file and prints redacted context. It does not fetch upstream content.
