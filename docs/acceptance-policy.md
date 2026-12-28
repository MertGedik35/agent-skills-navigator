# Risk-based contributor acceptance

This policy reduces repeated manual bookkeeping. It does not weaken digest binding, trusted-base execution, least privilege, attribution, evidence history, or the separation of publication and merge.

Classification never sets `publication_authorized` or `merge_authorized`. Routine classification alone is never sufficient for acceptance. Catalog inclusion is not installation authorization, execution authorization or security certification.

## Versioned standing policy

The machine-readable record is [`governance/acceptance-policy.json`](../governance/acceptance-policy.json). Policy identity, enablement, revocation, emergency disable, gate flags and CI job names are versioned there. Authorization receipts bind `policy_id` and the SHA-256 of that file. The active identity is `routine-acceptance-v2`.

Emergency disable:

- set `enabled` to `false`, `revoked` to `true`, or `emergency_disable` to `true` in the policy record on `main`
- or set the repository variable `ACCEPTANCE_AUTOMATION` to `disabled`

Revoke a contribution or digest by adding it to `revoked_prs` or `revoked_digests`. Pull request 137 remains revoked while the submitted pin is missing an imported module and the license attribution is unresolved. A later source-head change, reviewed-content change, report change, candidate-file change or applicable policy change invalidates outstanding digests. A `main` advance still requires a fresh catalog candidate because generated files bind current `main`. Unchanged upstream blob identities and matching identity-bound review records do not require repeating binary or privacy human review. Fresh routine decisions may be authorized by this standing policy after reinspection. Stale digests are never reused.

## Classes

Trusted intake emits a public-safe `acceptance_class` with rule IDs only:

| Class | Meaning | Policy action |
|---|---|---|
| `routine` | Add-only catalog inspection completed, license candidates exist, and remaining operational findings are accurately disclosed attributes such as paid services, authentication, optional installation, local writes, executable text files or third-party processing | Eligible for the publication gate and, separately, the merge gate after every mandatory check passes |
| `elevated` | Inspection completed, but mutable instruction URLs were found | Explicit human review; automation does not publish or merge |
| `exceptional` | Unknown license, incomplete static review, remote installer, apparent authority override, privileged shell, mutable dependency or unapproved transmission | Explicit human review; do not treat a green scan as acceptance |
| `blocked` | Inspection failed closed, including unresolved privacy findings, unreviewed binaries, unknown formats, executable magic, incomplete inspection or exhausted budgets | Investigate; do not publish |

Mentioning pricing or a free tier does not establish a paid operation. Mentioning an API does not establish credential transfer. Genuine paid, credential, install and write requirements remain visible in `signal_rules`. Optional installation is not treated as mandatory installation. Standalone skill files are not assigned unrelated repository-wide behavior without inventory evidence.

A privacy finding remains blocked until an identity-bound contextual review records synthetic or non-sensitive provenance for the exact blob. Test directories, filenames, reserved hosts and fixture labels are never automatic exemptions. Genuine credentials, private data and unresolved privacy findings stay blocked. A reviewed privacy finding is not eligible merely because an owner digest exists.

Reviewed non-executable image assets may complete inspection when a bounded, identity-bound review matches the exact blob, size, format and structural findings. Reviewed is not certified. Unknown formats, executable content, suspicious structures and incomplete inspections remain fail-closed. Binary content is never executed.

Zero signals are not a safety certification. Runtime behavior remains unverified. License candidates still require interpretation.

## Separate gates

1. **Read-only intake** inspects eligible pull requests with trusted `main` code. It never checks out or executes contributor code, never publishes, and never merges. Automatic intake uses `pull_request_target` and therefore requires the scoped GitHub Actions event policy described in [Maintainer contribution intake](contributor-intake.md).
2. **Publication gate** reinspects, recomputes classification from the trusted report, binds a fresh decision digest, and may publish a maintainer candidate only for a current `routine` receipt.
3. **Merge gate** is independent. It requires the publication receipt, exact candidate CI, native pull-request CI, provenance, generated-file regeneration, evidence-history preservation, live identities and an active merge flag. At most one catalog candidate is merged per run.

Owner `workflow_dispatch` publication remains available for elevated and exceptional contributions after explicit digest review. That path still does not merge.

## What automation may do

- Inspect, regenerate, classify, refresh after base drift, retry provider pauses, and verify exact candidate CI
- Open read-only intake automatically for eligible non-draft contributor pull requests targeting `main`
- Prepare and publish routine candidates in a bounded batch against one `main` SHA, oldest waiting fork first
- Honor owner dispatch of the standing-policy workflow as the publication gate, not as the separate digest-approval publication path
- Merge one routine candidate only after the separate merge gate succeeds
- Keep original contributor pull requests, attribution and evidence history
- Emit machine-readable authorization receipts and audit artifacts

## What automation may not do

- Treat classification as publication or merge authorization
- Enable unconditional GitHub auto-merge
- Reuse a digest after source head, reviewed content, report, candidate files or applicable policy change
- Publish or merge elevated, exceptional or blocked contributions
- Write to an unrelated contributor fork
- Execute upstream skill instructions
- Contact contributors
- Treat catalog inclusion as a security certification

## Sequential merges

Publish and verify candidates against one `main` SHA. Merge at most one catalog candidate, wait for `main` CI, then refresh remaining contributions. Do not reuse a digest from the previous base. A merge performed with `GITHUB_TOKEN` does not emit a `push` event, so the merge job dispatches **Catalog checks** and **Refresh stale intake decisions** on `main` after a confirmed merge.

## Human review

Elevated and exceptional contributions stay on the owner digest path. Unresolved blocked contributions remain fail-closed. Maintainers can group receipts with `python -m scripts.intake_review_packet`. See [Maintainer contribution intake](contributor-intake.md), [Binary review evidence](binary-review-evidence.md) and [Privacy finding context](privacy-finding-context.md).
