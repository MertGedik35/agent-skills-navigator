# Compatibility metadata

The catalog's existing compatibility string preserves upstream declarations. It is not a verified support matrix. Do not infer supported hosts, models or versions from a missing declaration.

Observed compatibility is represented by revision-bound evaluation records. Installation, activation and functional observations are distinct. Manual application does not establish native host support.

Environment fields include host and version, model and version, OS and tools. Optional details include OS version, architecture, runtime and runtime version, and a non-sensitive permission profile. Use null or omit unknown optional details. Never include credentials or private configuration. Host and model identifiers are open strings, not a vendor allowlist.

A passing observation applies only to the recorded revision, environment, method and task. A failure is not proof of universal incompatibility. Missing observations mean unknown. Do not collapse conflicting observations into a quality score.

For exact revision evidence, use scripts/query_evidence.py. Compare runs with scripts/compare_evidence.py only when the recorded conditions support comparison. Additional environment fields may make previously comparable runs incomparable; missing details must not be interpreted as proof of equivalence.

Structured publisher declarations and automated host compatibility certification are not yet implemented. No particular provider or runtime is required.

## Source-observed requirements: experimental data contract

Keep source inspection separate from both publisher declarations and execution outcomes. The implemented optional requirements record identifies the qualified skill ID, pinned upstream commit and directory tree, observation date, reporter and affiliation. Each observation identifies a capability or dependency using an extensible string identifier, whether it is required or conditional, the condition when applicable, and the exact source-relative path and blob identity supporting the observation. Unknown requirements must not be represented as an empty verified set. Source observations must not be carried forward to a changed revision without review.

A consumer can compare observed requirements with its actual available capabilities and report satisfied, blocked or unknown for each requirement. This is a preflight result, not a functional evaluation. Conditional requirements only apply when their conditions are met; unknown conditions remain unknown. No provider allowlist, installer, dependency resolver or automatic execution is required. The experimental schema, registry, validator and selective index are implemented separately from the existing catalog compatibility string and evaluation registry.

The maintainer dogfooding trial in [PR #16](https://github.com/MertGedik35/awesome-agent-skills/pull/16#issuecomment-7871726967) provides concrete examples: parallel subagents for code review, bundled reference files and conditional skill dependencies for TDD, and invocation restrictions and local output capabilities for architecture review. These observations are not native activation evidence.

### Selective requirements lookup (experimental)

The index renderer supports an optional `requirements` array on individual skill entries. Missing arrays mean no recorded observations, not absence of requirements or confirmed compatibility. Consumers must match the observation commit and directory tree to the selected revision and evaluate conditional requirements against their actual host. Source paths are relative to the pinned skill directory. The registry remains authoritative. Use `evidence/index/routes.json` to locate the selected skill bucket; read `evidence/requirements.json` directly as a fallback. No client installation or hashing is required for that fallback.

### Optional offline shortlist comparison

```bash
python scripts/catalog.py compare --include-requirements mattpocock/skills@code-review getsentry/skills@code-review
```

The opt-in `requirements_evidence` map reads only the selected IDs' evidence buckets, checks the deterministic route and bucket digest against the local routing map, and matches the repository, path, pinned commit, manifest blob and directory tree. A digest check establishes consistency of that snapshot, not authenticity or safety of untrusted input. Reproduce from a reviewed checkout; CI validates the source registries and index. The map reports `recorded`, `unavailable` or `historical-or-unmatched`. Only matching observations are returned as current; multiple matching observations remain separate, and a conflicting directory identity fails closed. Required and conditional capabilities remain observations, not host assertions. The result always leaves `host_compatibility` unknown and `runtime_verified` false; the tool does not compute a quality score, grant authorization, resolve dependencies or execute anything. Collision/overlap warnings stay distinct from compatibility. Without the flag, compare retains its existing output.

Source-relative file paths must be canonical: no absolute paths, empty or dot segments, traversal, backslashes, drive/stream separators, percent-encoded aliases or control characters. CI additionally checks that previously committed requirement observations remain intact, using the same historical evidence check as revisions and evaluations.

## Incremental pinned manifest review — 2026-12-26

Based on catalog commit `671df76e64c2b26e15a676c1071db3db051dd000`. Chosen for high observed use, recent contributor acceptance and representative domains rather than an arbitrary coverage quota. Each of 12 existing pins was retrieved through GitHub's immutable file endpoint, Git-hashed locally against `verified_blob_sha`, and checked against its existing path-bound directory tree's regular `SKILL.md` entry. The appended observations are attached to those exact trees and source blobs. This batch reads manifest text only: supporting files, live service behavior/pricing, runtime, installation, native activation and functional outcomes have not been newly verified. No upstream code was executed, credentials used, billable request issued or pin advanced.

| Skill | New capability observations | Examples of observed scope |
| --- | ---: | --- |
| `heygen-com/hyperframes@hyperframes` | 8 | CLI launcher, account-linked telemetry and sign-in read, render tools |
| `heygen-com/hyperframes@hyperframes-cli` | 7 | Node.js version, FFmpeg, pinned unattended release, opt-out telemetry and cloud plan |
| `microsoft/azure-skills@azure-diagnostics` | 7 | Live-access-only Azure credentials/permission, CLI, MCP and optional AKS add-on; evidence-only is distinct |
| `vercel-labs/agent-browser@agent-browser` | 6 | CLI, shell, Chromium, optional npm/global install and authentication state |
| `vercel-labs/agent-skills@web-design-guidelines` | 4 | Bundled reference and local UI reads; network and command tools only for a deliberate update |
| `vercel-labs/skills@find-skills` | 4 | Leaderboard/source checks, conditional npx and global install |
| `wshobson/agents@godot-gdscript-patterns` | 2 | Godot 4 and GDScript for implementation, not an unconditional install requirement |
| `taskade/skills@taskade-launch-app` | 7 | Workspace tools, conditional connection/sign-in, copy/build approval and AI credits |
| `taskade/skills@taskade-api` | 11 | Live specs, authenticated HTTPS, write approval, conditional OAuth, credits and webhook plan |
| `al-global-org/martllm@uberllm` | 10 | API key, prepaid credit, third-party processing, account link, optional installer/configuration and mutable instructions |
| `tszones/heroui-editor@heroui-editor` | 10 | App dependency versions, package manager, source checkout Bun, mutable docs/CLI and conditional writes |
| `bereach-ai/linkedin-prospecting-skills@linkedin-outreach-method` | 7 | BeReach tools/data, LinkedIn connection and explicit send approval, conditional companion skill/memory writes |

Coverage at this snapshot: 17 distinct current-pin skills out of 243 (7.0%), up from 5 (2.1%); 83 new explicit capability observations, 112 total. The other 226 skills lack structured current-pin requirements; this does not imply no requirements. After later catalog admissions the same 17 current-pin records remain, and the catalog now has 246 skills, so structured current-pin coverage is 17/246. Those later admissions were not part of this static review batch. Even the 17 reviewed records may be incomplete. Usage, versions, cost and permissions describe what the pinned source states or clearly requires in a specified branch of its workflow, not independent live service guarantees. Existing catalog strings, metrics, pins and evaluation outcomes remain unchanged. Continue #5/#12 incrementally with supporting-file evidence, real host compatibility experiments and review of conflicting observations; avoid promoting static signals to verified host support.

## Incremental pinned source review — 2026-12-27

Based on catalog commit `ebdde706e74e02ea74bd3ed61e143a80ca293582` (247 skills). Two existing Anthropic document skills were reviewed at their current pins: `anthropics/skills@pdf` and `anthropics/skills@xlsx`. Manifests and the supporting files named by those manifests were retrieved through GitHub's immutable file endpoint and Git-hashed against the listed blob identities. The appended observations remain partial: they record source-stated runtimes, libraries, helper scripts and conditional tools. They do not establish host compatibility, installation success, native activation or functional outcomes. No upstream code was executed, credentials used, billable request issued or pin advanced. After this batch, structured current-pin coverage is 19 skills and 147 capability observations. Against the 247-skill catalog at `ebdde70`, that is 19/247. After `emilkowalski/skills@animation-vocabulary` was admitted, the catalog has 248 skills and current-pin coverage is 19/248; that admission did not add a requirements record. Skills without structured current-pin requirements remain unknown, not an empty requirement set.

## Incremental pinned source review — 2026-12-27 (Anthropic office, MCP, design and API skills)

Based on catalog commit `ad180f5803a5eebbd0d1138ec5cd1d572c390256` (253 skills). Six existing first-party skills were reviewed at their current catalog pins: `anthropics/skills@docx`, `anthropics/skills@pptx`, `anthropics/skills@webapp-testing`, `anthropics/skills@mcp-builder`, `anthropics/skills@frontend-design` and `anthropics/skills@claude-api`. Manifests and the supporting files named by those manifests were retrieved through GitHub's immutable file endpoint and Git-hashed against the listed blob identities. The catalog pin remains `c82f95bc9d46711013adb11f692bcd915f559ce0`; a later upstream default-branch commit was observed and was not used. The appended observations remain partial: they record source-stated runtimes, libraries, helper scripts, local browser use, mutable documentation URLs, screenshot review, API credentials and billable API use. They do not establish host compatibility, installation success, native activation or functional outcomes. No upstream code was executed, credentials used, billable request issued or pin advanced. After this batch, structured current-pin coverage is 25 skills and 196 capability observations. Against the 253-skill catalog at `ad180f5`, that is 25/253. Skills without structured current-pin requirements remain unknown, not an empty requirement set.

## Incremental pinned source review — 2026-12-27 (Sentry review skills, ask-emil and admitted gamedev skills)

Based on catalog commit `db4b3c98d692a31e32757bc5afd50d0748bec136` (256 skills). Eleven existing skills were reviewed at their current catalog pins: `getsentry/skills@code-review`, `getsentry/skills@find-bugs`, `getsentry/skills@security-review`, `getsentry/skills@agents-md`, `emilkowalski/skills@ask-emil`, `gamedev-skills/awesome-gamedev-agent-skills@camera-systems`, `gamedev-skills/awesome-gamedev-agent-skills@audio-design`, `gamedev-skills/awesome-gamedev-agent-skills@ai-behavior-trees-utility-ai`, `gamedev-skills/awesome-gamedev-agent-skills@game-ai`, `gamedev-skills/awesome-gamedev-agent-skills@game-ui-ux` and `gamedev-skills/awesome-gamedev-agent-skills@game-visuals`. Manifests and the supporting files named by those manifests were retrieved through GitHub's immutable file endpoint and Git-hashed against the listed blob identities. The Sentry pin remains `c6bfe453920f579a497019f3b03e8adbf182c32d`, the Emil pin remains `3ee2f065beba5b627beba0217d79d17b9c2a8423`, and the gamedev pin remains `2edd54a2af7234030770e862b155057df79988be`. The appended observations remain partial: they record source-stated file reads, Git and GitHub CLI use, host tools, sibling skill manifests, engine-specific examples, capture tools and bundled references. They do not establish host compatibility, installation success, native activation or functional outcomes. No upstream code was executed, credentials used, billable request issued or pin advanced. After this batch, structured current-pin coverage is 36 skills and 236 capability observations. Against the 256-skill catalog at `db4b3c9`, that is 36/256. Skills without structured current-pin requirements remain unknown, not an empty requirement set.
