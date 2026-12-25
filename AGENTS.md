# Hapa Crypto Node Agent Guide

<!-- HAPA_ECOSYSTEM_AGENT_CONTEXT_START -->
## Ecosystem stage and claim discipline

- Treat this repository's Hapa-facing work as **First Pass / Prototype Stage** unless the owning docs explicitly declare a narrower, evidence-backed maturity for the capability in scope. Never imply a general stability, compatibility, availability, support, or production-readiness guarantee.
- `Core` means important to current ecosystem operation, not production-ready. Preserve explicit local states such as released, verified, MVP, scaffold, deprecated, or archive/reference, and keep each claim bounded to its evidence.
- Use Hapa as an artist kit: apps/nodes are work surfaces or specialized paints, Cards/Decks are reusable swatches and recipes, agents are paintbrushes, and protocols keep the canvas attributable and reversible. Begin from the nearest existing app, Card, agent pattern, or protocol as a jump-off point; inspect it, adapt it, verify it, and write useful evidence back.
- Preserve origin ownership, custody, authority, privacy, licenses, upstream attribution, and lineage. Hapa presence or integration never transfers upstream ownership.
- The open invite to for-profit and nonprofit teams is exploratory. Do not imply partnership, endorsement, acceptance, compatibility, decentralization, funding, nonprofit status, commerce capability, or commercial terms without separate evidence and explicit human approval.
- Canonical guidance: `$HAPA_FRONT_DOOR_ROOT/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md` ([public copy](https://github.com/calderwong/hapa/blob/main/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md)).
<!-- HAPA_ECOSYSTEM_AGENT_CONTEXT_END -->

## Node Role

`hapa-crypto-node` is the local trust and cryptography boundary for Hapa. It provides loopback HTTP and Swift CLI surfaces for hashing, signing, verification, key generation, encryption, decryption, and key agreement so higher-level nodes do not each reimplement crypto primitives.

## Source Of Truth

- `Package.swift` defines the SwiftPM package, executable, library, and dependency graph.
- `Sources/HapaCrypto/` contains reusable CryptoKit-backed primitives.
- `Sources/hapa-crypto-node/` owns the CLI and Hummingbird server.
- `Tests/hapa-crypto-nodeTests/` covers core crypto behavior.
- `web/index.html` is the local dashboard and should stay static and dependency-light.
- `README.md` and `SECURITY.md` define operator-facing usage and publication safety.

## Safe Edit Boundaries

- Keep the default bind host on `127.0.0.1` and keep `/v1/*` bearer-token gated.
- Never commit `.node_token`, real private keys, symmetric keys, signatures tied to private material, `.env` files, or generated secret fixtures.
- Prefer adding endpoint tests before changing request/response shapes.
- Keep browser UI examples placeholder-only; do not paste live keys or tokens into docs.
- Treat command output containing private keys as sensitive even when it is generated locally for testing.
- Preserve Hapa Keys as the sole owner of `hapa-key:` signing material. The v2 facade may forward handles, bounded canonical JSON, and public receipt metadata only; never add a material-fetch, debug echo, raw-key fallback, or upstream-token disclosure path.
- Preserve Hapa Keys as the sole owner of `hapa-data-key:` evidence material. The v2 facade may forward exact handles, run/principal/classification-bound canonical AAD, bounded plaintext/ciphertext operations, and public lifecycle receipts; never add data-key export, backup, debug echo, or a Red Team raw-key fallback.
- Keep Hapa Keys dependency URLs loopback-only and preserve local validation of handle shape, canonical Base64/JSON, the 64 KiB limit, identity/purpose metadata, and signatures.

## Hapa Connectivity

- Reads requests from local Hapa nodes that need trust, identity, provenance, or payload protection.
- Produces signatures, hashes, encrypted payloads, public keys, and verification responses for downstream nodes.
- Related nodes: `hapa-keys-node`, `hapa-telemetry-node`, `hapa-lance-node`, `hapa_second_brain`, and the Hapa wiki node notes.
- Heavy or durable relation records belong in `hapa-vault`; this repo should keep only source, tests, docs, and tiny fixtures.

## Completion Commit Protocol

- A source or documentation task is not complete until its intended changes are verified and recorded in a focused commit.
- Before committing, inspect the worktree and staged diff, then stage only the files intended for the task.
- Never commit credentials, runtime databases, logs, generated media, build outputs, private payloads, or workstation-specific absolute paths.
- Use a focused commit message, preserve the repository's configured identity, and never rewrite global Git identity settings.
- Push what you commit, at once. Code and documentation always sync to this repository's home on GitHub, public or private, and nobody asks Calder about it. Data that a running copy made follows `.hapa/sync.json`; without a rule it stays. Keys never go. Never force. The rule: [Code, documentation and data](https://github.com/calderwong/hapa/blob/main/docs/CODE_DOCS_AND_DATA.md).
- If required verification fails, the task is not complete: keep the failure visible and report the blocker.

## Verification

```bash
swift build
swift test
swift run hapa-crypto-node serve --port 8736 --cwd ${HAPA_NODE_ROOT}
curl http://127.0.0.1:8736/health
```

Before publication, run a repo-level secret and size scan, then verify no tracked runtime token or generated build artifact is present.


## New Application Build Gate

Whenever an agent picks up, resumes, or receives a handoff for a new application build task, it MUST complete this gate before implementation:

1. Re-read `$HAPA_FRONT_DOOR_ROOT/docs/HAPA_PROTOCOL_STANDARDS.md` on every pickup, resume, or handoff; a prior task review does not carry forward.
2. Confirm the intended app root and repository boundary. Every new standalone app MUST be initialized as its own Git repository before implementation files are created. If the app intentionally belongs in a monorepo, verify that the app path is tracked by that repository before implementation; do not create an accidental nested repository.
3. Inspect `git status --short --branch`, then establish or update the app README and `AGENTS.md` so Hapa standards remain visible inside the repository.
4. Record the standards review and verified repository root in the task, handoff, session note, or append-only board evidence.
