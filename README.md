# Hapa Crypto Node

[Interface coverage and verification](docs/FEATURE_PARITY.md)

<!-- HAPA_ECOSYSTEM_CONTEXT_START -->
## Hapa ecosystem context

Unless this repository explicitly declares a narrower, evidence-backed maturity for a particular capability, treat its Hapa-facing work as **First Pass / Prototype Stage**. Interfaces and workflows may change. There is no general promise of stability, compatibility, uptime, production support, or fitness for a particular use. A label such as **Core** describes current ecosystem importance, not production readiness; a declared release, verified state, MVP, scaffold, or archive status applies only to the named surface and supporting evidence.

Use Hapa as an artist kit. Apps and nodes are work surfaces or specialized paints; Cards and Decks are reusable swatches, recipes, constraints, and remembered techniques; agents are paintbrushes that apply and combine them; Hapa protocols keep the canvas attributable, bounded, and reversible. Start from the closest existing app, Card, agent pattern, or protocol as a **jump-off point**, adapt that pre-existing wisdom to the new problem, verify the result, and preserve source ownership, custody, licenses, attribution, and lineage.

Calder welcomes **for-profit and nonprofit teams and organizations** to suggest a clearly attributed ecosystem presence, service integration, public-interest pilot, connector, Card/Deck, agent route, or future decentralized-commerce experiment. This is an open invitation to explore, not a promise of partnership, acceptance, compatibility, decentralization, funding, commerce capability, or commercial outcome. Canonical guidance: `$HAPA_FRONT_DOOR_ROOT/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md` ([public copy](https://github.com/calderwong/hapa/blob/main/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md)).
<!-- HAPA_ECOSYSTEM_CONTEXT_END -->

Swift-native cryptography and identity service for the Hapa.ai node ecosystem.

**If you arrived directly here:** For the full ecosystem map, quickstart, architecture, glossary, and how crypto fits the node fleet/operator picture, go to the **Hapa front door** first: `$HAPA_DESKTOP_ROOT/hapa/README.md` (new `NEW_AGENT_QUICKSTART.md`, `ECOSYSTEM_ARCHITECTURE.md`, `GLOSSARY.md`).

Verified from this repository on 2026-07-12:

- SwiftPM package name: `hapa-crypto-node`
- Products: executable `hapa-crypto-node`, library `HapaCrypto`
- Runtime stack: Swift 5.9+, macOS 14+, Hummingbird 2, Swift Argument Parser, CryptoKit
- Default bind address: `127.0.0.1`
- Default port: `8736`
- Auth: `Bearer <token>` for `/v1/*` and `/v2/*` endpoints; `/health` and `/` are public
- UI: `web/index.html`, served from `/` when launched from the repository root or with `--cwd` pointing at a directory containing `web/index.html`

## Role in Hapa

Hapa Crypto Node is the local trust and cryptography boundary for Hapa. Its job is to keep encryption, signing, hashing, key exchange, and identity operations detached from wallet/UI layers so higher-level nodes can request cryptographic operations without owning the implementation details. Non-exportable Ed25519 identity material is owned by Hapa Keys Node; this node accepts only opaque handles and canonical payloads on the v2 identity surface.

Inferred ecosystem role: trust/keys/crypto substrate for wallet, provenance, identity, and node-to-node verification workflows. This repo exposes the primitives; it does not yet prove a full wallet, NFT, or peer-to-peer runtime by itself.

Global wiki note: `../Hapa_Worldbuilding_Wiki/Nodes/Existing/hapa-crypto-node.md` (Obsidian link: `[[Nodes/Existing/hapa-crypto-node|hapa-crypto-node]]`).

## Capabilities

Implemented in `Sources/HapaCrypto` and wired through `Sources/hapa-crypto-node/App.swift`:

- AES-GCM symmetric encryption/decryption
- Ed25519 key generation, signing, and verification
- Non-exportable Ed25519 create/public/sign/verify/rotate/revoke facade backed by Hapa Keys Node custody
- Non-exportable per-run AES-256-GCM evidence data-key facade backed by Hapa Keys Node custody
- P256 key agreement/shared secret generation
- SHA-256 and SHA-512 hashing
- Token-gated HTTP control plane
- Static local dashboard for checking connection and capabilities

## HTTP interface

Default base URL:

```text
http://127.0.0.1:8736
```

Public endpoints:

- `GET /` — serves `web/index.html`
- `GET /health` — returns JSON health status

Bearer-authenticated endpoints under `/v1/*`:

- `GET /v1/capabilities` — live, exact `hapa.crypto.opaque-handle-capabilities.v1` descriptor; returns `503` unless Hapa Keys advertises the required custody contract
- `GET /v1/capabilities/legacy` — general primitive inventory retained for older operator tooling
- `GET /v1/data-key-capabilities` — live exact opaque evidence data-key contract; returns `503` unless Hapa Keys custody is ready
- `POST /v1/identity/generate` — retired with `410`; raw identity export is not available
- `POST /v1/encrypt`
- `POST /v1/decrypt`
- `POST /v1/sign` — retired with `410`; caller-supplied raw signing material is not accepted
- `POST /v1/verify`
- `POST /v1/hash`
- `POST /v1/exchange`

Bearer-authenticated opaque-handle endpoints under `/v2/*`:

- `POST /v2/key-handles/create`
- `POST /v2/key-handles/public`
- `POST /v2/key-handles/sign`
- `POST /v2/key-handles/verify`
- `POST /v2/key-handles/rotate`
- `POST /v2/key-handles/revoke`
- `POST /v2/data-key-handles/create`
- `POST /v2/data-key-handles/public`
- `POST /v2/data-key-handles/encrypt`
- `POST /v2/data-key-handles/decrypt`
- `POST /v2/data-key-handles/destroy`

Each v2 route validates the handle contract locally and forwards only a handle, canonical JSON, and public identity/replay metadata to loopback Hapa Keys Node. Sign and verify also accept Hapa Red Team's schema-tagged canonical-bytes request. The facade signs a small canonical digest envelope and returns a bounded, self-contained portable signature package so verification survives process restarts without weakening identity, purpose, or replay binding. See [`docs/KEY_HANDLE_ADAPTER.md`](docs/KEY_HANDLE_ADAPTER.md).

Evidence data-key routes validate exact run/principal/classification/AAD and
bounded ciphertext contracts while Hapa Keys retains the only AES key material.
They require exact JSON request fields, re-check owner capability on every
operation, stream owner responses through a 12 MiB cancellation ceiling, reject
redirects, and allow only endpoint-specific response fields.
See [`docs/DATA_KEY_HANDLE_ADAPTER.md`](docs/DATA_KEY_HANDLE_ADAPTER.md). Hapa Red
Team must not use the legacy raw-key encryption endpoints for evidence.

Auth token resolution order:

1. `HAPA_CRYPTO_NODE_TOKEN` environment variable
2. `.node_token` file in the server working directory
3. Generated UUID-style token written to `.node_token`

Do not commit `.node_token`.

## CLI interface

Build:

```bash
swift build
```

Run the server:

```bash
swift run hapa-crypto-node serve --port 8736 --cwd ${HAPA_NODE_ROOT}
```

Run from an already-built debug binary:

```bash
./.build/debug/hapa-crypto-node serve --port 8736 --cwd ${HAPA_NODE_ROOT}
```

Common operations:

```bash
# Hash data
swift run hapa-crypto-node hash "Hapa Truth Invariant" --algo sha256

# Encrypt data with a 32-byte base64 key
swift run hapa-crypto-node encrypt "Secret message" --key <base64_32_byte_key>
```

The legacy `identity` and `sign` commands are retired and fail closed. Identity creation and signing use the authenticated v2 handle API so private Ed25519 material cannot be printed by the CLI.

The executable target's ArgumentParser command name is `hapa-crypto`; SwiftPM still runs it via the product name `hapa-crypto-node`.

## Data inputs and outputs

Legacy encryption, hashing, verification, and key-exchange payloads use JSON and base64-encoded cryptographic material:

- `plaintext_base64`, `ciphertext_base64`, `key_base64`, `nonce_base64`, `tag_base64`
- `data_base64`, `hash_base64`
- `public_key_base64`, `other_public_key_base64`
- `signature_base64`
- `shared_secret_base64`

The v2 signing-handle surface accepts `handle`, `purpose`, `actor_id`, `request_id`, `canonical_payload_base64`, issue/expiry metadata, and signatures. The v2 evidence surface accepts opaque data-key handles, canonical AAD, bounded operation data, and lifecycle requests; decrypt returns the requested plaintext only after native custody authenticates it and records access. Private Ed25519 and AES material remains inside Hapa Keys custody and is never returned, logged, or printed. Continue to treat evidence plaintext, symmetric keys, bearer tokens, and shared secrets as secrets on their respective surfaces.

## Development and verification

Cheap checks:

```bash
swift build
swift test
```

`swift test` requires a Swift/Xcode toolchain with XCTest available. On Command Line Tools installations where `xcrun --find xctest` fails, `swift build` can still verify package compilation while XCTest execution remains blocked by local toolchain setup.

A HTTP smoke check can be run locally after starting the service:

```bash
curl http://127.0.0.1:8736/health
TOKEN="$(cat .node_token)"
curl -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:8736/v1/capabilities
```

## Repository layout

```text
Package.swift                  SwiftPM package definition
Sources/HapaCrypto/            Reusable cryptography library
Sources/hapa-crypto-node/      Executable CLI and Hummingbird server
Tests/hapa-crypto-nodeTests/   XCTest coverage for core primitives
web/index.html                 Local dashboard / Lore Mode console
CAMPFIRE.md                    Hapa-facing node context and operating notes
SECURITY.md                    Secret-handling and pre-publish safety checks
```

## License and attribution

Project-level license: MIT under `Hapa.ai / Calder Wong`. See `LICENSE`.

Contributors may optionally opt into Bananas work-contribution tracking for attribution. Bananas is an attribution/accounting layer for Hapa work contributions; it is not required to receive the MIT license grant and should not be used to restrict copying, modification, distribution, or private use under the MIT terms.

Existing third-party dependency licenses remain governed by their upstream projects and package metadata.

<!-- HAPA-README-SCREENSHOT-2026-05-22 -->

## Screenshot

![hapa-crypto-node UI screenshot](docs/assets/screenshots/readme-hapa-crypto-node.png)

Hapa Crypto Node crypto armory console.


<!-- HAPA-README-QUALITY-PASS-2026-05-22 -->

## Hapa ecosystem diagram

<p>
  <img src="docs/assets/hapa-ecosystem-context/overview.jpg" alt="Hapa ecosystem context visual showing modular nodes, human and AI-agent interfaces, Hapa Cards, avatar-agents, Second Brain, and wiki enrichment loop" width="100%">
</p>

### Purpose

Swift-native cryptography service for local encryption, signatures, identity proofs, and trust primitives in the Hapa ecosystem.

### Current status

- Status: **active trust/crypto node**.
- Local source root: `${HAPA_NODE_ROOT}`.
- This README is intended to be useful to both human operators and future agents: it should explain what the node is for, what it consumes, what it emits, how it connects to other Hapa nodes, and what should stay out of git.

### Inputs

- Bearer tokens, plaintext/ciphertext payloads, signing/encryption requests, identity material

### Outputs

- Encrypted/decrypted payloads, signatures, verification responses, and trust telemetry

### Interfaces

- Swift/Hummingbird server
- CryptoKit library core
- Static browser console

### Related Hapa nodes

- [Hapa AG / Dev Proto](https://github.com/calderwong/hapa-dev-proto-private) — Primary local-first app; many nodes feed it cards, assets, chat, debug, or projection data.
- [Hapa Worldbuilding Wiki](https://github.com/calderwong/hapa-worldbuilding-wiki) — Canonical Markdown graph for lore, nodes, names, cards, systems, and provenance.
- [Overwatch](https://github.com/calderwong/overwatch) — Operations map: inventory, source index, task inbox, protocols, and runbooks.
- [Hapa Telemetry Node](https://github.com/calderwong/hapa-telemetry-node) — Discovery/monitoring hub for node health, capabilities, launchers, and relationships.
- [Hapa Keys Node](https://github.com/calderwong/hapa-keys-node) — Local key vault used by authenticated nodes and tools.
- [Hapa Lore Node](https://github.com/calderwong/hapa-lore-node) — Chronicle/canon service for daily progress, lore, and searchable wisdom.
- [Hapa Anvil Node](https://github.com/calderwong/hapa-anvil-node) — Card standardization/evaluation/forge node for turning raw card ideas into usable artifacts.
- [Hapa Janus World Node](https://github.com/calderwong/hapa-janus-world-node) — World-state truth kernel and event tape for Janus/desktop simulation work.
- [Hapa MLX Station](https://github.com/calderwong/hapa-mlx-station) — Apple Silicon media-generation station that produces visual/audio assets for cards, wiki, and production runs.
- [Hapa Lance Node](https://github.com/calderwong/hapa-lance-node) — Local indexing/projection layer for cards, wiki chunks, embeddings, and multimodal records.

### Operating contract

- Treat generated media, local databases, model weights, dependency folders, build outputs, app bundles, and secrets as runtime artifacts unless this README explicitly says otherwise.
- Prefer loopback/local operation first; expose network services only with explicit auth and operator intent.
- When this node produces artifacts for another node, record enough provenance for the receiving node or wiki page to recover the source path, command, prompt, or API request.
- Keep `README.md`, `LICENSE`, `NOTICE.md` where applicable, and repo-local screenshots current as the node evolves.

<!-- HAPA_NODE_ATLAS_DEMO:START -->
## See It In Action

<a href="https://calderwong.github.io/hapa-node-atlas/">
  <img src="https://calderwong.github.io/hapa-node-atlas/assets/atalas-hero-loop-poster.jpg" alt="Hapa Node Atlas live demo" width="360">
</a>

[Open the Hapa Node Atlas demo](https://calderwong.github.io/hapa-node-atlas/)
<!-- HAPA_NODE_ATLAS_DEMO:END -->
