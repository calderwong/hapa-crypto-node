# Hapa Crypto evidence data-key facade

Hapa Crypto exposes the loopback facade for Hapa Keys-owned, non-exportable
AES-256-GCM evidence data keys. It never receives or returns raw key bytes.

## Capability truth

Authenticated `GET /v1/data-key-capabilities` first probes Hapa Keys live. It
returns `503` when custody is unavailable or incompatible; it never reuses a
stale capability claim. A ready response has schema
`hapa.crypto.opaque-data-key-capabilities.v1` and advertises:

- opaque `hapa-data-key:` handles;
- AES-256-GCM;
- canonical `hapa.evidence.aad.v1`;
- 8 MiB operation bound;
- terminal destruction; and
- exact create/public/encrypt/decrypt/destroy endpoints.

The existing five-field `GET /v1/capabilities` remains the exact Hapa Red Team
Ed25519 signing-adapter contract. General inventory remains under
`/v1/capabilities/legacy`.

## Authenticated facade

All routes require the Hapa Crypto bearer and forward only validated public
metadata, opaque handles, canonical AAD, plaintext/ciphertext operation data,
and receipts to the loopback Hapa Keys dependency:

```text
POST /v2/data-key-handles/create
POST /v2/data-key-handles/public
POST /v2/data-key-handles/encrypt
POST /v2/data-key-handles/decrypt
POST /v2/data-key-handles/destroy
```

The request/response shapes, classification policy, replay semantics, AAD
contract, retention, access receipts, and crypto-erasure rules are authoritative
in Hapa Keys `docs/DATA_KEY_HANDLE_CONTRACT.md`.

Every data-key operation re-probes the native owner capability before forwarding;
an unavailable, stale, or incompatible owner fails closed.

The facade independently rejects malformed handle namespaces, identifiers,
purpose, classification, retention, SHA-256 spelling, non-canonical Base64/AAD,
oversized data, nonce/tag lengths, and empty destruction reasons before
forwarding. The entire inbound request is capped at 12 MiB before decoding,
must be `application/json`, and must contain exactly the supported fields.
Unknown fields—including attempted raw-key fields—are rejected without echoing
their names or values.

Dependency URLs must be numeric literal loopback HTTP without credentials,
query, fragment, or redirects. The final URL must exactly equal the requested
URL. Upstream bodies are accumulated through a streaming 12 MiB ceiling; an
oversized response is cancelled before it can be buffered in full. Successful
data-key responses must match an exact endpoint-specific field set and binding
before they are returned, so an upstream `key_base64` or other undeclared field
cannot cross the facade. Upstream error details are never relayed.

Legacy `/v1/encrypt` and `/v1/decrypt` remain separate raw-key primitive routes
for compatibility. Hapa Red Team evidence must use only the opaque v2 facade.

## Live proof

The reviewed flow is:

```text
Hapa Red Team -> Hapa Crypto bearer facade -> Hapa Keys custody
create -> encrypt(canonical AAD) -> decrypt -> tamper rejection
       -> terminal destroy -> decrypt rejection
```

Success does not activate raw evidence export, federation, or memory promotion.
It proves only local custody and cryptographic erasure mechanics.

The July 12, 2026 local proof passed a 2,355,200-byte evidence payload through
create, encrypt, decrypt, confirmed destroy, and post-destroy denial. A hostile
mock owner was separately denied when it attempted a raw-key response field, a
13 MiB response, and an HTTP redirect; the redirect target received zero hits.
