# Opaque key-handle adapter

This is the integration contract for Hapa Red Team and other Hapa callers that need signed scopes, receipts, or provenance without possessing private Ed25519 material.

## Ownership

- Hapa Keys Node owns signing material and lifecycle state.
- Hapa Crypto Node owns validation and the caller-facing crypto facade.
- The caller owns the canonical document, its business authorization, and persistence of the returned receipt.

The flow is loopback-only:

```text
caller -> http://127.0.0.1:8736/v2/key-handles/*
       -> http://127.0.0.1:8733/v2/key-handles/*
       -> Hapa Keys custody backend
```

## Configuration

Hapa Crypto requires its own `HAPA_CRYPTO_NODE_TOKEN`. It locates Hapa Keys using:

| variable | behavior |
| --- | --- |
| `HAPA_KEYS_NODE_URL` | Optional; defaults to `http://127.0.0.1:8733`. Non-loopback URLs and non-HTTP schemes are rejected at startup. |
| `HAPA_KEYS_NODE_TOKEN` | Preferred Hapa Keys bearer token. |
| `HAPA_KEYS_NODE_TOKEN_FILE` | Optional local token-file path. |
| `HAPA_KEYS_NODE_ROOT` | Optional root whose `.node_token` may be read. |

With no Hapa Keys token, the node still starts and non-handle crypto remains available, but every v2 handle operation fails closed with `503`.

## Requests

All routes require `Authorization: Bearer <Hapa Crypto token>` and `Content-Type: application/json`.

Create:

```http
POST /v2/key-handles/create
```

```json
{"identity_id":"avatar:sentinel","label":"Sentinel signer","purpose":"red-team.scope-signing"}
```

Sign:

```http
POST /v2/key-handles/sign
```

```json
{"actor_id":"avatar:sentinel","canonical_payload_base64":"<canonical JSON as Base64>","expires_at":"2026-07-13T05:00:00Z","handle":"hapa-key:<opaque>","purpose":"red-team.scope-signing","request_id":"scope-run-001"}
```

Verify uses the same fields plus the exact `issued_at` and `signature_base64` returned by sign:

```http
POST /v2/key-handles/verify
```

Public lookup, rotation, and revocation take only a handle:

```json
{"handle":"hapa-key:<opaque>"}
```

Their routes are `/v2/key-handles/public`, `/v2/key-handles/rotate`, and `/v2/key-handles/revoke`.

## Canonicalization and limits

The facade accepts `hapa-canonical-json/v1`: a top-level JSON object, UTF-8 encoding, sorted keys, compact separators, no duplicate keys, no floating-point values, and no more than 65,536 bytes before Base64 encoding. The Base64 spelling must be canonical. Hapa Keys validates the document again before signing.

The signature envelope binds the exact payload plus handle, identity, key version, purpose, actor, globally unique request ID, issue time, and optional expiry. Do not reuse a request ID for different content. Exact retries are idempotent; conflicting retries receive `409`.

## Response truth

Sign returns public metadata including `identity_id`, `key_version`, `payload_sha256`, `issued_at`, `signature_base64`, and `signed_envelope_base64`. No response contains private material.

Verify returns both:

- `valid`: the Ed25519 signature matches the exact bound envelope;
- `trusted`: the signature is valid, unexpired, and the handle is not revoked at verification time.

A rotated historical key may remain valid and trusted. A revoked historical key may remain cryptographically valid but is not trusted.

## Hapa Red Team compatibility

`GET /v1/capabilities` is deliberately the exact five-field descriptor expected by `HapaKeysCryptoHandleAdapter`:

```json
{"algorithms":["ed25519"],"canonical_bytes_signing":true,"endpoints":{"sign":"/v2/key-handles/sign","verify":"/v2/key-handles/verify"},"opaque_key_handles":true,"schema":"hapa.crypto.opaque-handle-capabilities.v1"}
```

The route probes Hapa Keys' authenticated capability response on every call and returns `503` rather than advertising stale readiness when custody is unavailable or incompatible. The broader primitive inventory moved to `/v1/capabilities/legacy`.

Hapa Red Team sign requests retain their existing schema:

```json
{"canonical_bytes_base64":"<exact bytes>","key_handle":"hapa-key:<opaque>","payload_sha256":"<lowercase SHA-256>","schema":"hapa.crypto.sign-by-handle.v1"}
```

Crypto recomputes the digest, resolves identity and purpose from the handle's public Keys metadata, and signs this bounded canonical document:

```json
{"content_length":123,"payload_sha256":"<lowercase SHA-256>","schema":"hapa.crypto.canonical-bytes-digest.v1"}
```

Its deterministic request ID is derived from the handle and digest, so exact retries are idempotent while different content cannot collide across handles. The five-field Hapa Red Team response remains `hapa.crypto.signature-envelope.v1`, but `signature_base64` encodes canonical JSON with schema `hapa.crypto.portable-key-handle-signature.v1`, not a bare 64-byte signature. That portable package contains:

- handle, identity, purpose, actor, key version, request ID, issue time, and optional expiry;
- original content length and digest;
- native canonical digest-envelope bytes and digest;
- the Ed25519 signature and Keys-signed envelope.

The package contains no private material and is bounded to 16 KiB. Hapa Red Team should store its decoded bytes as the signer `signature`; it must not enforce a 64-byte length. On verify, it returns those bytes as `signature_base64` with schema `hapa.crypto.verify-by-handle.v1`. Crypto reconstructs every bound field from the package and current input, forwards the native verification to Keys, and returns exactly:

```json
{"schema":"hapa.crypto.verification-result.v1","verified":true}
```

Verification requires both native `valid` and `trusted`, so a revoked or expired package returns `verified: false`. The package is self-contained; no Crypto process memory or local cache is required after restart.

## Failure behavior

| status | meaning |
| --- | --- |
| `400` | Invalid handle, identifier, canonical payload, timestamp, or signature shape. |
| `401` | Missing or invalid Hapa Crypto bearer token. |
| `403` | Policy denial. |
| `404` | Unknown handle. |
| `409` | Purpose mismatch, inactive handle, or replay conflict. |
| `410` | Retired raw identity/signing endpoint. |
| `503` | Hapa Keys custody or its authentication is unavailable. |

There is no raw-key fallback. Callers must treat `503` as an unavailable trust dependency and must not mint an unsigned scope as though it were signed.
