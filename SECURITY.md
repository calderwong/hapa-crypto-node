# Security and secret handling

<!-- HAPA_GITHUB_SECRET_SAFETY -->

This repository should be pushed to GitHub only after local secret checks pass. Do not commit real `.env` files, private keys, access tokens, API keys, local runtime tokens, database sidecars, or credential JSON.

Allowed examples: `.env.example`, `.env.sample`, `.env.template`, and documentation containing placeholder values only. Store live values in local untracked files or GitHub Actions secrets.

Before publishing, run:

```bash
git status --short
git ls-files | grep -Ei '(^|/)(\.env($|\.)|\.node_token$|.*\.pem$|.*\.key$|id_rsa|id_ed25519|.*credentials\.(json|yaml|yml|toml|ini)|.*secrets\.(json|yaml|yml|toml|ini))'
```

If a real credential was ever committed, rotate the credential and rewrite history before making the repository public.

## Opaque-handle facade

Hapa Keys owns all Ed25519 private material and AES evidence data keys. The v2
facade accepts only opaque handles plus bounded operation data and must never add
a raw-key response, debug dump, migration export, or private-material fallback.

Data-key requests are limited to 12 MiB before JSON decoding, require an exact
endpoint-specific field set, and re-probe Hapa Keys capability on every
operation. Upstream responses stream through a 12 MiB cancellation ceiling,
must match an exact response schema and request binding, and cannot carry
undeclared raw-key fields. Redirects are refused, the final URL must exactly
match the numeric loopback destination, and upstream error details are never
reflected. Bearer comparisons are constant-time and generated node-token files
use exclusive mode-`0600` creation.

## Opaque identity handles

The default Ed25519 identity path is `/v2/key-handles/*`. Hapa Crypto receives only an opaque `hapa-key:` handle and exact canonical JSON; Hapa Keys owns the non-exportable signing material. The dependency URL is restricted to loopback `http`, both hops require independent bearer authentication, and upstream tokens and private material are excluded from responses and sanitized errors.

Raw identity export and raw signing at `/v1/identity/generate`, `/v1/sign`, and the matching CLI commands are retired and fail closed. Do not re-enable them as a fallback. If Hapa Keys is unavailable or misconfigured, v2 returns `503` instead of generating or accepting local raw Ed25519 material.
