# Cloudflare Worker JWT

A lightweight, high-performance, RFC-compliant JWT implementation with **ZERO production dependencies** for Cloudflare Workers and WebCrypto runtimes.

Supports **RFC 7515** (JWS), **RFC 7517** (JWK / local JWK Set), **RFC 7518** (JWA), **RFC 7519** (JWT), **RFC 8037** (EdDSA), and **RFC 8725** (JWT Best Current Practices).

## Contents

- [Install](#install)
- [Examples](#examples)
  - [Basic Example](#basic-example)
  - [Expiration & Claim Validation](#expiration--claim-validation)
  - [Pre-Importing Keys for Maximum Performance](#pre-importing-keys-for-maximum-performance)
  - [Local JWK Set & Cloudflare Workers Cache API Resolver](#local-jwk-set--cloudflare-workers-cache-api-resolver)
- [Usage](#usage)
  - [Sign](#sign)
  - [Verify](#verify)
  - [Decode](#decode)
  - [importKey](#importkey)
  - [Errors](#errors)
- [Available Algorithms](#available-algorithms)
- [Migrating to v4](#migrating-to-v4)

## Install

```bash
npm i @tsndr/cloudflare-worker-jwt
```

## Examples

### Basic Example

```typescript
import jwt from "@tsndr/cloudflare-worker-jwt"

const token = await jwt.sign(
    {
        sub: "1234",
        name: "John Doe",
        email: "john.doe@gmail.com"
    },
    "your-256-bit-secret"
)

const verified = await jwt.verify(token, "your-256-bit-secret")

if (!verified) {
    return new Response("Unauthorized", { status: 401 })
}

const { header, payload } = verified
```

### Expiration & Claim Validation

```typescript
import jwt from "@tsndr/cloudflare-worker-jwt"

const token = await jwt.sign(
    {
        iss: "https://auth.example.com",
        sub: "1234",
        aud: "https://api.example.com"
    },
    secret,
    {
        algorithm: "HS256",
        expiresIn: 3600, // 1 hour from now
        notBefore: 0
    }
)

const verified = await jwt.verify(token, secret, {
    algorithms: ["HS256", "HS384"],
    iss: "https://auth.example.com",
    aud: "https://api.example.com",
    typ: "JWT",
    requireExp: true,
    maxTokenAge: 3600,
    clockTolerance: 5
})
```

### Pre-Importing Keys for Maximum Performance

Passing a `CryptoKey` skips `crypto.subtle.importKey()` on every request. (JWK objects are also automatically cached via `WeakMap`.)

```typescript
import { importKey, verify } from "@tsndr/cloudflare-worker-jwt"

let cachedKey: CryptoKey | undefined

export default {
    async fetch(request: Request, env: { JWT_PUBLIC_KEY: string }) {
        cachedKey ??= await importKey(env.JWT_PUBLIC_KEY, "EdDSA", "verify")

        const token = request.headers.get("Authorization")?.slice(7) ?? ""
        const verified = await verify(token, cachedKey, "EdDSA")
        if (!verified) return new Response("Unauthorized", { status: 401 })

        return Response.json(verified.payload)
    }
}
```

### Local JWK Set & Cloudflare Workers Cache API Resolver

`verify()` accepts either a local `JsonWebKeySet` (`{ keys: [...] }`) directly or an async key-resolver callback so you control caching via Cloudflare's `caches.default`, KV, or Durable Objects:

```typescript
import { verify, type JwtJwks } from "@tsndr/cloudflare-worker-jwt"

const JWKS_URL = "https://idp.example.com/.well-known/jwks.json"

async function getJwks(): Promise<JwtJwks> {
    const cache = caches.default
    const req = new Request(JWKS_URL)
    let res = await cache.match(req)
    if (!res) {
        res = await fetch(req)
        if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`)
        await cache.put(req, res.clone())
    }
    return await res.json<JwtJwks>()
}

const verified = await verify(token, async () => getJwks(), {
    algorithms: ["RS256", "ES256"],
    iss: "https://idp.example.com",
    aud: "my-worker-api"
})
```

## Usage

### Sign

#### `sign(payload, secret, [options])`

Signs a payload object and returns a compact JWT string. Does not mutate `payload`.

| Argument | Type | Status | Default | Description |
| --- | --- | --- | --- | --- |
| `payload` | `object` | required | - | Plain JSON claims object. |
| `secret` | `string \| Uint8Array \| ArrayBuffer \| JwtJwk \| CryptoKey \| undefined` | optional | - | Signing key (`undefined` only when `algorithm: "none"` with `allowNone: true`). PEM keys must be PKCS#8 (`-----BEGIN PRIVATE KEY-----`). |
| `options` | `JwtAlgorithm \| JwtSignOptions` | optional | `"HS256"` | Algorithm string or options object. |
| `options.algorithm` | `JwtAlgorithm` | optional | `"HS256"` | Signing algorithm. See [Available Algorithms](#available-algorithms). |
| `options.header` | `object` | optional | `{ typ: "JWT" }` | Extra header fields (e.g. `kid`, `typ`, `cty`). `typ: "JWT"` is preserved unless overridden; `alg` is always set to `options.algorithm`. |
| `options.expiresIn` | `number` | optional | `undefined` | Relative expiration in seconds from `currentDate` (sets `exp`). |
| `options.notBefore` | `number` | optional | `undefined` | Relative not-before offset in seconds from `currentDate` (sets `nbf`). |
| `options.noTimestamp` | `boolean` | optional | `false` | Set `true` to omit automatic `iat`. |
| `options.currentDate` | `number \| Date` | optional | `Date.now()` | Custom current timestamp (Unix seconds or `Date`). |
| `options.allowNone` | `boolean` | optional | `false` | Explicitly enable unsecured `"none"` tokens (must not pass a secret). |

---

### Verify

#### `verify(token, secret, [options])`

Verifies header constraints, cryptographic signature (before decoding the payload), and claims. Returns `{ header, payload }` or `undefined`.

| Argument | Type | Status | Default | Description |
| --- | --- | --- | --- | --- |
| `token` | `string` | required | - | Compact 3-part JWT string. |
| `secret` | `JwtVerifyKey \| undefined` | optional | - | String, `Uint8Array`, `ArrayBuffer`, SPKI PEM (`-----BEGIN PUBLIC KEY-----`), JWK, JWK Set (`{ keys }`), `CryptoKey`, or `(header, token) => Key \| JWKSet`. |
| `options` | `JwtAlgorithm \| JwtVerifyOptions` | optional | `"HS256"` | Algorithm string or options object. |
| `options.algorithm` | `JwtAlgorithm` | optional | `"HS256"` | Single permitted algorithm (cannot be combined with `algorithms`). |
| `options.algorithms` | `JwtAlgorithm[]` | optional | `undefined` | Allowlist of permitted algorithms (for safe key/algorithm rotation). |
| `options.allowNone` | `boolean` | optional | `false` | Explicitly permit unsecured `"none"` tokens (must not pass a secret). |
| `options.clockTolerance` | `number` | optional | `0` | Non-negative clock skew tolerance in seconds for `nbf`, `exp`, and `maxTokenAge`. |
| `options.throwError` | `boolean` | optional | `false` | If `true`, throw `JwtError` on untrusted token failures instead of returning `undefined`. |
| `options.iss` | `string \| string[]` | optional | `undefined` | Required issuer claim value(s). |
| `options.sub` | `string` | optional | `undefined` | Required subject claim value. |
| `options.aud` | `string \| string[]` | optional | `undefined` | Required audience claim value(s) (matches string or array `aud`). |
| `options.jti` | `string` | optional | `undefined` | Required JWT ID claim value. |
| `options.typ` | `string \| string[]` | optional | `undefined` | Required header `typ` (case-insensitive, optional `application/` prefix). |
| `options.requireExp` | `boolean` | optional | `false` | Reject tokens missing an `exp` claim. |
| `options.maxTokenAge` | `number` | optional | `undefined` | Maximum token age in seconds based on `iat` (requires valid non-future `iat`). |
| `options.currentDate` | `number \| Date` | optional | `Date.now()` | Custom current timestamp (Unix seconds or `Date`). |
| `options.maxTokenLength` | `number` | optional | `undefined` | Maximum raw token length in characters (DoS guard). |

---

### Decode

#### `decode(token)`

Decodes a 3-part JWT's `header` and `payload` **without** verifying its signature. Always use `verify()` before trusting token data.

---

### `importKey`

#### `importKey(key, algorithm, usage)`

Imports and validates a string secret, `Uint8Array`, `ArrayBuffer`, SPKI/PKCS#8 PEM, JWK, or `CryptoKey` for a specific `JwtAlgorithm` and usage (`"sign"` or `"verify"`), returning a non-extractable `CryptoKey`.

---

### Errors

`verify()` maintains a strict error boundary:

- **Implementation, configuration, and operational errors always throw** (even when `throwError: false`): non-string `token`, invalid options, missing/empty/`null` secret, mismatched or malformed key/PEM/JWK/`CryptoKey`, or unexpected errors thrown by a custom key resolver.
- **Untrusted token errors** throw a `JwtError` (with `.code`) when `throwError: true`, or return `undefined` when `throwError: false`:

| `JwtError.code` | Cause |
| --- | --- |
| `INVALID_TOKEN` | Token does not have 3 parts, exceeds `maxTokenLength`, or has non-canonical Base64URL. |
| `INVALID_HEADER` | Invalid UTF-8/JSON header, non-object header, unsupported `crit` parameter, invalid `kid`, or `typ` mismatch. |
| `INVALID_SIGNATURE` | Signature check failed or `header.alg` is not in the allowed algorithm(s). |
| `KEY_NOT_FOUND` | No matching signing key found in a JWK Set or key resolver returned `null`/`undefined`. |
| `INVALID_PAYLOAD` | Invalid UTF-8/JSON payload or non-object JSON payload. |
| `INVALID_CLAIM` | Invalid/missing `exp`/`nbf`/`iat`, or `iss`/`sub`/`aud`/`jti` mismatch. |
| `NOT_YET_VALID` | Current time is before `nbf` (or `iat` is in the future when `maxTokenAge` is set). |
| `EXPIRED` | Current time is at/after `exp` (or token exceeds `maxTokenAge`). |

## Available Algorithms

- **HMAC:** `HS256`, `HS384`, `HS512`
- **RSA PKCS#1 v1.5:** `RS256`, `RS384`, `RS512`
- **RSA-PSS:** `PS256`, `PS384`, `PS512`
- **ECDSA:** `ES256`, `ES384`, `ES512`
- **EdDSA:** `EdDSA` (`Ed25519`)
- **Unsecured:** `none` (disabled by default; requires `allowNone: true` and `secret: undefined`)

## Migrating to v4

- **`alg: "none"`** is now disabled by default (`allowNone: true` required), forbids passing a secret, produces RFC-compliant 3-part tokens (`header.payload.`), and requires an empty 3rd segment during verification.
- **Strict token validation:** Tokens must have exactly 3 canonical Base64URL parts, plain JSON object headers/payloads, valid UTF-8, and no unrecognized `crit` headers.
- **Error boundary:** Malformed tokens now return `undefined` (instead of throwing) when `throwError: false`, while misconfigured secrets/keys and invalid options always throw.
- **Strict key-family matching:** Passing a PEM string to an HMAC algorithm now throws instead of importing the PEM text as a raw secret; PEM keys must be SPKI (`PUBLIC KEY`) or PKCS#8 (`PRIVATE KEY`).
- **Immutability & header defaults:** `sign()` no longer mutates the caller's `payload`, and passing `options.header` preserves `typ: "JWT"` by default.
