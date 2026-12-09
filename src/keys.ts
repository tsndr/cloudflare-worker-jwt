import { type AlgorithmConfig, type JwtAlgorithm, getAlgorithm } from "./algorithms"
import { base64ToUint8Array, isPlainObject, textToUint8Array } from "./base64url"
import { JwtError } from "./errors"

export type KeyUsageType = "sign" | "verify"

export type JwtJwk = JsonWebKey & {
    kid?: string
    alg?: string
    use?: string
    key_ops?: string[]
}

export type JwtJwks = {
    readonly keys: readonly JwtJwk[]
}

export type JwtKey = string | Uint8Array | ArrayBuffer | JwtJwk | CryptoKey

const SPKI_PEM_RE = /^\s*-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----\s*$/
const PKCS8_PEM_RE = /^\s*-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----\s*$/
const ANY_PEM_HEADER_RE = /-----BEGIN ([A-Z0-9 ]+)-----/

const jwkCache = new WeakMap<JwtJwk, Map<string, CryptoKey>>()

export function isJwkAlgCompatible(jwkAlg: string, alg: AlgorithmConfig): boolean {
    if (jwkAlg === alg.name) {
        return true
    }
    // WebCrypto exports Ed25519 JWKs with alg "Ed25519" while RFC 8037 uses "EdDSA".
    return alg.name === "EdDSA" && jwkAlg === "Ed25519"
}

export function isJwks(value: unknown): value is JwtJwks {
    return isPlainObject(value) && Array.isArray(value.keys)
}

function validateCryptoKey(key: CryptoKey, alg: AlgorithmConfig, usage: KeyUsageType): void {
    if (!key.usages.includes(usage)) {
        throw new Error(`CryptoKey does not support "${usage}" usage`)
    }

    const keyAlg = key.algorithm as {
        name?: string
        hash?: { name?: string }
        namedCurve?: string
    }

    if (keyAlg.name?.toUpperCase() !== alg.family.toUpperCase()) {
        throw new Error(`CryptoKey algorithm "${keyAlg.name}" does not match "${alg.name}"`)
    }

    if (alg.family === "HMAC" || alg.family === "RSASSA-PKCS1-v1_5" || alg.family === "RSA-PSS") {
        if (keyAlg.hash?.name?.toUpperCase() !== alg.hash) {
            throw new Error(`CryptoKey hash "${keyAlg.hash?.name}" does not match "${alg.hash}"`)
        }
    }

    if (alg.family === "ECDSA" && keyAlg.namedCurve !== alg.crv) {
        throw new Error(`CryptoKey curve "${keyAlg.namedCurve}" does not match "${alg.crv}"`)
    }
}

function validateJwk(jwk: JwtJwk, alg: AlgorithmConfig, usage: KeyUsageType): void {
    if (jwk.kty !== alg.kty) {
        throw new Error(`JWK kty "${jwk.kty}" does not match algorithm "${alg.name}"`)
    }

    if (alg.crv && jwk.crv !== alg.crv) {
        throw new Error(`JWK crv "${jwk.crv}" does not match algorithm "${alg.name}"`)
    }

    if (jwk.alg !== undefined && !isJwkAlgCompatible(jwk.alg, alg)) {
        throw new Error(`JWK alg "${jwk.alg}" does not match algorithm "${alg.name}"`)
    }

    if (jwk.use !== undefined && jwk.use !== "sig") {
        throw new Error(`JWK use "${jwk.use}" is not valid for signatures`)
    }

    if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes(usage)) {
        throw new Error(`JWK key_ops does not allow "${usage}"`)
    }
}

export function selectJwksCandidates(
    jwks: JwtJwks,
    alg: AlgorithmConfig,
    kid: unknown
): JwtJwk[] {
    if (kid !== undefined && typeof kid !== "string") {
        throw new JwtError("INVALID_HEADER", "Header kid must be a string")
    }

    const candidates: JwtJwk[] = []
    const keys = jwks.keys
    for (let i = 0; i < keys.length; i++) {
        const jwk = keys[i]
        if (!isPlainObject(jwk)) {
            continue
        }
        if (kid !== undefined && jwk.kid !== kid) {
            continue
        }
        if (jwk.kty !== alg.kty) {
            continue
        }
        if (alg.crv && jwk.crv !== alg.crv) {
            continue
        }
        if (jwk.alg !== undefined && !isJwkAlgCompatible(jwk.alg, alg)) {
            continue
        }
        if (jwk.use !== undefined && jwk.use !== "sig") {
            continue
        }
        if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes("verify")) {
            continue
        }
        candidates.push(jwk as JwtJwk)
    }

    if (candidates.length === 0) {
        throw new JwtError("KEY_NOT_FOUND", "No matching key found in JWK Set")
    }

    return candidates
}

export function pemToBinary(pem: string): { format: "spki" | "pkcs8"; bytes: Uint8Array } {
    const spkiMatch = SPKI_PEM_RE.exec(pem)
    if (spkiMatch) {
        const b64 = spkiMatch[1].replace(/\s+/g, "")
        return { format: "spki", bytes: base64ToUint8Array(b64) }
    }

    const pkcs8Match = PKCS8_PEM_RE.exec(pem)
    if (pkcs8Match) {
        const b64 = pkcs8Match[1].replace(/\s+/g, "")
        return { format: "pkcs8", bytes: base64ToUint8Array(b64) }
    }

    const headerMatch = ANY_PEM_HEADER_RE.exec(pem)
    if (headerMatch) {
        throw new Error(
            `Unsupported PEM format "${headerMatch[1]}"; only SPKI (PUBLIC KEY) and PKCS#8 (PRIVATE KEY) are supported`
        )
    }

    throw new Error("Invalid PEM format")
}

export async function importKey(
    key: JwtKey,
    algorithm: JwtAlgorithm | AlgorithmConfig,
    usage: KeyUsageType
): Promise<CryptoKey> {
    const alg = typeof algorithm === "string" ? getAlgorithm(algorithm) : algorithm
    if (!alg || alg.family === "none" || !alg.importParams) {
        throw new Error(`Algorithm "${typeof algorithm === "string" ? algorithm : algorithm?.name}" does not support key import`)
    }

    if (key instanceof CryptoKey) {
        validateCryptoKey(key, alg, usage)
        return key
    }

    if (key instanceof Uint8Array || key instanceof ArrayBuffer) {
        if (alg.family !== "HMAC") {
            throw new Error(`Raw binary keys can only be used with HMAC algorithms, not "${alg.name}"`)
        }
        if (key.byteLength === 0) {
            throw new Error("secret must not be empty")
        }
        return await crypto.subtle.importKey("raw", key as BufferSource, alg.importParams, false, [usage])
    }

    if (typeof key === "string") {
        if (key.length === 0) {
            throw new Error("secret must not be empty")
        }

        if (alg.family === "HMAC") {
            if (ANY_PEM_HEADER_RE.test(key)) {
                throw new Error(
                    `PEM keys cannot be used with HMAC algorithm "${alg.name}"; specify an asymmetric algorithm`
                )
            }
            return await crypto.subtle.importKey("raw", textToUint8Array(key), alg.importParams, false, [usage])
        }

        const { format, bytes } = pemToBinary(key)
        if (format === "spki" && usage === "sign") {
            throw new Error("Public key (SPKI) cannot be used for signing")
        }
        if (format === "pkcs8" && usage === "verify") {
            throw new Error("Private key (PKCS#8) cannot be used for verification")
        }
        return await crypto.subtle.importKey(format, bytes, alg.importParams, false, [usage])
    }

    if (isPlainObject(key)) {
        if (isJwks(key)) {
            throw new Error("JWK Set cannot be passed directly to importKey(); pass an individual JWK or pass the JWK Set to verify()")
        }

        const jwk = key as JwtJwk
        validateJwk(jwk, alg, usage)

        const cacheKey = `${alg.name}:${usage}`
        let algMap = jwkCache.get(jwk)
        const cached = algMap?.get(cacheKey)
        if (cached) {
            return cached
        }

        const imported = await crypto.subtle.importKey("jwk", jwk, alg.importParams, false, [usage])
        if (!algMap) {
            algMap = new Map()
            jwkCache.set(jwk, algMap)
        }
        algMap.set(cacheKey, imported)
        return imported
    }

    throw new Error("secret must be a string, Uint8Array, ArrayBuffer, JWK, or CryptoKey")
}
