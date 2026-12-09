import { type AlgorithmConfig, type JwtAlgorithm, getAlgorithm } from "./algorithms"
import {
    arrayBufferToBase64Url,
    base64UrlToUint8Array,
    decodeBase64UrlJson,
    isPlainObject,
    textToBase64Url,
    textToUint8Array
} from "./base64url"
import {
    isNumericDate,
    resolveCurrentTimestamp,
    validateHeaderClaims,
    validatePayloadClaims
} from "./claims"
import { JwtError, type JwtErrorCode } from "./errors"
import {
    importKey,
    isJwks,
    selectJwksCandidates,
    type JwtJwk,
    type JwtJwks,
    type JwtKey,
    type KeyUsageType
} from "./keys"

export { JwtError, importKey }
export type { JwtAlgorithm, JwtErrorCode, JwtJwk, JwtJwks, JwtKey, KeyUsageType }

if (typeof crypto === "undefined" || !crypto.subtle) {
    throw new Error("SubtleCrypto not supported!")
}

export type JwtHeader<T = Record<string, unknown>> = {
    /** Type (default: `"JWT"`) */
    typ?: string

    /** Algorithm (default: `"HS256"`) */
    alg?: JwtAlgorithm

    /** Key ID */
    kid?: string

    /** Content Type */
    cty?: string

    /** Critical header parameters */
    crit?: string[]
} & T

export type JwtPayload<T = Record<string, unknown>> = {
    /** Issuer */
    iss?: string

    /** Subject */
    sub?: string

    /** Audience */
    aud?: string | string[]

    /** Expiration Time (NumericDate, seconds since epoch) */
    exp?: number

    /** Not Before (NumericDate, seconds since epoch) */
    nbf?: number

    /** Issued At (NumericDate, seconds since epoch) */
    iat?: number

    /** JWT ID */
    jti?: string
} & T

export type JwtOptions = {
    algorithm?: JwtAlgorithm
    /** Explicitly allow unsecured `"none"` algorithm (default: `false`) */
    allowNone?: boolean
}

export type JwtSignOptions<T = Record<string, unknown>> = {
    header?: JwtHeader<T>

    /** Relative expiration in seconds from `currentDate` (sets `exp`) */
    expiresIn?: number

    /** Relative not-before offset in seconds from `currentDate` (sets `nbf`) */
    notBefore?: number

    /** If `true`, do not automatically set `iat` (default: `false`) */
    noTimestamp?: boolean

    /** Custom current timestamp (Unix seconds or `Date`) */
    currentDate?: number | Date
} & JwtOptions

export type JwtVerifyOptions = {
    /** Allowlist of permitted algorithms (cannot be combined with `algorithm`) */
    algorithms?: readonly JwtAlgorithm[]

    /** Clock tolerance in seconds for `nbf`, `exp`, and `maxTokenAge` checks (default: `0`) */
    clockTolerance?: number

    /** If `true`, throw `JwtError` when token verification fails (default: `false`) */
    throwError?: boolean

    /** Expected `iss` (Issuer) claim value(s) */
    iss?: string | readonly string[]

    /** Expected `sub` (Subject) claim value */
    sub?: string

    /** Expected `aud` (Audience) claim value(s) */
    aud?: string | readonly string[]

    /** Expected `jti` (JWT ID) claim value */
    jti?: string

    /** Expected `typ` header value(s) (case-insensitive, optional `application/` prefix) */
    typ?: string | readonly string[]

    /** If `true`, reject tokens missing an `exp` claim (default: `false`) */
    requireExp?: boolean

    /** Maximum permitted token age in seconds based on `iat` */
    maxTokenAge?: number

    /** Custom current timestamp (Unix seconds or `Date`) */
    currentDate?: number | Date

    /** Maximum allowed raw token length in characters (optional DoS guard) */
    maxTokenLength?: number
} & JwtOptions

export type JwtKeyResolver = (
    header: JwtHeader<Record<string, unknown>>,
    token: string
) => JwtKey | JwtJwks | null | undefined | Promise<JwtKey | JwtJwks | null | undefined>

export type JwtVerifyKey = JwtKey | JwtJwks | JwtKeyResolver

export type JwtData<Payload = Record<string, unknown>, Header = Record<string, unknown>> = {
    header: JwtHeader<Header>
    payload: JwtPayload<Payload>
}

function splitToken(token: string): [string, string, string] {
    const firstDot = token.indexOf(".")
    if (firstDot <= 0) {
        throw new JwtError("INVALID_TOKEN", "Token must consist of 3 parts")
    }
    const secondDot = token.indexOf(".", firstDot + 1)
    if (secondDot === -1 || secondDot === firstDot + 1) {
        throw new JwtError("INVALID_TOKEN", "Token must consist of 3 parts")
    }
    if (token.indexOf(".", secondDot + 1) !== -1) {
        throw new JwtError("INVALID_TOKEN", "Token must consist of 3 parts")
    }
    return [
        token.slice(0, firstDot),
        token.slice(firstDot + 1, secondDot),
        token.slice(secondDot + 1)
    ]
}

function resolveAllowedAlgorithms(
    algorithm: JwtAlgorithm | undefined,
    algorithms: readonly JwtAlgorithm[] | undefined
): AlgorithmConfig[] {
    if (algorithm !== undefined && algorithms !== undefined) {
        throw new Error("options.algorithm and options.algorithms cannot both be specified")
    }

    if (algorithms !== undefined) {
        if (!Array.isArray(algorithms) || algorithms.length === 0) {
            throw new Error("options.algorithms must be a non-empty array")
        }
        const resolved: AlgorithmConfig[] = []
        for (let i = 0; i < algorithms.length; i++) {
            const name = algorithms[i]
            if (typeof name !== "string") {
                throw new Error("options.algorithms entries must be strings")
            }
            const cfg = getAlgorithm(name)
            if (!cfg) {
                throw new Error(`algorithm "${name}" not found`)
            }
            resolved.push(cfg)
        }
        return resolved
    }

    const algName = algorithm !== undefined ? algorithm : "HS256"
    if (typeof algName !== "string") {
        throw new Error("options.algorithm must be a string")
    }
    const cfg = getAlgorithm(algName)
    if (!cfg) {
        throw new Error("algorithm not found")
    }
    return [cfg]
}

/**
 * Signs a payload and returns a compact JWT string.
 */
export async function sign<Payload = Record<string, unknown>, Header = Record<string, unknown>>(
    payload: JwtPayload<Payload>,
    secret: JwtKey | undefined,
    options: JwtSignOptions<Header> | JwtAlgorithm = "HS256"
): Promise<string> {
    if (typeof options !== "string" && (typeof options !== "object" || options === null)) {
        throw new Error("options must be a string or an object")
    }

    const opts: JwtSignOptions<Header> = typeof options === "string" ? { algorithm: options } : options
    const algName = opts.algorithm !== undefined ? opts.algorithm : "HS256"
    const allowNone = opts.allowNone === true

    if (typeof algName !== "string") {
        throw new Error("options.algorithm must be a string")
    }

    const alg = getAlgorithm(algName)
    if (!alg) {
        throw new Error("algorithm not found")
    }

    if (!isPlainObject(payload)) {
        throw new Error("payload must be a plain object")
    }

    if (payload.nbf !== undefined && !isNumericDate(payload.nbf)) {
        throw new Error("payload.nbf must be a finite number")
    }

    if (payload.exp !== undefined && !isNumericDate(payload.exp)) {
        throw new Error("payload.exp must be a finite number")
    }

    if (payload.iat !== undefined && !isNumericDate(payload.iat)) {
        throw new Error("payload.iat must be a finite number")
    }

    if (opts.expiresIn !== undefined) {
        if (!isNumericDate(opts.expiresIn)) {
            throw new Error("options.expiresIn must be a finite number")
        }
        if (payload.exp !== undefined) {
            throw new Error("Cannot specify both payload.exp and options.expiresIn")
        }
    }

    if (opts.notBefore !== undefined) {
        if (!isNumericDate(opts.notBefore)) {
            throw new Error("options.notBefore must be a finite number")
        }
        if (payload.nbf !== undefined) {
            throw new Error("Cannot specify both payload.nbf and options.notBefore")
        }
    }

    if (alg.family === "none") {
        if (!allowNone) {
            throw new Error('Algorithm "none" is disabled by default; set options.allowNone = true to enable it')
        }
        if (secret !== undefined) {
            throw new Error('Algorithm "none" must not be used with a secret')
        }
    } else if (secret === undefined || secret === null) {
        throw new Error("secret must be a string, Uint8Array, ArrayBuffer, JWK, or CryptoKey")
    }

    if (opts.header !== undefined && !isPlainObject(opts.header)) {
        throw new Error("options.header must be a plain object")
    }

    const needNow =
        (!opts.noTimestamp && payload.iat === undefined) ||
        opts.expiresIn !== undefined ||
        opts.notBefore !== undefined

    let finalPayload: Record<string, unknown> = payload
    if (needNow) {
        const now = resolveCurrentTimestamp(opts.currentDate)
        finalPayload = { ...payload }
        if (!opts.noTimestamp && finalPayload.iat === undefined) {
            finalPayload.iat = now
        }
        if (opts.expiresIn !== undefined) {
            finalPayload.exp = now + opts.expiresIn
        }
        if (opts.notBefore !== undefined) {
            finalPayload.nbf = now + opts.notBefore
        }
    } else if (opts.currentDate !== undefined) {
        // Still validate currentDate option even if unused
        resolveCurrentTimestamp(opts.currentDate)
    }

    const header = {
        typ: "JWT",
        ...(opts.header ?? {}),
        alg: alg.name
    }

    const partialToken = `${textToBase64Url(JSON.stringify(header))}.${textToBase64Url(JSON.stringify(finalPayload))}`

    if (alg.family === "none") {
        return `${partialToken}.`
    }

    const key = await importKey(secret!, alg, "sign")
    const signature = await crypto.subtle.sign(alg.signVerifyParams!, key, textToUint8Array(partialToken))

    return `${partialToken}.${arrayBufferToBase64Url(signature)}`
}

/**
 * Verifies the signature and claims of a JWT.
 *
 * Always throws on implementation/configuration errors.
 * On untrusted token verification failure, returns `undefined` by default, or throws `JwtError` when `options.throwError` is `true`.
 */
export async function verify<Payload = Record<string, unknown>, Header = Record<string, unknown>>(
    token: string,
    secret: JwtVerifyKey | undefined,
    options: JwtVerifyOptions | JwtAlgorithm = "HS256"
): Promise<JwtData<Payload, Header> | undefined> {
    if (typeof token !== "string") {
        throw new Error("token must be a string")
    }

    if (typeof options !== "string" && (typeof options !== "object" || options === null)) {
        throw new Error("options must be a string or an object")
    }

    const opts: JwtVerifyOptions = typeof options === "string" ? { algorithm: options } : options
    const allowedAlgs = resolveAllowedAlgorithms(opts.algorithm, opts.algorithms)
    const clockTolerance = opts.clockTolerance !== undefined ? opts.clockTolerance : 0
    const throwError = opts.throwError === true
    const allowNone = opts.allowNone === true

    if (typeof clockTolerance !== "number" || !Number.isFinite(clockTolerance) || clockTolerance < 0) {
        throw new Error("options.clockTolerance must be a finite non-negative number")
    }

    if (opts.maxTokenAge !== undefined) {
        if (typeof opts.maxTokenAge !== "number" || !Number.isFinite(opts.maxTokenAge) || opts.maxTokenAge < 0) {
            throw new Error("options.maxTokenAge must be a finite non-negative number")
        }
    }

    if (opts.maxTokenLength !== undefined) {
        if (typeof opts.maxTokenLength !== "number" || !Number.isFinite(opts.maxTokenLength) || opts.maxTokenLength <= 0) {
            throw new Error("options.maxTokenLength must be a finite positive number")
        }
    }

    const now = resolveCurrentTimestamp(opts.currentDate)

    const hasNone = allowedAlgs.some(a => a.family === "none")
    const hasSigned = allowedAlgs.some(a => a.family !== "none")

    if (hasNone) {
        if (!allowNone) {
            throw new Error('Algorithm "none" is disabled by default; set options.allowNone = true to enable it')
        }
        if (secret !== undefined) {
            throw new Error('Algorithm "none" must not be used with a secret')
        }
        if (hasSigned) {
            throw new Error('Algorithm "none" cannot be combined with signed algorithms')
        }
    } else if (secret === undefined || secret === null) {
        throw new Error("secret must be a string, Uint8Array, ArrayBuffer, JWK, JWK Set, CryptoKey, or key resolver")
    } else if (typeof secret === "string" && secret.length === 0) {
        throw new Error("secret must not be empty")
    }

    const isResolver = typeof secret === "function"
    const isKeySet = isJwks(secret)

    // For a single signed algorithm with a static key, validate/import upfront so configuration errors always throw.
    const preImportedKey =
        !isResolver && !isKeySet && allowedAlgs.length === 1 && allowedAlgs[0].family !== "none"
            ? await importKey(secret as JwtKey, allowedAlgs[0], "verify")
            : undefined

    try {
        if (opts.maxTokenLength !== undefined && token.length > opts.maxTokenLength) {
            throw new JwtError("INVALID_TOKEN", "Token exceeds maximum allowed length")
        }

        const [tokenHeader, tokenPayload, tokenSignature] = splitToken(token)
        const header = decodeBase64UrlJson<JwtHeader<Header>>(tokenHeader, "INVALID_HEADER")

        const headerAlg = header.alg
        let matchedAlg: AlgorithmConfig | undefined
        if (typeof headerAlg === "string") {
            for (let i = 0; i < allowedAlgs.length; i++) {
                if (allowedAlgs[i].name === headerAlg) {
                    matchedAlg = allowedAlgs[i]
                    break
                }
            }
        }
        if (!matchedAlg) {
            throw new JwtError("INVALID_SIGNATURE")
        }

        validateHeaderClaims(header, opts.typ)

        if (matchedAlg.family === "none") {
            if (tokenSignature.length !== 0) {
                throw new JwtError("INVALID_SIGNATURE", "Unsecured JWT must have an empty signature")
            }
        } else {
            if (tokenSignature.length === 0) {
                throw new JwtError("INVALID_SIGNATURE")
            }
            const signatureBytes = base64UrlToUint8Array(tokenSignature)
            const signingInput = textToUint8Array(token.slice(0, tokenHeader.length + 1 + tokenPayload.length))

            let resolvedSecret: JwtKey | JwtJwks
            if (isResolver) {
                const resolved = await (secret as JwtKeyResolver)(header as JwtHeader<Record<string, unknown>>, token)
                if (resolved === null || resolved === undefined) {
                    throw new JwtError("KEY_NOT_FOUND", "Key resolver returned no key")
                }
                resolvedSecret = resolved
            } else {
                resolvedSecret = secret as JwtKey | JwtJwks
            }

            let isValid = false
            if (isJwks(resolvedSecret)) {
                const candidates = selectJwksCandidates(resolvedSecret, matchedAlg, header.kid)
                for (let i = 0; i < candidates.length; i++) {
                    const candidateKey = await importKey(candidates[i], matchedAlg, "verify")
                    if (await crypto.subtle.verify(matchedAlg.signVerifyParams!, candidateKey, signatureBytes, signingInput)) {
                        isValid = true
                        break
                    }
                }
            } else {
                const key = preImportedKey ?? (await importKey(resolvedSecret, matchedAlg, "verify"))
                isValid = await crypto.subtle.verify(matchedAlg.signVerifyParams!, key, signatureBytes, signingInput)
            }

            if (!isValid) {
                throw new JwtError("INVALID_SIGNATURE")
            }
        }

        const payload = decodeBase64UrlJson<JwtPayload<Payload>>(tokenPayload, "INVALID_PAYLOAD")
        validatePayloadClaims(payload, {
            now,
            clockTolerance,
            iss: opts.iss,
            sub: opts.sub,
            aud: opts.aud,
            jti: opts.jti,
            requireExp: opts.requireExp,
            maxTokenAge: opts.maxTokenAge
        })

        return { header, payload }
    } catch (err) {
        if (!(err instanceof JwtError)) {
            throw err
        }
        if (throwError) {
            throw err
        }
        return undefined
    }
}

/**
 * Decodes a JWT header and payload **without** verifying the signature.
 * Always use `verify()` before trusting token contents.
 */
export function decode<Payload = Record<string, unknown>, Header = Record<string, unknown>>(
    token: string
): JwtData<Payload, Header> {
    if (typeof token !== "string") {
        throw new Error("token must be a string")
    }
    const [tokenHeader, tokenPayload] = splitToken(token)
    return {
        header: decodeBase64UrlJson<JwtHeader<Header>>(tokenHeader, "INVALID_HEADER"),
        payload: decodeBase64UrlJson<JwtPayload<Payload>>(tokenPayload, "INVALID_PAYLOAD")
    }
}

export default {
    sign,
    verify,
    decode,
    importKey,
    JwtError
}
