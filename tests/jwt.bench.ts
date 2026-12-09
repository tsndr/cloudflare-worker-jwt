import { bench, describe } from "vitest"
import jwt, { importKey } from "../src/index"

const secret = "a-sufficiently-long-super-secret-hmac-key-for-benchmarks"
const smallPayload = { sub: "user_1234567890", name: "John Doe", role: "admin" }
const largePayload = { sub: "user_1234567890", data: "x".repeat(100_000) }

const hs256KeySign = await importKey(secret, "HS256", "sign")
const hs256KeyVerify = await importKey(secret, "HS256", "verify")

const es256Pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
)
const es256PubJwk = await crypto.subtle.exportKey("jwk", es256Pair.publicKey)
const es256PrivJwk = await crypto.subtle.exportKey("jwk", es256Pair.privateKey)

const rs256Pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"]
)
const rs256PubJwk = await crypto.subtle.exportKey("jwk", rs256Pair.publicKey)

const ps256Pair = await crypto.subtle.generateKey(
    { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"]
)
const ps256PubJwk = await crypto.subtle.exportKey("jwk", ps256Pair.publicKey)

const edPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
const edPubJwk = { ...(await crypto.subtle.exportKey("jwk", edPair.publicKey)), kid: "ed-1", alg: "EdDSA", use: "sig" }
const jwks = { keys: [{ ...es256PubJwk, kid: "es-1", use: "sig" }, edPubJwk] }

const hs256Token = await jwt.sign(smallPayload, hs256KeySign, "HS256")
const hs256LargeToken = await jwt.sign(largePayload, hs256KeySign, "HS256")
const es256Token = await jwt.sign(smallPayload, es256Pair.privateKey, "ES256")
const rs256Token = await jwt.sign(smallPayload, rs256Pair.privateKey, "RS256")
const ps256Token = await jwt.sign(smallPayload, ps256Pair.privateKey, "PS256")
const edToken = await jwt.sign(smallPayload, edPair.privateKey, { algorithm: "EdDSA", header: { kid: "ed-1" } })
const forgedToken = `${hs256Token.slice(0, hs256Token.lastIndexOf(".") + 1)}${"A".repeat(43)}`

describe("Sign", () => {
    bench("HS256 (string secret, small payload)", async () => {
        await jwt.sign(smallPayload, secret, "HS256")
    })

    bench("HS256 (CryptoKey, small payload)", async () => {
        await jwt.sign(smallPayload, hs256KeySign, "HS256")
    })

    bench("HS256 (CryptoKey, 100KB payload)", async () => {
        await jwt.sign(largePayload, hs256KeySign, "HS256")
    })

    bench("ES256 (JWK cached)", async () => {
        await jwt.sign(smallPayload, es256PrivJwk, "ES256")
    })

    bench("ES256 (CryptoKey)", async () => {
        await jwt.sign(smallPayload, es256Pair.privateKey, "ES256")
    })

    bench("EdDSA (CryptoKey)", async () => {
        await jwt.sign(smallPayload, edPair.privateKey, "EdDSA")
    })
})

describe("Verify", () => {
    bench("HS256 (string secret, small payload)", async () => {
        await jwt.verify(hs256Token, secret, "HS256")
    })

    bench("HS256 (CryptoKey, small payload)", async () => {
        await jwt.verify(hs256Token, hs256KeyVerify, "HS256")
    })

    bench("HS256 (CryptoKey, 100KB payload)", async () => {
        await jwt.verify(hs256LargeToken, hs256KeyVerify, "HS256")
    })

    bench("ES256 (JWK cached)", async () => {
        await jwt.verify(es256Token, es256PubJwk, "ES256")
    })

    bench("ES256 (CryptoKey)", async () => {
        await jwt.verify(es256Token, es256Pair.publicKey, "ES256")
    })

    bench("RS256 (JWK cached)", async () => {
        await jwt.verify(rs256Token, rs256PubJwk, "RS256")
    })

    bench("PS256 (JWK cached)", async () => {
        await jwt.verify(ps256Token, ps256PubJwk, "PS256")
    })

    bench("EdDSA (Local JWKS cached)", async () => {
        await jwt.verify(edToken, jwks, "EdDSA")
    })

    bench("Reject forged signature (CryptoKey)", async () => {
        await jwt.verify(forgedToken, hs256KeyVerify, "HS256")
    })

    bench("Reject malformed token (fast-fail)", async () => {
        await jwt.verify("not-a-jwt", hs256KeyVerify, "HS256")
    })
})

describe("Decode", () => {
    bench("decode (small payload)", () => {
        jwt.decode(hs256Token)
    })

    bench("decode (100KB payload)", () => {
        jwt.decode(hs256LargeToken)
    })
})
