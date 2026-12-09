import { describe, expect, test, vi } from "vitest"
import jwt, { importKey, JwtError, type JwtJwk, type JwtJwks } from "../src/index"

describe("Local JWK Set & Key Resolver (Phase 5)", async () => {
    const esKey1 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
    const esKey2 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
    const edKey = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])

    const jwkEs1: JwtJwk = { ...(await crypto.subtle.exportKey("jwk", esKey1.publicKey)), kid: "es-1", use: "sig", alg: "ES256" }
    const jwkEs2: JwtJwk = { ...(await crypto.subtle.exportKey("jwk", esKey2.publicKey)), kid: "es-2", use: "sig", alg: "ES256" }
    const jwkEsEnc: JwtJwk = { ...(await crypto.subtle.exportKey("jwk", esKey1.publicKey)), kid: "es-enc", use: "enc", alg: "ES256" }
    const jwkEd: JwtJwk = { ...(await crypto.subtle.exportKey("jwk", edKey.publicKey)), kid: "ed-1", use: "sig", alg: "EdDSA" }

    const jwks: JwtJwks = {
        keys: [jwkEsEnc, jwkEs1, jwkEs2, jwkEd]
    }

    test("Matches key by kid and algorithm in local JWK Set", async () => {
        const token1 = await jwt.sign({ sub: "u1" }, esKey1.privateKey, { algorithm: "ES256", header: { kid: "es-1" } })
        const token2 = await jwt.sign({ sub: "u2" }, esKey2.privateKey, { algorithm: "ES256", header: { kid: "es-2" } })
        const tokenEd = await jwt.sign({ sub: "u3" }, edKey.privateKey, { algorithm: "EdDSA", header: { kid: "ed-1" } })

        await expect(jwt.verify(token1, jwks, { algorithms: ["ES256", "EdDSA"] })).resolves.toMatchObject({
            header: { kid: "es-1", alg: "ES256" },
            payload: { sub: "u1" }
        })
        await expect(jwt.verify(token2, jwks, { algorithms: ["ES256", "EdDSA"] })).resolves.toMatchObject({
            header: { kid: "es-2", alg: "ES256" },
            payload: { sub: "u2" }
        })
        await expect(jwt.verify(tokenEd, jwks, { algorithms: ["ES256", "EdDSA"] })).resolves.toMatchObject({
            header: { kid: "ed-1", alg: "EdDSA" },
            payload: { sub: "u3" }
        })
    })

    test("Ignores non-signing keys (use: 'enc') and rejects unknown kid with KEY_NOT_FOUND", async () => {
        const encKidToken = await jwt.sign({ sub: "u1" }, esKey1.privateKey, { algorithm: "ES256", header: { kid: "es-enc" } })
        const unknownKidToken = await jwt.sign({ sub: "u1" }, esKey1.privateKey, { algorithm: "ES256", header: { kid: "unknown" } })

        await expect(jwt.verify(encKidToken, jwks, "ES256")).resolves.toBeUndefined()
        await expect(jwt.verify(encKidToken, jwks, { algorithm: "ES256", throwError: true })).rejects.toThrowError("KEY_NOT_FOUND")

        await expect(jwt.verify(unknownKidToken, jwks, "ES256")).resolves.toBeUndefined()
        await expect(jwt.verify(unknownKidToken, jwks, { algorithm: "ES256", throwError: true })).rejects.toMatchObject({
            code: "KEY_NOT_FOUND"
        })
    })

    test("Verifies token without kid by trying compatible JWK Set candidates", async () => {
        const tokenNoKid = await jwt.sign({ sub: "u2" }, esKey2.privateKey, "ES256")
        await expect(jwt.verify(tokenNoKid, jwks, "ES256")).resolves.toMatchObject({ payload: { sub: "u2" } })

        // Forged signature fails across all candidates
        const otherKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])
        const otherToken = await jwt.sign({ sub: "u3" }, otherKey.privateKey, "ES256")
        await expect(jwt.verify(otherToken, jwks, "ES256")).resolves.toBeUndefined()
        await expect(jwt.verify(otherToken, jwks, { algorithm: "ES256", throwError: true })).rejects.toThrowError("INVALID_SIGNATURE")
    })

    test("Rejects non-string kid header in JWK Set lookup", async () => {
        const badKidToken = await jwt.sign({ sub: "u1" }, esKey1.privateKey, {
            algorithm: "ES256",
            header: { kid: 123 as unknown as string }
        })
        await expect(jwt.verify(badKidToken, jwks, "ES256")).resolves.toBeUndefined()
        await expect(jwt.verify(badKidToken, jwks, { algorithm: "ES256", throwError: true })).rejects.toThrowError("INVALID_HEADER")
    })

    test("Supports async key-resolver returning CryptoKey, JWK, or JWK Set", async () => {
        const token = await jwt.sign({ sub: "u1" }, esKey1.privateKey, { algorithm: "ES256", header: { kid: "es-1" } })

        const resolver = vi.fn(async (header, rawToken) => {
            expect(header.kid).toBe("es-1")
            expect(rawToken).toBe(token)
            return jwks
        })

        await expect(jwt.verify(token, resolver, "ES256")).resolves.toMatchObject({ payload: { sub: "u1" } })
        expect(resolver).toHaveBeenCalledTimes(1)

        // Direct CryptoKey return
        await expect(jwt.verify(token, () => esKey1.publicKey, "ES256")).resolves.toBeTruthy()
    })

    test("Key-resolver returning null/undefined triggers KEY_NOT_FOUND; operational errors ALWAYS throw", async () => {
        const token = await jwt.sign({ sub: "u1" }, esKey1.privateKey, { algorithm: "ES256", header: { kid: "es-1" } })

        // Returning null/undefined is an untrusted token failure
        await expect(jwt.verify(token, () => undefined, "ES256")).resolves.toBeUndefined()
        await expect(jwt.verify(token, () => null, { algorithm: "ES256", throwError: true })).rejects.toThrowError("KEY_NOT_FOUND")

        // Throwing JwtError respects throwError
        await expect(
            jwt.verify(token, () => {
                throw new JwtError("KEY_NOT_FOUND", "Unknown tenant")
            }, "ES256")
        ).resolves.toBeUndefined()

        // Throwing an operational error ALWAYS throws even when throwError is false
        await expect(
            jwt.verify(token, async () => {
                throw new Error("KV store unavailable")
            }, "ES256")
        ).rejects.toThrowError("KV store unavailable")
    })

    test("Passing JWK Set directly to importKey() throws guidance error", async () => {
        await expect(importKey(jwks as never, "ES256", "verify")).rejects.toThrowError(/JWK Set cannot be passed directly/)
    })
})
