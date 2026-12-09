import { describe, expect, test } from "vitest"
import jwt, { JwtError } from "../src/index"
import { arrayBufferToBase64Url, textToBase64Url, textToUint8Array } from "../src/base64url"
import { importKey } from "../src/keys"

// Signs a payload/header as-is (HS256), bypassing `sign()` validation, to simulate tokens from external issuers.
async function signRaw(payload: unknown, secret: string, header: Record<string, unknown> = { typ: "JWT", alg: "HS256" }): Promise<string> {
    const partialToken = `${textToBase64Url(JSON.stringify(header))}.${textToBase64Url(JSON.stringify(payload))}`
    const key = await importKey(secret, "HS256", "sign")
    const signature = await crypto.subtle.sign({ name: "HMAC" }, key, textToUint8Array(partialToken))
    return `${partialToken}.${arrayBufferToBase64Url(signature)}`
}

// Values that are not a valid NumericDate (RFC 7519) once serialized to JSON.
const invalidNumericDates: [string, unknown][] = [
    ["null", null],
    ["empty string", ""],
    ["false", false],
    ["true", true],
    ["numeric string", "0"],
    ["non-numeric string", "abc"],
    ["object", {}],
    ["array", [0]]
]

describe("Verify", async () => {
    const secret = "super-secret"

    const now = Math.floor(Date.now() / 1000)
    const offset = 30

    const validToken = await jwt.sign({ sub: "me", nbf: now - offset }, secret)
    const notYetExpired = await jwt.sign({ sub: "me", exp: now + offset }, secret)
    const notYetValidToken = await jwt.sign({ sub: "me", nbf: now + offset }, secret)
    const expiredToken = await jwt.sign({ sub: "me", exp: now - offset }, secret)

    test("Valid", async () => {
        await expect(jwt.verify(validToken, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("Not yet expired", async () => {
        await expect(jwt.verify(notYetExpired, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("Not yet valid", async () => {
        await expect(jwt.verify(notYetValidToken, secret, { throwError: true })).rejects.toThrowError("NOT_YET_VALID")
    })

    test("Expired", async () => {
        await expect(jwt.verify(expiredToken, secret, { throwError: true })).rejects.toThrowError("EXPIRED")
    })

    test("Clock offset", async () => {
        await expect(jwt.verify(notYetValidToken, secret, { clockTolerance: offset, throwError: true })).resolves.toBeTruthy()
        await expect(jwt.verify(expiredToken, secret, { clockTolerance: offset + 1, throwError: true })).resolves.toBeTruthy()

        await expect(jwt.verify(notYetValidToken, secret, { clockTolerance: offset - 1, throwError: true })).rejects.toThrowError("NOT_YET_VALID")
        await expect(jwt.verify(expiredToken, secret, { clockTolerance: offset, throwError: true })).rejects.toThrowError("EXPIRED")
    })

    test("Expires exactly at exp", async () => {
        const nowToken = await jwt.sign({ sub: "me", exp: Math.floor(Date.now() / 1000) }, secret)
        await expect(jwt.verify(nowToken, secret, { throwError: true })).rejects.toThrowError("EXPIRED")
    })

    test("Non-ASCII secret is UTF-8 encoded", async () => {
        const utf8Secret = "密码-secret"
        const token = await jwt.sign({ sub: "me" }, utf8Secret)
        await expect(jwt.verify(token, utf8Secret, { throwError: true })).resolves.toBeTruthy()
        const collidingSecret = String.fromCharCode(0x1bc6, 0x1801) + "-secret"
        await expect(jwt.verify(token, collidingSecret, { throwError: true })).rejects.toThrowError("INVALID_SIGNATURE")
    })

    test("Large payload", async () => {
        const token = await jwt.sign({ sub: "me", data: "x".repeat(1_000_000) }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("Raw signed token verifies", async () => {
        const token = await signRaw({ sub: "me", exp: now + offset }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("exp of 0 is expired", async () => {
        const token = await signRaw({ sub: "me", exp: 0 }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).rejects.toThrowError("EXPIRED")
        await expect(jwt.verify(token, secret)).resolves.toBeUndefined()
    })

    test("nbf of 0 is valid", async () => {
        const token = await signRaw({ sub: "me", nbf: 0 }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("Missing exp and nbf is valid", async () => {
        const token = await signRaw({ sub: "me" }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test.each(invalidNumericDates)("Rejects exp of %s", async (_, value) => {
        const token = await signRaw({ sub: "me", exp: value }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).rejects.toThrowError("INVALID_CLAIM")
        await expect(jwt.verify(token, secret)).resolves.toBeUndefined()
    })

    test.each(invalidNumericDates)("Rejects nbf of %s", async (_, value) => {
        const token = await signRaw({ sub: "me", nbf: value }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).rejects.toThrowError("INVALID_CLAIM")
        await expect(jwt.verify(token, secret)).resolves.toBeUndefined()
    })

    test.each(invalidNumericDates)("Rejects iat of %s", async (_, value) => {
        const token = await signRaw({ sub: "me", iat: value }, secret)
        await expect(jwt.verify(token, secret, { throwError: true })).rejects.toThrowError("INVALID_CLAIM")
        await expect(jwt.verify(token, secret)).resolves.toBeUndefined()
    })
})

describe("Security Hardening (Phase 1)", () => {
    const secret = "super-secret"

    test("Rejects trailing 4th segment appended to valid token", async () => {
        const token = await jwt.sign({ sub: "me" }, secret)
        const smuggled = `${token}.extra`
        await expect(jwt.verify(smuggled, secret)).resolves.toBeUndefined()
        await expect(jwt.verify(smuggled, secret, { throwError: true })).rejects.toThrow(JwtError)
    })

    test("Rejects 2-part tokens", async () => {
        const token = await jwt.sign({ sub: "me" }, secret)
        const twoPart = token.split(".").slice(0, 2).join(".")
        await expect(jwt.verify(twoPart, secret)).resolves.toBeUndefined()
        await expect(jwt.verify(twoPart, secret, { throwError: true })).rejects.toThrowError("INVALID_TOKEN")
    })

    test("Malformed tokens return undefined when throwError is false", async () => {
        const malformed = [
            "",
            "not-a-jwt",
            "a.b",
            "a.b.c.d",
            "!!!.!!!.!!!",
            `${textToBase64Url("not-json")}.${textToBase64Url("{}")}.sig`,
            `${textToBase64Url("[]")}.${textToBase64Url("{}")}.sig`,
            `${textToBase64Url("null")}.${textToBase64Url("{}")}.sig`,
            "e30..sig",
            ".e30.sig"
        ]
        for (const bad of malformed) {
            await expect(jwt.verify(bad, secret)).resolves.toBeUndefined()
            await expect(jwt.verify(bad, secret, { throwError: true })).rejects.toThrow(JwtError)
        }
    })

    test("Rejects non-canonical Base64URL in signature (whitespace, padding, +, /, trailing bits)", async () => {
        const token = await jwt.sign({ sub: "me" }, secret)
        const [h, p, s] = token.split(".")

        // Whitespace
        await expect(jwt.verify(`${h}.${p}. ${s}`, secret)).resolves.toBeUndefined()
        await expect(jwt.verify(`${h}.${p}.${s}\n`, secret)).resolves.toBeUndefined()
        // Padding
        await expect(jwt.verify(`${h}.${p}.${s}=`, secret)).resolves.toBeUndefined()
        // Standard base64 chars
        const withStdChars = `${h}.${p}.${s.replace(/-/g, "+").replace(/_/g, "/")}`
        if (withStdChars !== token) {
            await expect(jwt.verify(withStdChars, secret)).resolves.toBeUndefined()
        }
        // Non-canonical trailing bits: HS256 signature is 32 bytes -> 43 base64url chars (rem === 3, 2 trailing zero bits)
        // Flipping the LSB of the last character mutates an unused trailing bit.
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        const lastIdx = alphabet.indexOf(s[s.length - 1])
        const mutatedLast = alphabet[lastIdx ^ 1]
        const mutatedSig = s.slice(0, -1) + mutatedLast
        await expect(jwt.verify(`${h}.${p}.${mutatedSig}`, secret)).resolves.toBeUndefined()
        await expect(jwt.verify(`${h}.${p}.${mutatedSig}`, secret, { throwError: true })).rejects.toThrowError("INVALID_TOKEN")
    })

    test("Rejects non-object JSON payloads (RFC 7519)", async () => {
        for (const payload of [null, true, 123, "hello", [1, 2, 3]]) {
            const token = await signRaw(payload, secret)
            await expect(jwt.verify(token, secret)).resolves.toBeUndefined()
            await expect(jwt.verify(token, secret, { throwError: true })).rejects.toThrowError("INVALID_PAYLOAD")
        }
    })

    test("Rejects unrecognized crit header parameter (RFC 7515 §4.1.11)", async () => {
        const token = await signRaw({ sub: "me" }, secret, { typ: "JWT", alg: "HS256", crit: ["exp"] })
        await expect(jwt.verify(token, secret)).resolves.toBeUndefined()
        await expect(jwt.verify(token, secret, { throwError: true })).rejects.toThrowError("INVALID_HEADER")
    })

    test("Verifies signature BEFORE evaluating payload claims", async () => {
        const expired = await signRaw({ sub: "me", exp: 1 }, secret)
        const parts = expired.split(".")
        const forged = `${parts[0]}.${parts[1]}.${"A".repeat(43)}`
        await expect(jwt.verify(forged, secret, { throwError: true })).rejects.toThrowError("INVALID_SIGNATURE")
    })

    test("alg: 'none' is disabled by default, forbids secret, requires empty signature", async () => {
        await expect(jwt.sign({ sub: "me" }, undefined, "none")).rejects.toThrowError(/disabled by default/)
        await expect(jwt.sign({ sub: "me" }, "secret", { algorithm: "none", allowNone: true })).rejects.toThrowError(/must not be used with a secret/)

        const noneToken = await jwt.sign({ sub: "me" }, undefined, { algorithm: "none", allowNone: true })
        expect(noneToken.endsWith(".")).toBe(true)

        await expect(jwt.verify(noneToken, undefined, "none")).rejects.toThrowError(/disabled by default/)
        await expect(jwt.verify(noneToken, "secret", { algorithm: "none", allowNone: true })).rejects.toThrowError(/must not be used with a secret/)
        await expect(jwt.verify(noneToken, undefined, { algorithm: "none", allowNone: true })).resolves.toBeTruthy()

        // Non-empty signature on 'none' token must be rejected
        await expect(jwt.verify(`${noneToken}nonempty`, undefined, { algorithm: "none", allowNone: true })).resolves.toBeUndefined()
        await expect(jwt.verify(`${noneToken}nonempty`, undefined, { algorithm: "none", allowNone: true, throwError: true })).rejects.toThrowError("INVALID_SIGNATURE")
    })

    test("Implementation/configuration errors ALWAYS throw even when throwError is false", async () => {
        const valid = await jwt.sign({ sub: "me" }, secret)

        await expect(jwt.verify(null as unknown as string, secret)).rejects.toThrowError("token must be a string")
        await expect(jwt.verify(valid, null as unknown as string)).rejects.toThrowError(/secret/)
        await expect(jwt.verify(valid, "")).rejects.toThrowError(/secret must not be empty/)
        await expect(jwt.verify(valid, secret, { clockTolerance: NaN })).rejects.toThrowError(/clockTolerance/)
        await expect(jwt.verify(valid, secret, { clockTolerance: -5 })).rejects.toThrowError(/clockTolerance/)
        await expect(jwt.verify(valid, secret, { clockTolerance: Infinity })).rejects.toThrowError(/clockTolerance/)
        await expect(jwt.verify(valid, secret, "toString" as never)).rejects.toThrowError("algorithm not found")
        await expect(jwt.verify(valid, secret, "__proto__" as never)).rejects.toThrowError("algorithm not found")

        // PEM passed to HS256 must throw (prevents key confusion)
        const fakeCert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
        await expect(jwt.verify(valid, fakeCert)).rejects.toThrowError(/PEM keys cannot be used with HMAC/)
    })

    test("HMAC secrets containing 'PUBLIC' or 'PRIVATE' work properly", async () => {
        for (const s of ["MY_PUBLIC_SECRET", "MY_PRIVATE_KEY_VALUE"]) {
            const token = await jwt.sign({ sub: "me" }, s)
            await expect(jwt.verify(token, s, { throwError: true })).resolves.toBeTruthy()
        }
    })

    test("Single-line PEM keys work properly", async () => {
        const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
        const spki = await crypto.subtle.exportKey("spki", kp.publicKey)
        const pkcs8 = await crypto.subtle.exportKey("pkcs8", kp.privateKey)
        const toB64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)))
        const singleLinePub = `-----BEGIN PUBLIC KEY-----${toB64(spki)}-----END PUBLIC KEY-----`
        const singleLinePriv = `-----BEGIN PRIVATE KEY-----${toB64(pkcs8)}-----END PRIVATE KEY-----`

        const token = await jwt.sign({ sub: "me" }, singleLinePriv, "ES256")
        await expect(jwt.verify(token, singleLinePub, "ES256")).resolves.toBeTruthy()
    })

    test("JWK with ext: false imports cleanly with extractable: false", async () => {
        const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
        const pubJwk = { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), ext: false }
        const privJwk = { ...(await crypto.subtle.exportKey("jwk", kp.privateKey)), ext: false }

        const token = await jwt.sign({ sub: "me" }, privJwk, "ES256")
        await expect(jwt.verify(token, pubJwk, "ES256")).resolves.toBeTruthy()
    })
})

describe("Sign", () => {
    const secret = "super-secret"

    test.each([...invalidNumericDates, ["NaN", NaN], ["Infinity", Infinity]])("Rejects exp of %s", async (_, value) => {
        await expect(jwt.sign({ sub: "me", exp: value as number }, secret)).rejects.toThrowError("payload.exp must be a finite number")
    })

    test.each([...invalidNumericDates, ["NaN", NaN], ["Infinity", Infinity]])("Rejects nbf of %s", async (_, value) => {
        await expect(jwt.sign({ sub: "me", nbf: value as number }, secret)).rejects.toThrowError("payload.nbf must be a finite number")
    })

    test.each([...invalidNumericDates, ["NaN", NaN], ["Infinity", Infinity]])("Rejects iat of %s", async (_, value) => {
        await expect(jwt.sign({ sub: "me", iat: value as number }, secret)).rejects.toThrowError("payload.iat must be a finite number")
    })

    test("Accepts exp, nbf, and iat of 0 without mutating payload", async () => {
        const input = { sub: "me", nbf: 0, exp: 0, iat: 0 }
        const token = await jwt.sign(input, secret)
        expect(jwt.decode(token).payload).toMatchObject({ nbf: 0, exp: 0, iat: 0 })
    })

    test("Does not mutate caller payload when injecting iat", async () => {
        const input: { sub: string; iat?: number } = { sub: "me" }
        const token = await jwt.sign(input, secret)
        expect(input.iat).toBeUndefined()
        expect(typeof jwt.decode(token).payload.iat).toBe("number")
    })

    test("Preserves default typ: 'JWT' when options.header is provided", async () => {
        const token = await jwt.sign({ sub: "me" }, secret, { header: { kid: "key-1" } })
        expect(jwt.decode(token).header).toEqual({ typ: "JWT", kid: "key-1", alg: "HS256" })
    })

    test("Allows custom typ override and prevents header.alg from overriding options.algorithm", async () => {
        const token = await jwt.sign({ sub: "me" }, secret, {
            algorithm: "HS384",
            header: { typ: "at+jwt", alg: "HS256" }
        })
        expect(jwt.decode(token).header).toEqual({ typ: "at+jwt", alg: "HS384" })
    })

    test("Handles explicit undefined options.algorithm safely", async () => {
        const token = await jwt.sign({ sub: "me" }, secret, { algorithm: undefined })
        expect(jwt.decode(token).header.alg).toBe("HS256")
        await expect(jwt.verify(token, secret, { algorithm: undefined })).resolves.toBeTruthy()
    })

    test("Accepts payload without exp and nbf", async () => {
        await expect(jwt.sign({ sub: "me", exp: undefined, nbf: undefined }, secret)).resolves.toBeTypeOf("string")
    })
})
