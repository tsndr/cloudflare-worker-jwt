import { describe, expect, test } from "vitest"
import jwt from "../src/index"
import { arrayBufferToBase64Url, importKey, textToBase64Url, textToUint8Array } from "../src/utils"

// Signs a payload as-is (HS256), bypassing the validation in `sign()`, to simulate tokens from other issuers.
async function signRaw(payload: unknown, secret: string): Promise<string> {
    const algorithm = { name: "HMAC", hash: { name: "SHA-256" } }
    const partialToken = `${textToBase64Url(JSON.stringify({ typ: "JWT", alg: "HS256" }))}.${textToBase64Url(JSON.stringify(payload))}`
    const key = await importKey(secret, algorithm, ["sign"])
    const signature = await crypto.subtle.sign(algorithm, key, textToUint8Array(partialToken))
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
    const offset = 30 // 30 seconds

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
        // Same low bytes as utf8Secret when truncated to 8 bits, so this must NOT verify.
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
})

describe("Sign", () => {
    const secret = "super-secret"

    test.each([...invalidNumericDates, ["NaN", NaN], ["Infinity", Infinity]])("Rejects exp of %s", async (_, value) => {
        await expect(jwt.sign({ sub: "me", exp: value as number }, secret)).rejects.toThrowError("payload.exp must be a finite number")
    })

    test.each([...invalidNumericDates, ["NaN", NaN], ["Infinity", Infinity]])("Rejects nbf of %s", async (_, value) => {
        await expect(jwt.sign({ sub: "me", nbf: value as number }, secret)).rejects.toThrowError("payload.nbf must be a finite number")
    })

    test("Accepts exp and nbf of 0", async () => {
        const token = await jwt.sign({ sub: "me", nbf: 0, exp: 0 }, secret)
        expect(jwt.decode(token).payload).toMatchObject({ nbf: 0, exp: 0 })
    })

    test("Accepts payload without exp and nbf", async () => {
        await expect(jwt.sign({ sub: "me", exp: undefined, nbf: undefined }, secret)).resolves.toBeTypeOf("string")
    })
})
