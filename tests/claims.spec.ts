import { describe, expect, test } from "vitest"
import jwt from "../src/index"

describe("RFC 7519 & RFC 8725 Claim Validation (Phase 3)", () => {
    const secret = "super-secret-hmac-key"
    const fixedNow = 1_700_000_000

    test("algorithms allowlist supports algorithm rotation and rejects unlisted algorithms", async () => {
        const hs256 = await jwt.sign({ sub: "u1" }, secret, "HS256")
        const hs384 = await jwt.sign({ sub: "u1" }, secret, "HS384")
        const hs512 = await jwt.sign({ sub: "u1" }, secret, "HS512")

        await expect(jwt.verify(hs256, secret, { algorithms: ["HS256", "HS384"] })).resolves.toBeTruthy()
        await expect(jwt.verify(hs384, secret, { algorithms: ["HS256", "HS384"] })).resolves.toBeTruthy()
        await expect(jwt.verify(hs512, secret, { algorithms: ["HS256", "HS384"] })).resolves.toBeUndefined()
        await expect(jwt.verify(hs512, secret, { algorithms: ["HS256", "HS384"], throwError: true })).rejects.toThrowError("INVALID_SIGNATURE")

        // Config errors always throw
        await expect(jwt.verify(hs256, secret, { algorithm: "HS256", algorithms: ["HS256"] })).rejects.toThrowError(/cannot both/)
        await expect(jwt.verify(hs256, secret, { algorithms: [] })).rejects.toThrowError(/non-empty/)
        await expect(jwt.verify(hs256, secret, { algorithms: ["none", "HS256"], allowNone: true })).rejects.toThrowError(/must not be used with a secret/)
        await expect(jwt.verify(hs256, undefined, { algorithms: ["none", "HS256"], allowNone: true })).rejects.toThrowError(/cannot be combined/)
    })

    test("iss validation (string and string[])", async () => {
        const token = await jwt.sign({ iss: "https://auth.example.com" }, secret)
        await expect(jwt.verify(token, secret, { iss: "https://auth.example.com" })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { iss: ["https://a.example", "https://auth.example.com"] })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { iss: "https://other.example" })).resolves.toBeUndefined()
        await expect(jwt.verify(token, secret, { iss: "https://other.example", throwError: true })).rejects.toThrowError("INVALID_CLAIM")

        const noIss = await jwt.sign({ sub: "u1" }, secret)
        await expect(jwt.verify(noIss, secret, { iss: "https://auth.example.com", throwError: true })).rejects.toThrowError("INVALID_CLAIM")
    })

    test("sub validation", async () => {
        const token = await jwt.sign({ sub: "user-42" }, secret)
        await expect(jwt.verify(token, secret, { sub: "user-42" })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { sub: "user-99" })).resolves.toBeUndefined()
        await expect(jwt.verify(token, secret, { sub: "user-99", throwError: true })).rejects.toThrowError("INVALID_CLAIM")
    })

    test("jti validation", async () => {
        const token = await jwt.sign({ jti: "token-id-1" }, secret)
        await expect(jwt.verify(token, secret, { jti: "token-id-1" })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { jti: "token-id-2" })).resolves.toBeUndefined()
        await expect(jwt.verify(token, secret, { jti: "token-id-2", throwError: true })).rejects.toThrowError("INVALID_CLAIM")
    })

    test("aud validation (string and string[] combinations)", async () => {
        const singleAud = await jwt.sign({ aud: "api-a" }, secret)
        const multiAud = await jwt.sign({ aud: ["api-a", "api-b"] }, secret)
        const noAud = await jwt.sign({ sub: "u1" }, secret)
        const badAud = await jwt.sign({ aud: ["api-a", 123 as unknown as string] }, secret)

        await expect(jwt.verify(singleAud, secret, { aud: "api-a" })).resolves.toBeTruthy()
        await expect(jwt.verify(singleAud, secret, { aud: ["api-x", "api-a"] })).resolves.toBeTruthy()
        await expect(jwt.verify(singleAud, secret, { aud: "api-b" })).resolves.toBeUndefined()

        await expect(jwt.verify(multiAud, secret, { aud: "api-b" })).resolves.toBeTruthy()
        await expect(jwt.verify(multiAud, secret, { aud: ["api-c", "api-b"] })).resolves.toBeTruthy()
        await expect(jwt.verify(multiAud, secret, { aud: ["api-c", "api-d"] })).resolves.toBeUndefined()

        await expect(jwt.verify(noAud, secret, { aud: "api-a", throwError: true })).rejects.toThrowError("INVALID_CLAIM")
        await expect(jwt.verify(badAud, secret, { aud: "api-a", throwError: true })).rejects.toThrowError("INVALID_CLAIM")
    })

    test("typ header validation (RFC 8725 §3.11)", async () => {
        const atJwt = await jwt.sign({ sub: "u1" }, secret, { header: { typ: "application/at+jwt" } })
        const shortTyp = await jwt.sign({ sub: "u1" }, secret, { header: { typ: "at+jwt" } })
        const defaultJwt = await jwt.sign({ sub: "u1" }, secret)

        await expect(jwt.verify(atJwt, secret, { typ: "at+jwt" })).resolves.toBeTruthy()
        await expect(jwt.verify(atJwt, secret, { typ: "APPLICATION/AT+JWT" })).resolves.toBeTruthy()
        await expect(jwt.verify(shortTyp, secret, { typ: "application/at+jwt" })).resolves.toBeTruthy()
        await expect(jwt.verify(defaultJwt, secret, { typ: ["at+jwt", "jwt"] })).resolves.toBeTruthy()
        await expect(jwt.verify(defaultJwt, secret, { typ: "at+jwt" })).resolves.toBeUndefined()
        await expect(jwt.verify(defaultJwt, secret, { typ: "at+jwt", throwError: true })).rejects.toThrowError("INVALID_HEADER")
    })

    test("requireExp enforces presence of exp claim", async () => {
        const noExp = await jwt.sign({ sub: "u1" }, secret)
        const withExp = await jwt.sign({ sub: "u1" }, secret, { expiresIn: 60, currentDate: fixedNow })

        await expect(jwt.verify(noExp, secret, { requireExp: true })).resolves.toBeUndefined()
        await expect(jwt.verify(noExp, secret, { requireExp: true, throwError: true })).rejects.toThrowError("INVALID_CLAIM")
        await expect(jwt.verify(withExp, secret, { requireExp: true, currentDate: fixedNow + 10 })).resolves.toBeTruthy()
    })

    test("maxTokenAge validates token age and rejects missing or future iat", async () => {
        const token = await jwt.sign({ sub: "u1" }, secret, { currentDate: fixedNow })
        const noIat = await jwt.sign({ sub: "u1" }, secret, { noTimestamp: true })

        await expect(jwt.verify(token, secret, { maxTokenAge: 60, currentDate: fixedNow + 60 })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { maxTokenAge: 60, currentDate: fixedNow + 61 })).resolves.toBeUndefined()
        await expect(jwt.verify(token, secret, { maxTokenAge: 60, currentDate: fixedNow + 61, throwError: true })).rejects.toThrowError("EXPIRED")
        await expect(jwt.verify(token, secret, { maxTokenAge: 60, clockTolerance: 5, currentDate: fixedNow + 65 })).resolves.toBeTruthy()

        // Future iat beyond clockTolerance
        await expect(jwt.verify(token, secret, { maxTokenAge: 60, currentDate: fixedNow - 10, throwError: true })).rejects.toThrowError("NOT_YET_VALID")
        await expect(jwt.verify(token, secret, { maxTokenAge: 60, clockTolerance: 10, currentDate: fixedNow - 10 })).resolves.toBeTruthy()

        // Missing iat
        await expect(jwt.verify(noIat, secret, { maxTokenAge: 60, throwError: true })).rejects.toThrowError("INVALID_CLAIM")

        // Config error
        await expect(jwt.verify(token, secret, { maxTokenAge: -1 })).rejects.toThrowError(/maxTokenAge/)
    })

    test("sign() expiresIn, notBefore, noTimestamp, and currentDate", async () => {
        const date = new Date(fixedNow * 1000)
        const token = await jwt.sign({ sub: "u1" }, secret, {
            currentDate: date,
            expiresIn: 300,
            notBefore: 60
        })
        const decoded = jwt.decode(token)
        expect(decoded.payload).toEqual({
            sub: "u1",
            iat: fixedNow,
            exp: fixedNow + 300,
            nbf: fixedNow + 60
        })

        // Verify with Date currentDate
        await expect(jwt.verify(token, secret, { currentDate: new Date((fixedNow + 30) * 1000), throwError: true })).rejects.toThrowError("NOT_YET_VALID")
        await expect(jwt.verify(token, secret, { currentDate: new Date((fixedNow + 60) * 1000) })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { currentDate: new Date((fixedNow + 300) * 1000), throwError: true })).rejects.toThrowError("EXPIRED")

        // noTimestamp
        const noIat = await jwt.sign({ sub: "u1" }, secret, { noTimestamp: true })
        expect(jwt.decode(noIat).payload.iat).toBeUndefined()

        // Conflicts throw implementation errors
        await expect(jwt.sign({ exp: fixedNow + 10 }, secret, { expiresIn: 10 })).rejects.toThrowError(/expiresIn/)
        await expect(jwt.sign({ nbf: fixedNow + 10 }, secret, { notBefore: 10 })).rejects.toThrowError(/notBefore/)
        await expect(jwt.sign({ sub: "u1" }, secret, { currentDate: new Date("invalid") })).rejects.toThrowError(/currentDate/)
    })

    test("maxTokenLength guards against oversized tokens", async () => {
        const token = await jwt.sign({ sub: "u1", data: "a".repeat(500) }, secret)
        await expect(jwt.verify(token, secret, { maxTokenLength: 200 })).resolves.toBeUndefined()
        await expect(jwt.verify(token, secret, { maxTokenLength: 200, throwError: true })).rejects.toThrowError("INVALID_TOKEN")
        await expect(jwt.verify(token, secret, { maxTokenLength: token.length })).resolves.toBeTruthy()
        await expect(jwt.verify(token, secret, { maxTokenLength: 0 })).rejects.toThrowError(/maxTokenLength/)
    })
})
