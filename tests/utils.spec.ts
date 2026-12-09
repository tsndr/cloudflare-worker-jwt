import { describe, expect, test } from "vitest"
import {
    arrayBufferToBase64Url,
    base64ToUint8Array,
    base64UrlToUint8Array,
    byteStringToBytes,
    bytesToByteString,
    decodeBase64UrlJson,
    textToBase64Url,
    textToUint8Array
} from "../src/base64url"
import { importKey, pemToBinary } from "../src/keys"

describe("Base64URL & Converters", () => {
    const testString = "cloudflare-worker-jwt"
    const testByteArray = [99, 108, 111, 117, 100, 102, 108, 97, 114, 101, 45, 119, 111, 114, 107, 101, 114, 45, 106, 119, 116]
    const testUint8Array = new Uint8Array(testByteArray)
    const testBase64String = "Y2xvdWRmbGFyZS13b3JrZXItand0"

    test("bytesToByteString", () => {
        expect(bytesToByteString(testUint8Array)).toStrictEqual(testString)
    })

    test("bytesToByteString handles buffers larger than chunk size", () => {
        const large = new Uint8Array(100_000).fill(65)
        const str = bytesToByteString(large)
        expect(str.length).toBe(100_000)
        expect(str[0]).toBe("A")
        expect(str[99_999]).toBe("A")
    })

    test("byteStringToBytes", () => {
        expect(byteStringToBytes(testString)).toStrictEqual(testUint8Array)
    })

    test("textToUint8Array", () => {
        expect(textToUint8Array(testString)).toStrictEqual(testUint8Array)
    })

    test("arrayBufferToBase64Url", () => {
        expect(arrayBufferToBase64Url(testUint8Array.buffer)).toStrictEqual(testBase64String)
    })

    test("base64UrlToUint8Array", () => {
        expect(base64UrlToUint8Array(testBase64String)).toStrictEqual(testUint8Array)
    })

    test("base64ToUint8Array", () => {
        expect(base64ToUint8Array(testBase64String)).toStrictEqual(testUint8Array)
    })

    test("textToBase64Url", () => {
        expect(textToBase64Url(testString)).toStrictEqual(testBase64String)
    })

    test("decodeBase64UrlJson decodes valid UTF-8 JSON objects and rejects invalid inputs", () => {
        const b64 = textToBase64Url(JSON.stringify({ sub: "123", emoji: "🚀" }))
        expect(decodeBase64UrlJson(b64, "INVALID_PAYLOAD")).toEqual({ sub: "123", emoji: "🚀" })

        // Invalid UTF-8 byte sequence (0xFF 0xFE)
        const badUtf8 = arrayBufferToBase64Url(new Uint8Array([0xff, 0xfe]).buffer)
        expect(() => decodeBase64UrlJson(badUtf8, "INVALID_PAYLOAD")).toThrowError("INVALID_PAYLOAD")
    })

    test("pemToBinary handles multiline and single-line SPKI/PKCS#8 PEMs and rejects legacy headers", () => {
        const multiline = `-----BEGIN PUBLIC KEY-----\n${testBase64String}\n-----END PUBLIC KEY-----`
        expect(pemToBinary(multiline)).toEqual({ format: "spki", bytes: testUint8Array })

        const singleLine = `-----BEGIN PRIVATE KEY-----${testBase64String}-----END PRIVATE KEY-----`
        expect(pemToBinary(singleLine)).toEqual({ format: "pkcs8", bytes: testUint8Array })

        const legacyPkcs1 = `-----BEGIN RSA PUBLIC KEY-----\n${testBase64String}\n-----END RSA PUBLIC KEY-----`
        expect(() => pemToBinary(legacyPkcs1)).toThrowError(/Unsupported PEM format "RSA PUBLIC KEY"/)

        const cert = `-----BEGIN CERTIFICATE-----\n${testBase64String}\n-----END CERTIFICATE-----`
        expect(() => pemToBinary(cert)).toThrowError(/Unsupported PEM format "CERTIFICATE"/)
    })
})

describe("Key Imports", () => {
    test("importKey imports HMAC text secret with extractable: false", async () => {
        const cryptoKey = await importKey("cloudflare-worker-jwt", "HS256", "verify")
        expect(cryptoKey.type).toBe("secret")
        expect(cryptoKey.extractable).toBe(false)
        expect(cryptoKey.algorithm).toMatchObject({ name: "HMAC", hash: { name: "SHA-256" }, length: 168 })
        expect(cryptoKey.usages).toEqual(["verify"])
    })

    test("importKey imports Uint8Array and ArrayBuffer HMAC secrets", async () => {
        const bytes = new Uint8Array(32).fill(7)
        const k1 = await importKey(bytes, "HS256", "sign")
        const k2 = await importKey(bytes.buffer, "HS256", "verify")
        expect(k1.extractable).toBe(false)
        expect(k2.extractable).toBe(false)
        await expect(importKey(bytes, "RS256", "verify")).rejects.toThrowError(/HMAC/)
    })

    test("importKey imports and caches JWK objects", async () => {
        const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
        const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey)

        const first = await importKey(pubJwk, "ES256", "verify")
        const second = await importKey(pubJwk, "ES256", "verify")
        expect(first).toBe(second)
        expect(first.extractable).toBe(false)

        // Mismatched algorithm / curve / use
        await expect(importKey(pubJwk, "ES384", "verify")).rejects.toThrowError(/crv/)
        await expect(importKey(pubJwk, "RS256", "verify")).rejects.toThrowError(/kty/)
        await expect(importKey({ ...pubJwk, use: "enc" }, "ES256", "verify")).rejects.toThrowError(/use/)
    })

    test("importKey imports SPKI public and PKCS#8 private PEMs and enforces usage", async () => {
        const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
        const toB64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)))
        const pubPem = `-----BEGIN PUBLIC KEY-----\n${toB64(await crypto.subtle.exportKey("spki", kp.publicKey))}\n-----END PUBLIC KEY-----`
        const privPem = `-----BEGIN PRIVATE KEY-----\n${toB64(await crypto.subtle.exportKey("pkcs8", kp.privateKey))}\n-----END PRIVATE KEY-----`

        const pubKey = await importKey(pubPem, "ES256", "verify")
        const privKey = await importKey(privPem, "ES256", "sign")
        expect(pubKey.type).toBe("public")
        expect(privKey.type).toBe("private")
        expect(pubKey.extractable).toBe(false)
        expect(privKey.extractable).toBe(false)

        await expect(importKey(pubPem, "ES256", "sign")).rejects.toThrowError(/Public key/)
        await expect(importKey(privPem, "ES256", "verify")).rejects.toThrowError(/Private key/)
    })

    test("importKey validates CryptoKey algorithm and usage", async () => {
        const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])
        await expect(importKey(kp.publicKey, "ES256", "verify")).resolves.toBe(kp.publicKey)
        await expect(importKey(kp.publicKey, "ES256", "sign")).rejects.toThrowError(/usage/)
        await expect(importKey(kp.publicKey, "ES384", "verify")).rejects.toThrowError(/curve/)
        await expect(importKey(kp.publicKey, "HS256", "verify")).rejects.toThrowError(/algorithm/)
    })
})
