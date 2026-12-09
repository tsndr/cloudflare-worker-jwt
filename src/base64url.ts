import { JwtError, type JwtErrorCode } from "./errors"

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false })

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/
const BASE64_STD_RE = /^[A-Za-z0-9+/]*={0,2}$/
const TRAILING_REM2_RE = /[AQgw]$/
const TRAILING_REM3_RE = /[AEIMQUYcgkosw048]$/
const CHUNK_SIZE = 0x8000

type NativeBase64Uint8ArrayCtor = Uint8ArrayConstructor & {
    fromBase64?: (
        str: string,
        options?: { alphabet?: "base64" | "base64url"; lastChunkHandling?: "loose" | "strict" | "stop-before-partial" }
    ) => Uint8Array
}

type NativeBase64Uint8Array = Uint8Array & {
    toBase64?: (options?: { alphabet?: "base64" | "base64url"; omitPadding?: boolean }) => string
}

const nativeFromBase64 = (Uint8Array as NativeBase64Uint8ArrayCtor).fromBase64
const nativeToBase64 = (Uint8Array.prototype as NativeBase64Uint8Array).toBase64

export function textToUint8Array(str: string): Uint8Array {
    return textEncoder.encode(str)
}

export function bytesToByteString(bytes: Uint8Array): string {
    const len = bytes.byteLength
    if (len <= CHUNK_SIZE) {
        return String.fromCharCode.apply(null, bytes as unknown as number[])
    }
    let result = ""
    for (let i = 0; i < len; i += CHUNK_SIZE) {
        result += String.fromCharCode.apply(
            null,
            bytes.subarray(i, i + CHUNK_SIZE) as unknown as number[]
        )
    }
    return result
}

export function byteStringToBytes(byteStr: string): Uint8Array {
    const len = byteStr.length
    const bytes = new Uint8Array(len)
    for (let i = 0; i < len; i++) {
        bytes[i] = byteStr.charCodeAt(i)
    }
    return bytes
}

export function uint8ArrayToBase64Url(bytes: Uint8Array): string {
    if (nativeToBase64) {
        return nativeToBase64.call(bytes, { alphabet: "base64url", omitPadding: true })
    }
    return btoa(bytesToByteString(bytes))
        .replace(/=/g, "")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
}

export function arrayBufferToBase64Url(buffer: ArrayBuffer): string {
    return uint8ArrayToBase64Url(new Uint8Array(buffer))
}

export function textToBase64Url(str: string): string {
    return uint8ArrayToBase64Url(textEncoder.encode(str))
}

export function assertValidBase64Url(str: string): void {
    const rem = str.length & 3
    if (
        rem === 1 ||
        !BASE64URL_RE.test(str) ||
        (rem === 2 && !TRAILING_REM2_RE.test(str)) ||
        (rem === 3 && !TRAILING_REM3_RE.test(str))
    ) {
        throw new JwtError("INVALID_TOKEN", "Invalid Base64URL encoding")
    }
}

export function base64UrlToUint8Array(b64url: string): Uint8Array {
    assertValidBase64Url(b64url)
    if (b64url.length === 0) {
        return new Uint8Array(0)
    }
    if (nativeFromBase64) {
        return nativeFromBase64(b64url, { alphabet: "base64url", lastChunkHandling: "loose" })
    }
    return byteStringToBytes(atob(b64url.replace(/-/g, "+").replace(/_/g, "/")))
}

export function base64ToUint8Array(b64: string): Uint8Array {
    if (b64.length === 0 || (b64.length & 3) === 1 || !BASE64_STD_RE.test(b64)) {
        throw new Error("Invalid Base64 encoding")
    }
    if (nativeFromBase64) {
        return nativeFromBase64(b64, { alphabet: "base64", lastChunkHandling: "loose" })
    }
    return byteStringToBytes(atob(b64))
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value)
}

export function decodeBase64UrlJson<T extends Record<string, unknown>>(
    segment: string,
    errorCode: JwtErrorCode
): T {
    const bytes = base64UrlToUint8Array(segment)
    let jsonStr: string
    try {
        jsonStr = textDecoder.decode(bytes)
    } catch {
        throw new JwtError(errorCode, "Invalid UTF-8 encoding")
    }
    let parsed: unknown
    try {
        parsed = JSON.parse(jsonStr)
    } catch {
        throw new JwtError(errorCode, "Invalid JSON")
    }
    if (!isPlainObject(parsed)) {
        throw new JwtError(errorCode, "Decoded value must be a JSON object")
    }
    return parsed as T
}
