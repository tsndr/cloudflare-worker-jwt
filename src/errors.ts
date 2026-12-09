export type JwtErrorCode =
    | "INVALID_TOKEN"
    | "INVALID_HEADER"
    | "INVALID_PAYLOAD"
    | "INVALID_CLAIM"
    | "INVALID_SIGNATURE"
    | "EXPIRED"
    | "NOT_YET_VALID"
    | "KEY_NOT_FOUND"

export class JwtError extends Error {
    readonly code: JwtErrorCode

    constructor(code: JwtErrorCode, detail?: string) {
        super(detail ? `${code}: ${detail}` : code)
        this.name = "JwtError"
        this.code = code
    }
}
