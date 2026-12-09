import { JwtError } from "./errors"

export type ClaimValidationOptions = {
    clockTolerance: number
    now: number
    iss?: string | readonly string[]
    sub?: string
    aud?: string | readonly string[]
    jti?: string
    typ?: string | readonly string[]
    requireExp?: boolean
    maxTokenAge?: number
}

export function isNumericDate(value: unknown): value is number {
    return typeof value === "number" && Number.isFinite(value)
}

export function resolveCurrentTimestamp(currentDate?: number | Date): number {
    if (currentDate === undefined) {
        return Math.floor(Date.now() / 1000)
    }
    if (currentDate instanceof Date) {
        const ms = currentDate.getTime()
        if (!Number.isFinite(ms)) {
            throw new Error("options.currentDate must be a valid Date")
        }
        return Math.floor(ms / 1000)
    }
    if (typeof currentDate === "number" && Number.isFinite(currentDate)) {
        return Math.floor(currentDate)
    }
    throw new Error("options.currentDate must be a finite number or valid Date")
}

function normalizeTyp(typ: string): string {
    const lower = typ.toLowerCase()
    return lower.startsWith("application/") ? lower.slice(12) : lower
}

export function validateHeaderClaims(
    header: Record<string, unknown>,
    expectedTyp?: string | readonly string[]
): void {
    if (header.crit !== undefined) {
        throw new JwtError("INVALID_HEADER", "Unsupported critical header parameter")
    }

    if (expectedTyp !== undefined) {
        if (typeof header.typ !== "string") {
            throw new JwtError("INVALID_HEADER", "Missing or invalid typ header")
        }
        const actual = normalizeTyp(header.typ)
        if (typeof expectedTyp === "string") {
            if (actual !== normalizeTyp(expectedTyp)) {
                throw new JwtError("INVALID_HEADER", "Unexpected typ header")
            }
        } else {
            let matched = false
            for (let i = 0; i < expectedTyp.length; i++) {
                if (actual === normalizeTyp(expectedTyp[i])) {
                    matched = true
                    break
                }
            }
            if (!matched) {
                throw new JwtError("INVALID_HEADER", "Unexpected typ header")
            }
        }
    }
}

export function validatePayloadClaims(
    payload: Record<string, unknown>,
    opts: ClaimValidationOptions
): void {
    const { now, clockTolerance, iss, sub, aud, jti, requireExp, maxTokenAge } = opts
    const { nbf, exp, iat } = payload

    if (nbf !== undefined) {
        if (!isNumericDate(nbf)) {
            throw new JwtError("INVALID_CLAIM", "Invalid nbf claim")
        }
        if (nbf > now && (nbf - now) > clockTolerance) {
            throw new JwtError("NOT_YET_VALID")
        }
    }

    if (exp !== undefined) {
        if (!isNumericDate(exp)) {
            throw new JwtError("INVALID_CLAIM", "Invalid exp claim")
        }
        if ((now - exp) >= clockTolerance) {
            throw new JwtError("EXPIRED")
        }
    } else if (requireExp) {
        throw new JwtError("INVALID_CLAIM", "Missing required exp claim")
    }

    if (iat !== undefined) {
        if (!isNumericDate(iat)) {
            throw new JwtError("INVALID_CLAIM", "Invalid iat claim")
        }
    }

    if (maxTokenAge !== undefined) {
        if (iat === undefined) {
            throw new JwtError("INVALID_CLAIM", "Missing required iat claim for maxTokenAge")
        }
        const issuedAt = iat as number
        if (issuedAt > now + clockTolerance) {
            throw new JwtError("NOT_YET_VALID", "Token iat is in the future")
        }
        if ((now - issuedAt) > (maxTokenAge + clockTolerance)) {
            throw new JwtError("EXPIRED", "Token exceeds maxTokenAge")
        }
    }

    if (iss !== undefined) {
        if (typeof payload.iss !== "string") {
            throw new JwtError("INVALID_CLAIM", "Missing or invalid iss claim")
        }
        if (typeof iss === "string") {
            if (payload.iss !== iss) {
                throw new JwtError("INVALID_CLAIM", "Unexpected iss claim")
            }
        } else if (!iss.includes(payload.iss)) {
            throw new JwtError("INVALID_CLAIM", "Unexpected iss claim")
        }
    }

    if (sub !== undefined) {
        if (typeof payload.sub !== "string" || payload.sub !== sub) {
            throw new JwtError("INVALID_CLAIM", "Unexpected sub claim")
        }
    }

    if (jti !== undefined) {
        if (typeof payload.jti !== "string" || payload.jti !== jti) {
            throw new JwtError("INVALID_CLAIM", "Unexpected jti claim")
        }
    }

    if (aud !== undefined) {
        const tokenAud = payload.aud
        const expectedList = typeof aud === "string" ? [aud] : aud

        if (typeof tokenAud === "string") {
            if (!expectedList.includes(tokenAud)) {
                throw new JwtError("INVALID_CLAIM", "Unexpected aud claim")
            }
        } else if (Array.isArray(tokenAud)) {
            let matched = false
            for (let i = 0; i < tokenAud.length; i++) {
                const entry = tokenAud[i]
                if (typeof entry !== "string") {
                    throw new JwtError("INVALID_CLAIM", "Invalid aud claim")
                }
                if (!matched && expectedList.includes(entry)) {
                    matched = true
                }
            }
            if (!matched) {
                throw new JwtError("INVALID_CLAIM", "Unexpected aud claim")
            }
        } else {
            throw new JwtError("INVALID_CLAIM", "Missing or invalid aud claim")
        }
    }
}
