export type JwtAlgorithm =
    | "none"
    | "ES256"
    | "ES384"
    | "ES512"
    | "HS256"
    | "HS384"
    | "HS512"
    | "RS256"
    | "RS384"
    | "RS512"
    | "PS256"
    | "PS384"
    | "PS512"
    | "EdDSA"

export type AlgorithmFamily =
    | "none"
    | "HMAC"
    | "RSASSA-PKCS1-v1_5"
    | "RSA-PSS"
    | "ECDSA"
    | "Ed25519"

export type SubtleImportParams = {
    readonly name: string
    readonly hash?: { readonly name: string }
    readonly namedCurve?: string
}

export type SubtleSignVerifyParams = {
    readonly name: string
    readonly hash?: { readonly name: string }
    readonly saltLength?: number
}

export type AlgorithmConfig = {
    readonly name: JwtAlgorithm
    readonly family: AlgorithmFamily
    readonly kty?: "oct" | "RSA" | "EC" | "OKP"
    readonly crv?: "P-256" | "P-384" | "P-521" | "Ed25519"
    readonly hash?: "SHA-256" | "SHA-384" | "SHA-512"
    readonly importParams?: SubtleImportParams
    readonly signVerifyParams?: SubtleSignVerifyParams
}

const registry: Record<string, AlgorithmConfig> = Object.assign(Object.create(null), {
    none: {
        name: "none",
        family: "none"
    },
    HS256: {
        name: "HS256",
        family: "HMAC",
        kty: "oct",
        hash: "SHA-256",
        importParams: { name: "HMAC", hash: { name: "SHA-256" } },
        signVerifyParams: { name: "HMAC" }
    },
    HS384: {
        name: "HS384",
        family: "HMAC",
        kty: "oct",
        hash: "SHA-384",
        importParams: { name: "HMAC", hash: { name: "SHA-384" } },
        signVerifyParams: { name: "HMAC" }
    },
    HS512: {
        name: "HS512",
        family: "HMAC",
        kty: "oct",
        hash: "SHA-512",
        importParams: { name: "HMAC", hash: { name: "SHA-512" } },
        signVerifyParams: { name: "HMAC" }
    },
    RS256: {
        name: "RS256",
        family: "RSASSA-PKCS1-v1_5",
        kty: "RSA",
        hash: "SHA-256",
        importParams: { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } },
        signVerifyParams: { name: "RSASSA-PKCS1-v1_5" }
    },
    RS384: {
        name: "RS384",
        family: "RSASSA-PKCS1-v1_5",
        kty: "RSA",
        hash: "SHA-384",
        importParams: { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-384" } },
        signVerifyParams: { name: "RSASSA-PKCS1-v1_5" }
    },
    RS512: {
        name: "RS512",
        family: "RSASSA-PKCS1-v1_5",
        kty: "RSA",
        hash: "SHA-512",
        importParams: { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-512" } },
        signVerifyParams: { name: "RSASSA-PKCS1-v1_5" }
    },
    PS256: {
        name: "PS256",
        family: "RSA-PSS",
        kty: "RSA",
        hash: "SHA-256",
        importParams: { name: "RSA-PSS", hash: { name: "SHA-256" } },
        signVerifyParams: { name: "RSA-PSS", saltLength: 32 }
    },
    PS384: {
        name: "PS384",
        family: "RSA-PSS",
        kty: "RSA",
        hash: "SHA-384",
        importParams: { name: "RSA-PSS", hash: { name: "SHA-384" } },
        signVerifyParams: { name: "RSA-PSS", saltLength: 48 }
    },
    PS512: {
        name: "PS512",
        family: "RSA-PSS",
        kty: "RSA",
        hash: "SHA-512",
        importParams: { name: "RSA-PSS", hash: { name: "SHA-512" } },
        signVerifyParams: { name: "RSA-PSS", saltLength: 64 }
    },
    ES256: {
        name: "ES256",
        family: "ECDSA",
        kty: "EC",
        crv: "P-256",
        hash: "SHA-256",
        importParams: { name: "ECDSA", namedCurve: "P-256" },
        signVerifyParams: { name: "ECDSA", hash: { name: "SHA-256" } }
    },
    ES384: {
        name: "ES384",
        family: "ECDSA",
        kty: "EC",
        crv: "P-384",
        hash: "SHA-384",
        importParams: { name: "ECDSA", namedCurve: "P-384" },
        signVerifyParams: { name: "ECDSA", hash: { name: "SHA-384" } }
    },
    ES512: {
        name: "ES512",
        family: "ECDSA",
        kty: "EC",
        crv: "P-521",
        hash: "SHA-512",
        importParams: { name: "ECDSA", namedCurve: "P-521" },
        signVerifyParams: { name: "ECDSA", hash: { name: "SHA-512" } }
    },
    EdDSA: {
        name: "EdDSA",
        family: "Ed25519",
        kty: "OKP",
        crv: "Ed25519",
        importParams: { name: "Ed25519" },
        signVerifyParams: { name: "Ed25519" }
    }
})

export function getAlgorithm(name: string): AlgorithmConfig | undefined {
    return registry[name]
}
