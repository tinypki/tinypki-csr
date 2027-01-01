/** What is chosen in the forms, and how it's passed to the library. The snippets are made from the same objects as the calls. */
import type {ExtendedKeyUsage, IGenerateCSRParams, IGeneratePKCS12Params, KeyPairAlgorithm, KeyUsage} from "@tinypki/tinypki-csr";

export const SAN_TYPES = ["dns", "email", "ip", "uri", "upn", "guid", "id", "dn"] as const;
export type SanType = (typeof SAN_TYPES)[number];

export const SAN_EXAMPLES: Record<SanType, string> = {
    dns: "example.com",
    email: "janusz@example.com",
    ip: "127.0.0.1",
    uri: "https://example.com",
    upn: "janusz@example.com",
    guid: "f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
    id: "1.2.3.4",
    dn: "CN=example,O=Example",
};

export type PKCS12Algorithm = NonNullable<IGeneratePKCS12Params["pkcs12Algorithm"]>;

export interface CSRSettings {
    commonName: string;
    organization: string;
    subjectAltNames: { id: number; type: SanType; value: string }[];
    /** one of KEY_ALGORITHMS */
    keyAlgorithm: string;
    /** empty: the library's default */
    keyUsages: KeyUsage[];
    extendedKeyUsages: ExtendedKeyUsage[];
}

export interface PKCS12Settings {
    algorithm: PKCS12Algorithm;
    friendlyName: string;
}

const rsa = (name: string, modulusLength: number, hash: string, saltLength?: number): KeyPairAlgorithm => ({
    name, modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash, ...(saltLength && {saltLength}),
});

export const KEY_ALGORITHMS: Record<string, KeyPairAlgorithm> = {
    "ECDSA P-256": {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"},
    "RSA 2048": rsa("RSASSA-PKCS1-v1_5", 2048, "SHA-256"),
    "RSA 4096": rsa("RSASSA-PKCS1-v1_5", 4096, "SHA-256"),
    "ECDSA P-384": {name: "ECDSA", namedCurve: "P-384", hash: "SHA-384"},
    "Ed25519": {name: "Ed25519"},
    "RSA 3072": rsa("RSASSA-PKCS1-v1_5", 3072, "SHA-256"),
    "RSA 4096, SHA-512": rsa("RSASSA-PKCS1-v1_5", 4096, "SHA-512"),
    "RSA-PSS 2048": rsa("RSA-PSS", 2048, "SHA-256", 32),
    "RSA-PSS 3072": rsa("RSA-PSS", 3072, "SHA-256", 32),
    "RSA-PSS 4096": rsa("RSA-PSS", 4096, "SHA-256", 32),
    "RSA-PSS 4096, SHA-512": rsa("RSA-PSS", 4096, "SHA-512", 64),
    "ML-DSA-44": {name: "ML-DSA-44"},
    "ML-DSA-65": {name: "ML-DSA-65"},
    "ML-DSA-87": {name: "ML-DSA-87"},
};

export function csrOptions(settings: CSRSettings): Omit<IGenerateCSRParams, "keys" | "algorithm"> {
    const commonName = settings.commonName.trim();
    const organization = settings.organization.trim();

    return {
        subjectName: [...(commonName ? [{CN: commonName}] : []), ...(organization ? [{O: organization}] : [])],
        subjectAltNames: settings.subjectAltNames
            .filter(({value}) => value.trim())
            .map(({type, value}) => `${type}:${value.trim()}`),
        ...(settings.keyUsages.length && {keyUsages: settings.keyUsages}),
        ...(settings.extendedKeyUsages.length && {extendedKeyUsages: settings.extendedKeyUsages}),
    };
}

export function pkcs12Options(settings: PKCS12Settings): Pick<IGeneratePKCS12Params, "pkcs12Algorithm" | "friendlyName"> {
    const friendlyName = settings.friendlyName.trim();
    return {pkcs12Algorithm: settings.algorithm, ...(friendlyName && {friendlyName})};
}

/** What the library requires */
export const minPasswordLength = (algorithm: PKCS12Algorithm) => algorithm === "3des" ? 12 : 8;
