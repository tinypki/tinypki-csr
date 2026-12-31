import * as x509 from "@peculiar/x509";

import {parseSubjectAltName} from "../internal/subjectAltNames.js";

export interface IGenerateCSRParams {
    keys: CryptoKeyPair
    algorithm: RsaHashedKeyGenParams | RsaPssParams | EcKeyGenParams | EcdsaParams
        | { name: "Ed25519" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" }
    /** e.g. [{CN: "example.com"}, {O: "Example"}] */
    subjectName: Record<string, string | string[]>[]
    subjectAltNames: string[]
}

type PEMString = string;

/** @peculiar/x509 would take a string for a list of its letters. */
const toArrays = (names: Record<string, string | string[]>): Record<string, string[]> =>
    Object.fromEntries(Object.entries(names).map(([type, value]) => [type, typeof value === "string" ? [value] : value]));

export async function generateCSR({
                                      keys,
                                      algorithm,
                                      subjectName,
                                      subjectAltNames
                                  }: IGenerateCSRParams): Promise<PEMString> {
    const sansExtValues = subjectAltNames.map(parseSubjectAltName);

    const csr = await x509.Pkcs10CertificateRequestGenerator.create({
        name: subjectName.map(toArrays),
        keys,
        signingAlgorithm: algorithm,
        extensions: [
            // other keys can only sign, and RFC 8813 (ECDSA), 8410 (Ed25519) and 9881 (ML-DSA) forbid keyEncipherment
            new x509.KeyUsagesExtension(keys.publicKey.algorithm.name.startsWith("RSA")
                ? x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment
                : x509.KeyUsageFlags.digitalSignature),
            // the extension isn't allowed to be empty
            ...(sansExtValues.length ? [new x509.SubjectAlternativeNameExtension(sansExtValues)] : [])
        ],
        attributes: []
    });

    return csr.toString("pem");
}
