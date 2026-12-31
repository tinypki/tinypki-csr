import * as x509 from "@peculiar/x509";

import {parseSubjectAltName} from "../internal/subjectAltNames";

export interface IGenerateCSRParams {
    keys: CryptoKeyPair
    algorithm: RsaHashedKeyGenParams | RsaPssParams | EcKeyGenParams | EcdsaParams
        | { name: "Ed25519" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" }
    subjectName: Record<string, string[]>[]
    subjectAltNames: string[]
}

type PEMString = string;

export async function generateCSR({
                                      keys,
                                      algorithm,
                                      subjectName,
                                      subjectAltNames
                                  }: IGenerateCSRParams): Promise<PEMString> {
    const sansExtValues = subjectAltNames.map(parseSubjectAltName);

    const csr = await x509.Pkcs10CertificateRequestGenerator.create({
        name: subjectName,
        keys,
        signingAlgorithm: algorithm,
        extensions: [
            // ML-DSA keys can only sign, and RFC 9881 forbids anything else
            new x509.KeyUsagesExtension(algorithm.name.startsWith("ML-DSA-") ? x509.KeyUsageFlags.digitalSignature
                : x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment),
            // the extension isn't allowed to be empty
            ...(sansExtValues.length ? [new x509.SubjectAlternativeNameExtension(sansExtValues)] : [])
        ],
        attributes: []
    });

    return csr.toString("pem");
}
