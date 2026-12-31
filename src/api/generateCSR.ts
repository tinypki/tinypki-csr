import * as x509 from "@peculiar/x509";

import {parseSubjectAltName} from "../internal/subjectAltNames.js";
import {parseSubjectName} from "../internal/subjectName.js";
import type {SigningAlgorithm} from "./algorithms.js";

export interface IGenerateCSRParams {
    keys: CryptoKeyPair
    algorithm: SigningAlgorithm
    /** e.g. [{CN: "example.com"}, {O: "Example"}] */
    subjectName: Record<string, string | string[]>[]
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
        name: parseSubjectName(subjectName),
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
