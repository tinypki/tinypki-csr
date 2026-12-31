import * as x509 from "@peculiar/x509";

import {type ExtendedKeyUsage, type KeyUsage, keyUsageExtensions} from "../internal/keyUsages.js";
import {parseSubjectAltName} from "../internal/subjectAltNames.js";
import {parseSubjectName} from "../internal/subjectName.js";
import type {SigningAlgorithm} from "./algorithms.js";

export interface IGenerateCSRParams {
    keys: CryptoKeyPair
    algorithm: SigningAlgorithm
    /** e.g. [{CN: "example.com"}, {O: "Example"}] */
    subjectName: Record<string, string | string[]>[]
    subjectAltNames: string[]
    /** digitalSignature by default, with RSA keys also keyEncipherment; [] to leave the extension out */
    keyUsages?: KeyUsage[] | null
    /** none by default, e.g. ["clientAuth", "1.3.6.1.4.1.311.20.2.2"] */
    extendedKeyUsages?: ExtendedKeyUsage[] | null
}

type PEMString = string;

export async function generateCSR({
                                      keys,
                                      algorithm,
                                      subjectName,
                                      subjectAltNames,
                                      keyUsages,
                                      extendedKeyUsages,
                                  }: IGenerateCSRParams): Promise<PEMString> {
    const sansExtValues = subjectAltNames.map(parseSubjectAltName);

    const csr = await x509.Pkcs10CertificateRequestGenerator.create({
        name: parseSubjectName(subjectName),
        keys,
        signingAlgorithm: algorithm,
        extensions: [
            ...keyUsageExtensions(keys.publicKey.algorithm, keyUsages, extendedKeyUsages),
            // the extension isn't allowed to be empty
            ...(sansExtValues.length ? [new x509.SubjectAlternativeNameExtension(sansExtValues)] : [])
        ],
        attributes: []
    });

    return csr.toString("pem");
}
