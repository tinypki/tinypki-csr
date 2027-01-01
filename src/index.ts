/**
 * TinyPKI ClientSideCertReq Library
 *
 * Single-file JavaScript library for classic HTML web applications. Features client-side CSR generation
 * for RSA/ECDSA key pairs from Web Crypto API, after the certificate is issued, also allows to bundle
 * the certificate chain and the private key together into a locally-generated PKCS#12 container
 * that is easily installable in most operating systems and browsers.
 */

// required by @peculiar/x509, has to be the first import
import "reflect-metadata";

import type {KeyPairAlgorithm, SigningAlgorithm} from "./api/algorithms.js";
import type {IGenerateCSRParams} from "./api/generateCSR.js";
import type {IGeneratePKCS12Params} from "./api/generatePKCS12.js";
import type {IGenerateSelfSignedCertParams} from "./api/generateSelfSignedCert.js";
import type {ExtendedKeyUsage, KeyUsage} from "./internal/keyUsages.js";

import {exportKeyDERB64} from "./api/exportKeyDERB64.js";
import {generateCSR} from "./api/generateCSR.js";
import {generatePKCS12} from "./api/generatePKCS12.js";
import {savePKCS12BufferAsFile} from "./api/savePKCS12BufferAsFile.js";
import {base64ToBuffer} from "./api/base64ToBuffer.js";
import {generateSelfSignedCert} from "./api/generateSelfSignedCert.js";

export type {
    IGenerateCSRParams,
    IGeneratePKCS12Params,
    IGenerateSelfSignedCertParams,
    ExtendedKeyUsage,
    KeyPairAlgorithm,
    KeyUsage,
    SigningAlgorithm,
};

export {
    generateCSR,
    generatePKCS12,

    // helpers
    exportKeyDERB64,
    base64ToBuffer,
    savePKCS12BufferAsFile,

    // only for trying out generatePKCS12() without a CA
    generateSelfSignedCert,
};
