import {bufferToBase64} from "../internal/bufferToBase64.js";
import {checkKeyMatchesCertificate, parseCertificateChain} from "../internal/certificates.js";
import {encodePKCS12, PKCS12_ALGORITHMS, type PKCS12Algorithm} from "../internal/pkcs12.js";
import {includeCurve} from "../internal/privateKey.js";
import type {KeyPairAlgorithm} from "./algorithms.js";
import {base64ToBuffer} from "./base64ToBuffer.js";

type PEMString = string;
type Base64EncodedDER = string;

export interface IGeneratePKCS12Params {
    /** the algorithm that the key pair was generated with */
    algorithm: KeyPairAlgorithm
    certChainPEM: PEMString
    privKeyDERB64: Base64EncodedDER
    pkcs12Password: string
    pkcs12Algorithm?: PKCS12Algorithm | null
    allowWeakPassword?: boolean
    /** the name that the certificate is shown with after it's imported, in the systems that support it */
    friendlyName?: string | null
}

export async function generatePKCS12({
                                         algorithm,
                                         certChainPEM,
                                         privKeyDERB64,
                                         pkcs12Password,
                                         pkcs12Algorithm,
                                         allowWeakPassword,
                                         friendlyName,
                                     }: IGeneratePKCS12Params): Promise<Base64EncodedDER> {
    // 3DES encryption for PKCS#12 was intentionally chosen in favor of other (more secure) algorithms
    // as of 2026 there is still a plenty of modern OSes that don't support strong encryption for PKCS#12
    // it's not a big security deal since the file is generated locally
    // though, please make sure to set a strong password
    let usePkcs12Alg: PKCS12Algorithm = "3des";

    if (pkcs12Algorithm) {
        // use stronger PKCS#12 algorithm if explicitly requested by the user
        usePkcs12Alg = pkcs12Algorithm;
    }

    if (!PKCS12_ALGORITHMS.includes(usePkcs12Alg)) {
        throw TypeError("Parameter pkcs12Algorithm must be one of: " + PKCS12_ALGORITHMS.join(", ") + ".");
    }

    const requiredLength = (usePkcs12Alg === "3des" ? 12 : 8);

    if (!allowWeakPassword) {
        if (!pkcs12Password || pkcs12Password.length < requiredLength) {
            throw TypeError("Parameter pkcs12Password must be at least " + requiredLength + " characters long " +
                "(for " + usePkcs12Alg + ")! Please set a strong password since PKCS#12 file passwords may be easily " +
                "brute-forced offline. Set allowWeakPassword=true to skip this check (unrecommended).");
        }
    }

    if (typeof pkcs12Password !== "string") {
        throw TypeError("Parameter pkcs12Password must be a string.");
    }

    const privateKey = base64ToBuffer(privKeyDERB64);
    const chain = parseCertificateChain(certChainPEM);
    await checkKeyMatchesCertificate(privateKey, algorithm, chain[0].certificate);

    return bufferToBase64(await encodePKCS12(includeCurve(privateKey), chain.map(({der}) => der), pkcs12Password,
        usePkcs12Alg, friendlyName));
}
