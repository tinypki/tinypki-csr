import * as x509 from "@peculiar/x509";

export type KeyUsage = keyof typeof x509.KeyUsageFlags;

const EXTENDED = {
    serverAuth: "1.3.6.1.5.5.7.3.1",
    clientAuth: "1.3.6.1.5.5.7.3.2",
    codeSigning: "1.3.6.1.5.5.7.3.3",
    emailProtection: "1.3.6.1.5.5.7.3.4",
    timeStamping: "1.3.6.1.5.5.7.3.8",
    OCSPSigning: "1.3.6.1.5.5.7.3.9",
};

/** One of the names, or an object identifier */
export type ExtendedKeyUsage = keyof typeof EXTENDED | `${number}.${string}`;

function defaultKeyUsages(algorithm: KeyAlgorithm): KeyUsage[] {
    // other keys can only sign, and RFC 8813 (ECDSA), 8410 (Ed25519) and 9881 (ML-DSA) forbid keyEncipherment
    return algorithm.name.startsWith("RSA") ? ["digitalSignature", "keyEncipherment"] : ["digitalSignature"];
}

/** The extensions that say what the key is for. They aren't allowed to be empty, so an empty list means none. */
export function keyUsageExtensions(algorithm: KeyAlgorithm, keyUsages: KeyUsage[] | null | undefined,
                                   extendedKeyUsages: ExtendedKeyUsage[] | null | undefined): x509.Extension[] {
    const flags = (keyUsages ?? defaultKeyUsages(algorithm)).map((usage) => {
        const flag = x509.KeyUsageFlags[usage];

        // the enum also has the names of the numbers
        if (typeof flag !== "number") {
            throw new TypeError("Invalid key usage: " + usage + ".");
        }

        return flag;
    });

    const ids = (extendedKeyUsages ?? []).map((usage) => {
        const id = new Map(Object.entries(EXTENDED)).get(usage) ?? usage;

        if (!/^[0-2](\.(0|[1-9][0-9]*))+$/.test(id)) {
            throw new TypeError("Invalid extended key usage: " + usage + ". It has to be an object identifier or one of: "
                + Object.keys(EXTENDED).join(", ") + ".");
        }

        return id;
    });

    return [
        ...(flags.length ? [new x509.KeyUsagesExtension(flags.reduce((all, flag) => all | flag, 0))] : []),
        ...(ids.length ? [new x509.ExtendedKeyUsageExtension(ids)] : []),
    ];
}
