/** The same as usage.ts, for projects that use CommonJS */
import tinypkiCSR = require("@tinypki/tinypki-csr");

declare const keys: CryptoKeyPair;

export const csr: Promise<string> = tinypkiCSR.generateCSR({keys, algorithm: {name: "Ed25519"}, subjectName: [], subjectAltNames: []});

// @ts-expect-error: it would be fine if the types weren't found, since everything would be "any"
export const wrong: number = tinypkiCSR.base64ToBuffer("");
