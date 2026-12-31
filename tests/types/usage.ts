/** Compiled by types.test.mjs, the way a project that uses the package would. It never runs. */
import {generateCSR} from "@tinypki/tinypki-csr";

declare const keys: CryptoKeyPair;

export const csr: string = await generateCSR({
    keys, algorithm: {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"}, subjectName: [{CN: "a"}], subjectAltNames: ["dns:a.example"],
});

// @ts-expect-error: it would be fine if the types weren't found, since everything would be "any"
export const wrong: number = await generateCSR({keys, algorithm: {name: "Ed25519"}, subjectName: [], subjectAltNames: []});
