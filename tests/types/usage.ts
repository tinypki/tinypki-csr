/** Compiled by types.test.mjs, the way a project that uses the package would. It never runs. */
import {base64ToBuffer, generateCSR, generatePKCS12, generateSelfSignedCert, savePKCS12BufferAsFile} from "@tinypki/tinypki-csr";

declare const keys: CryptoKeyPair;

export const csr: string = await generateCSR({
    keys, algorithm: {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"}, subjectName: [{CN: "a"}], subjectAltNames: ["dns:a.example"],
});

// @ts-expect-error: it would be fine if the types weren't found, since everything would be "any"
export const wrong: number = await generateCSR({keys, algorithm: {name: "Ed25519"}, subjectName: [], subjectAltNames: []});

const pkcs12 = await generatePKCS12({
    algorithm: {name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256", saltLength: 32},
    certChainPEM: csr, privKeyDERB64: "", pkcs12Password: "",
});
savePKCS12BufferAsFile({buffer: base64ToBuffer(pkcs12), targetName: "bundle.p12"});
await generateSelfSignedCert({keys, algorithm: {name: "Ed25519"}});
await generateCSR({
    keys, algorithm: {name: "Ed25519"}, subjectName: [], subjectAltNames: [],
    keyUsages: ["digitalSignature"], extendedKeyUsages: ["clientAuth", "1.3.6.1.4.1.311.20.2.2"],
});
