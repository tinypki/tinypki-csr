# TinyPKI CSR/PKCS12 Generator Library

A part of TinyPKI project, with the intention to facilitate higher adoption of mTLS.

## Features
* Client-side PKCS#10 Certificate Signing Request (CSR) generation using Web Crypto API key pairs (supported: RSA/ECDSA/Ed25519, and ML-DSA where the browser has it), with a choice of key usages (`keyUsages`, `extendedKeyUsages`);
* Bundling PEM certificate chain and private key together into PKCS#12 container (`.P12` or `.PFX` file), optionally with a friendly name (`friendlyName`) that the certificate is shown with;

## Playground

Try it out in the **[playground](https://tinypki.github.io/tinypki-csr/)**: it makes a key, a CSR and a PKCS#12 file in the browser.

## Installation

This library is distributed in two formats.

### Library for bundlers and Node.js
Both for `import` and `require()`. Suitable for SPA frameworks (like React.js), available on NPM Registry as [@tinypki/tinypki-csr](https://www.npmjs.com/package/@tinypki/tinypki-csr).

```bash
npm install --save @tinypki/tinypki-csr
yarn add @tinypki/tinypki-csr
```

### Single-file JavaScript bundle
Suitable for usage on classic HTML5 web pages, without requiring any external dependencies.
The entire bundle is approximately 305 kB.

Download: **[tinypki-csr.js](https://github.com/tinypki/tinypki-csr/releases)**

## Usage

Getting a certificate takes four steps, and the private key never leaves the browser:

1. the browser generates a key pair, with the [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/generateKey);
2. `generateCSR()` makes a certificate signing request for it;
3. your server authenticates the user, checks what the CSR asks for, and has it signed by the CA;
4. `generatePKCS12()` packs the certificate and the private key into a file that the user imports into the browser or the system.

```js
import {
    base64ToBuffer,
    exportKeyDERB64,
    generateCSR,
    generatePKCS12,
    savePKCS12BufferAsFile,
} from "@tinypki/tinypki-csr";

async function enroll(pkcs12Password) {
    // 1. the key pair; it has to be extractable (true), since it goes into the PKCS#12 file
    const algorithm = {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"};
    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);

    // 2. the CSR, in PEM
    const csrPEM = await generateCSR({
        keys,
        algorithm,
        subjectName: [{CN: "example.com"}],
        subjectAltNames: ["dns:example.com", "email:admin@example.com"],
    });

    // 3. replace it with a request to your server
    const response = await fetch("/api/sign", {method: "POST", body: csrPEM});

    if (!response.ok) {
        throw new Error(`The certificate wasn't issued (${response.status})`);
    }

    const certChainPEM = await response.text();

    // 4. the file, which the browser downloads
    const pkcs12B64 = await generatePKCS12({
        algorithm,
        certChainPEM,
        privKeyDERB64: await exportKeyDERB64(keys.privateKey),
        pkcs12Password,
        friendlyName: "example.com",
    });

    savePKCS12BufferAsFile({
        buffer: base64ToBuffer(pkcs12B64),
        targetName: "certificate.p12",
    });
}
```

Browsers only have the Web Crypto API on pages opened over HTTPS, or from `localhost`. Go through all the steps without reloading the
page, rather than storing the private key, e.g. in the local storage.

The [playground](https://tinypki.github.io/tinypki-csr/) also shows this code for the settings chosen in it.

### With the single-file bundle

The functions are the same, in the global object `TinyPKICSR`:

```html
<script src="tinypki-csr.js"></script>
<script>
    async function createCSR() {
        const algorithm = {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"};
        const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);

        const csrPEM = await TinyPKICSR.generateCSR({
            keys,
            algorithm,
            subjectName: [{CN: "example.com"}],
            subjectAltNames: ["dns:example.com"],
        });

        return {keys, csrPEM};
    }
</script>
```

### Key algorithms

Pass the same `algorithm` to `crypto.subtle.generateKey()`, `generateCSR()` and `generatePKCS12()`:

| Key | `algorithm` |
|---|---|
| ECDSA | `{name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"}`, or `P-384` with `SHA-384` |
| RSA | `{name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256"}` |
| RSA-PSS | `{name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256", saltLength: 32}`; `saltLength` is the length of the hash in bytes |
| Ed25519 | `{name: "Ed25519"}` |
| ML-DSA | `{name: "ML-DSA-44"}`, `{name: "ML-DSA-65"}` or `{name: "ML-DSA-87"}` |

Where a browser doesn't have an algorithm, `crypto.subtle.generateKey()` throws a `NotSupportedError`. ML-DSA is only in some of them.

### `generateCSR(options)`

Returns the CSR in PEM.

| Option | |
|---|---|
| `keys` | the key pair from `crypto.subtle.generateKey()` |
| `algorithm` | see [Key algorithms](#key-algorithms) |
| `subjectName` | a list of attributes, e.g. `[{CN: "example.com"}, {O: "Example"}]`; `[]` for an empty subject |
| `subjectAltNames` | a list of names with their types, e.g. `["dns:example.com"]`; `[]` for none |
| `keyUsages` | optional, e.g. `["digitalSignature", "keyAgreement"]`. By default `digitalSignature`, with RSA keys also `keyEncipherment`; `[]` leaves the extension out |
| `extendedKeyUsages` | optional, none by default: `serverAuth`, `clientAuth`, `codeSigning`, `emailProtection`, `timeStamping`, `OCSPSigning`, or an object identifier such as `"1.3.6.1.4.1.311.20.2.2"` |

The types of alternative names:

| Type | Example |
|---|---|
| `dns` | `dns:example.com`, `dns:*.example.com` |
| `email` | `email:admin@example.com` |
| `ip` | `ip:192.0.2.1`, `ip:2001:db8::1` |
| `uri` (or `url`) | `uri:https://example.com/` |
| `upn` | `upn:admin@example.com`, the user principal name of Active Directory |
| `guid` | `guid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6` |
| `id` | `id:1.2.3.4`, a registered object identifier |
| `dn` | `dn:CN=example,O=Example` |

The CSR is only a request: which of it gets into the certificate is up to the CA.

### `generatePKCS12(options)`

Returns the file in Base64. It throws an error if the private key doesn't belong to the certificate.

| Option | |
|---|---|
| `algorithm` | what the key pair was generated with |
| `certChainPEM` | the certificate in PEM, followed by the intermediate CA if there is one |
| `privKeyDERB64` | the private key, from `exportKeyDERB64()` |
| `pkcs12Password` | at least 12 characters with `3des`, and 8 with the other algorithms |
| `pkcs12Algorithm` | optional: `3des` (the default), `aes128`, `aes192` or `aes256`. Many systems still can't import files encrypted with AES |
| `friendlyName` | optional, the name that systems list the certificate as |
| `allowWeakPassword` | optional, `true` turns off the check of the password's length |

### Other functions

| Function | |
|---|---|
| `exportKeyDERB64(key)` | the private key as PKCS#8 in Base64, **not encrypted** |
| `base64ToBuffer(text)` | Base64 to `Uint8Array` |
| `savePKCS12BufferAsFile({buffer, targetName})` | has the browser download the file |
| `generateSelfSignedCert({keys, algorithm})` | a self-signed certificate, only for trying out `generatePKCS12()` without a CA |

### Node.js

Everything except for `savePKCS12BufferAsFile()` works in Node.js too. There, write the file yourself:

```js
import {writeFile} from "node:fs/promises";

await writeFile("certificate.p12", base64ToBuffer(pkcs12B64), {mode: 0o600});
```

## Manual building

After cloning the repository, run the following commands:
```
yarn
yarn build
```

The playground is a separate project in `playground/`, which uses the built library:
```
cd playground
yarn
yarn dev
```

## Tests

`yarn test` checks the built library with OpenSSL, which has to be installed. On GitHub, sample PKCS#12 files are also
imported into the certificate stores of Windows, macOS, Firefox (NSS) and Java.

`yarn test` in `playground/` runs the code that the playground shows.
