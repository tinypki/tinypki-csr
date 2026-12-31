# TinyPKI CSR/PKCS12 Generator Library

A part of TinyPKI project, with the intention to facilitate higher adoption of mTLS.

## Features
* Client-side PKCS#10 Certificate Signing Request (CSR) generation using Web Crypto API key pairs (supported: RSA/ECDSA/Ed25519, and ML-DSA where the browser has it), with a choice of key usages (`keyUsages`, `extendedKeyUsages`);
* Bundling PEM certificate chain and private key together into PKCS#12 container (`.P12` or `.PFX` file), optionally with a friendly name (`friendlyName`) that the certificate is shown with;

## Demo

See the **[library demo](https://tinypki.github.io/tinypki-csr/)** for further reference.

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

See [`demo/`](https://github.com/tinypki/tinypki-csr/tree/master/demo) directory for usage examples.

## Manual building

After cloning the repository, run the following commands:
```
yarn
yarn build
```

## Tests

`yarn test` checks the built library with OpenSSL, which has to be installed. On GitHub, sample PKCS#12 files are also
imported into the certificate stores of Windows, macOS, Firefox (NSS) and Java.
