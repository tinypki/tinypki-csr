let lastAlg = null;
let lastKeys = null;

async function demoGenerateCSR(alg) {
    document.getElementById("btnSelfSignCert").disabled = true;
    document.getElementById("btnPKCS12").disabled = true;
    document.getElementById("certChainPEM").value = '';
    document.getElementById("pkcs12B64").value = '';

    const csrCN = document.getElementById("csrCommonName").value;
    const csrSANs = document.getElementById("csrSANs").value;

    const subjectNameArr = csrCN.trim()
        ? [{"CN": [csrCN]}]
        : [];

    const sansArr = csrSANs
        .split(',')
        .map((san) => san.trim())
        .filter((san) => san);

    // keys are explicitly generated using native browser's API to ensure cryptographic soundness
    const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    const privKeyDERB64 = await TinyPKICSR.exportKeyDERB64(keys.privateKey);
    const csrPEM = await TinyPKICSR.generateCSR({
        subjectName: subjectNameArr,
        subjectAltNames: sansArr,
        keys: keys,
        algorithm: alg,
    });

    lastKeys = keys;
    lastAlg = alg;

    document.getElementById("privateKeyDERB64").value = privKeyDERB64;
    document.getElementById("csrPEM").value = csrPEM;
    document.getElementById("btnSelfSignCert").disabled = false;
}

async function btnGenerateCSR() {
    document.getElementById("btnCSR").disabled = true;

    try {
        const algStr = document.getElementById("csrAlgorithm").value;
        const [algFamily, algParam, algHash] = algStr.split("/");

        if (algFamily === "Ed25519" || algFamily.startsWith("ML-DSA-")) {
            await demoGenerateCSR({
                name: algFamily,
            });
        } else if (algFamily === "ECDSA") {
            await demoGenerateCSR({
                name: "ECDSA",
                namedCurve: algParam,
                hash: algHash,
            });
        } else if (algFamily === "RSASSA-PKCS1-v1_5" || algFamily === "RSA-PSS") {
            const hashDigestSize = {
                "SHA-256": 32,
                "SHA-384": 48,
                "SHA-512": 64,
            }

            if (!hashDigestSize.hasOwnProperty(algHash)) {
                throw Error("Unsupported hash: " + algHash)
            }

            const spec = {
                name: algFamily,
                modulusLength: parseInt(algParam),
                publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
                hash: algHash,
            };

            if (algFamily === "RSA-PSS") {
                spec.saltLength = hashDigestSize[algHash];
            }

            await demoGenerateCSR(spec);
        } else {
            throw Error("Unsupported algFamily: " + algFamily);
        }
    } finally {
        document.getElementById("btnCSR").disabled = false;
    }
}

async function btnSelfSignCertificate() {
    const certChainPEM = await TinyPKICSR.generateSelfSignedCert({
        algorithm: lastAlg,
        keys: lastKeys,
    });

    // importing key back from a string
    //   const privKey = await crypto.subtle.importKey("pkcs8", TinyPKICSR.base64ToBuffer(privKeyDERB64), alg, true, ["sign"]);
    // don't store an unencrypted private key in cookies/local storage, that might be a security risk for the user
    // the best idea is to perform the entire CSR generation and PKCS#12 bundling process in a single script, without a page reload

    document.getElementById("certChainPEM").value = certChainPEM;
    document.getElementById("btnPKCS12").disabled = false;
}

async function btnGeneratePKCS12() {
    const privKeyDERB64 = document.getElementById("privateKeyDERB64").value;
    const certChainPEM = document.getElementById("certChainPEM").value;
    const pkcs12Password = document.getElementById("pkcs12Password").value;
    const pkcs12Algorithm = document.getElementById("pkcs12Algorithm").value;

    if (certChainPEM.trim().length === 0) {
        throw Error("Signed certificate chain is missing. Either paste the signed certificate into the field " +
            "or use 'Generate self-signed certificate button' to make a demo self-signed certificate.");
    }

    const pkcs12B64 = await TinyPKICSR.generatePKCS12({
        algorithm: lastAlg,
        certChainPEM: certChainPEM,
        privKeyDERB64: privKeyDERB64,
        pkcs12Password: pkcs12Password,
        pkcs12Algorithm: pkcs12Algorithm,
    });

    document.getElementById("pkcs12B64").value = pkcs12B64;

    TinyPKICSR.savePKCS12BufferAsFile({
        buffer: TinyPKICSR.base64ToBuffer(pkcs12B64),
        targetName: "bundle.p12"
    });
}

async function wrapHandleErrors(callback) {
    try {
        await callback();
    } catch (e) {
        console.error(e);
        document.getElementById("errorText").innerText = e.stack.toString();
        const myModal = new bootstrap.Modal('#errorModal')
        myModal.show();
    }
}

document.addEventListener("DOMContentLoaded", () => {
    wrapHandleErrors(async () => {
        if (typeof TinyPKICSR === "undefined") {
            throw Error("TinyPKICSR is not available. Make sure that you've built the library first, " +
                "and that it was correctly included on the web page.");
        }
    });

    const btnPKCS12 = document.getElementById("btnPKCS12");

    document.getElementById("certChainPEM").addEventListener("input", function(event) {
        if (event.target.value.length > 0 && event.target.value.trim().length > 0) {
            btnPKCS12.disabled = false;
        } else {
            btnPKCS12.disabled = true;
        }
    }, false);
});
