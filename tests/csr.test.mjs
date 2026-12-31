import assert from "node:assert/strict";
import test from "node:test";

import * as lib from "../dist/index.js";
import {enroll, KEY_ALGORITHMS, openssl, toFile} from "./helpers.mjs";

for (const [name, algorithm] of Object.entries(KEY_ALGORITHMS)) {
    test(`CSR: ${name}`, async () => {
        const {csr} = await enroll(lib, algorithm, {
            cn: "Zażółć, O=x", sans: ["dns:a.example", "email:a@b.example", "ip:10.0.0.1", "ip:2001:db8::1", "url:https://x.example/"],
        });
        const text = openssl("req", "-in", toFile(csr), "-verify", "-noout", "-text", "-nameopt", "utf8,sep_multiline");

        // the comma mustn't start another attribute
        assert.match(text, /^\s*CN=Zażółć, O=x$/m);
        assert.match(text, /DNS:a\.example, email:a@b\.example, IP Address:10\.0\.0\.1, IP Address:2001:DB8:0:0:0:0:0:1, URI:https:\/\/x\.example\//);
    });
}

test("CSR: no extension for an empty list of alternative names", async () => {
    const {csr} = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"], {sans: []});
    const text = openssl("req", "-in", toFile(csr), "-verify", "-noout", "-text");
    assert.match(text, /Key Usage/);
    assert.doesNotMatch(text, /Alternative Name/);
});

for (const name of ["ml-dsa-65", "ecdsa-p256"]) {
    test(`CSR: key usage of ${name}`, async () => {
        const {csr} = await enroll(lib, KEY_ALGORITHMS[name]);
        const text = openssl("req", "-in", toFile(csr), "-noout", "-text");
        assert.match(text, /Digital Signature/);
        assert.equal(text.includes("Key Encipherment"), name !== "ml-dsa-65");
    });
}

/** The alternative names in a CSR, as OpenSSL writes them */
async function namesInCSR(sans) {
    const {csr} = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"], {sans});
    return openssl("req", "-in", toFile(csr), "-noout", "-text").match(/Alternative Name:\s*\n\s*(.+)/)[1];
}

test("CSR: uri: and url: are the same", async () => {
    assert.equal(await namesInCSR(["uri:https://x.example/a:b", "url:https://y.example/"]),
        "URI:https://x.example/a:b, URI:https://y.example/");
});

test("CSR: refuses alternative names with characters that they can't have", async () => {
    // š would become a
    for (const san of ["dns:zażółć.example", "dns:bšnk.example", "email:ż@a.example", "uri:https://a.example/ż"]) {
        await assert.rejects(namesInCSR([san]), /can only have ASCII characters/);
    }

    assert.equal(await namesInCSR(["dns:xn--zakka-m0a.example"]), "DNS:xn--zakka-m0a.example");
    // these are in UTF-8
    assert.match(await namesInCSR(["upn:ż@a.example"]), /UPN:ż@a\.example/);
});

for (const san of ["a.example", "other:a.example"]) {
    test(`CSR: refuses the alternative name ${san}`, () =>
        assert.rejects(enroll(lib, KEY_ALGORITHMS["ecdsa-p256"], {sans: [san]}), /Invalid subject alternative name/));
}
