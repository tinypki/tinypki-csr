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

for (const name of Object.keys(KEY_ALGORITHMS)) {
    test(`CSR: key usage of ${name}`, async () => {
        const {csr} = await enroll(lib, KEY_ALGORITHMS[name]);
        const text = openssl("req", "-in", toFile(csr), "-noout", "-text");
        assert.match(text, /Digital Signature/);
        assert.equal(text.includes("Key Encipherment"), name.startsWith("rsa"));
    });
}

test("CSR: a value of the subject can be a string or an array", async () => {
    const algorithm = KEY_ALGORITHMS["ecdsa-p256"];
    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);

    for (const subjectName of [[{CN: "a.example"}, {O: "b"}], [{CN: ["a.example"]}, {O: ["b"]}]]) {
        const csr = await lib.generateCSR({keys, algorithm, subjectName, subjectAltNames: []});
        assert.equal(openssl("req", "-in", toFile(csr), "-noout", "-subject", "-nameopt", "RFC2253").trim(), "subject=O=b,CN=a.example");
    }
});

test("CSR: values of the subject are written as they are", async () => {
    const algorithm = KEY_ALGORITHMS["ecdsa-p256"];
    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
    const subject = async (name) => openssl("req", "-noout", "-subject", "-nameopt", "utf8,sep_multiline,show_type", "-in",
        toFile(await lib.generateCSR({keys, algorithm, subjectName: [name], subjectAltNames: []}))).split("\n")[1].trim();

    for (const value of ['Jan "Janek" Kowalski', '"a"', "a\\b", "a\\0ab", "#1 server", "#abcd", "a+b=c, O=d;<e>", "Zażółć 密码", " a "]) {
        const type = /^[a-z ]*$/.test(value) ? "PRINTABLESTRING" : "UTF8STRING";
        // sep_multiline cuts nothing off, but the line is trimmed above
        assert.equal(await subject({CN: value}), `CN=${type}:${value}`.trim());
    }

    assert.equal(await subject({C: "PL"}), "C=PRINTABLESTRING:PL");
    assert.equal(await subject({E: "a@b.example"}), "emailAddress=IA5STRING:a@b.example");
    assert.equal(await subject({DC: "example"}), "DC=IA5STRING:example");

    for (const type of ["E", "e", "DC", "1.2.840.113549.1.9.1"]) {
        await assert.rejects(subject({[type]: "ż"}), /can only have ASCII characters/);
    }
});

test("CSR: chosen key usages", async () => {
    const algorithm = KEY_ALGORITHMS["ecdsa-p256"];
    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
    const text = async (options) => openssl("req", "-noout", "-text", "-in",
        toFile(await lib.generateCSR({keys, algorithm, subjectName: [{CN: "a"}], subjectAltNames: [], ...options})));

    const chosen = await text({keyUsages: ["digitalSignature", "keyAgreement"], extendedKeyUsages: ["clientAuth", "serverAuth", "1.2.3.4"]});
    assert.match(chosen, /X509v3 Key Usage:\s*\n\s*Digital Signature, Key Agreement\n/);
    assert.match(chosen, /Extended Key Usage:\s*\n\s*TLS Web Client Authentication, TLS Web Server Authentication, 1\.2\.3\.4\n/);

    const usual = await text({});
    assert.match(usual, /X509v3 Key Usage:\s*\n\s*Digital Signature\n/);
    assert.doesNotMatch(usual, /Extended/);
    assert.doesNotMatch(await text({keyUsages: [], extendedKeyUsages: []}), /Key Usage/);

    for (const usage of ["DigitalSignature", "1", "toString"]) {
        await assert.rejects(text({keyUsages: [usage]}), /Invalid key usage/);
    }

    for (const usage of ["client", "toString", "1.2.x"]) {
        await assert.rejects(text({extendedKeyUsages: [usage]}), /Invalid extended key usage/);
    }
});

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

test("CSR: refuses malformed alternative names", async () => {
    for (const san of [
        "dns:", "dns: a.example", "dns:a.example ", "dns:a..example", "dns:-a.example", "dns:a.*.example", "dns:a.example,dns:b.example",
        "email:", "email:a", "email:a@b@c", "email:a b@c.example", "ip:", "ip:10.0.0.0/8", "ip:2001:db8::/32", "uri:", "uri:a.example",
        "uri:https://a b", "id:", "id:abc", "id:1", "id:1..2", "upn:", "upn: ", "dn:",
    ]) {
        await assert.rejects(namesInCSR([san]), /Invalid subject alternative name: .* is wrong/, san);
    }

    // refused by @peculiar/x509
    for (const san of ["ip:999.1.1.1", "ip:abc", "ip:1.2.3", "guid:x"]) {
        await assert.rejects(namesInCSR([san]), Error, san);
    }
});

test("CSR: accepts all kinds of alternative names", async () => {
    assert.equal(await namesInCSR([
        "dns:localhost", "dns:*.a.example", "dns:_x.a-b.example", "email:a.b+c@d.example", "ip:::1", "uri:urn:uuid:1", "id:1.2.3.4",
        "dn:CN=a,O=b", "upn:a@b.example",
    ]), "DNS:localhost, DNS:*.a.example, DNS:_x.a-b.example, email:a.b+c@d.example, IP Address:0:0:0:0:0:0:0:1, URI:urn:uuid:1, "
        + "Registered ID:1.2.3.4, DirName:/CN=a/O=b, othername: UPN:a@b.example");
    assert.match(await namesInCSR(["guid:8ee13e53-2c1c-42bb-8df7-39927c0bdbb6"]), /othername/);
});

for (const san of ["a.example", "other:a.example"]) {
    test(`CSR: refuses the alternative name ${san}`, () =>
        assert.rejects(enroll(lib, KEY_ALGORITHMS["ecdsa-p256"], {sans: [san]}), /Invalid subject alternative name/));
}
