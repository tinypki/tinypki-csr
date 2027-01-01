/** Runs the snippets with the built library, and has OpenSSL read what they make. */
import assert from "node:assert/strict";
import test from "node:test";

import * as lib from "@tinypki/tinypki-csr";

import {issue, openssl, toFile} from "../../tests/helpers.mjs";
import {KEY_ALGORITHMS, SAN_EXAMPLES} from "../src/settings.ts";
import {snippet} from "../src/snippets.ts";

const PASSWORD = "abcdefgh1234";
const AsyncFunction = (async () => undefined).constructor;

const csrSettings = (changes) => ({
    commonName: "example.com", organization: "", subjectAltNames: [{id: 1, type: "dns", value: "example.com"}],
    keyAlgorithm: "ECDSA P-256", keyUsages: [], extendedKeyUsages: [], ...changes,
});
const pkcs12Settings = (changes) => ({algorithm: "3des", friendlyName: "", ...changes});

/** Turns a snippet into code that doesn't need a browser, and returns the function that it defines. */
function load(code, format, name, saved) {
    const script = format === "npm"
        ? code.replace(/^import (\{[^}]+\}) from "@tinypki\/tinypki-csr";/, "const $1 = TinyPKICSR;").replace("export async", "async")
        : code.includes("<script>") ? code.split("<script>")[1].split("</script>")[0].split("document.getElementById")[0] : code;
    const fetch = async (_, {body}) => ({ok: true, text: async () => issue(body)});
    const save = {...lib, savePKCS12BufferAsFile: (file) => saved.push(file)};

    return new AsyncFunction("TinyPKICSR", "fetch", `${script}\nreturn ${name};`)(save, fetch);
}

function checkPKCS12([file]) {
    assert.equal(file.targetName, "certificate.p12");
    return openssl("pkcs12", "-in", toFile(file.buffer), "-passin", `pass:${PASSWORD}`, "-nodes", "-legacy");
}

for (const keyAlgorithm of Object.keys(KEY_ALGORITHMS)) {
    test(`everything: ${keyAlgorithm}`, async () => {
        for (const format of ["npm", "script"]) {
            const saved = [];
            const code = snippet("all", format, csrSettings({keyAlgorithm}), pkcs12Settings());
            await (await load(code, format, "enroll", saved))(PASSWORD);
            assert.match(checkPKCS12(saved), /BEGIN PRIVATE KEY/);
        }
    });
}

test("the parts work together", async () => {
    for (const format of ["npm", "script"]) {
        const saved = [];
        const csr = csrSettings();
        const createCSR = await load(snippet("csr", format, csr, pkcs12Settings()), format, "createCSR", saved);
        const downloadPKCS12 = await load(snippet("pkcs12", format, csr, pkcs12Settings()), format, "downloadPKCS12", saved);
        const {keys, csrPEM} = await createCSR();
        await downloadPKCS12(keys, issue(csrPEM), PASSWORD);
        checkPKCS12(saved);
    }
});

test("all settings get into the code", async () => {
    for (const format of ["npm", "script"]) {
        const csr = csrSettings({
            commonName: "Zażółć \"quoted\" \\ </script>", organization: "O=x",
            subjectAltNames: [
                {id: 1, type: "dns", value: " a.example "}, {id: 2, type: "email", value: "a@b.example"}, {id: 3, type: "ip", value: ""},
            ],
            keyUsages: ["digitalSignature", "keyAgreement"], extendedKeyUsages: ["clientAuth", "1.2.3.4"],
        });
        const createCSR = await load(snippet("csr", format, csr, pkcs12Settings()), format, "createCSR", []);
        const text = openssl("req", "-in", toFile((await createCSR()).csrPEM), "-noout", "-text", "-nameopt", "utf8,sep_multiline");

        for (const expected of [
            "CN=Zażółć \"quoted\" \\ </script>", "O=O=x", "DNS:a.example, email:a@b.example", "Digital Signature, Key Agreement",
            "TLS Web Client Authentication, 1.2.3.4",
        ]) {
            assert.ok(text.includes(expected), `${expected} isn't in:\n${text}`);
        }

        const saved = [];
        const pkcs12 = pkcs12Settings({algorithm: "aes256", friendlyName: "</script> \"my\""});
        await (await load(snippet("all", format, csr, pkcs12), format, "enroll", saved))(PASSWORD);
        assert.match(checkPKCS12(saved), /friendlyName: <\/script> "my"/);
    }
});

test("the examples of alternative names are right", async () => {
    const subjectAltNames = Object.entries(SAN_EXAMPLES).map(([type, value], id) => ({id, type, value}));
    const csr = csrSettings({subjectAltNames});
    const createCSR = await load(snippet("csr", "npm", csr, pkcs12Settings()), "npm", "createCSR", []);
    const names = openssl("req", "-in", toFile((await createCSR()).csrPEM), "-noout", "-text").match(/Alternative Name.*\n(.*)/)[1];
    assert.match(names, /DNS:.*email:.*IP Address:.*URI:.*UPN:.*Registered ID:.*DirName:/);
});
