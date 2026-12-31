import assert from "node:assert/strict";
import test from "node:test";

import * as lib from "../dist/index.js";

test("savePKCS12BufferAsFile: downloads the file, and releases it later", async (t) => {
    t.mock.timers.enable({apis: ["setTimeout"]});
    const links = [];
    const clicked = [];
    const blobs = new Map();

    globalThis.window = {
        URL: {
            createObjectURL: (blob) => (blobs.set("blob:1", blob), "blob:1"),
            revokeObjectURL: (url) => blobs.delete(url),
        },
    };
    globalThis.document = {
        createElement: () => ({
            style: {},
            click() {
                clicked.push([this.href, this.download]);
                this.onclick({target: this});
            },
        }),
        body: {appendChild: (link) => links.push(link), removeChild: (link) => links.splice(links.indexOf(link), 1)},
    };

    lib.savePKCS12BufferAsFile({buffer: lib.base64ToBuffer("AQID"), targetName: "bundle.p12"});
    assert.deepEqual(clicked, [["blob:1", "bundle.p12"]]);
    assert.deepEqual(links, []);
    assert.equal(blobs.get("blob:1").type, "application/x-pkcs12");
    assert.deepEqual([...new Uint8Array(await blobs.get("blob:1").arrayBuffer())], [1, 2, 3]);

    t.mock.timers.tick(60_000);
    assert.equal(blobs.size, 0);
});
