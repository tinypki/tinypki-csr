import {execFile} from "node:child_process";
import test from "node:test";
import {fileURLToPath} from "node:url";
import {promisify} from "node:util";

const path = (name) => fileURLToPath(new URL(name, import.meta.url));

for (const [module, moduleResolution] of [["esnext", "bundler"], ["nodenext", "nodenext"]]) {
    test(`types: ${moduleResolution}`, async () => {
        try {
            await promisify(execFile)(process.execPath, [path("../node_modules/typescript/bin/tsc"), "--ignoreConfig", "--noEmit", "--strict",
                "--skipLibCheck", "--target", "es2022", "--lib", "es2022,dom", "--types", "", "--module", module,
                "--moduleResolution", moduleResolution, path("types/usage.ts")]);
        } catch (e) {
            throw new Error(e.stdout || e.message);
        }
    });
}
