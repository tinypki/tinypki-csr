/** Code that does the same as the playground with the current settings. Checked by tests/snippets.test.mjs, which runs it. */
import {csrOptions, type CSRSettings, KEY_ALGORITHMS, minPasswordLength, pkcs12Options, type PKCS12Settings} from "./settings.ts";

export type Format = "npm" | "script";
export type Part = "all" | "csr" | "pkcs12";

const INDENT = "    ";
const MAX_WIDTH = 88;

const indent = (code: string, levels = 1) => code.replace(/^(?=.)/gm, INDENT.repeat(levels));

/** A value as JavaScript */
function source(value: unknown): string {
    if (value instanceof Uint8Array) {
        return `new Uint8Array([${value.join(", ")}])`;
    }

    if (typeof value !== "object" || value === null) {
        // the code can be inside of <script>, which "</script>" would end
        return JSON.stringify(value).replaceAll("<", "\\u003c");
    }

    const list = Array.isArray(value);
    const items = list ? value.map(source) : Object.entries(value).map(([key, item]) => `${key}: ${source(item)}`);
    const [open, close] = list ? "[]" : "{}";
    const line = open + items.join(", ") + close;

    return line.length <= MAX_WIDTH ? line : `${open}\n${indent(items.join(",\n"))},\n${close}`;
}

const properties = (options: object) => Object.entries(options).map(([key, value]) => `${key}: ${source(value)},\n`).join("");

const algorithmCode = (csr: CSRSettings) => `const algorithm = ${source(KEY_ALGORITHMS[csr.keyAlgorithm])};\n`;

const csrCode = (csr: CSRSettings, lib: string) => `\
// the browser makes the key pair, and the private key never leaves it
const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);

const csrPEM = await ${lib}generateCSR({
    keys,
    algorithm,
${indent(properties(csrOptions(csr)))}});
`;

const SIGN_CODE = `\
// your server authenticates the user, and has the CSR signed by the CA
const response = await fetch("/api/sign", {method: "POST", body: csrPEM});

if (!response.ok) {
    throw new Error(\`The certificate wasn't issued (\${response.status})\`);
}

// PEM: the certificate first, then the intermediate CA
const certChainPEM = await response.text();
`;

const pkcs12Code = (pkcs12: PKCS12Settings, lib: string) => `\
const pkcs12B64 = await ${lib}generatePKCS12({
    algorithm,
    certChainPEM,
    privKeyDERB64: await ${lib}exportKeyDERB64(keys.privateKey),
    pkcs12Password,
${indent(properties(pkcs12Options(pkcs12)))}});

${lib}savePKCS12BufferAsFile({
    buffer: ${lib}base64ToBuffer(pkcs12B64),
    targetName: "certificate.p12",
});
`;

const CSR_IMPORTS = ["generateCSR"];
const PKCS12_IMPORTS = ["base64ToBuffer", "exportKeyDERB64", "generatePKCS12", "savePKCS12BufferAsFile"];

const npmModule = (names: string[], code: string) =>
    `import {\n${indent(names.toSorted().join(",\n"))},\n} from "@tinypki/tinypki-csr";\n\n${code}`;

const PARTS: Record<Part, { imports: string[]; code: (csr: CSRSettings, pkcs12: PKCS12Settings, lib: string) => string }> = {
    all: {
        imports: [...CSR_IMPORTS, ...PKCS12_IMPORTS],
        code: (csr, pkcs12, lib) => `async function enroll(pkcs12Password) {
${indent([algorithmCode(csr) + "\n" + csrCode(csr, lib), SIGN_CODE, pkcs12Code(pkcs12, lib)].join("\n"))}}
`,
    },
    csr: {
        imports: CSR_IMPORTS,
        code: (csr, _, lib) => `${algorithmCode(csr)}
async function createCSR() {
${indent(csrCode(csr, lib))}
    // keep the keys until the certificate is issued: they're needed for the PKCS#12 file
    return {keys, csrPEM};
}
`,
    },
    pkcs12: {
        imports: PKCS12_IMPORTS,
        code: (csr, pkcs12, lib) => `// the same that the keys were generated with
${algorithmCode(csr)}
async function downloadPKCS12(keys, certChainPEM, pkcs12Password) {
${indent(pkcs12Code(pkcs12, lib))}}
`,
    },
};

/** A whole page, for the part that has everything */
const page = (code: string, passwordLength: number) => `<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Get a certificate</title>
</head>
<body>
<form id="enroll">
    <label>
        Password for the file
        <input type="password" name="password" minlength="${passwordLength}" autocomplete="new-password" required>
    </label>
    <button>Get a certificate</button>
    <p id="error" role="alert"></p>
</form>

<script src="tinypki-csr.js"></script>
<script>
${indent(code)}
    document.getElementById("enroll").addEventListener("submit", async (event) => {
        event.preventDefault();
        const error = document.getElementById("error");
        error.textContent = "";

        try {
            await enroll(event.target.elements.password.value);
        } catch (e) {
            error.textContent = e.message;
        }
    });
</script>
</body>
</html>
`;

export function snippet(part: Part, format: Format, csr: CSRSettings, pkcs12: PKCS12Settings): string {
    const {imports, code} = PARTS[part];

    if (format === "npm") {
        return npmModule(imports, code(csr, pkcs12, "").replace(/^async function/m, "export async function"));
    }

    const script = code(csr, pkcs12, "TinyPKICSR.");
    return part === "all" ? page(script, minPasswordLength(pkcs12.algorithm)) : script;
}
