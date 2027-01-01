import react from "@vitejs/plugin-react";
import {defineConfig, type Plugin} from "vite";

// the page shows private keys, so it isn't allowed to send anything anywhere; only in the build, since the dev server needs more
const POLICY = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    + "base-uri 'none'; form-action 'none'";

const contentSecurityPolicy: Plugin = {
    name: "content-security-policy",
    apply: "build",
    transformIndexHtml: () => [
        {tag: "meta", attrs: {"http-equiv": "Content-Security-Policy", content: POLICY}, injectTo: "head-prepend"},
    ],
};

export default defineConfig({
    // on GitHub Pages it isn't in the root directory
    base: "./",
    plugins: [react(), contentSecurityPolicy],
    server: {
        // the library is in the parent directory
        fs: {allow: [".."]},
    },
    build: {
        modulePreload: {polyfill: false},
        // Ant Design alone is above the default limit
        chunkSizeWarningLimit: 2000,
    },
});
