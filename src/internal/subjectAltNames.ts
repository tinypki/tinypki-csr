import type {JsonGeneralName} from "@peculiar/x509";

/** What a name can start with -> how @peculiar/x509 calls it */
const TYPES: Record<string, string> = {
    dns: "dns", dn: "dn", email: "email", ip: "ip", uri: "url", url: "url", guid: "guid", upn: "upn", id: "id",
};

/** Written as IA5String, which only has ASCII. @peculiar/x509 would cut other characters down to one byte: another name. */
const ASCII_ONLY = ["dns", "email", "url"];

const DNS_LABEL = "[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?";

/** What @peculiar/x509 doesn't check, but writes into the CSR as it is. It refuses other wrong addresses and GUIDs itself. */
const PATTERNS: Record<string, RegExp> = {
    dns: new RegExp(`^(\\*\\.)?${DNS_LABEL}(\\.${DNS_LABEL})*$`),
    email: /^[^\s@]+@[^\s@]+$/,
    // without the length of a network, e.g. 10.0.0.0/8
    ip: /^[0-9A-Fa-f.:]+$/,
    url: /^[A-Za-z][A-Za-z0-9+.-]*:\S+$/,
    id: /^[0-2](\.(0|[1-9][0-9]*))+$/,
};

/** "dns:example.com" -> {type: "dns", value: "example.com"} */
export function parseSubjectAltName(san: string): JsonGeneralName {
    const ndx = san.indexOf(":");
    const prefix = san.substring(0, ndx);

    if (ndx === -1 || !Object.keys(TYPES).includes(prefix)) {
        throw new TypeError("Invalid subject alternative name: " + san + ". " +
            "Does not contain one of the supported prefixes: " + JSON.stringify(Object.keys(TYPES)) + ".");
    }

    const type = TYPES[prefix];
    const value = san.substring(ndx + 1);

    if (ASCII_ONLY.includes(type) && /[^\x00-\x7f]/.test(value)) {
        throw new TypeError("Invalid subject alternative name: " + san + ". It can only have ASCII characters; " +
            "international domain names have to be in the form that starts with xn--.");
    }

    if (!(PATTERNS[type] ?? /\S/).test(value)) {
        throw new TypeError("Invalid subject alternative name: " + san + ". The part after " + prefix + ": is wrong.");
    }

    return {type, value} as JsonGeneralName;
}
