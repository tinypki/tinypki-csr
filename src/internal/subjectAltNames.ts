import type {JsonGeneralName} from "@peculiar/x509";

/** What a name can start with -> how @peculiar/x509 calls it */
const TYPES: Record<string, string> = {
    dns: "dns", dn: "dn", email: "email", ip: "ip", uri: "url", url: "url", guid: "guid", upn: "upn", id: "id",
};

/** "dns:example.com" -> {type: "dns", value: "example.com"} */
export function parseSubjectAltName(san: string): JsonGeneralName {
    const ndx = san.indexOf(":");
    const prefix = san.substring(0, ndx);

    if (ndx === -1 || !Object.keys(TYPES).includes(prefix)) {
        throw new TypeError("Invalid subject alternative name: " + san + ". " +
            "Does not contain one of the supported prefixes: " + JSON.stringify(Object.keys(TYPES)) + ".");
    }

    return {type: TYPES[prefix], value: san.substring(ndx + 1)} as JsonGeneralName;
}
