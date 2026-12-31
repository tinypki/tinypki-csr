import {type JsonAttributeObject, Name} from "@peculiar/x509";

/** Written as IA5String, which only has ASCII: the e-mail address and the domain component */
const ASCII_ONLY = ["E", "1.2.840.113549.1.9.1", "DC", "0.9.2342.19200300.100.1.25"];

/**
 * Says how each value is written. @peculiar/x509 would read a plain string like a part of "CN=a,O=b", where quotes, backslashes
 * and # at the beginning mean something, and take it for a list of its letters if it isn't in an array.
 */
function encodeValue(type: string, value: string): JsonAttributeObject {
    if (ASCII_ONLY.includes(type.toUpperCase())) {
        if (/[^\x00-\x7f]/.test(value)) {
            throw new TypeError("Invalid value of " + type + " in the subject: " + value + ". It can only have ASCII characters.");
        }

        return {ia5String: value};
    }

    return /^[A-Za-z0-9 '()+,./:=?-]*$/.test(value) ? {printableString: value} : {utf8String: value};
}

export const parseSubjectName = (names: Record<string, string | string[]>[]): Name =>
    new Name(names.map((name) => Object.fromEntries(Object.entries(name).map(([type, values]) =>
        [type, (typeof values === "string" ? [values] : values).map((value) => encodeValue(type, value))]))));
