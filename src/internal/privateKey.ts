import * as asn1js from "asn1js";

import type {Bytes} from "./legacyCrypto.js";

const ID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";

/**
 * Puts the name of the curve into the ECPrivateKey of a PKCS#8 key too, and leaves other keys as they are. RFC 5915 requires it
 * there, but browsers leave it out, since PKCS#8 already has it next to the key. Without it, GNOME's importer (gcr) can't read
 * the key, and says that the password is wrong.
 */
export function includeCurve(privateKey: Bytes): Bytes {
    const info = asn1js.fromBER(privateKey).result as asn1js.Sequence;
    const [, algorithm, key] = info.valueBlock.value as [asn1js.Integer, asn1js.Sequence, asn1js.OctetString];
    const [id, curve] = algorithm.valueBlock.value;

    if (!(id instanceof asn1js.ObjectIdentifier) || id.getValue() !== ID_EC_PUBLIC_KEY) {
        return privateKey;
    }

    const ecPrivateKey = asn1js.fromBER(key.getValue()).result as asn1js.Sequence;
    const fields = ecPrivateKey.valueBlock.value;

    // version, privateKey, parameters [0], publicKey [1]
    if (fields.some(({idBlock}) => idBlock.tagClass === 3 && idBlock.tagNumber === 0)) {
        return privateKey;
    }

    fields.splice(2, 0, new asn1js.Constructed({idBlock: {tagClass: 3, tagNumber: 0}, value: [curve]}));
    info.valueBlock.value[2] = new asn1js.OctetString({valueHex: ecPrivateKey.toBER()});
    return new Uint8Array(info.toBER());
}
