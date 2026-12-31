/** What a key pair was generated with. The other parameters of signatures can be there too, so that one object is enough. */
export type KeyPairAlgorithm =
    | RsaHashedKeyGenParams & { saltLength?: number }
    | EcKeyGenParams & { hash?: HashAlgorithmIdentifier }
    | { name: "Ed25519" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" };

export type SigningAlgorithm = KeyPairAlgorithm | RsaPssParams | EcdsaParams;
