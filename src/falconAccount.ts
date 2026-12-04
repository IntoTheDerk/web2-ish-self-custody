import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { falcon1024padded } from "@noble/post-quantum/falcon.js";
import { defineIdentityCodec } from "./codec.js";
import { utf8 } from "./encoding.js";
import { DerivationError } from "./errors.js";
import { defineDerivationProfile } from "./profile.js";

const PUBLIC_KEY_BYTES = 1793;
const PUBLIC_KEY_ID = /^F_[0-9a-f]{3586}$/u;
const SIGN_IN_ROOT = "web2-ish-self-custody Falcon-1024 sign-in root v1";
const SIGN_IN_KEYGEN = "web2-ish-self-custody Falcon-1024 sign-in keygen v1";
const RECOVERY_KEYGEN = "web2-ish-self-custody Falcon-1024 recovery keygen v1";

/** Round-3 Falcon-1024 tag and 1024 big-endian 14-bit coefficients modulo 12289. */
export function isCanonicalFalcon1024PublicKey(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length !== PUBLIC_KEY_BYTES || bytes[0] !== 10) return false;
  let buffer = 0;
  let bits = 0;
  for (let i = 1; i < bytes.length; i++) {
    buffer = (buffer << 8) | bytes[i]!;
    bits += 8;
    if (bits >= 14) {
      bits -= 14;
      if (((buffer >>> bits) & 0x3fff) >= 12289) return false;
    }
  }
  return true;
}

function canonicalPublicKey(bytes: Uint8Array): Uint8Array {
  if (!isCanonicalFalcon1024PublicKey(bytes)) {
    throw new DerivationError("Invalid Falcon-1024 public key.", "invalid-public-key");
  }
  return bytes;
}

export const signInFalcon1024Codec = defineIdentityCodec({
  id: "web2ish-sign-in-falcon1024-hex-v1",
  encodeAddress: (bytes) => bytesToHex(sha256(canonicalPublicKey(bytes))),
  encodePublicKey: (bytes) => "F_" + bytesToHex(canonicalPublicKey(bytes)),
  decodePublicKey(identifier) {
    if (typeof identifier !== "string" || identifier.length !== 3588 || !PUBLIC_KEY_ID.test(identifier)) {
      throw new DerivationError("Invalid Falcon-1024 sign-in public key identifier.", "invalid-public-key");
    }
    return canonicalPublicKey(hexToBytes(identifier.slice(2)));
  },
});

/** HKDF with one output block (32 or 48 bytes), with the role's domain as both salt and info. */
function expandSeed(hash: typeof sha256 | typeof sha384, seed: Uint8Array, domain: string): Uint8Array {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new DerivationError("An account seed must contain exactly 32 bytes.", "invalid-seed");
  }
  const label = utf8(domain);
  const prk = hmac(hash, label, seed);
  try {
    return hmac(hash, prk, concatBytes(label, Uint8Array.of(1)));
  } finally {
    prk.fill(0);
  }
}

export const signInFalcon1024ExternalSalt = defineDerivationProfile({
  id: "web2ish-sign-in-falcon1024-external-salt-v1",
  curve: "falcon1024",
  algorithm: "scrypt-sha512-hkdf-sha256-hkdf-sha384-falcon1024-padded-external-32-v1",
  saltPolicy: "external-32",
  kdf: { N: 262_144, r: 8, p: 1, dkLen: 32 },
  domains: {
    passwordHash: "web2-ish-self-custody Falcon-1024 sign-in password hash v1\n",
    entropy: "web2-ish-self-custody Falcon-1024 sign-in external salt entropy v1",
  },
  keyDerivation: {
    id: "hkdf-sha256-falcon1024-sign-in-root-v1",
    deriveKey: (masterSeed) => expandSeed(sha256, masterSeed, SIGN_IN_ROOT),
  },
  codec: signInFalcon1024Codec,
});

/** Package-internal. Caller clears the returned expanded private key. */
export function falconAccountKeypair(seed: Uint8Array, role: "sign-in" | "recovery") {
  const seed48 = expandSeed(sha384, seed, role === "sign-in" ? SIGN_IN_KEYGEN : RECOVERY_KEYGEN);
  try {
    return falcon1024padded.keygen(seed48);
  } finally {
    seed48.fill(0);
  }
}

/** Keep this independent, random seed in the user's private recovery backup. */
export function generateFalconRecoverySeed(): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}

export type FalconRecoveryKey = Readonly<{
  publicKeyHex: string;
  signExactMessageUnsafe(message: Uint8Array): Uint8Array;
}>;

/** Reconstructs the same independent authority from its backed-up seed. The caller owns the seed. */
export function withFalconRecoveryKey<T>(seed: Uint8Array, use: (key: FalconRecoveryKey) => T): T {
  const { publicKey, secretKey } = falconAccountKeypair(seed, "recovery");
  let active = true;
  try {
    const result = use(Object.freeze({
      publicKeyHex: bytesToHex(publicKey),
      signExactMessageUnsafe(message: Uint8Array) {
        if (!active) throw new DerivationError("Recovery signing scope has closed.", "wallet-scope-closed");
        if (!(message instanceof Uint8Array) || message.length === 0 || message.length > 1_048_576) {
          throw new DerivationError("Message must contain 1–1048576 bytes.", "invalid-message");
        }
        return falcon1024padded.sign(message, secretKey);
      },
    }));
    if (typeof result === "object" && result !== null && "then" in result && typeof result.then === "function") {
      throw new DerivationError("Recovery callbacks must be synchronous.", "async-wallet-scope");
    }
    return result;
  } finally {
    active = false;
    secretKey.fill(0);
  }
}
