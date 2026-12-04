import { hexToBytes } from "@noble/hashes/utils.js";
import { falcon512padded } from "@noble/post-quantum/falcon.js";
import { utf8 } from "../encoding.js";
import { isCanonicalFalcon512PublicKey } from "../falconAccount.js";
import type { DerivationProfile } from "../profile.js";
import { retiredAccountKeys } from "../retiredAccountKeys.js";
import { IdentityError } from "./errors.js";

/** The service's pinned profile selects the algorithm for both account and recovery keys. */
export function assertAccountPublicKey(
  curve: DerivationProfile["curve"],
  publicKey: Uint8Array,
  field = "publicKey",
): void {
  if (curve === "ed25519" && retiredAccountKeys.acceptsPublicKey(publicKey)) return;
  if (curve !== "falcon512" || !isCanonicalFalcon512PublicKey(publicKey)) {
    throw new IdentityError(`${field} must be a canonical Falcon-512 public key.`, "invalid-public-key");
  }
}

export function verifyAccountSignature(
  curve: DerivationProfile["curve"],
  publicKey: Uint8Array,
  message: string | Uint8Array,
  signature: string,
): boolean {
  if (curve === "ed25519") return retiredAccountKeys.verifyChange(signature, message, publicKey);
  if (curve !== "falcon512" || typeof signature !== "string" || !/^[0-9a-f]{1332}$/u.test(signature) ||
      !isCanonicalFalcon512PublicKey(publicKey)) return false;
  try {
    const bytes = typeof message === "string" ? utf8(message) : message;
    return falcon512padded.verify(hexToBytes(signature), bytes, publicKey);
  } catch {
    return false;
  }
}
