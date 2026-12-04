import { falcon1024padded } from "@noble/post-quantum/falcon.js";
import type { IdentityCodec } from "./codec.js";
import { DerivationError } from "./errors.js";
import { falconAccountKeypair, signInFalcon1024Codec } from "./falconAccount.js";
import type { DerivationProfile } from "./profile.js";
import { retiredAccountKeys } from "./retiredAccountKeys.js";

export const ED25519_SEED_BYTES = 32;

export type SeedIdentity = Readonly<{
  curve: DerivationProfile["curve"];
  codecId: string;
  address: string;
  publicKey: string;
}>;

const typedArrayTagGetter = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype) as object,
  Symbol.toStringTag,
)?.get;

/**
 * Derives the public identity for a 32-byte signing seed under its codec.
 *
 * This exists for applications that already generate a random wallet seed and
 * want the same address convention without adopting password derivation — the
 * recovery and guessing properties of the two are materially different. The
 * caller keeps ownership of `seed`; this works from an internal copy and clears
 * it before returning, and provides no storage, encryption, or signing.
 *
 * The type check is deliberately stricter than `instanceof`: a Buffer or a
 * subclass would pass `instanceof Uint8Array` while carrying different
 * semantics, so the exact tag is required.
 */
export function deriveIdentityFromSeed(
  seed: Uint8Array,
  codec: IdentityCodec,
): SeedIdentity {
  if (
    !ArrayBuffer.isView(seed) ||
    typedArrayTagGetter?.call(seed) !== "Uint8Array" ||
    seed.byteLength !== ED25519_SEED_BYTES
  ) {
    throw new TypeError("A signing seed must contain exactly 32 bytes.");
  }

  const curve = codec.id === signInFalcon1024Codec.id ? "falcon1024" : "ed25519";
  const { publicKey, secretKey } = accountKeypairFromSeed(seed, curve);
  try {
    return Object.freeze({
      curve,
      codecId: codec.id,
      address: codec.encodeAddress(publicKey),
      publicKey: codec.encodePublicKey(publicKey),
    });
  } finally {
    secretKey.fill(0);
  }
}

/** Package-internal. The caller owns the returned secret key and clears it after use. */
export function accountKeypairFromSeed(seed: Uint8Array, curve: DerivationProfile["curve"]): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  if (curve === "falcon1024") return falconAccountKeypair(seed, "sign-in");
  if (curve !== "ed25519") throw new DerivationError("Unsupported account signature algorithm.", "invalid-profile");
  return retiredAccountKeys.keypair(seed);
}

export function signAccountMessage(curve: DerivationProfile["curve"], message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (curve === "falcon1024") return falcon1024padded.sign(message, secretKey);
  if (curve === "ed25519") return retiredAccountKeys.sign(message, secretKey);
  throw new DerivationError("Unsupported account signature algorithm.", "invalid-profile");
}
