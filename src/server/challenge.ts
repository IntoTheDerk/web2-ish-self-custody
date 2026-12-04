import type { IdentityCodec } from "../codec.js";
import { retiredAccountKeys } from "../retiredAccountKeys.js";
import { DerivationError } from "../errors.js";
import type { DerivationProfile } from "../profile.js";
import { verifyAccountSignature } from "./accountChangeSignature.js";
import { IdentityError } from "./errors.js";
import type { ChallengePurpose } from "./types.js";

export const CHALLENGE_DOMAIN = "web2-ish-self-custody auth challenge v1";
export const FALCON_CHALLENGE_DOMAIN = "web2-ish-self-custody auth challenge falcon1024 v1";

const hex64 = /^[0-9a-f]{64}$/u;

function assertNoLineBreak(value: string, field: string): string {
  if (/[\r\n]/u.test(value)) {
    throw new IdentityError(
      `${field} must not contain line breaks.`,
      "invalid-request",
    );
  }
  return value;
}

export type ChallengeMessageInput = Readonly<{
  curve?: DerivationProfile["curve"];
  serviceProfileId: string;
  applicationId: string;
  networkId: string;
  purpose: ChallengePurpose;
  usernameNormalized: string;
  nonceHex: string;
  expiresAt: Date;
}>;

/**
 * The exact bytes a client signs.
 *
 * Every component is newline-free by construction (username normalization
 * rejects anything outside printable ASCII), so the line-delimited encoding is
 * unambiguous and two different field tuples cannot produce the same message.
 * The leading domain string keeps these signatures from being replayable
 * against any other protocol that signs with the same key.
 */
export function buildChallengeMessage(input: ChallengeMessageInput): string {
  if (!hex64.test(input.nonceHex)) {
    throw new IdentityError("Challenge nonce must be 32 hex-encoded bytes.", "invalid-request");
  }
  return [
    input.curve === "falcon1024" ? FALCON_CHALLENGE_DOMAIN : CHALLENGE_DOMAIN,
    assertNoLineBreak(input.serviceProfileId, "serviceProfileId"),
    assertNoLineBreak(input.applicationId, "applicationId"),
    assertNoLineBreak(input.networkId, "networkId"),
    input.purpose,
    assertNoLineBreak(input.usernameNormalized, "username"),
    input.nonceHex,
    input.expiresAt.toISOString(),
  ].join("\n");
}

export type WalletIdentityInput = Readonly<{
  publicKey: string;
  address: string;
}>;

export type CanonicalWalletIdentity = Readonly<{
  curve: DerivationProfile["curve"];
  codecId: string;
  address: string;
  addressNormalized: string;
  publicKey: string;
  publicKeyBytes: Uint8Array;
}>;

/**
 * Re-derives the address and identifier from the submitted public key using the
 * deployment's codec, and rejects any disagreement — so a caller cannot enroll
 * a key under an address it does not control, and cannot smuggle in a
 * non-canonical encoding of one it does.
 *
 * The codec is a parameter rather than a hardcoded convention; that is what
 * lets a non-Kalvora deployment use this service unchanged.
 */
export function canonicalWalletIdentity(
  codec: IdentityCodec,
  input: WalletIdentityInput,
  curve: DerivationProfile["curve"] = "ed25519",
): CanonicalWalletIdentity {
  let publicKeyBytes: Uint8Array;
  try {
    publicKeyBytes = codec.decodePublicKey(input.publicKey);
  } catch (error) {
    throw new IdentityError(
      error instanceof DerivationError
        ? error.message
        : "Public key is not valid for this deployment's identity codec.",
      "invalid-public-key",
    );
  }

  const keyBytes = curve === "falcon1024" ? 1793 : 32;
  if (publicKeyBytes.byteLength !== keyBytes) {
    throw new IdentityError(`${curve} public keys must be ${keyBytes} bytes.`, "invalid-public-key");
  }

  const address = codec.encodeAddress(publicKeyBytes);
  const publicKey = codec.encodePublicKey(publicKeyBytes);
  if (input.address.trim() !== address) {
    throw new IdentityError(
      "Wallet address does not match its public key.",
      "invalid-address",
    );
  }

  return Object.freeze({
    curve,
    codecId: codec.id,
    address,
    addressNormalized: address.toLowerCase(),
    publicKey,
    publicKeyBytes,
  });
}

/**
 * Verifies a challenge signature using the exact convention the derivation core
 * produces over the raw UTF-8 challenge bytes, as emitted by
 * `signExactMessageUnsafe`.
 */
export function verifyChallengeSignature(
  identity: CanonicalWalletIdentity,
  message: string,
  signature: string,
): boolean {
  if (identity.curve === "falcon1024") {
    return verifyAccountSignature(identity.curve, identity.publicKeyBytes, message, signature);
  }
  return identity.curve === "ed25519" && retiredAccountKeys.verifyChallenge(signature, message, identity.publicKeyBytes);
}
