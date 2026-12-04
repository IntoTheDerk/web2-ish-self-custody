import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { parseFalconDescriptor, parseFalconVault, type FalconDescriptor, type FalconVault } from "./chains/kalvoraFalconFormat.js";
import { utf8 } from "./encoding.js";

export type FalconEnrollmentChallenge = Readonly<{
  serviceProfileId: string;
  accountId: string;
  deploymentId: string;
  descriptor: FalconDescriptor;
  challengeId: string;
  expiresAt: string;
  expectedRevision: number;
  vaultDigest: string | null;
}>;

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const digest = /^[0-9a-f]{64}$/u;

/** SHA-256 of the parsed ciphertext envelope's UTF-8 JSON with object keys sorted. */
export function falconVaultDigest(vault: FalconVault | null): string | null {
  if (vault === null) return null;
  const text = JSON.stringify(parseFalconVault(vault), (_key, value: unknown) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
  });
  return bytesToHex(sha256(utf8(text)));
}

/** The account key and the proposed Falcon key each sign these exact UTF-8 bytes. */
export function falconEnrollmentMessage(challenge: FalconEnrollmentChallenge): Uint8Array {
  const d = parseFalconDescriptor(challenge.descriptor);
  if (typeof challenge.serviceProfileId !== "string" || !/^[a-z0-9][a-z0-9._:-]{0,79}$/u.test(challenge.serviceProfileId) ||
      typeof challenge.accountId !== "string" || !uuid.test(challenge.accountId) ||
      typeof challenge.challengeId !== "string" || !uuid.test(challenge.challengeId) ||
      typeof challenge.deploymentId !== "string" || !digest.test(challenge.deploymentId) ||
      !Number.isSafeInteger(challenge.expectedRevision) || challenge.expectedRevision < 0 || challenge.expectedRevision >= 2_147_483_647 ||
      (challenge.vaultDigest !== null && (typeof challenge.vaultDigest !== "string" || !digest.test(challenge.vaultDigest))) ||
      typeof challenge.expiresAt !== "string" || new Date(challenge.expiresAt).toISOString() !== challenge.expiresAt) {
    throw new TypeError("Invalid Falcon enrollment challenge.");
  }
  return utf8(JSON.stringify(["web2ish-kalvora-falcon-enrollment-v1", challenge.serviceProfileId, challenge.accountId,
    challenge.deploymentId, d.scheme, d.accountIndex, d.variant, d.walletHash, d.address, d.publicKey,
    challenge.expectedRevision, challenge.vaultDigest, challenge.challengeId, challenge.expiresAt]));
}
