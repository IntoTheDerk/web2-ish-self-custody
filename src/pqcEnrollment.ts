import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  isSupportedKeyAlgorithm,
  parsePqcVault,
  parsePqcWalletDescriptor,
  type PqcVault,
  type PqcWalletDescriptor,
  type SupportedKeyAlgorithm,
} from "./chains/kalvoraPqcFormat.js";
import { utf8 } from "./encoding.js";

export const PQC_ENROLLMENT_DOMAIN = "web2ish-kalvora-pqc-enrollment-v1";

export type PqcEnrollmentChallenge = Readonly<{
  serviceProfileId: string;
  accountId: string;
  deploymentId: string;
  enrollmentAlgorithm: SupportedKeyAlgorithm;
  descriptor: PqcWalletDescriptor;
  challengeId: string;
  expiresAt: string;
  expectedRevision: number;
  vaultDigest: string | null;
}>;

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const digest = /^[0-9a-f]{64}$/u;

/** SHA-256 of the parsed ciphertext envelope's UTF-8 JSON with object keys sorted. */
export function pqcVaultDigest(vault: PqcVault | null): string | null {
  if (vault === null) return null;
  const text = JSON.stringify(parsePqcVault(vault), (_key, value: unknown) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
  });
  return bytesToHex(sha256(utf8(text)));
}

/** The account key and the selected PQC wallet key each sign these exact UTF-8 bytes. */
export function pqcEnrollmentMessage(challenge: PqcEnrollmentChallenge): Uint8Array {
  const d = parsePqcWalletDescriptor(challenge.descriptor);
  if (typeof challenge.serviceProfileId !== "string" || !/^[a-z0-9][a-z0-9._:-]{0,79}$/u.test(challenge.serviceProfileId) ||
      typeof challenge.accountId !== "string" || !uuid.test(challenge.accountId) ||
      typeof challenge.challengeId !== "string" || !uuid.test(challenge.challengeId) ||
      typeof challenge.deploymentId !== "string" || !digest.test(challenge.deploymentId) ||
      !isSupportedKeyAlgorithm(challenge.enrollmentAlgorithm) ||
      !d.keys.some((entry) => entry.algorithm === challenge.enrollmentAlgorithm) ||
      !Number.isSafeInteger(challenge.expectedRevision) || challenge.expectedRevision < 0 || challenge.expectedRevision >= 2_147_483_647 ||
      (challenge.vaultDigest !== null && (typeof challenge.vaultDigest !== "string" || !digest.test(challenge.vaultDigest))) ||
      typeof challenge.expiresAt !== "string" || new Date(challenge.expiresAt).toISOString() !== challenge.expiresAt) {
    throw new TypeError("Invalid PQC enrollment challenge.");
  }
  return utf8(JSON.stringify([
    PQC_ENROLLMENT_DOMAIN,
    challenge.serviceProfileId,
    challenge.accountId,
    challenge.deploymentId,
    challenge.enrollmentAlgorithm,
    d.scheme,
    d.accountIndex,
    d.walletHash,
    d.merkleRoot,
    d.address,
    d.keys.map((entry) => [entry.algorithm, entry.publicKey, entry.leafSalt, entry.leafIndex]),
    challenge.expectedRevision,
    challenge.vaultDigest,
    challenge.challengeId,
    challenge.expiresAt,
  ]));
}
