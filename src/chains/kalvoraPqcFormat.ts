import { decodeBase58Fast } from "./base58.js";
import type { RecoverySlot, SealedBox, WalletVault } from "../vault.js";

export const PQC_VAULT_FORMAT = "web2ish-kalvora-pqc-vault-v1";
export const PQC_APPLICATION_SECRET_LABEL = "kalvora-multi-pqc-hd-v1";
export const PQC_HD_SCHEME = "Kalvora Multi-PQC HD v1";
export const PQC_ROOT_HKDF_INFO = "web2ish/kalvora/multi-pqc-hd-v1/root/v1";
export const PQC_RECOVERY_HKDF_INFO = "web2ish/kalvora/pqc-vault/recovery/v1";

export type SupportedKeyAlgorithm = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9;
export type PqcWalletHash = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11;

export type PqcOptions = Readonly<{
  accountIndex?: number;
  walletHash?: PqcWalletHash;
  algorithms?: readonly SupportedKeyAlgorithm[];
}>;

export type PqcKeyDescriptor = Readonly<{
  algorithm: SupportedKeyAlgorithm;
  /** Canonical raw public key encoded in Base58. */
  publicKey: string;
  /** 32-byte per-leaf Merkle salt encoded as 64 lowercase hex characters. */
  leafSalt: string;
  /** Zero-based position in the sorted Merkle tree. */
  leafIndex: number;
}>;

export type PqcWalletDescriptor = Readonly<{
  scheme: typeof PQC_HD_SCHEME;
  accountIndex: number;
  walletHash: PqcWalletHash;
  /** 32-byte non-zero Merkle root encoded as 64 lowercase hex characters. */
  merkleRoot: string;
  /** Canonical Base58 Merkle wallet address (32..1554 characters). */
  address: string;
  /** 1..9 key descriptors sorted strictly ascending by algorithm. */
  keys: readonly PqcKeyDescriptor[];
}>;

export type PqcVault = Readonly<{
  format: typeof PQC_VAULT_FORMAT;
  accountId: string;
  source: "random-root-v1" | "application-secret-v1";
  descriptor: PqcWalletDescriptor;
  root: SealedBox;
  password: WalletVault["password"];
  recoverySlots: readonly RecoverySlot[];
}>;

export const PQC_PASSWORD_KDF = Object.freeze({ N: 65_536, r: 8, p: 1, dkLen: 32 });

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const zeroRootHex = "0".repeat(64);

const PUBLIC_KEY_BYTES: Readonly<Record<SupportedKeyAlgorithm, number>> = Object.freeze({
  1: 897,
  2: 1793,
  3: 1312,
  4: 1952,
  5: 2592,
  6: 32,
  7: 48,
  8: 32,
  9: 64,
});

const SIGNATURE_BYTES: Readonly<Record<SupportedKeyAlgorithm, number>> = Object.freeze({
  1: 666,
  2: 1280,
  3: 2420,
  4: 3309,
  5: 4627,
  6: 7856,
  7: 16224,
  8: 17088,
  9: 29792,
});

const ADDRESS_BYTES: Readonly<Record<PqcWalletHash, number>> = Object.freeze({
  1: 32,
  2: 64,
  3: 128,
  4: 256,
  5: 512,
  6: 1126,
  7: 32,
  8: 64,
  9: 128,
  10: 256,
  11: 512,
});

function invalid(): never {
  throw new Error("Invalid Multi-PQC wallet format.");
}

function record(value: unknown, allowed?: readonly string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) invalid();
  if (allowed && Object.keys(value).some((key) => !allowed.includes(key))) invalid();
  return value as Record<string, unknown>;
}

function hex(value: unknown, length: number): string {
  if (typeof value !== "string" || value.length !== length || !/^[0-9a-f]+$/u.test(value)) invalid();
  return value;
}

function box(item: Record<string, unknown>, ciphertextLength: number): SealedBox {
  return { ivHex: hex(item.ivHex, 24), ciphertextHex: hex(item.ciphertextHex, ciphertextLength) };
}

function hasCanonicalFalconCoefficients(rawPublicKey: Uint8Array, logn: 9 | 10): boolean {
  const expectedLength = (1 << logn) * 14 / 8 + 1;
  if (rawPublicKey.length !== expectedLength || rawPublicKey[0] !== logn) return false;
  let buffer = 0;
  let bits = 0;
  for (const byte of rawPublicKey.subarray(1)) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    if (bits >= 14) {
      bits -= 14;
      if (((buffer >>> bits) & 0x3fff) >= 12289) return false;
    }
  }
  return bits === 0;
}

export function isSupportedKeyAlgorithm(value: unknown): value is SupportedKeyAlgorithm {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 9;
}

export function isPqcWalletHash(value: unknown): value is PqcWalletHash {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 11;
}

export function pqcPublicKeyByteLength(algorithm: SupportedKeyAlgorithm): number {
  return PUBLIC_KEY_BYTES[algorithm];
}

export function pqcSignatureByteLength(algorithm: SupportedKeyAlgorithm): number {
  return SIGNATURE_BYTES[algorithm];
}

export function pqcAddressByteLength(walletHash: PqcWalletHash): number {
  return ADDRESS_BYTES[walletHash];
}

export function isCanonicalPqcPublicKey(algorithm: SupportedKeyAlgorithm, rawPublicKey: Uint8Array): boolean {
  if (!(rawPublicKey instanceof Uint8Array)) return false;
  if (algorithm === 1) return hasCanonicalFalconCoefficients(rawPublicKey, 9);
  if (algorithm === 2) return hasCanonicalFalconCoefficients(rawPublicKey, 10);
  return rawPublicKey.length === PUBLIC_KEY_BYTES[algorithm];
}

export function requirePqcAccountId(value: unknown): string {
  if (typeof value !== "string" || !uuid.test(value)) invalid();
  return value;
}

export function decodePqcPublicKey(algorithm: SupportedKeyAlgorithm, value: string): Uint8Array {
  if (!isSupportedKeyAlgorithm(algorithm) || typeof value !== "string" ||
      value.length < 32 || value.length > 3600) {
    invalid();
  }
  let decoded: Uint8Array;
  try {
    decoded = decodeBase58Fast(value);
  } catch {
    invalid();
  }
  if (!isCanonicalPqcPublicKey(algorithm, decoded)) invalid();
  return decoded;
}

export function decodePqcAddress(address: string, walletHash?: PqcWalletHash): Uint8Array {
  if (typeof address !== "string" || address.length < 32 || address.length > 1554) {
    invalid();
  }
  let raw: Uint8Array;
  try {
    raw = decodeBase58Fast(address);
  } catch {
    invalid();
  }
  if (walletHash !== undefined) {
    if (!isPqcWalletHash(walletHash) || raw.length !== ADDRESS_BYTES[walletHash]) invalid();
  } else if (![32, 64, 128, 256, 512, 1126].includes(raw.length)) {
    invalid();
  }
  if (raw.length === 1126 && ((raw[1125] ?? 0) & 0x7f) !== 0) invalid();
  return raw;
}

export function parsePqcKeyDescriptor(value: unknown, expectedLeafIndex?: number): PqcKeyDescriptor {
  const { algorithm, publicKey, leafSalt, leafIndex } =
    record(value, ["algorithm", "publicKey", "leafSalt", "leafIndex"]);
  if (!isSupportedKeyAlgorithm(algorithm) || typeof publicKey !== "string" ||
      typeof leafIndex !== "number" || !Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex > 8 ||
      (expectedLeafIndex !== undefined && leafIndex !== expectedLeafIndex)) {
    invalid();
  }
  decodePqcPublicKey(algorithm, publicKey);
  return { algorithm, publicKey, leafSalt: hex(leafSalt, 64), leafIndex };
}

export function parsePqcWalletDescriptor(value: unknown): PqcWalletDescriptor {
  const { scheme, accountIndex, walletHash, merkleRoot, address, keys } =
    record(value, ["scheme", "accountIndex", "walletHash", "merkleRoot", "address", "keys"]);
  if (scheme !== PQC_HD_SCHEME || typeof accountIndex !== "number" || !Number.isInteger(accountIndex) ||
      accountIndex < 0 || accountIndex > 0x7fffffff || !isPqcWalletHash(walletHash) ||
      typeof address !== "string" || !Array.isArray(keys) || keys.length < 1 || keys.length > 9) {
    invalid();
  }
  const rootHex = hex(merkleRoot, 64);
  if (rootHex === zeroRootHex) invalid();
  decodePqcAddress(address, walletHash);
  const parsedKeys: PqcKeyDescriptor[] = [];
  let prevAlgorithm = 0;
  for (let index = 0; index < keys.length; index += 1) {
    const entry = parsePqcKeyDescriptor(keys[index], index);
    if (entry.algorithm <= prevAlgorithm) invalid();
    prevAlgorithm = entry.algorithm;
    parsedKeys.push(entry);
  }
  return {
    scheme,
    accountIndex,
    walletHash,
    merkleRoot: rootHex,
    address,
    keys: parsedKeys,
  };
}

export function samePqcWalletDescriptor(left: PqcWalletDescriptor, right: PqcWalletDescriptor): boolean {
  if (left.scheme !== right.scheme || left.accountIndex !== right.accountIndex ||
      left.walletHash !== right.walletHash || left.merkleRoot !== right.merkleRoot ||
      left.address !== right.address || left.keys.length !== right.keys.length) {
    return false;
  }
  return left.keys.every((key, index) => {
    const other = right.keys[index];
    return other !== undefined &&
      key.algorithm === other.algorithm &&
      key.publicKey === other.publicKey &&
      key.leafSalt === other.leafSalt &&
      key.leafIndex === other.leafIndex;
  });
}

/** Project persisted input onto public metadata and exact-width ciphertext fields only. */
export function parsePqcVault(value: unknown): PqcVault {
  const item = record(value, ["format", "source", "accountId", "descriptor", "root", "password", "recoverySlots"]);
  if (item.format !== PQC_VAULT_FORMAT || (item.source !== "random-root-v1" && item.source !== "application-secret-v1")) {
    invalid();
  }
  const password = record(item.password, ["kdf", "saltHex", "ivHex", "ciphertextHex"]);
  const kdf = record(password.kdf, Object.keys(PQC_PASSWORD_KDF));
  if (Object.entries(PQC_PASSWORD_KDF).some(([field, cost]) => kdf[field] !== cost)) invalid();
  if (!Array.isArray(item.recoverySlots) || item.recoverySlots.length < 1 || item.recoverySlots.length > 10) invalid();
  const seen = new Set<string>();
  const recoverySlots = item.recoverySlots.map((slot: unknown) => {
    const entry = record(slot, ["hint", "saltHex", "ivHex", "ciphertextHex"]);
    const { hint, saltHex } = entry;
    if (typeof hint !== "string" || !/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/u.test(hint) || seen.has(hint)) invalid();
    seen.add(hint);
    return { hint, saltHex: hex(saltHex, 64), ...box(entry, 96) };
  });
  return {
    format: PQC_VAULT_FORMAT,
    source: item.source,
    accountId: requirePqcAccountId(item.accountId),
    descriptor: parsePqcWalletDescriptor(item.descriptor),
    root: box(record(item.root, ["ivHex", "ciphertextHex"]), 160),
    password: { kdf: PQC_PASSWORD_KDF, saltHex: hex(password.saltHex, 64), ...box(password, 96) },
    recoverySlots,
  };
}

export type PqcSigningSelection =
  | Readonly<{
      status: "ready";
      algorithm: SupportedKeyAlgorithm;
      fallbackUsed: boolean;
      retiredPreferred?: SupportedKeyAlgorithm;
    }>
  | Readonly<{
      status: "activation-required";
      algorithm: SupportedKeyAlgorithm;
      retiredAlgorithms: readonly SupportedKeyAlgorithm[];
    }>
  | Readonly<{
      status: "exhausted";
      retiredAlgorithms: readonly SupportedKeyAlgorithm[];
    }>;

/**
 * Selects a signing algorithm for a 0x04 Multi-PQC wallet given on-chain active keys and
 * APIService.GetRetiredAlgorithms state: uses preferred/primary non-retired active key, falls
 * back to another non-retired active key, or identifies an unactivated backup leaf for ActivateWalletKeyTXN.
 */
export function selectPqcSigningAlgorithm(
  descriptor: PqcWalletDescriptor,
  onChainActiveAlgorithms: readonly number[],
  retiredAlgorithms: readonly number[],
  preferredAlgorithm?: SupportedKeyAlgorithm,
): PqcSigningSelection {
  const parsed = parsePqcWalletDescriptor(descriptor);
  if (!Array.isArray(onChainActiveAlgorithms) || !Array.isArray(retiredAlgorithms)) invalid();
  if (preferredAlgorithm !== undefined && !isSupportedKeyAlgorithm(preferredAlgorithm)) invalid();
  const activeSet = new Set<SupportedKeyAlgorithm>();
  for (const algo of onChainActiveAlgorithms) {
    if (!isSupportedKeyAlgorithm(algo)) invalid();
    activeSet.add(algo);
  }
  const retiredSet = new Set<SupportedKeyAlgorithm>();
  for (const algo of retiredAlgorithms) {
    if (!isSupportedKeyAlgorithm(algo)) invalid();
    retiredSet.add(algo);
  }

  const descriptorActive = parsed.keys.filter((entry) => activeSet.has(entry.algorithm));
  const preferred = preferredAlgorithm ?? descriptorActive[0]?.algorithm;
  if (preferred !== undefined && activeSet.has(preferred) && !retiredSet.has(preferred) &&
      parsed.keys.some((entry) => entry.algorithm === preferred)) {
    return { status: "ready", algorithm: preferred, fallbackUsed: false };
  }

  const fallback = descriptorActive.find((entry) => !retiredSet.has(entry.algorithm));
  if (fallback !== undefined) {
    const retiredPreferred =
      preferred !== undefined && activeSet.has(preferred) && retiredSet.has(preferred)
        ? preferred
        : undefined;
    return {
      status: "ready",
      algorithm: fallback.algorithm,
      fallbackUsed: retiredPreferred !== undefined,
      ...(retiredPreferred === undefined ? {} : { retiredPreferred }),
    };
  }

  const retiredActive = descriptorActive
    .filter((entry) => retiredSet.has(entry.algorithm))
    .map((entry) => entry.algorithm);
  const backup = parsed.keys.find(
    (entry) => !activeSet.has(entry.algorithm) && !retiredSet.has(entry.algorithm),
  );
  if (backup !== undefined) {
    return {
      status: "activation-required",
      algorithm: backup.algorithm,
      retiredAlgorithms: retiredActive,
    };
  }
  return { status: "exhausted", retiredAlgorithms: retiredActive };
}
