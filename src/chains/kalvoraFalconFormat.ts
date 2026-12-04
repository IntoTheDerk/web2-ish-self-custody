import bs58 from "bs58";
import { isCanonicalFalcon1024PublicKey } from "../falconAccount.js";
import type { RecoverySlot, SealedBox, WalletVault } from "../vault.js";

export const FALCON_VAULT_FORMAT = "web2ish-kalvora-falcon-vault-v1";
export const FALCON_APPLICATION_SECRET_LABEL = "kalvora-falcon-hd-v2-v1";
export const HD_SCHEME = "Kalvora Falcon HD v2";

export type FalconOptions = Readonly<{
  accountIndex?: number;
  variant?: 2;
  walletHash?: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11;
}>;
export type FalconDescriptor = Required<FalconOptions> & Readonly<{
  scheme: typeof HD_SCHEME;
  address: string;
  /** Full canonical raw Falcon key in Base58, including the variant header. */
  publicKey: string;
}>;
export type FalconVault = Readonly<{
  format: typeof FALCON_VAULT_FORMAT;
  accountId: string;
  source: "random-root-v1" | "application-secret-v1";
  descriptor: FalconDescriptor;
  root: SealedBox;
  password: WalletVault["password"];
  recoverySlots: readonly RecoverySlot[];
}>;

export const FALCON_PASSWORD_KDF = Object.freeze({ N: 65_536, r: 8, p: 1, dkLen: 32 });
const base58 = /^[1-9A-HJ-NP-Za-km-z]+$/u;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

function invalid(): never {
  throw new Error("Invalid Falcon wallet format.");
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

export function requireFalconAccountId(value: unknown): string {
  if (typeof value !== "string" || !uuid.test(value)) invalid();
  return value;
}

/** Decode the signer before trusting a descriptor's variant field. */
export function decodeFalcon1024Key(value: string): Uint8Array {
  if (typeof value !== "string" || value.length > 2450 || value.length < 1793 || !base58.test(value)) invalid();
  const key = bs58.decode(value);
  if (!isCanonicalFalcon1024PublicKey(key)) invalid();
  return key;
}

export function parseFalconDescriptor(value: unknown): FalconDescriptor {
  const { scheme, accountIndex, variant, walletHash, address, publicKey } =
    record(value, ["scheme", "accountIndex", "variant", "walletHash", "address", "publicKey"]);
  if (scheme !== HD_SCHEME || typeof accountIndex !== "number" || !Number.isInteger(accountIndex) ||
      accountIndex < 0 || accountIndex > 0x7fffffff || variant !== 2 ||
      typeof walletHash !== "number" || !Number.isInteger(walletHash) || walletHash < 1 || walletHash > 11 ||
      typeof address !== "string" || address.length < 32 || address.length > 1538 || !base58.test(address) ||
      typeof publicKey !== "string") invalid();
  decodeFalcon1024Key(publicKey);
  return { scheme, accountIndex, variant, walletHash: walletHash as FalconDescriptor["walletHash"], address, publicKey };
}

export function sameFalconDescriptor(left: FalconDescriptor, right: FalconDescriptor): boolean {
  return left.scheme === right.scheme && left.accountIndex === right.accountIndex &&
    left.variant === right.variant && left.walletHash === right.walletHash &&
    left.address === right.address && left.publicKey === right.publicKey;
}

/** Project persisted input onto public metadata and exact-width ciphertext fields only. */
export function parseFalconVault(value: unknown): FalconVault {
  const item = record(value, ["format", "source", "accountId", "descriptor", "root", "password", "recoverySlots"]);
  if (item.format !== FALCON_VAULT_FORMAT || (item.source !== "random-root-v1" && item.source !== "application-secret-v1")) invalid();
  const password = record(item.password, ["kdf", "saltHex", "ivHex", "ciphertextHex"]);
  const kdf = record(password.kdf, Object.keys(FALCON_PASSWORD_KDF));
  if (Object.entries(FALCON_PASSWORD_KDF).some(([field, cost]) => kdf[field] !== cost)) invalid();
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
    format: FALCON_VAULT_FORMAT, source: item.source, accountId: requireFalconAccountId(item.accountId),
    descriptor: parseFalconDescriptor(item.descriptor), root: box(record(item.root, ["ivHex", "ciphertextHex"]), 160),
    password: { kdf: FALCON_PASSWORD_KDF, saltHex: hex(password.saltHex, 64), ...box(password, 96) },
    recoverySlots,
  };
}
