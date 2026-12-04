import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { FALCON_HD_V2, FalconKey } from "kalvora.js/wallet";
import { assertWalletPassword } from "../normalization.js";
import { falconEnrollmentMessage, falconVaultDigest } from "../falconEnrollment.js";
import {
  generateRecoveryCodes, open, passwordKey, recoveryCodeHint, recoveryKey, seal, sealPassword,
  type RecoverySlot,
} from "../vault.js";
import type { FalconOperation, FalconOperationResults, FalconVaultAccess } from "./kalvoraFalcon.js";
import { validatedFalconTransactionBytes } from "./kalvoraIntent.js";
import {
  FALCON_PASSWORD_KDF, FALCON_VAULT_FORMAT, parseFalconDescriptor, parseFalconVault,
  requireFalconAccountId, sameFalconDescriptor,
  type FalconDescriptor, type FalconOptions, type FalconVault,
} from "./kalvoraFalconFormat.js";

const encoder = new TextEncoder();
const rootInfo = encoder.encode("web2ish/kalvora/falcon-hd-v2/root/v1");
const recoveryInfo = "web2ish/kalvora/falcon-vault/recovery/v1";
const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
type Header = Pick<FalconVault, "format" | "source" | "accountId" | "descriptor">;

function localSecret(value: Uint8Array): Uint8Array {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)) {
    throw new Error("Falcon secret input must be a private byte array.");
  }
  return value;
}

async function applicationRoot(bytes: Uint8Array): Promise<Uint8Array> {
  const secret = localSecret(bytes);
  if (secret.length !== 32 || secret.every((byte) => byte === 0)) {
    throw new Error("Expected an active 32-byte Falcon application secret.");
  }
  const key = await crypto.subtle.importKey("raw", secret as BufferSource, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-512", salt: new Uint8Array(0), info: rootInfo }, key, 512,
  ));
}

function derive(root: Uint8Array, options: FalconOptions = {}) {
  const { accountIndex = 0, variant = 2, walletHash = 1 } = options;
  if (variant !== 2 || !Number.isInteger(walletHash) || walletHash < 1 ||
      walletHash > 11 || !Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0x7fffffff) {
    throw new Error("Expected a Falcon-1024 wallet with a valid account index and wallet hash.");
  }
  const key = FalconKey.fromSeed(root, { scheme: FALCON_HD_V2, accountIndex, variant, walletHash });
  const descriptor: FalconDescriptor = {
    scheme: FALCON_HD_V2, accountIndex, variant, walletHash, address: key.walletAddress, publicKey: key.publicKey,
  };
  return { key, descriptor };
}

function aad(header: Header, purpose: string, hint?: string): Uint8Array {
  const d = header.descriptor;
  return encoder.encode(JSON.stringify([header.format, header.accountId, header.source, d.scheme,
    d.accountIndex, d.variant, d.walletHash, d.address, d.publicKey, purpose, hint ?? ""]));
}

async function makeVault(request: Extract<FalconOperation, { operation: "create-vault" }>) {
  const accountId = requireFalconAccountId(request.accountId);
  const password = localSecret(request.password);
  let root: Uint8Array | undefined;
  const dataKey = random(32);
  try {
    assertWalletPassword(password);
    const recoveryCodes = generateRecoveryCodes(request.recoveryCodeCount);
    root = request.applicationSecret === undefined ? random(64) : await applicationRoot(request.applicationSecret);
    const { descriptor } = derive(root, request.options);
    const header: Header = { format: FALCON_VAULT_FORMAT, accountId, descriptor,
      source: request.applicationSecret === undefined ? "random-root-v1" : "application-secret-v1" };
    const recoverySlots: RecoverySlot[] = [];
    for (const code of recoveryCodes) {
      const hint = recoveryCodeHint(code);
      const salt = random(32);
      const key = await recoveryKey(code, salt, recoveryInfo);
      try {
        recoverySlots.push({ hint, saltHex: bytesToHex(salt), ...await seal(key, dataKey, aad(header, "recovery", hint)) });
      } finally {
        key.fill(0);
      }
    }
    const vault: FalconVault = {
      ...header, root: await seal(dataKey, root, aad(header, "root")),
      password: await sealPassword(dataKey, password, FALCON_PASSWORD_KDF, aad(header, "password")), recoverySlots,
    };
    return { vault, recoveryCodes };
  } finally {
    root?.fill(0);
    dataKey.fill(0);
  }
}

async function unlockDataKey(vault: FalconVault, unlock: FalconVaultAccess["unlock"]) {
  const failure = "Could not unlock the Falcon vault.";
  if ("password" in unlock) {
    const password = localSecret(unlock.password);
    let key: Uint8Array | undefined;
    try {
      assertWalletPassword(password);
      key = await passwordKey(password, hexToBytes(vault.password.saltHex), FALCON_PASSWORD_KDF);
      return await open(key, vault.password, aad(vault, "password"), failure);
    } finally {
      key?.fill(0);
    }
  }
  const hint = recoveryCodeHint(unlock.recoveryCode);
  const slot = vault.recoverySlots.find((candidate) => candidate.hint === hint);
  if (!slot) throw new Error(failure);
  const key = await recoveryKey(unlock.recoveryCode, hexToBytes(slot.saltHex), recoveryInfo);
  try {
    return await open(key, slot, aad(vault, "recovery", hint), failure);
  } finally {
    key.fill(0);
  }
}

/** Internal to the one-shot dedicated worker. It takes ownership of its structured-cloned inputs. */
export function executeFalconOperation<T extends FalconOperation>(request: T): Promise<FalconOperationResults[T["operation"]]>;
export async function executeFalconOperation(request: FalconOperation) {
  try {
    return await run(request);
  } finally {
    // Wipe even inputs rejected before unlocking, including a new password on failed rewrap.
    const clear = (bytes: unknown) => {
      if (bytes instanceof Uint8Array && bytes.buffer instanceof ArrayBuffer) bytes.fill(0);
    };
    if ("applicationSecret" in request) clear(request.applicationSecret);
    if ("password" in request) clear(request.password);
    if ("newPassword" in request) clear(request.newPassword);
    if ("wallet" in request) {
      if ("applicationSecret" in request.wallet) clear(request.wallet.applicationSecret);
      else if ("password" in request.wallet.unlock) clear(request.wallet.unlock.password);
    }
  }
}

async function run(request: FalconOperation) {
  if (request.operation === "create-vault") return makeVault(request);
  let root: Uint8Array | undefined;
  let dataKey: Uint8Array | undefined;
  try {
    if (request.operation === "derive") {
      root = await applicationRoot(request.applicationSecret);
      return derive(root, request.options).descriptor;
    }
    const expected = parseFalconDescriptor(request.expected);
    let vault: FalconVault | undefined;
    if ("vault" in request.wallet) {
      vault = parseFalconVault(request.wallet.vault);
      if (vault.accountId !== request.wallet.accountId || !sameFalconDescriptor(vault.descriptor, expected)) {
        throw new Error("Falcon vault does not match the expected account and wallet.");
      }
      dataKey = await unlockDataKey(vault, request.wallet.unlock);
      root = await open(dataKey, vault.root, aad(vault, "root"), "Could not unlock the Falcon vault.");
    } else {
      root = await applicationRoot(request.wallet.applicationSecret);
    }
    const { key, descriptor } = derive(root, expected);
    if (!sameFalconDescriptor(descriptor, expected)) throw new Error("Falcon wallet recovery mismatch.");
    switch (request.operation) {
      case "recover": return descriptor;
      case "rewrap": {
        if (!vault || !dataKey) throw new Error("Missing Falcon vault.");
        const password = localSecret(request.newPassword);
        assertWalletPassword(password);
        return { ...vault, password: await sealPassword(dataKey, password, FALCON_PASSWORD_KDF, aad(vault, "password")) };
      }
      case "sign-enrollment": {
        const c = request.challenge;
        const backupDigest = falconVaultDigest(request.enrollmentVault);
        if (backupDigest !== null && (!vault || falconVaultDigest(vault) !== backupDigest)) {
          throw new Error("Open the proposed Falcon vault to authorize storing it.");
        }
        if (c.accountId !== requireFalconAccountId(request.accountId) || (vault && vault.accountId !== c.accountId) ||
            c.deploymentId !== request.deploymentId || !sameFalconDescriptor(descriptor, c.descriptor) ||
            backupDigest !== c.vaultDigest || !(Date.parse(c.expiresAt) > Date.now())) {
          throw new Error("Falcon enrollment differs from the approved account, deployment, wallet or backup.");
        }
        return await key.sign(falconEnrollmentMessage(c));
      }
      case "sign-transaction": {
        return await key.sign(validatedFalconTransactionBytes(request.intent, descriptor));
      }
      default: throw new Error("Unknown Falcon wallet operation.");
    }
  } finally {
    root?.fill(0);
    dataKey?.fill(0);
  }
}
