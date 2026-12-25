import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { decodeBase58Fast, encodeBase58Fast } from "./base58.js";
import { KEY_ALGORITHM, MULTI_PQC_HD_V1, PqcKey, PqcWallet } from "kalvora.js/wallet";
import { assertWalletPassword } from "../normalization.js";
import { pqcEnrollmentMessage, pqcVaultDigest } from "../pqcEnrollment.js";
import {
  generateRecoveryCodes,
  open,
  passwordKey,
  recoveryCodeHint,
  recoveryKey,
  seal,
  sealPassword,
  type RecoverySlot,
} from "../vault.js";
import type {
  PqcDirectKeyBindingProof,
  PqcOperation,
  PqcOperationResults,
  PqcVaultAccess,
} from "./kalvoraPqc.js";
import {
  isPqcWalletHash,
  isSupportedKeyAlgorithm,
  parsePqcVault,
  parsePqcWalletDescriptor,
  PQC_PASSWORD_KDF,
  PQC_RECOVERY_HKDF_INFO,
  PQC_ROOT_HKDF_INFO,
  PQC_VAULT_FORMAT,
  requirePqcAccountId,
  samePqcWalletDescriptor,
  type PqcKeyDescriptor,
  type PqcOptions,
  type PqcVault,
  type PqcWalletDescriptor,
  type SupportedKeyAlgorithm,
} from "./kalvoraPqcFormat.js";
import { signWorkerPqcTransaction, validatedPqcMultisigBytes } from "./kalvoraPqcIntent.js";

const encoder = new TextEncoder();
const rootInfo = encoder.encode(PQC_ROOT_HKDF_INFO);
const recoveryInfo = PQC_RECOVERY_HKDF_INFO;
const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
type Header = Pick<PqcVault, "format" | "source" | "accountId" | "descriptor">;

function localSecret(value: Uint8Array): Uint8Array {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)) {
    throw new Error("Multi-PQC secret input must be a private byte array.");
  }
  return value;
}

async function applicationRoot(bytes: Uint8Array): Promise<Uint8Array> {
  const secret = localSecret(bytes);
  if (secret.length !== 32 || secret.every((byte) => byte === 0)) {
    throw new Error("Expected an active 32-byte Multi-PQC application secret.");
  }
  const key = await crypto.subtle.importKey("raw", secret as BufferSource, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-512", salt: new Uint8Array(0), info: rootInfo },
    key,
    512,
  ));
}

function normalizeAlgorithms(algorithms?: readonly SupportedKeyAlgorithm[]): readonly SupportedKeyAlgorithm[] {
  const selected = algorithms ?? [KEY_ALGORITHM.FN_DSA_1024];
  if (!Array.isArray(selected) || selected.length < 1 || selected.length > 9) {
    throw new Error("Expected between 1 and 9 supported PQC key algorithms.");
  }
  const seen = new Set<SupportedKeyAlgorithm>();
  for (const algo of selected) {
    if (!isSupportedKeyAlgorithm(algo) || seen.has(algo)) {
      throw new Error("Expected unique supported PQC key algorithms (1..9).");
    }
    seen.add(algo);
  }
  return selected;
}

function deriveWallet(root: Uint8Array, options: PqcOptions = {}): { wallet: PqcWallet; descriptor: PqcWalletDescriptor } {
  const { accountIndex = 0, walletHash = 1 } = options;
  if (!isPqcWalletHash(walletHash) || !Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0x7fffffff) {
    throw new Error("Expected a valid Multi-PQC account index and wallet hash.");
  }
  const algorithms = normalizeAlgorithms(options.algorithms);
  const wallet = PqcWallet.fromSeed(root, { algorithms, accountIndex, walletHash });
  const descriptor: PqcWalletDescriptor = {
    scheme: MULTI_PQC_HD_V1,
    accountIndex,
    walletHash,
    merkleRoot: bytesToHex(wallet.merkleRoot),
    address: wallet.walletAddress,
    keys: wallet.keys.map((key) => ({
      algorithm: key.algorithm,
      publicKey: key.publicKey,
      leafSalt: bytesToHex(key.leafSalt),
      leafIndex: key.leafIndex,
    })),
  };
  return { wallet, descriptor };
}

function keysDigestHex(keys: readonly PqcKeyDescriptor[]): string {
  return bytesToHex(sha256(encoder.encode(JSON.stringify(
    keys.map((entry) => [entry.algorithm, entry.publicKey, entry.leafSalt, entry.leafIndex]),
  ))));
}

function aad(header: Header, purpose: string, hint?: string): Uint8Array {
  const d = header.descriptor;
  return encoder.encode(JSON.stringify([
    header.format,
    header.accountId,
    header.source,
    d.scheme,
    d.accountIndex,
    d.walletHash,
    d.merkleRoot,
    d.address,
    keysDigestHex(d.keys),
    purpose,
    hint ?? "",
  ]));
}

async function makeVault(request: Extract<PqcOperation, { operation: "create-vault" }>) {
  const accountId = requirePqcAccountId(request.accountId);
  const password = localSecret(request.password);
  let root: Uint8Array | undefined;
  const dataKey = random(32);
  try {
    assertWalletPassword(password);
    const recoveryCodes = generateRecoveryCodes(request.recoveryCodeCount);
    root = request.applicationSecret === undefined ? random(64) : await applicationRoot(request.applicationSecret);
    const { descriptor } = deriveWallet(root, request.options);
    const header: Header = {
      format: PQC_VAULT_FORMAT,
      accountId,
      descriptor,
      source: request.applicationSecret === undefined ? "random-root-v1" : "application-secret-v1",
    };
    const recoverySlots: RecoverySlot[] = [];
    for (const code of recoveryCodes) {
      const hint = recoveryCodeHint(code);
      const salt = random(32);
      const key = await recoveryKey(code, salt, recoveryInfo);
      try {
        recoverySlots.push({
          hint,
          saltHex: bytesToHex(salt),
          ...await seal(key, dataKey, aad(header, "recovery", hint)),
        });
      } finally {
        key.fill(0);
      }
    }
    const vault: PqcVault = {
      ...header,
      root: await seal(dataKey, root, aad(header, "root")),
      password: await sealPassword(dataKey, password, PQC_PASSWORD_KDF, aad(header, "password")),
      recoverySlots,
    };
    return { vault, recoveryCodes };
  } finally {
    root?.fill(0);
    dataKey.fill(0);
  }
}

async function unlockDataKey(vault: PqcVault, unlock: PqcVaultAccess["unlock"]) {
  const failure = "Could not unlock the Multi-PQC vault.";
  if ("password" in unlock) {
    const password = localSecret(unlock.password);
    let key: Uint8Array | undefined;
    try {
      assertWalletPassword(password);
      key = await passwordKey(password, hexToBytes(vault.password.saltHex), PQC_PASSWORD_KDF);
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
export function executePqcOperation<T extends PqcOperation>(request: T): Promise<PqcOperationResults[T["operation"]]>;
export async function executePqcOperation(request: PqcOperation) {
  try {
    return await run(request);
  } finally {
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

async function run(request: PqcOperation) {
  if (request.operation === "create-vault") return makeVault(request);
  let root: Uint8Array | undefined;
  let dataKey: Uint8Array | undefined;
  try {
    if (request.operation === "derive") {
      root = await applicationRoot(request.applicationSecret);
      return deriveWallet(root, request.options).descriptor;
    }
    const expected = parsePqcWalletDescriptor(request.expected);
    let vault: PqcVault | undefined;
    if ("vault" in request.wallet) {
      vault = parsePqcVault(request.wallet.vault);
      if (vault.accountId !== request.wallet.accountId || !samePqcWalletDescriptor(vault.descriptor, expected)) {
        throw new Error("Multi-PQC vault does not match the expected account and wallet.");
      }
      dataKey = await unlockDataKey(vault, request.wallet.unlock);
      root = await open(dataKey, vault.root, aad(vault, "root"), "Could not unlock the Multi-PQC vault.");
    } else {
      root = await applicationRoot(request.wallet.applicationSecret);
    }
    const { wallet, descriptor } = deriveWallet(root, {
      accountIndex: expected.accountIndex,
      walletHash: expected.walletHash,
      algorithms: expected.keys.map((entry) => entry.algorithm),
    });
    if (!samePqcWalletDescriptor(descriptor, expected)) {
      throw new Error("Multi-PQC wallet recovery mismatch.");
    }
    switch (request.operation) {
      case "recover":
        return descriptor;
      case "rewrap": {
        if (!vault || !dataKey) throw new Error("Missing Multi-PQC vault.");
        const password = localSecret(request.newPassword);
        assertWalletPassword(password);
        return {
          ...vault,
          password: await sealPassword(dataKey, password, PQC_PASSWORD_KDF, aad(vault, "password")),
        };
      }
      case "sign-enrollment": {
        const c = request.challenge;
        const backupDigest = pqcVaultDigest(request.enrollmentVault);
        if (backupDigest !== null && (!vault || pqcVaultDigest(vault) !== backupDigest)) {
          throw new Error("Open the proposed Multi-PQC vault to authorize storing it.");
        }
        if (c.accountId !== requirePqcAccountId(request.accountId) ||
            (vault && vault.accountId !== c.accountId) ||
            c.deploymentId !== request.deploymentId ||
            c.enrollmentAlgorithm !== request.algorithm ||
            !samePqcWalletDescriptor(descriptor, c.descriptor) ||
            backupDigest !== c.vaultDigest ||
            !(Date.parse(c.expiresAt) > Date.now())) {
          throw new Error("Multi-PQC enrollment differs from the approved account, deployment, wallet or backup.");
        }
        if (!wallet.hasKey(request.algorithm)) {
          throw new Error("Selected enrollment algorithm is not active in this Multi-PQC wallet.");
        }
        return await wallet.getKey(request.algorithm).sign(pqcEnrollmentMessage(c));
      }
      case "sign-transaction": {
        if (!isSupportedKeyAlgorithm(request.algorithm) || !wallet.hasKey(request.algorithm)) {
          throw new Error("Selected signing algorithm is not present in this Multi-PQC wallet.");
        }
        const activeRoot = root;
        const signer = wallet.getKey(request.algorithm);
        return await signWorkerPqcTransaction(
          request.intent,
          descriptor,
          request.algorithm,
          (bytes) => signer.sign(bytes),
          async (binding): Promise<PqcDirectKeyBindingProof> => {
            const override = request.directBindings?.find((candidate) => candidate.algorithm === binding.algorithm);
            if (override !== undefined && bytesToHex(override.bindingNonce) !== bytesToHex(binding.bindingNonce)) {
              throw new Error("DirectKeyBinding nonce differs from the reviewed transaction.");
            }
            const targetIndex = override?.accountIndex ?? descriptor.accountIndex;
            const bindingKey = targetIndex === descriptor.accountIndex && wallet.hasKey(binding.algorithm)
              ? wallet.getKey(binding.algorithm)
              : PqcKey.fromSeed(activeRoot, {
                  algorithm: binding.algorithm,
                  accountIndex: targetIndex,
                  walletHash: descriptor.walletHash,
                });
            if (encodeBase58Fast(bindingKey.rawPublicKey) !== binding.publicKey) {
              throw new Error("Derived key does not match DirectKeyBinding public key.");
            }
            const signed = await bindingKey.signDirectKeyBinding({
              chainId: binding.chainId,
              walletAddress: binding.walletAddress,
              baseNonce: binding.baseNonce,
              bindingNonce: binding.bindingNonce,
            });
            return {
              algorithm: binding.algorithm,
              publicKey: binding.publicKey,
              bindingNonce: binding.bindingNonce.slice(),
              ownershipSignature: signed.ownershipSignature,
            };
          },
          request.directBindings,
        );
      }
      case "sign-direct-key-binding": {
        if (!isSupportedKeyAlgorithm(request.algorithm)) {
          throw new Error("Selected key algorithm is not supported.");
        }
        if (!(request.chainId instanceof Uint8Array) || request.chainId.length !== 32) {
          throw new Error("DirectKeyBinding requires a 32-byte chainId.");
        }
        if (!(request.walletAddress instanceof Uint8Array) || encodeBase58Fast(request.walletAddress) !== descriptor.address) {
          throw new Error("DirectKeyBinding walletAddress does not match the unlocked Multi-PQC wallet.");
        }
        if (typeof request.nonce !== "bigint" || request.nonce <= 0n) {
          throw new Error("DirectKeyBinding requires a positive nonce.");
        }
        if (!(request.bindingNonce instanceof Uint8Array) || request.bindingNonce.length !== 32) {
          throw new Error("DirectKeyBinding requires a 32-byte bindingNonce.");
        }
        const targetIndex = request.accountIndex ?? descriptor.accountIndex;
        if (!Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex > 0x7fffffff) {
          throw new Error("Expected a valid Multi-PQC account index.");
        }
        const bindingKey = targetIndex === descriptor.accountIndex && wallet.hasKey(request.algorithm)
          ? wallet.getKey(request.algorithm)
          : PqcKey.fromSeed(root, {
              algorithm: request.algorithm,
              accountIndex: targetIndex,
              walletHash: descriptor.walletHash,
            });
        const signed = await bindingKey.signDirectKeyBinding({
          chainId: request.chainId,
          walletAddress: request.walletAddress,
          baseNonce: request.nonce,
          bindingNonce: request.bindingNonce,
        });
        return {
          algorithm: request.algorithm,
          publicKey: encodeBase58Fast(bindingKey.rawPublicKey),
          rawPublicKey: bindingKey.rawPublicKey.slice(),
          bindingNonce: request.bindingNonce.slice(),
          ownershipSignature: signed.ownershipSignature,
        };
      }
      case "sign-multisig": {
        if (!isSupportedKeyAlgorithm(request.algorithm) || !wallet.hasKey(request.algorithm)) {
          throw new Error("Selected signing algorithm is not present in this Multi-PQC wallet.");
        }
        const bytes = validatedPqcMultisigBytes(request.intent, descriptor, request.algorithm);
        const signature = await wallet.getKey(request.algorithm).sign(bytes);
        return {
          walletAddress: decodeBase58Fast(descriptor.address),
          signatureAlgorithm: request.algorithm,
          signature,
        };
      }
      default:
        throw new Error("Unknown Multi-PQC wallet operation.");
    }
  } finally {
    root?.fill(0);
    dataKey?.fill(0);
  }
}
