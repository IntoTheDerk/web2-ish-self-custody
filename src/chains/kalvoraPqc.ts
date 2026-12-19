import type { PqcEnrollmentChallenge } from "../pqcEnrollment.js";
import type { ReviewedPqcTransaction } from "./kalvoraPqcIntent.js";
import type {
  PqcOptions,
  PqcVault,
  PqcWalletDescriptor,
  SupportedKeyAlgorithm,
} from "./kalvoraPqcFormat.js";

export {
  PQC_ENROLLMENT_DOMAIN,
  pqcEnrollmentMessage,
  pqcVaultDigest,
  type PqcEnrollmentChallenge,
} from "../pqcEnrollment.js";
export {
  decodePqcAddress,
  isPqcWalletHash,
  isSupportedKeyAlgorithm,
  PQC_APPLICATION_SECRET_LABEL,
  PQC_HD_SCHEME,
  PQC_RECOVERY_HKDF_INFO,
  PQC_ROOT_HKDF_INFO,
  PQC_VAULT_FORMAT,
  pqcSignatureByteLength,
  parsePqcVault,
  parsePqcWalletDescriptor,
  samePqcWalletDescriptor,
  selectPqcSigningAlgorithm,
  type PqcKeyDescriptor,
  type PqcOptions,
  type PqcSigningSelection,
  type PqcVault,
  type PqcWalletDescriptor,
  type PqcWalletHash,
  type SupportedKeyAlgorithm,
} from "./kalvoraPqcFormat.js";

export type PqcVaultAccess = Readonly<{
  /** Expected authenticated account, obtained independently of the stored envelope. */
  accountId: string;
  vault: PqcVault;
  unlock: { password: Uint8Array } | { recoveryCode: string };
}>;

export type PqcWalletAccess = PqcVaultAccess | { applicationSecret: Uint8Array };
type Restore = { wallet: PqcWalletAccess; expected: PqcWalletDescriptor };

export type PqcDirectKeyBindingRequest = Readonly<{
  algorithm: SupportedKeyAlgorithm;
  bindingNonce: Uint8Array;
  /** Optional HD account index when signing ownership for a newly rotated key derived from the same root. */
  accountIndex?: number;
}>;

export type PqcDirectKeyBindingProof = Readonly<{
  algorithm: SupportedKeyAlgorithm;
  publicKey: string;
  bindingNonce: Uint8Array;
  ownershipSignature: Uint8Array;
}>;

export type PqcDirectKeyBindingResult = Readonly<{
  algorithm: SupportedKeyAlgorithm;
  publicKey: string;
  rawPublicKey: Uint8Array;
  bindingNonce: Uint8Array;
  ownershipSignature: Uint8Array;
}>;

export type PqcMultisigContribution = Readonly<{
  walletAddress: Uint8Array;
  signatureAlgorithm: SupportedKeyAlgorithm;
  signature: Uint8Array;
}>;

export type PqcTransactionSignature = Readonly<{
  algorithm: SupportedKeyAlgorithm;
  signature: Uint8Array;
  directBindings?: readonly PqcDirectKeyBindingProof[];
}>;

export type PqcOperation =
  | { operation: "derive"; applicationSecret: Uint8Array; options?: PqcOptions }
  | {
      operation: "create-vault";
      accountId: string;
      password: Uint8Array;
      options?: PqcOptions;
      applicationSecret?: Uint8Array;
      recoveryCodeCount?: number;
    }
  | ({ operation: "recover" } & Restore)
  | {
      operation: "rewrap";
      wallet: PqcVaultAccess;
      expected: PqcWalletDescriptor;
      newPassword: Uint8Array;
    }
  | ({
      operation: "sign-transaction";
      algorithm: SupportedKeyAlgorithm;
      intent: ReviewedPqcTransaction;
      directBindings?: readonly PqcDirectKeyBindingRequest[];
    } & Restore)
  | ({
      operation: "sign-direct-key-binding";
      algorithm: SupportedKeyAlgorithm;
      chainId: Uint8Array;
      walletAddress: Uint8Array;
      nonce: bigint;
      bindingNonce: Uint8Array;
      accountIndex?: number;
    } & Restore)
  | ({
      operation: "sign-multisig";
      algorithm: SupportedKeyAlgorithm;
      intent: ReviewedPqcTransaction;
    } & Restore)
  | ({
      operation: "sign-enrollment";
      accountId: string;
      deploymentId: string;
      algorithm: SupportedKeyAlgorithm;
      challenge: PqcEnrollmentChallenge;
      enrollmentVault: PqcVault | null;
    } & Restore);

export type PqcOperationResults = {
  derive: PqcWalletDescriptor;
  "create-vault": { vault: PqcVault; recoveryCodes: string[] };
  recover: PqcWalletDescriptor;
  rewrap: PqcVault;
  "sign-enrollment": Uint8Array;
  "sign-transaction": PqcTransactionSignature;
  "sign-direct-key-binding": PqcDirectKeyBindingResult;
  "sign-multisig": PqcMultisigContribution;
};

/** One browser worker owns the SDK Multi-PQC wallet for exactly one operation. Inputs are cloned on dispatch. */
export function runPqcOperation<T extends PqcOperation>(
  request: T,
  signal?: AbortSignal,
): Promise<PqcOperationResults[T["operation"]]>;
export function runPqcOperation(
  request: PqcOperation,
  signal?: AbortSignal,
): Promise<PqcOperationResults[PqcOperation["operation"]]> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const worker = new Worker(new URL("./kalvoraPqcWorker.js", import.meta.url), { type: "module" });
    const finish = () => {
      signal?.removeEventListener("abort", abort);
      worker.onmessage = null;
      worker.onmessageerror = null;
      worker.onerror = null;
      worker.terminate();
    };
    const abort = () => { finish(); reject(signal?.reason); };
    signal?.addEventListener("abort", abort, { once: true });
    worker.onmessage = ({ data }) => {
      finish();
      if (data.ok === true) resolve(data.value);
      else reject(new Error(data.error ?? "Multi-PQC wallet operation failed."));
    };
    worker.onmessageerror = worker.onerror = () => {
      finish();
      reject(new Error("Could not run the Multi-PQC wallet worker."));
    };
    try {
      worker.postMessage(request);
    } catch (error) {
      finish();
      reject(error);
    }
  });
}

/** Convenience wrapper running a dedicated one-shot worker to produce a detached 0x05 multisig contribution. */
export function signMultisigContribution(
  request: Omit<Extract<PqcOperation, { operation: "sign-multisig" }>, "operation">,
  signal?: AbortSignal,
): Promise<PqcMultisigContribution> {
  return runPqcOperation({ operation: "sign-multisig", ...request }, signal);
}
