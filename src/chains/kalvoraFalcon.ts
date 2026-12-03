import type { FalconEnrollmentChallenge } from "../falconEnrollment.js";
import type { ReviewedFalconTransaction } from "./kalvoraIntent.js";
import type { FalconDescriptor, FalconOptions, FalconVault } from "./kalvoraFalconFormat.js";

export { falconEnrollmentMessage, falconVaultDigest, type FalconEnrollmentChallenge } from "../falconEnrollment.js";
export {
  FALCON_APPLICATION_SECRET_LABEL, FALCON_VAULT_FORMAT, parseFalconDescriptor, parseFalconVault,
  type FalconDescriptor, type FalconOptions, type FalconVault,
} from "./kalvoraFalconFormat.js";

export type FalconVaultAccess = Readonly<{
  /** Expected authenticated account, obtained independently of the stored envelope. */
  accountId: string;
  vault: FalconVault;
  unlock: { password: Uint8Array } | { recoveryCode: string };
}>;
export type FalconWalletAccess = FalconVaultAccess | { applicationSecret: Uint8Array };
type Restore = { wallet: FalconWalletAccess; expected: FalconDescriptor };
export type FalconOperation =
  | { operation: "derive"; applicationSecret: Uint8Array; options?: FalconOptions }
  | { operation: "create-vault"; accountId: string; password: Uint8Array; options?: FalconOptions;
      applicationSecret?: Uint8Array; recoveryCodeCount?: number }
  | ({ operation: "recover" } & Restore)
  | { operation: "rewrap"; wallet: FalconVaultAccess; expected: FalconDescriptor; newPassword: Uint8Array }
  | ({ operation: "sign-transaction"; intent: ReviewedFalconTransaction } & Restore)
  | ({ operation: "sign-enrollment"; accountId: string; deploymentId: string;
       challenge: FalconEnrollmentChallenge; enrollmentVault: FalconVault | null } & Restore);

export type FalconOperationResults = {
  derive: FalconDescriptor;
  "create-vault": { vault: FalconVault; recoveryCodes: string[] };
  recover: FalconDescriptor;
  rewrap: FalconVault;
  "sign-enrollment": Uint8Array;
  "sign-transaction": Uint8Array;
};

/** One browser worker owns the SDK key for exactly one operation. Inputs are cloned on dispatch. */
export function runFalconOperation<T extends FalconOperation>(
  request: T, signal?: AbortSignal,
): Promise<FalconOperationResults[T["operation"]]> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const worker = new Worker(new URL("./kalvoraFalconWorker.js", import.meta.url), { type: "module" });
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
      else reject(new Error(data.error ?? "Falcon wallet operation failed."));
    };
    worker.onmessageerror = worker.onerror = () => {
      finish();
      reject(new Error("Could not run the Falcon wallet worker."));
    };
    try {
      worker.postMessage(request);
    } catch (error) {
      finish();
      reject(error);
    }
  });
}
