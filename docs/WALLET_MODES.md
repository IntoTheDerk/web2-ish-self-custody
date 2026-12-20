# Account wallet modes

## Registered Kalvora Multi-PQC wallets (`Kalvora Multi-PQC HD v1`)

Enroll a Falcon-1024 account key for login. Multi-PQC chain wallets use `web2-ish-self-custody/chains/kalvora-pqc` and support 1 to 9 algorithms (`1..9`) sharing one Dynamic Salted Merkle Tree address as a separate association with the account UUID and deployment. Choose how to recover the 64-byte root when the user enrolls:

| Recovery source | Creation | What to keep |
| --- | --- | --- |
| Random root | Call `runPqcOperation({ operation: "create-vault", accountId, password, options: { algorithms, walletHash, accountIndex } })`. The worker creates 64 random bytes and encrypts them locally. | The `web2ish-kalvora-pqc-vault-v1` envelope and either its password or one of the separately delivered recovery codes |
| Deterministic root | Request `PQC_APPLICATION_SECRET_LABEL` (`"kalvora-multi-pqc-hd-v1"`) under the original account profile and pass the 32-byte secret to `runPqcOperation({ operation: "derive", ... })` or `create-vault`. | The complete `PqcWalletDescriptor` (including `scheme`, `accountIndex`, `walletHash`, `merkleRoot`, `address`, and all `keys` with their `leafSalt` and `leafIndex`), original enrollment name, secret label, profile, salt, application/network labels, password and any OPRF setup |

To enroll a deterministic wallet from an existing sign-in flow, dispatch while
the application secret is in scope. Await the worker after the synchronous callback.

```ts
import { withDerivedWallet } from "web2-ish-self-custody";
import {
  PQC_APPLICATION_SECRET_LABEL, runPqcOperation, type PqcWalletDescriptor,
} from "web2-ish-self-custody/chains/kalvora-pqc";

let pending!: Promise<PqcWalletDescriptor>;
await withDerivedWallet(enrolledDerivationInputs, (signIn, secrets) => {
  if (signIn.identity.publicKey !== enrolledSignInPublicKey) throw new Error("Wrong credential");
  pending = runPqcOperation({
    operation: "derive", applicationSecret: secrets.get(PQC_APPLICATION_SECRET_LABEL)!,
  });
}, { applicationSecrets: [PQC_APPLICATION_SECRET_LABEL] });
const descriptor = await pending;
```

Both `leafSalt` and keypairs are derived deterministically from the 64-byte root, and `(algorithm, leafSalt, merkleRoot, walletHash)` are persisted in the descriptor and bound into vault AAD. When an algorithm is retired on-chain (`GetRetiredAlgorithms`), `selectPqcSigningAlgorithm(descriptor, onChainActiveAlgorithms, retiredAlgorithms, preferredAlgorithm?)` selects a non-retired fallback active key or identifies an unactivated backup leaf for `ActivateWalletKeyTXN`. If a key update (`UpdateWalletKeysTXN` `rotate_keys`, `add_keys`, or `new_merkle_root`) modifies keys beyond the initial credential derivation, back up the updated key material before broadcast because rotated keys flip to permanently retired (`0x02`) on-chain. For `0x05` Tiered Multisig participation, members sign detached contributions (`signMultisigContribution`) directly with their existing `0x04` personal custody root.

Use `create-vault` with the same application secret to preserve a deterministic
root through an upcoming password or sign-in-key change. Compare the complete
descriptor before saving. A password reset alone can restore account access
while leaving the original wallet locked. Each backup code unlocks the matching
encrypted envelope.

For an existing account, keep the old wallet selected while enrolling the new
address. Record the full descriptor and keep a local backup before requesting
the two enrollment proofs. Recover from a fresh browser profile and compare
the full address before selecting it for deposits. After a dropped response,
read back the saved revision and descriptor before retrying. Use a separate
history per deployment and address. Allocation of old assets or permissions
requires an explicit chain or operator process. [Account enrollment routes](SERVER_API.md)

## Account sign-in and recovery

The service accepts the built-in `signInFalcon1024ExternalSalt` profile. In `per-account-deterministic` mode, use the account's enrollment name and salt from its saved setup. In `service-deterministic` mode, use the service salt. Both modes derive a Falcon-1024 sign-in key. The chain wallet can use random-root vault custody in either mode.

Generate an independent account recovery seed with `generateFalconRecoverySeed()`. The client backs up the seed privately, uses `withFalconRecoveryKey` to obtain its public key, and proves possession when enrolling it. Recovery with that seed rebinds the account to a new sign-in key. Save a chain wallet backup before changing credentials if its root came from a password-derived application secret. [Service and client example](../README.md#quick-start)
