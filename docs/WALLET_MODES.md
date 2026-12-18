# Account wallet modes

## Registered Kalvora wallets

Enroll a Falcon-1024 account key for login. The registered chain wallet uses Falcon-1024 (variant 2) and is a
separate association with the account UUID and deployment. Choose how to
recover the Falcon root when the user enrolls.

| Recovery source | Creation | What to keep |
| --- | --- | --- |
| Random root | Call `runFalconOperation({ operation: "create-vault", accountId, password })`. The worker creates 64 random bytes and encrypts them locally. | The encrypted envelope and either its password or one of the separately delivered recovery codes |
| Deterministic root | Request `FALCON_APPLICATION_SECRET_LABEL` under the original account profile and dispatch the 32-byte secret to the worker. | The complete descriptor, original enrollment name, secret label, profile, salt, application/network labels, password and any OPRF setup |

To enroll a deterministic wallet from an existing sign-in flow, dispatch while
the application secret is in scope. Await the worker after the synchronous callback.

```ts
import { withDerivedWallet } from "web2-ish-self-custody";
import {
  FALCON_APPLICATION_SECRET_LABEL, runFalconOperation, type FalconDescriptor,
} from "web2-ish-self-custody/chains/kalvora-falcon";

let pending!: Promise<FalconDescriptor>;
await withDerivedWallet(enrolledDerivationInputs, (signIn, secrets) => {
  if (signIn.identity.publicKey !== enrolledSignInPublicKey) throw new Error("Wrong credential");
  pending = runFalconOperation({
    operation: "derive", applicationSecret: secrets.get(FALCON_APPLICATION_SECRET_LABEL)!,
  });
}, { applicationSecrets: [FALCON_APPLICATION_SECRET_LABEL] });
const descriptor = await pending;
```

Use `create-vault` with the same application secret to preserve a deterministic
root through an upcoming password or sign-in-key change. Use the enrolled
variant, hash and account index and compare the complete descriptor before
saving. A password reset alone can restore account access while leaving the
original wallet locked. Each backup code unlocks the matching encrypted envelope.

For an existing account, keep the old wallet selected while enrolling the new
address. Record the full descriptor and keep a local backup before requesting
the two enrollment proofs. Recover from a fresh browser profile and compare
the full address before selecting it for deposits. After a dropped response,
read back the saved revision and descriptor before retrying. Use a separate
history per deployment and address. Allocation of old assets or permissions
requires an explicit chain or operator process. [Account enrollment routes](SERVER_API.md)

## Registered Kalvora Multi-PQC wallets (`Kalvora Multi-PQC HD v1`)

Multi-PQC chain wallets use `web2-ish-self-custody/chains/kalvora-pqc` and support 1 to 9 algorithms (`1..9`) sharing one Dynamic Salted Merkle Tree address.

| Recovery source | Creation | What to keep |
| --- | --- | --- |
| Random root | Call `runPqcOperation({ operation: "create-vault", accountId, password, options: { algorithms, walletHash, accountIndex } })`. | The `web2ish-kalvora-pqc-vault-v1` envelope and either its password or one of the recovery codes |
| Deterministic root | Request `PQC_APPLICATION_SECRET_LABEL` (`"kalvora-multi-pqc-hd-v1"`) under the account profile and pass the 32-byte secret to `runPqcOperation({ operation: "derive", ... })` or `create-vault`. | The complete `PqcWalletDescriptor` (including `scheme`, `accountIndex`, `walletHash`, `merkleRoot`, `address`, and all `keys` with their `leafSalt` and `leafIndex`), original enrollment name, secret label, profile, salt, application/network labels, password and any OPRF setup |

Both `leafSalt` and keypairs are derived deterministically from the 64-byte root, and `(algorithm, leafSalt, merkleRoot, walletHash)` are persisted in the descriptor and bound into vault AAD. Legacy single-key `web2ish-kalvora-falcon-vault-v1` wallets remain supported unchanged through `chains/kalvora-falcon`.

## Account sign-in and recovery

The service accepts the built-in `signInFalcon1024ExternalSalt` profile. In `per-account-deterministic` mode, use the account's enrollment name and salt from its saved setup. In `service-deterministic` mode, use the service salt. Both modes derive a Falcon-1024 sign-in key. The chain wallet can use random-root vault custody in either mode.

Generate an independent account recovery seed with `generateFalconRecoverySeed()`. The client backs up the seed privately, uses `withFalconRecoveryKey` to obtain its public key, and proves possession when enrolling it. Recovery with that seed rebinds the account to a new sign-in key. Save a chain wallet backup before changing credentials if its root came from a password-derived application secret. [Service and client example](../README.md#quick-start)
