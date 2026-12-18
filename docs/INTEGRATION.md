# Integration

Use the Falcon account profile for sign-in and recovery. A separate registered Falcon wallet authorizes payments on each deployment.

## Register a Falcon wallet and make a payment

Install `kalvora.js@0.0.2-alpha.1` alongside Web2ish. Select the operator's network name, trusted final block-zero hash, validator header version and TLS endpoints. Verify block zero against the pin before building transactions. The SDK's `pinNetwork` derives the chain ID. Keep the pin in trusted application configuration. This flow uses ordinary single-key wallets on the v47 registered-wallet protocol, including Coin fee-payer inputs and sponsored registration.

1. Enroll and recover the full Falcon descriptor as described in [Account wallet modes](WALLET_MODES.md). Check the registry with `getSigningWallet(address)`. A successful empty lookup means unregistered. An RPC failure leaves registration unknown. On an existing registration, verify the variant and derive the full address from the registered public key using the enrolled hash.
2. Obtain the current fee schedule, permitted instrument and next nonce from the pinned deployment. Size the final transaction with the actual Falcon variant for every signature. Include any sponsor, interface or contract fees and recipient-initialization costs. An ordinary payment can fund an unregistered address. A supported safe-send requires the recipient registered in the finalized parent state.
3. Build the unsigned transaction with the SDK. For registration use `buildWalletRegistration({ rawPublicKey, variant, walletHash }, { nonce: 1n, feeAmountParts, feeId, grpcConfig })`. Pass the trusted context in `grpcConfig.transactionContext`. For payment use `buildCoinTXN` with the registered input address, its next nonce, reviewed outputs and applicable fees. Use `{ kind: "register" }` for the registration owner or `{ kind: "pay", inputSlot: 0 }` for the first Coin input in the example below.

```ts
import { createSigningDraft } from "kalvora.js/dist/src/sign/draft.js";
import { serializeTransaction } from "kalvora.js/native";
import { runFalconOperation } from "web2-ish-self-custody/chains/kalvora-falcon";
import { prepareFalconTransaction, falconDraftProof } from "web2-ish-self-custody/chains/kalvora-intent";

const draft = createSigningDraft(unsignedTransaction, { context: pinnedContext });
const intent = prepareFalconTransaction(serializeTransaction(draft.transaction()), pinnedContext, role);
// Host UI shows the deployment, role, full addresses, amounts, instruments,
// fee caps/shares, nonces, timestamp, memos and safe-send setting in intent.review.
if (!await confirmInTrustedUI(intent.review)) throw new Error("Cancelled");
const signature = await runFalconOperation({
  operation: "sign-transaction", wallet: { accountId, vault, unlock: { password } },
  expected: enrolledDescriptor, intent,
}, signal);
draft.attach(falconDraftProof(intent, enrolledDescriptor, signature));
// Collect and attach any other Coin input proofs before finalization.
const signed = draft.finalize();
// Host persists the exact serialized transaction, its hash and deployment before submitting.
await persistPending(pinnedContext, serializeTransaction(signed), signed.base.hash);
const receipt = await client.submitAndWait(signed, { verifyFinalizedBlock, signal });
if (!receipt.success) throw new Error(receipt.statusName);
// Record the matching finalized receipt, height and charged fees.
```

`confirmInTrustedUI`, `persistPending` and `verifyFinalizedBlock` are host functions. Construct the review locally. Pass the pinned context separately from the proposed transaction. The worker repeats the review, signer, context and timestamp checks. Coin amounts and fees in the review are smallest-unit decimal strings. A scaled fee share of 100,000,000 is 100%. Display every input, including any zero-amount input paying fees, and preserve full case-sensitive addresses.

For a sponsored registration the owner signs first. The host can use the SDK's `draft.finalizeSponsored(sponsorSigner, sponsorNonce)` with its registered fee-paying signer after quoting the completed sponsored layout. For a sponsor held by the Web2ish worker, assemble the owner-signed registration with `base.hash` cleared and `base.feePayer` containing the sponsor's registered address, next nonce and empty signature. Prepare `{ kind: "sponsor-registration" }`, confirm its review, and invoke the same worker operation. Place the returned proof in `base.feePayer.signature` and use the SDK's `finalizeTransactionHash`. For a Coin sponsor, select its zero-amount input slot and attach its own proof to the same draft.

Submission acknowledges admission. Confirm the matching hash, a present successful status, actual charged fee and finalized block through a trusted source. Re-read the registry after registration and balances/nonces after payment. A wallet registered at height H may spend at H+1, normally with nonce 2. Reserve pending nonces per deployment and authorizer across devices. If submission times out, look up the original receipt and committed nonce before retrying the persisted bytes while valid. A fresh Falcon signature can change the hash, and even a failed finalized transaction can consume fees and nonce.

### Stablenet verification on December 3, 2026

Native TLS reads against `kal-stablenet.visiondynamics.ch:50053` returned the
operator-supplied block-zero hash and header version below. The SDK reproduced
the supplied signing chain ID. `GetSigningWallet` returned an empty identity
for the public deterministic recovery vector. Configure a fresh trusted pin
for each deployment. The corresponding native submission port is `50052`.

| Field | Observed value |
| --- | --- |
| Network | `kal_proto` |
| Block zero | `be49f95c687853e10623d769a9edf990ebc07d887ba0bffa743bd720cf367428` |
| Signing chain ID | `0023e3d5b8e4ef12012fb030a84d75a11acb21985778e0f3c1692158dcfc1b53` |
| Block 51 | Header `200044` (v47), hash `313620e76d8d3dbb96c1a3f4511503b3e50286779592012b6f11233b9a75282f` |

The offline v47 settlement harness used its own synthetic genesis. It applied a
browser-signed registration at height 1 and a seven-unit Coin payment at height
2. Both receipts carried status OK. After replay and process restart, the
recipient held seven units and the sender's nonce was 2. To reproduce, build
Web2ish, create an empty output directory, and use a Chromium executable and the
matching validator test build.

```sh
W2SC_CHROMIUM=/path/to/chrome node scripts/test-falcon-browser.mjs "$out"
"$NODE_BUILD/falcon-wallet-settlement-test" --client-interop "$out/registration.pb" "$out/coin.pb"
```

## Register a Multi-PQC wallet and manage keys (Milestone 1)

With `kalvora.js` Milestone 1 (`feat/multi-pqc-milestone-1` / `0.0.2-alpha.2+`), use `web2-ish-self-custody/chains/kalvora-pqc` and `web2-ish-self-custody/chains/kalvora-pqc-intent` for `WalletRegistration` (`MultiKeyRegistration`), `ActivateWalletKeyTXN`, `UpdateWalletKeysTXN` (including `DirectKeyBinding` over `KAL_KEY_BIND_V1`), and `CoinTXN` with `auth.signatureAlgorithm[]`.

1. Derive or create the `PqcWalletDescriptor` inside the dedicated worker with `runPqcOperation({ operation: "create-vault", ... })` or `runPqcOperation({ operation: "derive", ... })`. Persist `(algorithm, leafSalt, merkleRoot, walletHash)` via `pqcWallets` (`POST /pqc-wallets/challenges` + `PUT /pqc-wallets`).
2. Build `WalletRegistration` (`multiPqc`), `ActivateWalletKeyTXN`, `UpdateWalletKeysTXN`, or `CoinTXN` with `kalvora.js`, wrap it in `preparePqcTransaction(serializeTransaction(tx), pinnedContext, role)`, confirm `intent.review` in trusted UI, and invoke `runPqcOperation({ operation: "sign-transaction", algorithm, intent, wallet, expected: enrolledDescriptor })`.
3. Attach the returned proof using `pqcDraftProof(intent, enrolledDescriptor, proof)` (or countersign `base.feePayer` for `sponsor-registration`), finalize, and wait for the matching finalized receipt. Phase 2 multisig `WalletPolicy` / `WalletWitness` / `BaseTXN.expiresAt` flows are intentionally excluded in Milestone 1.

## Adopting Falcon accounts

1. Pin the same reviewed Web2ish commit in the frontend and backend. Install `kalvora.js@0.0.2-alpha.1` in components that use chain wallets.
2. Set up the Falcon-1024 identity service in a fresh table prefix with a new service profile ID. The server defaults to `signInFalcon1024ExternalSalt`. Pin this profile in the client. Run migrations and verify `GET /profile` against the compiled profile, application and network IDs. [Service setup and client example](../README.md#quick-start)
3. Enroll a user from a registration challenge. With per-account salts, save the returned account setup and use `withAccountWallet` with that setup. Finish a login from another browser session.
4. Back up an independent recovery seed, enroll its public key with both proofs, and rehearse recovery. Verify that the old login stops working and the replacement key signs in.
5. Recover the registered wallet separately. Compare its full descriptor with the enrollment record before displaying the address for deposits. A new sign-in profile changes a password-derived wallet's application secret. An existing address needs its original recovery material.

Use the original SDK to access Ed25519 (v0.18) and Falcon-512 (v0.19) credentials or move funds from a 512 wallet. Enroll independent 1024 account and recovery keys, register the new chain address, and verify its recovery before transferring assets. [v0.19 integration guide](https://github.com/IntoTheDerk/web2-ish-self-custody/blob/v0.19.0-alpha.0/docs/INTEGRATION.md)
