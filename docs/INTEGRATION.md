# Integration

Use the Falcon-1024 account profile for sign-in and recovery. A separate registered Multi-PQC wallet authorizes payments on each deployment.

## Register a Multi-PQC wallet and manage keys

With `kalvora.js` Multi-PQC (`0x04`) and Tiered Multisig (`0x05`), use `web2-ish-self-custody/chains/kalvora-pqc` and `web2-ish-self-custody/chains/kalvora-pqc-intent` for `WalletRegistration` (`25`, `MultiKeyRegistration`), `ActivateWalletKeyTXN` (`26`), `UpdateWalletKeysTXN` (`27`, including `DirectKeyBinding` over `KAL_KEY_BIND_V1`), `MultisigWalletRegistration` (`28`), `UpdateMultisigTXN` (`29`), and `CoinTXN` (`1`, personal `0x04` and multisig `0x05` inputs).

1. Derive or create the `PqcWalletDescriptor` inside the dedicated worker with `runPqcOperation({ operation: "create-vault", ... })` or `runPqcOperation({ operation: "derive", ... })`. Persist `(algorithm, leafSalt, merkleRoot, walletHash)` via `pqcWallets` (`POST /pqc-wallets/challenges` + `PUT /pqc-wallets`).
2. Before signing for a `0x04` wallet, query `APIService.GetSigningWallet` and `APIService.GetRetiredAlgorithms`, then call `selectPqcSigningAlgorithm(descriptor, onChainActiveAlgorithms, retiredAlgorithms, preferredAlgorithm?)` to pick an active non-retired key (with automatic fallback or `activation-required` guidance to run `ActivateWalletKeyTXN`).
3. Build `WalletRegistration` (`multiPqc`), `ActivateWalletKeyTXN`, `UpdateWalletKeysTXN`, or `CoinTXN` with `kalvora.js`, wrap it in `preparePqcTransaction(serializeTransaction(tx), pinnedContext, role)`, confirm `intent.review` in trusted UI, and invoke `runPqcOperation({ operation: "sign-transaction", algorithm, intent, wallet, expected: enrolledDescriptor })` (or `sign-direct-key-binding` to pre-sign `KAL_KEY_BIND_V1` ownership proofs separately).
4. Attach the returned personal proof using `pqcDraftProof(intent, enrolledDescriptor, proof)` (or countersign `base.feePayer` for `sponsor-registration`, `sponsor-activate-key`, or `sponsor-update-keys`), finalize, and wait for the matching finalized receipt.

## Participate in a Tiered Multi-PQC Multisig (`0x05 KAL_WALLET_V2`)

Every multisig member is simply an enrolled `0x04` personal wallet (`GetMultisigsByMember`), so no separate multisig keypair or vault secret is created.

1. Build `MultisigWalletRegistration` (`28`), `UpdateMultisigTXN` (`29`), or a multisig `CoinTXN` (`auth.signatureAlgorithm[inputSlot] = 0`) using the multisig wallet's own address and nonce. Set `base.expiresAt` only when `>= 2` signers will satisfy a `>= 2`-signer combination (`M6b`).
2. On each member's device, prepare the reviewed intent (`role.kind = "multisig-register" | "multisig-update" | "multisig-pay"`), confirm `intent.review` in trusted UI, and call `signMultisigContribution({ algorithm, intent, wallet, expected: memberDescriptor })` (or `runPqcOperation({ operation: "sign-multisig", ... })`).
3. Attach each returned detached contribution to `kalvora.js`'s `SigningDraft` via `pqcMultisigDraftProof(intent, memberDescriptor, contribution)`, which populates `PublicKey.multisigSignatures` (`8`) sorted strictly ascending by raw `walletAddress`. Optional `FeePayer` countersigning on `28` and `29` uses `role.kind = "sponsor-multisig-registration"` or `"sponsor-multisig-update"`.

## Adopting Falcon accounts

1. Pin the same reviewed Web2ish commit in the frontend and backend. Install `kalvora.js@0.0.3-alpha.0` in components that use chain wallets.
2. Set up the Falcon-1024 identity service in a fresh table prefix with a new service profile ID. The server defaults to `signInFalcon1024ExternalSalt`. Pin this profile in the client. Run migrations and verify `GET /profile` against the compiled profile, application and network IDs. [Service setup and client example](../README.md#quick-start)
3. Enroll a user from a registration challenge. With per-account salts, save the returned account setup and use `withAccountWallet` with that setup. Finish a login from another browser session.
4. Back up an independent recovery seed, enroll its public key with both proofs, and rehearse recovery. Verify that the old login stops working and the replacement key signs in.
5. Recover the registered wallet separately. Compare its full descriptor with the enrollment record before displaying the address for deposits. A new sign-in profile changes a password-derived wallet's application secret. An existing address needs its original recovery material.

Use the original SDK to access Ed25519 (v0.18) and Falcon-512 (v0.19) credentials or move funds from a 512 wallet. Enroll independent 1024 account and recovery keys, register the new chain address, and verify its recovery before transferring assets. [v0.19 integration guide](https://github.com/IntoTheDerk/web2-ish-self-custody/blob/v0.19.0-alpha.0/docs/INTEGRATION.md)
