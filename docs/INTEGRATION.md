# Integration

Use the Falcon-1024 account profile for sign-in and recovery. A separate registered Multi-PQC wallet authorizes payments on each deployment.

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
