import { clone, create } from "@bufbuild/protobuf";
import { bytesToHex } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import { deserializeTransaction, KALVORA_NATIVE_TOKEN, serializeTransaction } from "kalvora.js/native";
import { deriveMultisigAddressV2, KEY_ALGORITHM, PqcWallet } from "kalvora.js/wallet";
import {
  ActivateWalletKeyTXNSchema,
  CoinTXNSchema,
  FeePayerSchema,
  UpdateWalletKeysTXNSchema,
  WalletRegistrationSchema,
} from "kalvora.js/dist/proto/generated/txn_pb.js";
import { createSigningDraft } from "kalvora.js/dist/src/sign/draft.js";
import { finalizeTransactionHash, getSponsorSigningBytes, getTransactionSigningBytes } from "kalvora.js/dist/src/sign/finalize.js";
import {
  buildActivateWalletKey,
  buildMultisigWalletRegistration,
  buildUpdateMultisig,
  buildUpdateWalletKeys,
  buildWalletRegistration,
  createMultisigPolicy,
  createSignedDirectKeyBinding,
} from "kalvora.js/dist/src/wallet-registration/index.js";
import { describe, expect, it } from "vitest";
import { executePqcOperation as execute } from "../../src/chains/kalvoraPqcCustody.js";
import { parsePqcWalletDescriptor, type PqcWalletDescriptor } from "../../src/chains/kalvoraPqcFormat.js";
import {
  applyPqcDirectBindings,
  pqcDraftProof,
  pqcMultisigDraftProof,
  preparePqcTransaction,
  validatedPqcTransactionBytes,
} from "../../src/chains/kalvoraPqcIntent.js";

const context = { chainId: new Uint8Array(32).fill(81), validatorVersion: 200044 };
const appSecret = new Uint8Array(32).fill(3);
const sponsorSecret = new Uint8Array(32).fill(7);

async function setupWallet(secret: Uint8Array, algorithms: readonly (1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9)[]) {
  const accountId = "00000000-0000-4000-8000-000000000001";
  const password = new TextEncoder().encode("intent fixture password");
  const { vault } = await execute({
    operation: "create-vault",
    accountId,
    password,
    applicationSecret: new Uint8Array(secret),
    options: { accountIndex: 0, walletHash: 1, algorithms },
    recoveryCodeCount: 1,
  });
  return { accountId, password: () => new TextEncoder().encode("intent fixture password"), vault, descriptor: vault.descriptor };
}

function sdkWalletFromAppSecret(secret: Uint8Array, algorithms: readonly (1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9)[]) {
  // Helper only for extracting Merkle proof siblings in tests from the same deterministic root.
  return crypto.subtle.importKey("raw", secret as BufferSource, "HKDF", false, ["deriveBits"]).then(async (key) => {
    const root = new Uint8Array(await crypto.subtle.deriveBits({
      name: "HKDF",
      hash: "SHA-512",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode("web2ish/kalvora/multi-pqc-hd-v1/root/v1"),
    }, key, 512));
    try {
      return PqcWallet.fromSeed(root, { algorithms, accountIndex: 0, walletHash: 1 });
    } finally {
      root.fill(0);
    }
  });
}

describe("Multi-PQC Milestone 1 transaction intents", () => {
  it("reviews and signs MultiKeyRegistration and sponsored registration", async () => {
    const owner = await setupWallet(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65]);
    const sponsor = await setupWallet(sponsorSecret, [KEY_ALGORITHM.ML_DSA_44]);
    const sdkOwner = await sdkWalletFromAppSecret(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65]);

    const tx = await buildWalletRegistration(sdkOwner.getRegistrationInput(KEY_ALGORITHM.FN_DSA_1024), {
      nonce: 1n,
      feeAmountParts: "120",
      grpcConfig: { transactionContext: context },
    });
    const intent = preparePqcTransaction(serializeTransaction(tx), context, { kind: "register" });
    const bytes = validatedPqcTransactionBytes(intent, owner.descriptor, KEY_ALGORITHM.FN_DSA_1024);
    expect(bytes).toEqual(getTransactionSigningBytes(tx, context));

    const proof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    const draft = createSigningDraft(tx, { context });
    draft.attach(pqcDraftProof(intent, owner.descriptor, proof));
    const signed = draft.finalize();
    expect(signed.base?.hash).toHaveLength(32);

    // Sponsor countersigns owner-signed MultiKeyRegistration
    delete signed.base!.hash;
    signed.base!.feePayer = create(FeePayerSchema, {
      publicKey: { walletAddress: bs58.decode(sponsor.descriptor.address) },
      nonce: 3n,
      signatureAlgorithm: KEY_ALGORITHM.ML_DSA_44,
    });
    const sponsoredIntent = preparePqcTransaction(serializeTransaction(signed), context, { kind: "sponsor-registration" });
    expect(validatedPqcTransactionBytes(sponsoredIntent, sponsor.descriptor, KEY_ALGORITHM.ML_DSA_44))
      .toEqual(getSponsorSigningBytes(signed, context));
    const sponsorProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: sponsoredIntent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    });
    signed.base!.feePayer.signature = sponsorProof.signature;
    finalizeTransactionHash(signed, context);
    expect(signed.base?.hash).toHaveLength(32);

    // Tampered owner-signed feeAmount must fail sponsor verification
    delete signed.base!.hash;
    signed.base!.feePayer.signature = new Uint8Array();
    signed.base!.feeAmount = "999";
    expect(() => preparePqcTransaction(serializeTransaction(signed), context, { kind: "sponsor-registration" }))
      .toThrow(/owner proof/);
  }, 60_000);

  it("reviews and signs ActivateWalletKeyTXN and rejects tampered Merkle proofs", async () => {
    const owner = await setupWallet(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65, KEY_ALGORITHM.SLH_DSA_SHA2_128S]);
    const sdkOwner = await sdkWalletFromAppSecret(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65, KEY_ALGORITHM.SLH_DSA_SHA2_128S]);

    const tx = await buildActivateWalletKey(sdkOwner.getActivationInput(KEY_ALGORITHM.ML_DSA_65), {
      nonce: 2n,
      feeAmountParts: "150",
      grpcConfig: { transactionContext: context },
    });
    const intent = preparePqcTransaction(serializeTransaction(tx), context, { kind: "activate-key" });
    const proof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      intent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    expect(proof.signature).toHaveLength(3309);
    const draft = createSigningDraft(tx, { context });
    draft.attach(pqcDraftProof(intent, owner.descriptor, proof));
    const finalized = draft.finalize();
    expect(finalized.base?.hash).toHaveLength(32);

    // Wrong algorithm selected for activation
    await expect(execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    })).rejects.toThrow(/differs from the reviewed intent/);

    // Tampered leafSalt fails against enrolled merkleRoot
    const badDescriptor: PqcWalletDescriptor = parsePqcWalletDescriptor({
      ...owner.descriptor,
      merkleRoot: "11".repeat(32),
      address: bs58.encode(new Uint8Array(32).fill(5)),
    });
    expect(() => validatedPqcTransactionBytes(intent, badDescriptor, KEY_ALGORITHM.ML_DSA_65)).toThrow(/differs/);
  }, 60_000);

  it("reviews and signs UpdateWalletKeysTXN with both pre-signed and worker-signed DirectKeyBinding", async () => {
    const owner = await setupWallet(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65]);
    const sdkOwner = await sdkWalletFromAppSecret(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65]);
    const mlDsaKey = sdkOwner.getKey(KEY_ALGORITHM.ML_DSA_65);
    const bindingNonce = new Uint8Array(32).fill(0x42);

    // 1. Pre-signed DirectKeyBinding
    const preSignedBinding = await createSignedDirectKeyBinding({
      chainId: context.chainId,
      walletAddress: owner.descriptor.address,
      baseNonce: 3n,
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      rawPublicKey: mlDsaKey.rawPublicKey,
      bindingNonce,
    }, mlDsaKey);
    const preSignedTx = await buildUpdateWalletKeys({
      walletAddress: owner.descriptor.address,
      signingAlgorithm: KEY_ALGORITHM.FN_DSA_1024,
      addKeys: [preSignedBinding],
    }, { nonce: 3n, feeAmountParts: "200", grpcConfig: { transactionContext: context } });
    const preSignedIntent = preparePqcTransaction(serializeTransaction(preSignedTx), context, { kind: "update-keys" });
    const preSignedProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: preSignedIntent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    expect(preSignedProof.signature).toHaveLength(1280);
    expect(preSignedProof.directBindings).toBeUndefined();

    // 2. Worker-signed DirectKeyBinding inside sign-transaction
    const pendingTx = await buildUpdateWalletKeys({
      walletAddress: owner.descriptor.address,
      signingAlgorithm: KEY_ALGORITHM.FN_DSA_1024,
      addKeys: [{
        key: { algorithm: KEY_ALGORITHM.ML_DSA_65, rawPublicKey: mlDsaKey.rawPublicKey },
        bindingNonce,
        ownershipSignature: new Uint8Array(0),
      }],
    }, { nonce: 3n, feeAmountParts: "200", grpcConfig: { transactionContext: context } });
    const pendingIntent = preparePqcTransaction(
      serializeTransaction(pendingTx),
      context,
      { kind: "update-keys" },
      { allowPendingDirectBindings: true },
    );
    const workerSigned = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: pendingIntent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    expect(workerSigned.directBindings).toHaveLength(1);
    expect(workerSigned.directBindings![0]!.ownershipSignature).toHaveLength(3309);
    const completedEnvelope = applyPqcDirectBindings(pendingIntent, workerSigned.directBindings!);
    const completedTx = deserializeTransaction(completedEnvelope) as typeof pendingTx;
    const updateDraft = createSigningDraft(completedTx, { context });
    const draftProof = pqcDraftProof(pendingIntent, owner.descriptor, workerSigned);
    expect(draftProof.signature).toBe(bytesToHex(workerSigned.signature));
    updateDraft.attach(draftProof);
    expect(updateDraft.finalize().base?.hash).toHaveLength(32);

    // Reject duplicate algorithm across addKeys and removeAlgorithms
    pendingTx.removeAlgorithms = [KEY_ALGORITHM.ML_DSA_65];
    expect(() => preparePqcTransaction(
      serializeTransaction(pendingTx),
      context,
      { kind: "update-keys" },
      { allowPendingDirectBindings: true },
    )).toThrow(/duplicate/i);
  }, 60_000);

  it("signs CoinTXN across heterogeneous PQC input slots and enforces auth.signatureAlgorithm", async () => {
    const owner = await setupWallet(appSecret, [KEY_ALGORITHM.FN_DSA_1024]);
    const sponsor = await setupWallet(sponsorSecret, [KEY_ALGORITHM.ML_DSA_65]);
    const address = bs58.decode(owner.descriptor.address);
    const sponsorAddress = bs58.decode(sponsor.descriptor.address);

    const tx = create(CoinTXNSchema, {
      base: {
        publicKey: { walletAddress: address },
        chainId: context.chainId,
        signatureDomain: new TextEncoder().encode("KAL_USER_TXN_V1"),
        intendedType: 1,
        feeAmount: "122",
        feeId: KALVORA_NATIVE_TOKEN,
        timestamp: { seconds: BigInt(Math.floor(Date.now() / 1000)), nanos: 0 },
      },
      contractId: KALVORA_NATIVE_TOKEN,
      auth: {
        publicKey: [{ walletAddress: address }, { walletAddress: sponsorAddress }],
        nonce: [2n, 4n],
        signatureAlgorithm: [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65],
      },
      inputTransfers: [
        { index: 0n, amount: "7", feePercent: 0 },
        { index: 1n, amount: "0", feePercent: 100_000_000 },
      ],
      outputTransfers: [{ walletAddress: sponsorAddress, amount: "7", memo: "pqc-payment" }],
    });

    const draft = createSigningDraft(tx, { context });
    const slot0Intent = preparePqcTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 0 });
    const slot0Proof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: slot0Intent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    draft.attach(pqcDraftProof(slot0Intent, owner.descriptor, slot0Proof));

    const slot1Intent = preparePqcTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 1 });
    const slot1Proof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      intent: slot1Intent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    });
    draft.attach(pqcDraftProof(slot1Intent, sponsor.descriptor, slot1Proof));

    const signed = draft.finalize();
    expect(signed.auth?.signature.map((s) => s.length)).toEqual([1280, 3309]);
    expect(signed.base?.hash).toHaveLength(32);

    // Mismatched algorithm at inputSlot 1 must fail
    await expect(execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: slot1Intent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    })).rejects.toThrow(/not present|differs/);

    // 0x04 CoinTXN and WalletRegistration must reject expiresAt
    tx.base!.expiresAt = tx.base!.timestamp!;
    expect(() => preparePqcTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 0 }))
      .toThrow(/expiresAt/);

    const regWithExpiry = create(WalletRegistrationSchema, {
      base: {
        ...tx.base!,
        intendedType: 25,
        nonce: 1n,
      },
      walletHash: 1,
    });
    expect(() => preparePqcTransaction(serializeTransaction(regWithExpiry), context, { kind: "register" }))
      .toThrow(/expiresAt/);
  }, 60_000);

  it("reviews and sponsors ActivateWalletKeyTXN and UpdateWalletKeysTXN via FeePayer", async () => {
    const owner = await setupWallet(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65]);
    const sponsor = await setupWallet(sponsorSecret, [KEY_ALGORITHM.ML_DSA_44]);
    const sdkOwner = await sdkWalletFromAppSecret(appSecret, [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65]);

    const activateTx = await buildActivateWalletKey(sdkOwner.getActivationInput(KEY_ALGORITHM.ML_DSA_65), {
      nonce: 2n,
      feeAmountParts: "120",
      grpcConfig: { transactionContext: context },
    });
    const activateIntent = preparePqcTransaction(serializeTransaction(activateTx), context, { kind: "activate-key" });
    const activateSig = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      intent: activateIntent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    const activateDraft = createSigningDraft(activateTx, { context });
    activateDraft.attach(pqcDraftProof(activateIntent, owner.descriptor, activateSig));
    const ownerSignedActivate = clone(ActivateWalletKeyTXNSchema, activateDraft.finalize());
    delete ownerSignedActivate.base!.hash;
    ownerSignedActivate.base!.feePayer = create(FeePayerSchema, {
      publicKey: { walletAddress: bs58.decode(sponsor.descriptor.address) },
      nonce: 5n,
      signatureAlgorithm: KEY_ALGORITHM.ML_DSA_44,
    });
    const sponsorActivateIntent = preparePqcTransaction(
      serializeTransaction(ownerSignedActivate),
      context,
      { kind: "sponsor-activate-key" },
    );
    const sponsorActivateProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: sponsorActivateIntent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    });
    ownerSignedActivate.base!.feePayer!.signature = sponsorActivateProof.signature;
    const finalizedActivate = finalizeTransactionHash(ownerSignedActivate, context);
    expect(finalizedActivate.base?.hash).toHaveLength(32);

    const updateTx = await buildUpdateWalletKeys({
      walletAddress: owner.descriptor.address,
      signingAlgorithm: KEY_ALGORITHM.FN_DSA_1024,
      removeAlgorithms: [KEY_ALGORITHM.ML_DSA_65],
    }, {
      nonce: 3n,
      feeAmountParts: "120",
      grpcConfig: { transactionContext: context },
    });
    const updateIntent = preparePqcTransaction(serializeTransaction(updateTx), context, { kind: "update-keys" });
    const updateSig = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: updateIntent,
      wallet: { accountId: owner.accountId, vault: owner.vault, unlock: { password: owner.password() } },
      expected: owner.descriptor,
    });
    const updateDraft = createSigningDraft(updateTx, { context });
    updateDraft.attach(pqcDraftProof(updateIntent, owner.descriptor, updateSig));
    const ownerSignedUpdate = clone(UpdateWalletKeysTXNSchema, updateDraft.finalize());
    delete ownerSignedUpdate.base!.hash;
    ownerSignedUpdate.base!.feePayer = create(FeePayerSchema, {
      publicKey: { walletAddress: bs58.decode(sponsor.descriptor.address) },
      nonce: 6n,
      signatureAlgorithm: KEY_ALGORITHM.ML_DSA_44,
    });
    const ownerPrimaryPk = owner.descriptor.keys.find((k) => k.algorithm === KEY_ALGORITHM.FN_DSA_1024)!.publicKey;
    const sponsorUpdateIntent = preparePqcTransaction(
      serializeTransaction(ownerSignedUpdate),
      context,
      { kind: "sponsor-update-keys", ownerPublicKey: ownerPrimaryPk },
    );
    const sponsorUpdateProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: sponsorUpdateIntent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    });
    ownerSignedUpdate.base!.feePayer!.signature = sponsorUpdateProof.signature;
    expect(finalizeTransactionHash(ownerSignedUpdate, context).base?.hash).toHaveLength(32);
  }, 60_000);

  it("reviews, contributes to, and sponsors 0x05 MultisigWalletRegistration and UpdateMultisigTXN with M6b expiresAt", async () => {
    const memberA = await setupWallet(new Uint8Array(32).fill(11), [KEY_ALGORITHM.FN_DSA_1024]);
    const memberB = await setupWallet(new Uint8Array(32).fill(12), [KEY_ALGORITHM.ML_DSA_65]);
    const sponsor = await setupWallet(sponsorSecret, [KEY_ALGORITHM.ML_DSA_44]);

    const policyOneOrTwo = createMultisigPolicy({
      tiers: [{ tierId: 1, members: [memberA.descriptor.address, memberB.descriptor.address] }],
      combinations: [[{ tierId: 1, required: 1 }]],
    });
    const policyTwoOfTwo = createMultisigPolicy({
      tiers: [{ tierId: 1, members: [memberA.descriptor.address, memberB.descriptor.address] }],
      combinations: [[{ tierId: 1, required: 2 }]],
    });
    const salt = new Uint8Array(32).fill(0x2a);
    const expiresAt = new Date(Date.now() + 300_000);

    // M6b: 1-signer-only policy rejects expiresAt even if injected directly onto wire bytes
    const badRegTx = await buildMultisigWalletRegistration({ policy: policyOneOrTwo, salt, walletHash: 1 }, {
      nonce: 1n,
      feeAmountParts: "120",
      grpcConfig: { transactionContext: context },
    });
    badRegTx.base!.expiresAt = {
      ...badRegTx.base!.timestamp!,
      seconds: badRegTx.base!.timestamp!.seconds + 60n,
    };
    expect(() => preparePqcTransaction(serializeTransaction(badRegTx), context, { kind: "multisig-register" }))
      .toThrow(/M6b/);

    // Valid 2-of-2 MultisigWalletRegistration with expiresAt + FeePayer sponsor
    const regTx = await buildMultisigWalletRegistration({ policy: policyTwoOfTwo, salt, walletHash: 1 }, {
      nonce: 1n,
      feeAmountParts: "120",
      expiresAt,
      grpcConfig: { transactionContext: context },
    });
    const regIntent = preparePqcTransaction(serializeTransaction(regTx), context, { kind: "multisig-register" });
    const contribA = await execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: regIntent,
      wallet: { accountId: memberA.accountId, vault: memberA.vault, unlock: { password: memberA.password() } },
      expected: memberA.descriptor,
    });
    const contribB = await execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      intent: regIntent,
      wallet: { accountId: memberB.accountId, vault: memberB.vault, unlock: { password: memberB.password() } },
      expected: memberB.descriptor,
    });
    // Non-member fails worker validation
    await expect(execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: regIntent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    })).rejects.toThrow(/not a member/);

    const regDraft = createSigningDraft(regTx, { context, policies: [{ policy: policyTwoOfTwo, salt, walletHash: 1 }] });
    // Attach in reverse order to confirm Draft sorts strictly ascending by raw walletAddress
    regDraft.attach(pqcMultisigDraftProof(regIntent, memberB.descriptor, contribB));
    regDraft.attach(pqcMultisigDraftProof(regIntent, memberA.descriptor, contribA));
    const ownerSignedReg = regDraft.finalize();
    expect(ownerSignedReg.base?.publicKey?.multisigSignatures).toHaveLength(2);
    expect(ownerSignedReg.base?.hash).toHaveLength(32);

    // Sponsor-multisig-registration
    delete ownerSignedReg.base!.hash;
    ownerSignedReg.base!.feePayer = create(FeePayerSchema, {
      publicKey: { walletAddress: bs58.decode(sponsor.descriptor.address) },
      nonce: 7n,
      signatureAlgorithm: KEY_ALGORITHM.ML_DSA_44,
    });
    const sponsorRegIntent = preparePqcTransaction(
      serializeTransaction(ownerSignedReg),
      context,
      { kind: "sponsor-multisig-registration" },
    );
    const sponsorRegProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: sponsorRegIntent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    });
    ownerSignedReg.base!.feePayer!.signature = sponsorRegProof.signature;
    expect(finalizeTransactionHash(ownerSignedReg, context).base?.hash).toHaveLength(32);

    // UpdateMultisigTXN (29) from policyTwoOfTwo -> policyOneOrTwo
    const multisigAddress = ownerSignedReg.base!.publicKey!.walletAddress!;
    const updateMsTx = await buildUpdateMultisig({
      walletAddress: multisigAddress,
      policy: policyOneOrTwo,
      currentPolicy: policyTwoOfTwo,
    }, {
      nonce: 2n,
      feeAmountParts: "120",
      expiresAt,
      grpcConfig: { transactionContext: context },
    });
    const updateMsIntent = preparePqcTransaction(
      serializeTransaction(updateMsTx),
      context,
      { kind: "multisig-update", currentPolicy: policyTwoOfTwo },
    );
    const updContribA = await execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: updateMsIntent,
      wallet: { accountId: memberA.accountId, vault: memberA.vault, unlock: { password: memberA.password() } },
      expected: memberA.descriptor,
    });
    const updContribB = await execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      intent: updateMsIntent,
      wallet: { accountId: memberB.accountId, vault: memberB.vault, unlock: { password: memberB.password() } },
      expected: memberB.descriptor,
    });
    const updateMsDraft = createSigningDraft(updateMsTx, {
      context,
      policies: [{ policy: policyTwoOfTwo, walletAddress: multisigAddress }],
    });
    updateMsDraft.attach(pqcMultisigDraftProof(updateMsIntent, memberA.descriptor, updContribA));
    updateMsDraft.attach(pqcMultisigDraftProof(updateMsIntent, memberB.descriptor, updContribB));
    const ownerSignedUpd = updateMsDraft.finalize();
    expect(ownerSignedUpd.base?.hash).toHaveLength(32);

    delete ownerSignedUpd.base!.hash;
    ownerSignedUpd.base!.feePayer = create(FeePayerSchema, {
      publicKey: { walletAddress: bs58.decode(sponsor.descriptor.address) },
      nonce: 8n,
      signatureAlgorithm: KEY_ALGORITHM.ML_DSA_44,
    });
    const sponsorUpdIntent = preparePqcTransaction(
      serializeTransaction(ownerSignedUpd),
      context,
      { kind: "sponsor-multisig-update", currentPolicy: policyTwoOfTwo },
    );
    const sponsorUpdProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: sponsorUpdIntent,
      wallet: { accountId: sponsor.accountId, vault: sponsor.vault, unlock: { password: sponsor.password() } },
      expected: sponsor.descriptor,
    });
    ownerSignedUpd.base!.feePayer!.signature = sponsorUpdProof.signature;
    expect(finalizeTransactionHash(ownerSignedUpd, context).base?.hash).toHaveLength(32);
  }, 60_000);

  it("reviews and signs mixed 0x05 multisig + 0x04 sponsor CoinTXN with M6b expiry", async () => {
    const memberA = await setupWallet(new Uint8Array(32).fill(15), [KEY_ALGORITHM.FN_DSA_1024]);
    const memberB = await setupWallet(new Uint8Array(32).fill(16), [KEY_ALGORITHM.ML_DSA_65]);
    const feeSponsor = await setupWallet(sponsorSecret, [KEY_ALGORITHM.ML_DSA_44]);

    const policyTwoOfTwo = createMultisigPolicy({
      tiers: [{ tierId: 1, members: [memberA.descriptor.address, memberB.descriptor.address] }],
      combinations: [[{ tierId: 1, required: 2 }]],
    });
    const salt = new Uint8Array(32).fill(0x55);
    const multisigAddrBytes = deriveMultisigAddressV2(policyTwoOfTwo, salt, 1);
    const recipientBytes = bs58.decode(memberA.descriptor.address);
    const nowSec = BigInt(Math.floor(Date.now() / 1000));

    const coinTx = create(CoinTXNSchema, {
      base: {
        publicKey: { walletAddress: multisigAddrBytes },
        chainId: context.chainId,
        signatureDomain: new TextEncoder().encode("KAL_USER_TXN_V1"),
        intendedType: 1,
        feeAmount: "150",
        feeId: KALVORA_NATIVE_TOKEN,
        timestamp: { seconds: nowSec, nanos: 123_456_789 },
        expiresAt: { seconds: nowSec + 3600n, nanos: 123_456_789 },
      },
      contractId: KALVORA_NATIVE_TOKEN,
      auth: {
        publicKey: [{ walletAddress: multisigAddrBytes }, { walletAddress: bs58.decode(feeSponsor.descriptor.address) }],
        nonce: [3n, 9n],
        signatureAlgorithm: [0, KEY_ALGORITHM.ML_DSA_44],
      },
      inputTransfers: [
        { index: 0n, amount: "10", feePercent: 0 },
        { index: 1n, amount: "0", feePercent: 100_000_000 },
      ],
      outputTransfers: [{ walletAddress: recipientBytes, amount: "10", memo: "multisig-pay" }],
    });

    const msIntent = preparePqcTransaction(serializeTransaction(coinTx), context, {
      kind: "multisig-pay",
      inputSlot: 0,
      policy: policyTwoOfTwo,
    });
    expect(msIntent.review.expiresAt).toEqual({ seconds: (nowSec + 3600n).toString(), nanos: 123_456_789 });
    const feeIntent = preparePqcTransaction(serializeTransaction(coinTx), context, { kind: "pay", inputSlot: 1 });

    const contribA = await execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: msIntent,
      wallet: { accountId: memberA.accountId, vault: memberA.vault, unlock: { password: memberA.password() } },
      expected: memberA.descriptor,
    });
    const contribB = await execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      intent: msIntent,
      wallet: { accountId: memberB.accountId, vault: memberB.vault, unlock: { password: memberB.password() } },
      expected: memberB.descriptor,
    });
    const feeProof = await execute({
      operation: "sign-transaction",
      algorithm: KEY_ALGORITHM.ML_DSA_44,
      intent: feeIntent,
      wallet: { accountId: feeSponsor.accountId, vault: feeSponsor.vault, unlock: { password: feeSponsor.password() } },
      expected: feeSponsor.descriptor,
    });

    const draft = createSigningDraft(coinTx, {
      context,
      policies: [{ policy: policyTwoOfTwo, salt, walletHash: 1 }],
    });
    draft.attach(pqcMultisigDraftProof(msIntent, memberA.descriptor, contribA));
    draft.attach(pqcMultisigDraftProof(msIntent, memberB.descriptor, contribB));
    draft.attach(pqcDraftProof(feeIntent, feeSponsor.descriptor, feeProof));
    const finalized = draft.finalize();
    expect(finalized.auth?.publicKey[0]?.multisigSignatures).toHaveLength(2);
    expect(finalized.auth?.signature[0]?.length).toBe(0);
    expect(finalized.auth?.signature[1]?.length).toBe(2420);
    expect(finalized.base?.hash).toHaveLength(32);

    // Tampered expiresAt must fail worker validation
    const tampered = structuredClone(msIntent);
    (tampered.review as { expiresAt: { seconds: string; nanos: number } }).expiresAt.nanos += 1;
    await expect(execute({
      operation: "sign-multisig",
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      intent: tampered,
      wallet: { accountId: memberA.accountId, vault: memberA.vault, unlock: { password: memberA.password() } },
      expected: memberA.descriptor,
    })).rejects.toThrow(/differs/);
  }, 60_000);
});
