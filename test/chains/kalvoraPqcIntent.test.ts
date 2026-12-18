import { create } from "@bufbuild/protobuf";
import { bytesToHex } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import { deserializeTransaction, KALVORA_NATIVE_TOKEN, serializeTransaction } from "kalvora.js/native";
import { KEY_ALGORITHM, PqcWallet } from "kalvora.js/wallet";
import {
  CoinTXNSchema,
  FeePayerSchema,
  WalletPolicySchema,
  WalletRegistrationSchema,
} from "kalvora.js/dist/proto/generated/txn_pb.js";
import { createSigningDraft } from "kalvora.js/dist/src/sign/draft.js";
import { finalizeTransactionHash, getSponsorSigningBytes, getTransactionSigningBytes } from "kalvora.js/dist/src/sign/finalize.js";
import {
  buildActivateWalletKey,
  buildUpdateWalletKeys,
  buildWalletRegistration,
  createSignedDirectKeyBinding,
} from "kalvora.js/dist/src/wallet-registration/index.js";
import { describe, expect, it } from "vitest";
import { executePqcOperation as execute } from "../../src/chains/kalvoraPqcCustody.js";
import { parsePqcWalletDescriptor, type PqcWalletDescriptor } from "../../src/chains/kalvoraPqcFormat.js";
import {
  applyPqcDirectBindings,
  pqcDraftProof,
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

    // Phase 2 skip boundary: expiresAt and WalletPolicy must be rejected
    tx.base!.expiresAt = tx.base!.timestamp!;
    expect(() => preparePqcTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 0 }))
      .toThrow(/single-wallet/);

    const policyReg = create(WalletRegistrationSchema, {
      base: tx.base!,
      walletHash: 1,
      identity: { case: "policy", value: create(WalletPolicySchema, { members: [], patterns: [] }) },
    });
    policyReg.base!.intendedType = 25;
    delete policyReg.base!.expiresAt;
    policyReg.base!.nonce = 1n;
    expect(() => preparePqcTransaction(serializeTransaction(policyReg), context, { kind: "register" }))
      .toThrow(/Multi-PQC/);
  }, 60_000);
});
