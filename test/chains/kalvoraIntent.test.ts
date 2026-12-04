import { create } from "@bufbuild/protobuf";
import { bytesToHex } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import { KALVORA_NATIVE_TOKEN, serializeTransaction } from "kalvora.js/native";
import { FalconKey } from "kalvora.js/wallet";
import { CoinTXNSchema, FeePayerSchema } from "kalvora.js/dist/proto/generated/txn_pb.js";
import { createSigningDraft } from "kalvora.js/dist/src/sign/draft.js";
import { getSponsorSigningBytes, getTransactionSigningBytes } from "kalvora.js/dist/src/sign/finalize.js";
import { buildWalletRegistration } from "kalvora.js/dist/src/wallet-registration/index.js";
import { describe, expect, it } from "vitest";
import { falconDraftProof, prepareFalconTransaction, validatedFalconTransactionBytes } from "../../src/chains/kalvoraIntent.js";

const context = { chainId: new Uint8Array(32).fill(81), validatorVersion: 200044 };
const key = FalconKey.fromSeed(new Uint8Array(64).fill(3), { variant: 2 });
const sponsor = FalconKey.fromSeed(new Uint8Array(64).fill(7), { variant: 2 });
const descriptor = (key: FalconKey) => ({ publicKey: key.publicKey, address: key.address, variant: 2 as const, walletHash: 1 as const });
const address = bs58.decode(key.address);
const sponsorAddress = bs58.decode(sponsor.address);
const registration = () => buildWalletRegistration({ rawPublicKey: key.rawPublicKey, variant: key.variant }, {
  nonce: 1n, feeAmountParts: "120", grpcConfig: { transactionContext: context },
});
const payment = () => create(CoinTXNSchema, {
  base: { publicKey: { walletAddress: address }, chainId: context.chainId,
    signatureDomain: new TextEncoder().encode("KAL_USER_TXN_V1"), intendedType: 1, feeAmount: "122", feeId: "$KAL+1",
    timestamp: { seconds: BigInt(Math.floor(Date.now() / 1000)), nanos: 0 } },
  contractId: "$KAL+1",
  auth: { publicKey: [{ walletAddress: address }, { walletAddress: sponsorAddress }], nonce: [2n, 4n] },
  inputTransfers: [{ index: 0n, amount: "7", feePercent: 0 }, { index: 1n, amount: "0", feePercent: 100000000 }],
  outputTransfers: [{ walletAddress: sponsorAddress, amount: "7", memo: "payment" }],
});

describe("Falcon registration and payment intents", () => {
  it("attaches an owner proof and verifies the owner before a registration sponsor signs", async () => {
    const tx = await registration();
    const intent = prepareFalconTransaction(serializeTransaction(tx), context, { kind: "register" });
    const bytes = validatedFalconTransactionBytes(intent, descriptor(key));
    expect(bytes).toEqual(getTransactionSigningBytes(tx, context));
    const draft = createSigningDraft(tx, { context });
    draft.attach(falconDraftProof(intent, descriptor(key), await key.sign(bytes)));
    const signed = draft.finalize();
    expect(signed.base?.hash).toHaveLength(32);
    delete signed.base!.hash;
    signed.base!.feePayer = create(FeePayerSchema, { publicKey: { walletAddress: sponsorAddress }, nonce: 3n });
    const sponsored = prepareFalconTransaction(serializeTransaction(signed), context, { kind: "sponsor-registration" });
    expect(validatedFalconTransactionBytes(sponsored, descriptor(sponsor))).toEqual(getSponsorSigningBytes(signed, context));
    expect(sponsored.review).toMatchObject({ owner: key.address, sponsor: sponsor.address, sponsorNonce: "3" });
    signed.base!.feeAmount = "999";
    expect(() => prepareFalconTransaction(serializeTransaction(signed), context, { kind: "sponsor-registration" })).toThrow(/owner proof/);
  });

  it("signs exact Coin input slots, including the zero-amount fee payer", async () => {
    const tx = payment();
    const draft = createSigningDraft(tx, { context });
    for (const [inputSlot, current] of [key, sponsor].entries()) {
      const intent = prepareFalconTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot });
      const bytes = validatedFalconTransactionBytes(intent, descriptor(current));
      expect(bytes).toEqual(getTransactionSigningBytes(tx, context));
      const signature = await current.sign(bytes);
      draft.attach(falconDraftProof(intent, descriptor(current), signature));
    }
    const signed = draft.finalize();
    expect(signed.auth?.signature.map(s => s.length)).toEqual([1280, 1280]);
    expect(signed.base?.hash).toHaveLength(32);
  });

  it("refuses a Falcon-512 registration and a 512 Coin proof relabeled as 1024", async () => {
    const legacy = FalconKey.fromSeed(new Uint8Array(64).fill(3), { variant: 1 });
    const legacyRegistration = await buildWalletRegistration({ rawPublicKey: legacy.rawPublicKey, variant: 1 }, {
      nonce: 1n, feeAmountParts: "120", grpcConfig: { transactionContext: context },
    });
    for (const kind of ["register", "sponsor-registration"] as const) {
      expect(() => prepareFalconTransaction(serializeTransaction(legacyRegistration), context, { kind })).toThrow(/1024/);
    }
    const tx = payment();
    tx.base!.publicKey!.walletAddress = bs58.decode(legacy.address);
    tx.auth!.publicKey[0]!.walletAddress = bs58.decode(legacy.address);
    const intent = prepareFalconTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 0 });
    const proof = await legacy.sign(getTransactionSigningBytes(tx, context));
    expect(() => falconDraftProof(intent, descriptor(legacy), proof)).toThrow();
  }, 30_000);

  it("rejects a changed payment, signer, fee review, target chain, concrete type, domain or timestamp", () => {
    const tx = payment();
    const role = { kind: "pay" as const, inputSlot: 0 };
    const intent = prepareFalconTransaction(serializeTransaction(tx), context, role);
    expect(() => validatedFalconTransactionBytes(intent, descriptor(sponsor))).toThrow(/selected signer/);
    expect(() => validatedFalconTransactionBytes({ ...intent, review: { ...intent.review, feeId: "$RAND+1" } }, descriptor(key))).toThrow(/reviewed intent/);
    tx.outputTransfers[0]!.walletAddress = address;
    expect(() => validatedFalconTransactionBytes({ ...intent, transaction: serializeTransaction(tx) }, descriptor(key))).toThrow(/reviewed intent/);
    expect(() => prepareFalconTransaction(serializeTransaction(tx), { chainId: bytesToHex(new Uint8Array(32)) }, role)).toThrow(/chainId/);
    tx.base!.intendedType = 25;
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/intendedType/);
    tx.base!.intendedType = 1;
    tx.base!.signatureDomain = new Uint8Array();
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/signatureDomain/);
    tx.base!.signatureDomain = new TextEncoder().encode("KAL_USER_TXN_V1");
    tx.base!.timestamp!.seconds -= 601n;
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/window/);
  });

  it("rejects single-key extended expiry, unknown fields and malformed transfer amounts", () => {
    const role = { kind: "pay" as const, inputSlot: 0 };
    const tx = payment();
    tx.base!.expiresAt = tx.base!.timestamp!;
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/single-wallet/);
    delete tx.base!.expiresAt;
    tx.outputTransfers[0]!.$unknown = [{ no: 99, wireType: 0, data: Uint8Array.of(1) }];
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/unknown protobuf/);
    delete tx.outputTransfers[0]!.$unknown;
    tx.outputTransfers[0]!.amount = "-7";
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/uint256/);
    tx.outputTransfers[0]!.amount = "8";
    expect(() => prepareFalconTransaction(serializeTransaction(tx), context, role)).toThrow(/transfer totals/);
  });

  it("requires a reviewed input for every authorization key and nonce", () => {
    const tx = payment();
    const review = () => prepareFalconTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 0 });
    tx.auth!.publicKey.push(tx.auth!.publicKey[0]!);
    tx.auth!.nonce.push(6n);
    expect(review).toThrow(/one authorization key and nonce/);
    tx.auth!.publicKey.pop();
    expect(review).toThrow(/one authorization key and nonce/);
    tx.auth!.nonce.pop();
    tx.auth!.nonce.pop();
    expect(review).toThrow(/one authorization key and nonce/);
  });

  it("checks independent contract fee splits and requires the cap and instrument together", () => {
    const tx = payment();
    const review = () => prepareFalconTransaction(serializeTransaction(tx), context, { kind: "pay", inputSlot: 0 });
    expect(review().review).toMatchObject({ contractFeeId: null, contractFeeAmount: null });
    tx.inputTransfers[0]!.contractFeePercent = 100_000_000;
    tx.inputTransfers[1]!.contractFeePercent = 0;
    // SDK builders populate these fields even when the asset charges no contract fee.
    expect(review().review).toMatchObject({ inputs: [{ contractFeePercent: 100_000_000 }, { contractFeePercent: 0 }] });
    tx.contractFeeAmount = "22";
    expect(review).toThrow(/both a cap and a valid fee instrument/);
    tx.contractFeeId = "";
    expect(review).toThrow(/valid fee instrument/);
    tx.contractFeeId = KALVORA_NATIVE_TOKEN;
    expect(review().review).toMatchObject({ contractFeeId: KALVORA_NATIVE_TOKEN, contractFeeAmount: "22" });
    tx.inputTransfers[1]!.contractFeePercent = 1;
    expect(review).toThrow(/shares/);
    delete tx.inputTransfers[0]!.contractFeePercent;
    delete tx.inputTransfers[1]!.contractFeePercent;
    expect(review).toThrow(/shares/);
    delete tx.contractFeeAmount;
    expect(review).toThrow(/both a cap/);
  });
});
