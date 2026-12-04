import { bytesToHex } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";
import bs58 from "bs58";
import { deserializeTransaction, isValidContractId, serializeTransaction, type SerializedTransaction } from "kalvora.js/native";
import { deriveFalconAddress, falconVariantFromKey, isWalletAddressBytes, verifyFalconSignature } from "kalvora.js/wallet";
import type { CoinTXN, PublicKey, WalletRegistration } from "kalvora.js/dist/proto/generated/txn_pb.js";
import type { TransactionContext } from "kalvora.js/dist/src/sign/context.js";
import type { DetachedTransactionProof } from "kalvora.js/dist/src/sign/draft.js";
import { getSponsorSigningBytes, getTransactionSigningBytes } from "kalvora.js/dist/src/sign/finalize.js";
import { assertTransactionTimeWindow } from "kalvora.js/dist/src/shared/tx/expiry.js";
import { decodeFalcon1024Key, type FalconDescriptor } from "./kalvoraFalconFormat.js";

export type FalconTransactionRole =
  | { kind: "register" }
  | { kind: "sponsor-registration" }
  | { kind: "pay"; inputSlot: number };

type Signer = Pick<FalconDescriptor, "address" | "publicKey" | "variant" | "walletHash">;

function walletAddress(bytes?: Uint8Array): string {
  if (!bytes || !isWalletAddressBytes(bytes)) throw new Error("Expected a canonical Kalvora wallet address");
  return bs58.encode(bytes);
}

function authorizer(key?: PublicKey): string {
  if (!key || key.single.length || key.multi || key.smartContractAuth !== undefined ||
      key.governanceAuth !== undefined || key.parentContract !== undefined || key.witnesses.length) {
    throw new Error("Expected a single registered wallet authorizer");
  }
  return walletAddress(key.walletAddress);
}

function rejectUnknownFields(value: unknown): void {
  if (!value || typeof value !== "object" || value instanceof Uint8Array) return;
  if ("$unknown" in value) throw new Error("Transaction contains unknown protobuf fields");
  for (const field of Object.values(value)) rejectUnknownFields(field);
}

function amountParts(value: string): bigint {
  if (!/^(?:0|[1-9][0-9]{0,77})$/u.test(value) || BigInt(value) >= 1n << 256n) {
    throw new Error("Expected a canonical uint256 amount in smallest units");
  }
  return BigInt(value);
}

function inspect(envelope: SerializedTransaction, context: TransactionContext, role: FalconTransactionRole) {
  if (!context?.chainId) throw new Error("A trusted chain ID is required");
  if (envelope.type !== "kal_txn.WalletRegistration" && envelope.type !== "kal_txn.CoinTXN") {
    throw new Error("Unsupported Falcon transaction type");
  }
  const tx = deserializeTransaction(envelope) as WalletRegistration | CoinTXN;
  if (serializeTransaction(tx).data !== envelope.data) throw new Error("Expected canonical protobuf encoding");
  rejectUnknownFields(tx);
  const base = tx.base;
  if (!base?.timestamp || base.expiresAt || base.hash !== undefined) throw new Error("Invalid single-wallet transaction envelope");
  assertTransactionTimeWindow(base, new Date(), context);
  amountParts(base.feeAmount);
  if (base.interfaceFee !== undefined) amountParts(base.interfaceFee);
  const owner = authorizer(base.publicKey);
  const terms = {
    chainId: bytesToHex(base.chainId),
    owner,
    timestamp: { seconds: base.timestamp.seconds.toString(), nanos: base.timestamp.nanos },
    nonce: base.nonce.toString(),
    feeAmount: base.feeAmount,
    feeId: base.feeId,
    memo: base.memo ?? null,
    safeSend: base.safeSend ?? null,
    interfaceFee: base.interfaceFee ?? null,
    interfaceFeeId: base.interfaceFeeId ?? null,
    interfaceAddress: base.interfaceAddress === undefined ? null : walletAddress(base.interfaceAddress),
  };
  if (tx.$typeName === "kal_txn.WalletRegistration") {
    const ownerBytes = getTransactionSigningBytes(tx, context);
    if (role.kind !== "register" && role.kind !== "sponsor-registration") throw new Error("Expected registration role");
    if (base.nonce !== 1n || tx.identity.case !== "falcon") throw new Error("Expected fresh single-key registration");
    const { variant, rawPublicKey } = tx.identity.value;
    if (variant !== 2 || falconVariantFromKey(rawPublicKey) !== variant || walletAddress(deriveFalconAddress(rawPublicKey, tx.walletHash)) !== owner) {
      throw new Error("Registration requires a Falcon-1024 key matching the owner address");
    }
    const publicKey = bs58.encode(rawPublicKey);
    const registration = { ...terms, publicKey, variant, walletHash: tx.walletHash };
    if (role.kind === "sponsor-registration") {
      const payer = base.feePayer;
      if (!payer || payer.signature.length || !base.signature || !verifyFalconSignature(rawPublicKey, ownerBytes, base.signature)) {
        throw new Error("Expected a valid owner proof before sponsoring registration");
      }
      const sponsor = authorizer(payer.publicKey);
      const bytes = getSponsorSigningBytes(tx, context);
      return { bytes, signer: sponsor, review: { ...registration, kind: role.kind, sponsor, sponsorNonce: payer.nonce.toString() } };
    }
    if (base.signature !== undefined || base.feePayer) throw new Error("Expected unsigned owner registration");
    return { bytes: ownerBytes, signer: owner, review: { ...registration, kind: role.kind } };
  }
  const auth = tx.auth;
  if (role.kind !== "pay" || !Number.isSafeInteger(role.inputSlot) || !auth ||
      base.signature !== undefined || base.feePayer || auth.signature.length || auth.allowanceAddress.length ||
      auth.allowanceNonce.length || !tx.outputTransfers.length || !auth.publicKey[role.inputSlot]) {
    throw new Error("Expected an unsigned wallet payment with a selected input");
  }
  if (auth.publicKey.length !== tx.inputTransfers.length || auth.nonce.length !== tx.inputTransfers.length) {
    throw new Error("Expected one authorization key and nonce for every reviewed Coin input");
  }
  const paymentBytes = getTransactionSigningBytes(tx, context);
  const inputs = tx.inputTransfers.map((input, index) => {
    if (input.index !== BigInt(index) || !auth.nonce[index]) throw new Error("Invalid Coin input index or nonce");
    return { address: authorizer(auth.publicKey[index]), nonce: auth.nonce[index].toString(), amount: input.amount,
      feePercent: input.feePercent, contractFeePercent: input.contractFeePercent ?? null };
  });
  const signer = inputs[role.inputSlot]?.address;
  if (!signer || inputs[0]?.address !== owner) throw new Error("Invalid Coin owner or signer");
  if ((tx.contractFeeAmount === undefined) !== (tx.contractFeeId === undefined) ||
      (tx.contractFeeId !== undefined && !isValidContractId(tx.contractFeeId))) {
    throw new Error("A Coin contract fee requires both a cap and a valid fee instrument");
  }
  if (tx.contractFeeAmount !== undefined) amountParts(tx.contractFeeAmount);
  // The SDK can populate shares even for a fee-free asset. Omitted shares mean zero on the wire.
  if ((tx.contractFeeAmount !== undefined || inputs.some(input => input.contractFeePercent !== null)) &&
      inputs.reduce((sum, input) => sum + (input.contractFeePercent ?? 0), 0) !== 100_000_000) {
    throw new Error("Coin contract fee shares must allocate 100 percent");
  }
  const inputTotal = inputs.reduce((sum, input) => sum + amountParts(input.amount), 0n);
  const outputTotal = tx.outputTransfers.reduce((sum, output) => sum + amountParts(output.amount), 0n);
  if (inputTotal !== outputTotal || inputTotal >= 1n << 256n ||
      inputs.reduce((sum, input) => sum + input.feePercent, 0) !== 100_000_000) {
    throw new Error("Invalid Coin transfer totals or fee allocation");
  }
  return {
    bytes: paymentBytes, signer,
    review: { ...terms, kind: role.kind, inputSlot: role.inputSlot, contractId: tx.contractId, inputs,
      outputs: tx.outputTransfers.map(output => ({ address: walletAddress(output.walletAddress), amount: output.amount, memo: output.memo ?? null })),
      contractFeeId: tx.contractFeeId ?? null, contractFeeAmount: tx.contractFeeAmount ?? null },
  };
}

export interface ReviewedFalconTransaction {
  transaction: SerializedTransaction;
  context: TransactionContext;
  role: FalconTransactionRole;
  review: ReturnType<typeof inspect>["review"];
  /** Commits to the precise signing bytes, including a registration sponsor's reviewed owner proof. */
  signingDigest: string;
}

/** Pass the locally pinned context and requested role independently of the proposed transaction.
 * Display the complete review in trusted UI before passing the result to the worker.
 */
export function prepareFalconTransaction(
  transaction: SerializedTransaction, context: TransactionContext, role: FalconTransactionRole,
): ReviewedFalconTransaction {
  const intent = structuredClone({ transaction, context, role });
  const { bytes, review } = inspect(intent.transaction, intent.context, intent.role);
  return { ...intent, review, signingDigest: bytesToHex(sha256(bytes)) };
}

/** The worker repeats context, time, signer and reviewed-field checks immediately before signing. */
export function validatedFalconTransactionBytes(intent: ReviewedFalconTransaction, signer: Signer): Uint8Array {
  if (signer.variant !== 2 ||
      walletAddress(deriveFalconAddress(decodeFalcon1024Key(signer.publicKey), signer.walletHash)) !== signer.address) {
    throw new Error("The selected signer must match its Falcon-1024 public key and address");
  }
  const result = inspect(intent.transaction, intent.context, intent.role);
  if (result.signer !== signer.address || intent.signingDigest !== bytesToHex(sha256(result.bytes)) ||
      JSON.stringify(intent.review) !== JSON.stringify(result.review)) {
    throw new Error("Transaction or selected signer differs from the reviewed intent");
  }
  if (result.review.kind === "register" && (result.review.publicKey !== signer.publicKey ||
      result.review.variant !== signer.variant || result.review.walletHash !== signer.walletHash)) {
    throw new Error("Registration differs from the enrolled Falcon descriptor");
  }
  return result.bytes;
}

/** For SDK SigningDraft.attach(). Registration sponsors countersign after the owner's proof. */
export function falconDraftProof(
  intent: ReviewedFalconTransaction, signer: Signer, signature: Uint8Array,
): DetachedTransactionProof {
  if (intent.role.kind === "sponsor-registration") throw new Error("A sponsor proof belongs in base.feePayer");
  const bytes = validatedFalconTransactionBytes(intent, signer);
  if (!verifyFalconSignature(decodeFalcon1024Key(signer.publicKey), bytes, signature)) throw new Error("Invalid Falcon proof");
  return { authorizerAddress: signer.address, publicKey: signer.publicKey, walletHash: signer.walletHash,
    signature: bytesToHex(signature), ...(intent.role.kind === "pay" ? { inputSlot: intent.role.inputSlot } : {}) };
}
