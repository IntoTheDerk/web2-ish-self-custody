import { clone } from "@bufbuild/protobuf";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import { deserializeTransaction, isValidContractId, serializeTransaction, type SerializedTransaction } from "kalvora.js/native";
import {
  deriveMerkleWalletAddress,
  isCanonicalPqcPublicKey,
  isSupportedKeyAlgorithm,
  isWalletAddressBytes,
  verifyDirectKeyBinding,
  verifyPqcSignature,
  verifyWalletMerkleProof,
} from "kalvora.js/wallet";
import {
  type ActivateWalletKeyTXN,
  type CoinTXN,
  type DirectKeyBinding,
  type PublicKey,
  type UpdateWalletKeysTXN,
  UpdateWalletKeysTXNSchema,
  type WalletRegistration,
} from "kalvora.js/dist/proto/generated/txn_pb.js";
import type { TransactionContext } from "kalvora.js/dist/src/sign/context.js";
import type { DetachedTransactionProof } from "kalvora.js/dist/src/sign/draft.js";
import { getSponsorSigningBytes, getTransactionSigningBytes } from "kalvora.js/dist/src/sign/finalize.js";
import { assertTransactionTimeWindow } from "kalvora.js/dist/src/shared/tx/expiry.js";
import type {
  PqcDirectKeyBindingProof,
  PqcDirectKeyBindingRequest,
  PqcTransactionSignature,
} from "./kalvoraPqc.js";
import {
  isPqcWalletHash,
  parsePqcWalletDescriptor,
  type PqcWalletDescriptor,
  type SupportedKeyAlgorithm,
} from "./kalvoraPqcFormat.js";

export type PqcTransactionRole =
  | { kind: "register" }
  | { kind: "sponsor-registration" }
  | { kind: "activate-key" }
  | { kind: "update-keys" }
  | { kind: "pay"; inputSlot: number };

type PendingDirectBinding = Readonly<{
  section: "addKeys" | "rotateKeys";
  index: number;
  algorithm: SupportedKeyAlgorithm;
  publicKey: string;
  rawPublicKey: Uint8Array;
  bindingNonce: Uint8Array;
  chainId: Uint8Array;
  walletAddress: Uint8Array;
  baseNonce: bigint;
}>;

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

function isNonZero32Bytes(value?: Uint8Array): value is Uint8Array {
  return value instanceof Uint8Array && value.length === 32 && value.some((byte) => byte !== 0);
}

function reviewDirectBinding(
  binding: DirectKeyBinding,
  section: "addKeys" | "rotateKeys",
  index: number,
  seenAlgorithms: Set<number>,
  chainId: Uint8Array,
  rawWalletAddress: Uint8Array,
  baseNonce: bigint,
  allowPendingDirectBindings: boolean,
): {
  summary: {
    algorithm: SupportedKeyAlgorithm;
    publicKey: string;
    bindingNonce: string;
    ownershipSignature: string | null;
  };
  pending?: PendingDirectBinding;
} {
  const entry = binding.key;
  if (!entry || !isSupportedKeyAlgorithm(entry.algorithm) || !isCanonicalPqcPublicKey(entry.algorithm, entry.rawPublicKey)) {
    throw new Error("DirectKeyBinding requires a canonical PQC public key");
  }
  if (seenAlgorithms.has(entry.algorithm)) {
    throw new Error("UpdateWalletKeysTXN contains duplicate KeyAlgorithm across operations");
  }
  seenAlgorithms.add(entry.algorithm);
  if (binding.bindingNonce.length !== 32) {
    throw new Error("DirectKeyBinding requires a 32-byte bindingNonce");
  }
  const publicKey = bs58.encode(entry.rawPublicKey);
  if (binding.ownershipSignature.length === 0) {
    if (!allowPendingDirectBindings) {
      throw new Error("DirectKeyBinding requires a valid ownershipSignature");
    }
    return {
      summary: {
        algorithm: entry.algorithm,
        publicKey,
        bindingNonce: bytesToHex(binding.bindingNonce),
        ownershipSignature: null,
      },
      pending: {
        section,
        index,
        algorithm: entry.algorithm,
        publicKey,
        rawPublicKey: entry.rawPublicKey.slice(),
        bindingNonce: binding.bindingNonce.slice(),
        chainId: chainId.slice(),
        walletAddress: rawWalletAddress.slice(),
        baseNonce,
      },
    };
  }
  if (!verifyDirectKeyBinding({
    chainId,
    walletAddress: rawWalletAddress,
    baseNonce,
    algorithm: entry.algorithm,
    rawPublicKey: entry.rawPublicKey,
    bindingNonce: binding.bindingNonce,
  }, binding.ownershipSignature)) {
    throw new Error("Invalid DirectKeyBinding ownershipSignature");
  }
  return {
    summary: {
      algorithm: entry.algorithm,
      publicKey,
      bindingNonce: bytesToHex(binding.bindingNonce),
      ownershipSignature: bytesToHex(binding.ownershipSignature),
    },
  };
}

function inspect(
  envelope: SerializedTransaction,
  context: TransactionContext,
  role: PqcTransactionRole,
  options: { allowPendingDirectBindings?: boolean } = {},
) {
  if (!context?.chainId) throw new Error("A trusted chain ID is required");
  if (envelope.type !== "kal_txn.WalletRegistration" &&
      envelope.type !== "kal_txn.ActivateWalletKeyTXN" &&
      envelope.type !== "kal_txn.UpdateWalletKeysTXN" &&
      envelope.type !== "kal_txn.CoinTXN") {
    throw new Error("Unsupported Multi-PQC transaction type");
  }
  const tx = deserializeTransaction(envelope) as
    | WalletRegistration
    | ActivateWalletKeyTXN
    | UpdateWalletKeysTXN
    | CoinTXN;
  if (serializeTransaction(tx).data !== envelope.data) throw new Error("Expected canonical protobuf encoding");
  rejectUnknownFields(tx);
  const base = tx.base;
  if (!base?.timestamp || base.expiresAt || base.hash !== undefined) {
    throw new Error("Invalid single-wallet Multi-PQC transaction envelope");
  }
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
    if (role.kind !== "register" && role.kind !== "sponsor-registration") {
      throw new Error("Expected registration role");
    }
    if (base.nonce !== 1n || tx.identity.case !== "multiPqc") {
      throw new Error("Expected fresh Multi-PQC registration");
    }
    if (!isPqcWalletHash(tx.walletHash)) {
      throw new Error("Expected a valid Multi-PQC walletHash");
    }
    const multiPqc = tx.identity.value;
    const initialKey = multiPqc.initialKey;
    if (!initialKey || !isSupportedKeyAlgorithm(initialKey.algorithm) ||
        !isCanonicalPqcPublicKey(initialKey.algorithm, initialKey.rawPublicKey)) {
      throw new Error("Registration requires a canonical Multi-PQC initial key");
    }
    if (base.signatureAlgorithm !== initialKey.algorithm) {
      throw new Error("Registration base.signatureAlgorithm must match initialKey.algorithm");
    }
    if (multiPqc.leafSalt.length !== 32 || !isNonZero32Bytes(multiPqc.merkleRoot) ||
        !verifyWalletMerkleProof({
          algorithm: initialKey.algorithm,
          rawPublicKey: initialKey.rawPublicKey,
          leafSalt: multiPqc.leafSalt,
          leafIndex: multiPqc.leafIndex,
          merkleProof: multiPqc.merkleProof,
          expectedRoot: multiPqc.merkleRoot,
        })) {
      throw new Error("Invalid Multi-PQC registration Merkle proof");
    }
    if (walletAddress(deriveMerkleWalletAddress(multiPqc.merkleRoot, tx.walletHash)) !== owner) {
      throw new Error("Registration Merkle root and walletHash do not match the owner address");
    }
    const ownerBytes = getTransactionSigningBytes(tx, context);
    const registration = {
      ...terms,
      walletHash: tx.walletHash,
      merkleRoot: bytesToHex(multiPqc.merkleRoot),
      initialKey: {
        algorithm: initialKey.algorithm,
        publicKey: bs58.encode(initialKey.rawPublicKey),
        leafSalt: bytesToHex(multiPqc.leafSalt),
        leafIndex: multiPqc.leafIndex,
      },
    };
    if (role.kind === "sponsor-registration") {
      const payer = base.feePayer;
      if (!payer || payer.signature.length || payer.nonce <= 0n ||
          !isSupportedKeyAlgorithm(payer.signatureAlgorithm) ||
          !base.signature || !verifyPqcSignature(initialKey.algorithm, initialKey.rawPublicKey, ownerBytes, base.signature)) {
        throw new Error("Expected a valid owner proof before sponsoring Multi-PQC registration");
      }
      const sponsor = authorizer(payer.publicKey);
      if (sponsor === owner) throw new Error("Sponsor must differ from the owner");
      const bytes = getSponsorSigningBytes(tx, context);
      return {
        tx,
        bytes,
        signer: sponsor,
        algorithm: payer.signatureAlgorithm as SupportedKeyAlgorithm,
        pendingBindings: [] as readonly PendingDirectBinding[],
        review: {
          ...registration,
          kind: role.kind,
          sponsor,
          sponsorNonce: payer.nonce.toString(),
          sponsorAlgorithm: payer.signatureAlgorithm,
        },
      };
    }
    if (base.signature !== undefined || base.feePayer) {
      throw new Error("Expected unsigned owner registration");
    }
    return {
      tx,
      bytes: ownerBytes,
      signer: owner,
      algorithm: initialKey.algorithm as SupportedKeyAlgorithm,
      pendingBindings: [] as readonly PendingDirectBinding[],
      review: { ...registration, kind: role.kind },
    };
  }

  if (tx.$typeName === "kal_txn.ActivateWalletKeyTXN") {
    if (role.kind !== "activate-key") throw new Error("Expected activate-key role");
    if (base.signature !== undefined || base.feePayer || base.nonce <= 0n) {
      throw new Error("Expected unsigned Multi-PQC key activation with positive nonce");
    }
    const key = tx.key;
    if (!key || !isSupportedKeyAlgorithm(key.algorithm) || !isCanonicalPqcPublicKey(key.algorithm, key.rawPublicKey)) {
      throw new Error("ActivateWalletKeyTXN requires a canonical PQC key");
    }
    if (base.signatureAlgorithm !== key.algorithm) {
      throw new Error("ActivateWalletKeyTXN base.signatureAlgorithm must match key.algorithm");
    }
    if (tx.leafSalt.length !== 32 || tx.merkleProof.length > 8 ||
        tx.leafIndex >= (1 << tx.merkleProof.length) ||
        tx.merkleProof.some((sibling) => sibling.length !== 32)) {
      throw new Error("Invalid ActivateWalletKeyTXN Merkle proof metadata");
    }
    const bytes = getTransactionSigningBytes(tx, context);
    return {
      tx,
      bytes,
      signer: owner,
      algorithm: key.algorithm as SupportedKeyAlgorithm,
      pendingBindings: [] as readonly PendingDirectBinding[],
      review: {
        ...terms,
        kind: role.kind,
        key: {
          algorithm: key.algorithm,
          publicKey: bs58.encode(key.rawPublicKey),
          leafSalt: bytesToHex(tx.leafSalt),
          leafIndex: tx.leafIndex,
        },
        merkleProof: tx.merkleProof.map(bytesToHex),
      },
    };
  }

  if (tx.$typeName === "kal_txn.UpdateWalletKeysTXN") {
    if (role.kind !== "update-keys") throw new Error("Expected update-keys role");
    if (base.signature !== undefined || base.feePayer || base.nonce <= 0n) {
      throw new Error("Expected unsigned Multi-PQC key update with positive nonce");
    }
    if (!isSupportedKeyAlgorithm(base.signatureAlgorithm)) {
      throw new Error("UpdateWalletKeysTXN requires a supported base.signatureAlgorithm");
    }
    const hasNewRoot = tx.newMerkleRoot !== undefined;
    if (hasNewRoot && tx.clearMerkleRoot) {
      throw new Error("UpdateWalletKeysTXN cannot set both newMerkleRoot and clearMerkleRoot");
    }
    if (hasNewRoot && !isNonZero32Bytes(tx.newMerkleRoot)) {
      throw new Error("UpdateWalletKeysTXN newMerkleRoot must be 32 non-zero bytes");
    }
    if (!hasNewRoot && !tx.clearMerkleRoot &&
        tx.addKeys.length === 0 && tx.rotateKeys.length === 0 && tx.removeAlgorithms.length === 0) {
      throw new Error("UpdateWalletKeysTXN must request at least one mutation");
    }
    const rawWalletAddress = base.publicKey?.walletAddress;
    if (!rawWalletAddress) {
      throw new Error("UpdateWalletKeysTXN requires base.publicKey.walletAddress");
    }
    const seenAlgorithms = new Set<number>();
    const pendingBindings: PendingDirectBinding[] = [];
    const allowPending = options.allowPendingDirectBindings === true;

    const addKeys = tx.addKeys.map((binding, index) => {
      const reviewed = reviewDirectBinding(
        binding, "addKeys", index, seenAlgorithms, base.chainId, rawWalletAddress, base.nonce, allowPending,
      );
      if (reviewed.pending) pendingBindings.push(reviewed.pending);
      return reviewed.summary;
    });
    const rotateKeys = tx.rotateKeys.map((binding, index) => {
      const reviewed = reviewDirectBinding(
        binding, "rotateKeys", index, seenAlgorithms, base.chainId, rawWalletAddress, base.nonce, allowPending,
      );
      if (reviewed.pending) pendingBindings.push(reviewed.pending);
      return reviewed.summary;
    });
    const removeAlgorithms = tx.removeAlgorithms.map((algo) => {
      if (!isSupportedKeyAlgorithm(algo)) {
        throw new Error("UpdateWalletKeysTXN removeAlgorithms contains an unsupported KeyAlgorithm");
      }
      if (seenAlgorithms.has(algo)) {
        throw new Error("UpdateWalletKeysTXN contains duplicate KeyAlgorithm across operations");
      }
      seenAlgorithms.add(algo);
      return algo;
    });

    const bytes = getTransactionSigningBytes(tx, context);
    return {
      tx,
      bytes,
      signer: owner,
      algorithm: base.signatureAlgorithm as SupportedKeyAlgorithm,
      pendingBindings,
      review: {
        ...terms,
        kind: role.kind,
        signatureAlgorithm: base.signatureAlgorithm,
        newMerkleRoot: tx.newMerkleRoot === undefined ? null : bytesToHex(tx.newMerkleRoot),
        clearMerkleRoot: tx.clearMerkleRoot,
        addKeys,
        rotateKeys,
        removeAlgorithms,
      },
    };
  }

  const auth = tx.auth;
  if (role.kind !== "pay" || !Number.isSafeInteger(role.inputSlot) || !auth ||
      base.signature !== undefined || base.feePayer || auth.signature.length || auth.allowanceAddress.length ||
      auth.allowanceNonce.length || !tx.outputTransfers.length || !auth.publicKey[role.inputSlot]) {
    throw new Error("Expected an unsigned wallet payment with a selected input");
  }
  if (auth.publicKey.length !== tx.inputTransfers.length ||
      auth.nonce.length !== tx.inputTransfers.length ||
      auth.signatureAlgorithm.length !== tx.inputTransfers.length) {
    throw new Error("Expected one authorization key, nonce, and signatureAlgorithm for every reviewed Coin input");
  }
  if (auth.signatureAlgorithm.some((algo) => !isSupportedKeyAlgorithm(algo))) {
    throw new Error("Expected a supported signatureAlgorithm for every reviewed Coin input");
  }
  const paymentBytes = getTransactionSigningBytes(tx, context);
  const inputs = tx.inputTransfers.map((input, index) => {
    if (input.index !== BigInt(index) || !auth.nonce[index]) throw new Error("Invalid Coin input index or nonce");
    return {
      address: authorizer(auth.publicKey[index]),
      algorithm: auth.signatureAlgorithm[index] as SupportedKeyAlgorithm,
      nonce: auth.nonce[index].toString(),
      amount: input.amount,
      feePercent: input.feePercent,
      contractFeePercent: input.contractFeePercent ?? null,
    };
  });
  const selectedInput = inputs[role.inputSlot];
  if (!selectedInput || inputs[0]?.address !== owner) throw new Error("Invalid Coin owner or signer");
  if ((tx.contractFeeAmount === undefined) !== (tx.contractFeeId === undefined) ||
      (tx.contractFeeId !== undefined && !isValidContractId(tx.contractFeeId))) {
    throw new Error("A Coin contract fee requires both a cap and a valid fee instrument");
  }
  if (tx.contractFeeAmount !== undefined) amountParts(tx.contractFeeAmount);
  if ((tx.contractFeeAmount !== undefined || inputs.some((input) => input.contractFeePercent !== null)) &&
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
    tx,
    bytes: paymentBytes,
    signer: selectedInput.address,
    algorithm: selectedInput.algorithm,
    pendingBindings: [] as readonly PendingDirectBinding[],
    review: {
      ...terms,
      kind: role.kind,
      inputSlot: role.inputSlot,
      contractId: tx.contractId,
      inputs,
      outputs: tx.outputTransfers.map((output) => ({
        address: walletAddress(output.walletAddress),
        amount: output.amount,
        memo: output.memo ?? null,
      })),
      contractFeeId: tx.contractFeeId ?? null,
      contractFeeAmount: tx.contractFeeAmount ?? null,
    },
  };
}

export interface ReviewedPqcTransaction {
  transaction: SerializedTransaction;
  context: TransactionContext;
  role: PqcTransactionRole;
  review: ReturnType<typeof inspect>["review"];
  /** Commits to the precise signing bytes, including a registration sponsor's reviewed owner proof. */
  signingDigest: string;
}

/** Pass the locally pinned context and requested role independently of the proposed transaction. */
export function preparePqcTransaction(
  transaction: SerializedTransaction,
  context: TransactionContext,
  role: PqcTransactionRole,
  options?: { allowPendingDirectBindings?: boolean },
): ReviewedPqcTransaction {
  const intent = structuredClone({ transaction, context, role });
  const { bytes, review } = inspect(intent.transaction, intent.context, intent.role, options);
  return { ...intent, review, signingDigest: bytesToHex(sha256(bytes)) };
}

function assertSignerMatchesReviewedIntent(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  algorithm: SupportedKeyAlgorithm,
  allowPendingDirectBindings: boolean,
) {
  const descriptor = parsePqcWalletDescriptor(signer);
  const signerKey = descriptor.keys.find((entry) => entry.algorithm === algorithm);
  if (!signerKey) {
    throw new Error("The selected signing algorithm is not in the enrolled Multi-PQC descriptor");
  }
  const result = inspect(intent.transaction, intent.context, intent.role, { allowPendingDirectBindings });
  if (result.signer !== descriptor.address ||
      result.algorithm !== algorithm ||
      intent.signingDigest !== bytesToHex(sha256(result.bytes)) ||
      JSON.stringify(intent.review) !== JSON.stringify(result.review)) {
    throw new Error("Transaction or selected signer differs from the reviewed intent");
  }
  if (result.review.kind === "register") {
    const k = result.review.initialKey;
    if (k.algorithm !== signerKey.algorithm ||
        k.publicKey !== signerKey.publicKey ||
        k.leafSalt !== signerKey.leafSalt ||
        k.leafIndex !== signerKey.leafIndex ||
        result.review.merkleRoot !== descriptor.merkleRoot ||
        result.review.walletHash !== descriptor.walletHash) {
      throw new Error("Registration differs from the enrolled Multi-PQC descriptor");
    }
  }
  if (result.review.kind === "activate-key") {
    const k = result.review.key;
    if (k.algorithm !== signerKey.algorithm ||
        k.publicKey !== signerKey.publicKey ||
        k.leafSalt !== signerKey.leafSalt ||
        k.leafIndex !== signerKey.leafIndex ||
        !verifyWalletMerkleProof({
          algorithm,
          rawPublicKey: bs58.decode(k.publicKey),
          leafSalt: hexToBytes(k.leafSalt),
          leafIndex: k.leafIndex,
          merkleProof: result.review.merkleProof.map(hexToBytes),
          expectedRoot: hexToBytes(descriptor.merkleRoot),
        })) {
      throw new Error("Key activation differs from the enrolled Multi-PQC descriptor or Merkle root");
    }
  }
  return { descriptor, signerKey, result };
}

function applyDirectBindingsToUpdateTxn(
  tx: UpdateWalletKeysTXN,
  context: TransactionContext,
  pending: readonly PendingDirectBinding[],
  signedBindings: readonly PqcDirectKeyBindingProof[],
): Uint8Array {
  if (signedBindings.length !== pending.length) {
    throw new Error("Signed DirectKeyBinding count does not match pending entries");
  }
  const byAlgo = new Map(signedBindings.map((item) => [item.algorithm, item]));
  for (const item of pending) {
    const signed = byAlgo.get(item.algorithm);
    if (!signed ||
        signed.publicKey !== item.publicKey ||
        bytesToHex(signed.bindingNonce) !== bytesToHex(item.bindingNonce) ||
        !verifyDirectKeyBinding({
          chainId: item.chainId,
          walletAddress: item.walletAddress,
          baseNonce: item.baseNonce,
          algorithm: item.algorithm,
          rawPublicKey: item.rawPublicKey,
          bindingNonce: item.bindingNonce,
        }, signed.ownershipSignature)) {
      throw new Error("Invalid signed DirectKeyBinding proof");
    }
    const target = tx[item.section][item.index];
    if (!target) throw new Error("Missing UpdateWalletKeysTXN binding target");
    target.ownershipSignature = signed.ownershipSignature.slice();
  }
  return getTransactionSigningBytes(tx, context);
}

/** Internal to the one-shot worker: signs any pending DirectKeyBindings first, then signs the final preimage. */
export async function signWorkerPqcTransaction(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  algorithm: SupportedKeyAlgorithm,
  signBytes: (bytes: Uint8Array) => Promise<Uint8Array>,
  signDirectBinding: (binding: PendingDirectBinding) => Promise<PqcDirectKeyBindingProof>,
  requestedBindings?: readonly PqcDirectKeyBindingRequest[],
): Promise<PqcTransactionSignature> {
  const { result } = assertSignerMatchesReviewedIntent(intent, signer, algorithm, true);
  if (result.pendingBindings.length === 0) {
    if (requestedBindings?.length) {
      throw new Error("Unexpected directBindings for a transaction without pending DirectKeyBinding entries");
    }
    return { algorithm, signature: await signBytes(result.bytes) };
  }
  const signedBindings: PqcDirectKeyBindingProof[] = [];
  for (const binding of result.pendingBindings) {
    signedBindings.push(await signDirectBinding(binding));
  }
  const finalBytes = applyDirectBindingsToUpdateTxn(
    result.tx as UpdateWalletKeysTXN,
    intent.context,
    result.pendingBindings,
    signedBindings,
  );
  const signature = await signBytes(finalBytes);
  return { algorithm, signature, directBindings: signedBindings };
}

/** The worker or host repeats context, time, signer and reviewed-field checks immediately before signing or attaching. */
export function validatedPqcTransactionBytes(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  algorithm: SupportedKeyAlgorithm,
  directBindings?: readonly PqcDirectKeyBindingProof[],
): Uint8Array {
  const { result } = assertSignerMatchesReviewedIntent(
    intent,
    signer,
    algorithm,
    Boolean(directBindings?.length),
  );
  if (result.pendingBindings.length > 0) {
    if (!directBindings?.length) {
      throw new Error("Missing DirectKeyBinding ownership signatures");
    }
    return applyDirectBindingsToUpdateTxn(
      result.tx as UpdateWalletKeysTXN,
      intent.context,
      result.pendingBindings,
      directBindings,
    );
  }
  if (directBindings?.length) {
    throw new Error("Unexpected directBindings for a transaction without pending DirectKeyBinding entries");
  }
  return result.bytes;
}

/** Apply worker-signed DirectKeyBinding ownership signatures to a reviewed UpdateWalletKeysTXN envelope. */
export function applyPqcDirectBindings(
  intent: ReviewedPqcTransaction,
  directBindings: readonly PqcDirectKeyBindingProof[],
): SerializedTransaction {
  if (intent.role.kind !== "update-keys" || intent.transaction.type !== "kal_txn.UpdateWalletKeysTXN") {
    throw new Error("applyPqcDirectBindings requires an UpdateWalletKeysTXN intent");
  }
  const result = inspect(intent.transaction, intent.context, intent.role, { allowPendingDirectBindings: true });
  const tx = clone(UpdateWalletKeysTXNSchema, result.tx as UpdateWalletKeysTXN);
  applyDirectBindingsToUpdateTxn(tx, intent.context, result.pendingBindings, directBindings);
  return serializeTransaction(tx);
}

/** For SDK SigningDraft.attach(). Registration sponsors countersign after the owner's proof. */
export function pqcDraftProof(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  proof: PqcTransactionSignature | Uint8Array,
  explicitAlgorithm?: SupportedKeyAlgorithm,
): DetachedTransactionProof {
  if (intent.role.kind === "sponsor-registration") {
    throw new Error("A sponsor proof belongs in base.feePayer");
  }
  const algorithm = proof instanceof Uint8Array ? explicitAlgorithm : proof.algorithm;
  if (!isSupportedKeyAlgorithm(algorithm)) {
    throw new Error("Expected a supported Multi-PQC signing algorithm");
  }
  const signature = proof instanceof Uint8Array ? proof : proof.signature;
  const directBindings = proof instanceof Uint8Array ? undefined : proof.directBindings;
  const bytes = validatedPqcTransactionBytes(intent, signer, algorithm, directBindings);
  const key = signer.keys.find((entry) => entry.algorithm === algorithm);
  if (!key || !verifyPqcSignature(algorithm, bs58.decode(key.publicKey), bytes, signature)) {
    throw new Error("Invalid Multi-PQC signature proof");
  }
  return {
    authorizerAddress: signer.address,
    publicKey: key.publicKey,
    walletHash: signer.walletHash,
    algorithm,
    signature: bytesToHex(signature),
    ...(intent.role.kind === "pay" ? { inputSlot: intent.role.inputSlot } : {}),
  };
}
