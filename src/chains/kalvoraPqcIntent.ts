import { clone } from "@bufbuild/protobuf";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { decodeBase58Fast, encodeBase58Fast } from "./base58.js";
import { deserializeTransaction, isValidContractId, serializeTransaction, type SerializedTransaction } from "kalvora.js/native";
import {
  compareBytesUnsigned,
  deriveMerkleWalletAddress,
  deriveMultisigAddressV2,
  encodeCanonicalMultisigPolicy,
  evaluateMultisigPolicy,
  isCanonicalPqcPublicKey,
  isSupportedKeyAlgorithm,
  isWalletAddressBytes,
  MULTISIG_SALT_BYTES,
  policyAllowsMultisigExpiry,
  verifyDirectKeyBinding,
  verifyPqcSignature,
  verifyWalletMerkleProof,
  type MultisigPolicyInput,
} from "kalvora.js/wallet";
import {
  type ActivateWalletKeyTXN,
  type BaseTXN,
  type CoinTXN,
  type DirectKeyBinding,
  type MultisigPolicy,
  type MultisigSignature,
  type MultisigWalletRegistration,
  type PublicKey,
  type UpdateMultisigTXN,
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
  PqcMultisigContribution,
  PqcTransactionSignature,
} from "./kalvoraPqc.js";
import {
  decodePqcAddress,
  isPqcWalletHash,
  parsePqcWalletDescriptor,
  pqcSignatureByteLength,
  type PqcWalletDescriptor,
  type SupportedKeyAlgorithm,
} from "./kalvoraPqcFormat.js";

export type PqcTransactionRole =
  | { kind: "register" }
  | { kind: "sponsor-registration" }
  | { kind: "activate-key" }
  | { kind: "sponsor-activate-key" }
  | { kind: "update-keys" }
  | { kind: "sponsor-update-keys"; ownerPublicKey?: string }
  | { kind: "multisig-register" }
  | { kind: "sponsor-multisig-registration" }
  | { kind: "multisig-update"; currentPolicy?: MultisigPolicyInput }
  | { kind: "sponsor-multisig-update"; currentPolicy?: MultisigPolicyInput }
  | { kind: "pay"; inputSlot: number }
  | { kind: "multisig-pay"; inputSlot: number; policy?: MultisigPolicyInput };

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

const isMultisigMemberRole = (kind: PqcTransactionRole["kind"]): boolean =>
  kind === "multisig-register" || kind === "multisig-update" || kind === "multisig-pay";

function walletAddress(bytes?: Uint8Array): string {
  if (!bytes || !isWalletAddressBytes(bytes)) throw new Error("Expected a canonical Kalvora wallet address");
  return encodeBase58Fast(bytes);
}

function assertBasePublicKeyEnvelope(key?: PublicKey): Uint8Array {
  if (!key || key.single.length || key.multi || key.smartContractAuth !== undefined ||
      key.governanceAuth !== undefined || key.parentContract !== undefined) {
    throw new Error("Expected a registered Kalvora wallet authorizer");
  }
  if (!key.walletAddress || !isWalletAddressBytes(key.walletAddress)) {
    throw new Error("Expected a canonical Kalvora wallet address");
  }
  return key.walletAddress;
}

function authorizer(key?: PublicKey): string {
  const raw = assertBasePublicKeyEnvelope(key);
  if (key!.multisigSignatures.length) {
    throw new Error("Expected a single 0x04 registered wallet authorizer");
  }
  return encodeBase58Fast(raw);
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

function assertValidExpiresAt(base: BaseTXN): { seconds: string; nanos: number } | null {
  const exp = base.expiresAt;
  if (!exp) return null;
  const ts = base.timestamp!;
  if (exp.seconds < 0n || !Number.isInteger(exp.nanos) || exp.nanos < 0 || exp.nanos > 999_999_999) {
    throw new Error("Invalid BaseTXN expiresAt timestamp");
  }
  if (exp.seconds < ts.seconds || (exp.seconds === ts.seconds && exp.nanos < ts.nanos)) {
    throw new Error("BaseTXN expiresAt must not precede base.timestamp");
  }
  return { seconds: exp.seconds.toString(), nanos: exp.nanos };
}

function reviewPolicyInput(policy: MultisigPolicyInput) {
  for (const tier of policy.tiers) {
    for (const addr of tier.memberAddresses) {
      if (!isWalletAddressBytes(addr)) {
        throw new Error("MultisigPolicy member address is not a canonical wallet address");
      }
    }
  }
  const canonicalBytes = encodeCanonicalMultisigPolicy(policy);
  const tiers = [...policy.tiers]
    .sort((a, b) => a.tierId - b.tierId)
    .map((tier) => ({
      tierId: tier.tierId,
      members: [...tier.memberAddresses].sort(compareBytesUnsigned).map((addr) => encodeBase58Fast(addr)),
    }));
  const combinations = policy.combinations.map((combo) => ({
    requirements: [...combo.requirements]
      .sort((a, b) => a.tierId - b.tierId)
      .map((req) => ({ tierId: req.tierId, required: req.required })),
  }));
  return { canonicalHex: bytesToHex(canonicalBytes), tiers, combinations };
}

function reviewProtoMultisigPolicy(proto?: MultisigPolicy) {
  if (!proto) throw new Error("Expected a MultisigPolicy");
  const policyInput: MultisigPolicyInput = {
    tiers: proto.tiers.map((tier) => ({
      tierId: tier.tierId,
      memberAddresses: tier.memberAddresses.map((addr) => addr),
    })),
    combinations: proto.combinations.map((combo) => ({
      requirements: combo.requirements.map((req) => ({
        tierId: req.tierId,
        required: req.required,
      })),
    })),
  };
  return { policyInput, ...reviewPolicyInput(policyInput) };
}

function inspectMultisigSignatures(sigs: readonly MultisigSignature[]) {
  if (sigs.length === 0) {
    throw new Error("Expected at least one MultisigSignature");
  }
  const rawAddresses: Uint8Array[] = [];
  const summary: { walletAddress: string; signatureAlgorithm: SupportedKeyAlgorithm; signatureLength: number }[] = [];
  for (let i = 0; i < sigs.length; i += 1) {
    const entry = sigs[i]!;
    if (!isWalletAddressBytes(entry.walletAddress)) {
      throw new Error("MultisigSignature walletAddress is not a canonical wallet address");
    }
    if (i > 0 && compareBytesUnsigned(sigs[i - 1]!.walletAddress, entry.walletAddress) >= 0) {
      throw new Error("MultisigSignature entries must be strictly sorted ascending by raw walletAddress with no duplicates");
    }
    if (!isSupportedKeyAlgorithm(entry.signatureAlgorithm)) {
      throw new Error("MultisigSignature requires a supported PQC signatureAlgorithm (1..9)");
    }
    if (entry.signature.length !== pqcSignatureByteLength(entry.signatureAlgorithm)) {
      throw new Error("MultisigSignature has invalid canonical signature length");
    }
    rawAddresses.push(entry.walletAddress);
    summary.push({
      walletAddress: encodeBase58Fast(entry.walletAddress),
      signatureAlgorithm: entry.signatureAlgorithm,
      signatureLength: entry.signature.length,
    });
  }
  return { rawAddresses, summary };
}

function reviewSponsorHeader(base: BaseTXN, owner: string) {
  const payer = base.feePayer;
  if (!payer || payer.signature.length || payer.nonce <= 0n || !isSupportedKeyAlgorithm(payer.signatureAlgorithm)) {
    throw new Error("Expected an unsigned FeePayer sponsor with positive nonce and supported signatureAlgorithm");
  }
  const sponsor = authorizer(payer.publicKey);
  if (sponsor === owner) throw new Error("Sponsor must differ from the owner");
  return { sponsor, payer };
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
  const publicKey = encodeBase58Fast(entry.rawPublicKey);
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
      envelope.type !== "kal_txn.MultisigWalletRegistration" &&
      envelope.type !== "kal_txn.UpdateMultisigTXN" &&
      envelope.type !== "kal_txn.CoinTXN") {
    throw new Error("Unsupported Multi-PQC transaction type");
  }
  const tx = deserializeTransaction(envelope) as
    | WalletRegistration
    | ActivateWalletKeyTXN
    | UpdateWalletKeysTXN
    | MultisigWalletRegistration
    | UpdateMultisigTXN
    | CoinTXN;
  if (serializeTransaction(tx).data !== envelope.data) throw new Error("Expected canonical protobuf encoding");
  rejectUnknownFields(tx);
  const base = tx.base;
  if (!base?.timestamp || base.hash !== undefined) {
    throw new Error("Invalid Multi-PQC transaction envelope");
  }
  const expiresAtSummary = assertValidExpiresAt(base);
  assertTransactionTimeWindow(base, new Date(), context);
  amountParts(base.feeAmount);
  if (base.interfaceFee !== undefined) amountParts(base.interfaceFee);
  const rawOwnerAddress = assertBasePublicKeyEnvelope(base.publicKey);
  const owner = encodeBase58Fast(rawOwnerAddress);
  const terms = {
    chainId: bytesToHex(base.chainId),
    owner,
    timestamp: { seconds: base.timestamp.seconds.toString(), nanos: base.timestamp.nanos },
    expiresAt: expiresAtSummary,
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
    if (base.expiresAt) throw new Error("WalletRegistration cannot carry BaseTXN.expiresAt");
    if (role.kind !== "register" && role.kind !== "sponsor-registration") {
      throw new Error("Expected registration role");
    }
    authorizer(base.publicKey);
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
        publicKey: encodeBase58Fast(initialKey.rawPublicKey),
        leafSalt: bytesToHex(multiPqc.leafSalt),
        leafIndex: multiPqc.leafIndex,
      },
    };
    if (role.kind === "sponsor-registration") {
      const { sponsor, payer } = reviewSponsorHeader(base, owner);
      if (!base.signature || !verifyPqcSignature(initialKey.algorithm, initialKey.rawPublicKey, ownerBytes, base.signature)) {
        throw new Error("Expected a valid owner proof before sponsoring Multi-PQC registration");
      }
      return {
        tx,
        bytes: getSponsorSigningBytes(tx, context),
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
    if (base.expiresAt) throw new Error("ActivateWalletKeyTXN cannot carry BaseTXN.expiresAt");
    if (role.kind !== "activate-key" && role.kind !== "sponsor-activate-key") {
      throw new Error("Expected activate-key or sponsor-activate-key role");
    }
    authorizer(base.publicKey);
    if (base.nonce <= 0n) {
      throw new Error("Expected positive nonce for Multi-PQC key activation");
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
    const ownerBytes = getTransactionSigningBytes(tx, context);
    const activation = {
      ...terms,
      key: {
        algorithm: key.algorithm,
        publicKey: encodeBase58Fast(key.rawPublicKey),
        leafSalt: bytesToHex(tx.leafSalt),
        leafIndex: tx.leafIndex,
      },
      merkleProof: tx.merkleProof.map(bytesToHex),
    };
    if (role.kind === "sponsor-activate-key") {
      const { sponsor, payer } = reviewSponsorHeader(base, owner);
      if (!base.signature || !verifyPqcSignature(key.algorithm, key.rawPublicKey, ownerBytes, base.signature)) {
        throw new Error("Expected a valid owner proof before sponsoring ActivateWalletKeyTXN");
      }
      return {
        tx,
        bytes: getSponsorSigningBytes(tx, context),
        signer: sponsor,
        algorithm: payer.signatureAlgorithm as SupportedKeyAlgorithm,
        pendingBindings: [] as readonly PendingDirectBinding[],
        review: {
          ...activation,
          kind: role.kind,
          sponsor,
          sponsorNonce: payer.nonce.toString(),
          sponsorAlgorithm: payer.signatureAlgorithm,
        },
      };
    }
    if (base.signature !== undefined || base.feePayer) {
      throw new Error("Expected unsigned Multi-PQC key activation");
    }
    return {
      tx,
      bytes: ownerBytes,
      signer: owner,
      algorithm: key.algorithm as SupportedKeyAlgorithm,
      pendingBindings: [] as readonly PendingDirectBinding[],
      review: { ...activation, kind: role.kind },
    };
  }

  if (tx.$typeName === "kal_txn.UpdateWalletKeysTXN") {
    if (base.expiresAt) throw new Error("UpdateWalletKeysTXN cannot carry BaseTXN.expiresAt");
    if (role.kind !== "update-keys" && role.kind !== "sponsor-update-keys") {
      throw new Error("Expected update-keys or sponsor-update-keys role");
    }
    authorizer(base.publicKey);
    if (base.nonce <= 0n) {
      throw new Error("Expected positive nonce for Multi-PQC key update");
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
    const seenAlgorithms = new Set<number>();
    const pendingBindings: PendingDirectBinding[] = [];
    const allowPending = role.kind === "update-keys" && options.allowPendingDirectBindings === true;

    const addKeys = tx.addKeys.map((binding, index) => {
      const reviewed = reviewDirectBinding(
        binding, "addKeys", index, seenAlgorithms, base.chainId, rawOwnerAddress, base.nonce, allowPending,
      );
      if (reviewed.pending) pendingBindings.push(reviewed.pending);
      return reviewed.summary;
    });
    const rotateKeys = tx.rotateKeys.map((binding, index) => {
      const reviewed = reviewDirectBinding(
        binding, "rotateKeys", index, seenAlgorithms, base.chainId, rawOwnerAddress, base.nonce, allowPending,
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

    const ownerBytes = getTransactionSigningBytes(tx, context);
    const updateSummary = {
      ...terms,
      signatureAlgorithm: base.signatureAlgorithm,
      newMerkleRoot: tx.newMerkleRoot === undefined ? null : bytesToHex(tx.newMerkleRoot),
      clearMerkleRoot: tx.clearMerkleRoot,
      addKeys,
      rotateKeys,
      removeAlgorithms,
    };
    if (role.kind === "sponsor-update-keys") {
      const { sponsor, payer } = reviewSponsorHeader(base, owner);
      const ownerAlgo = base.signatureAlgorithm as SupportedKeyAlgorithm;
      if (!base.signature || base.signature.length !== pqcSignatureByteLength(ownerAlgo)) {
        throw new Error("Expected a valid owner signature before sponsoring UpdateWalletKeysTXN");
      }
      if (role.ownerPublicKey !== undefined) {
        const ownerRawPk = decodeBase58Fast(role.ownerPublicKey);
        if (!isCanonicalPqcPublicKey(ownerAlgo, ownerRawPk) ||
            !verifyPqcSignature(ownerAlgo, ownerRawPk, ownerBytes, base.signature)) {
          throw new Error("Owner signature failed verification for sponsored UpdateWalletKeysTXN");
        }
      }
      return {
        tx,
        bytes: getSponsorSigningBytes(tx, context),
        signer: sponsor,
        algorithm: payer.signatureAlgorithm as SupportedKeyAlgorithm,
        pendingBindings: [] as readonly PendingDirectBinding[],
        review: {
          ...updateSummary,
          kind: role.kind,
          sponsor,
          sponsorNonce: payer.nonce.toString(),
          sponsorAlgorithm: payer.signatureAlgorithm,
        },
      };
    }
    if (base.signature !== undefined || base.feePayer) {
      throw new Error("Expected unsigned Multi-PQC key update");
    }
    return {
      tx,
      bytes: ownerBytes,
      signer: owner,
      algorithm: base.signatureAlgorithm as SupportedKeyAlgorithm,
      pendingBindings,
      review: { ...updateSummary, kind: role.kind },
    };
  }

  if (tx.$typeName === "kal_txn.MultisigWalletRegistration") {
    if (role.kind !== "multisig-register" && role.kind !== "sponsor-multisig-registration") {
      throw new Error("Expected multisig-register or sponsor-multisig-registration role");
    }
    if (base.nonce !== 1n || base.signatureAlgorithm !== 0 || base.signature !== undefined) {
      throw new Error("Expected fresh 0x05 MultisigWalletRegistration with nonce 1 and KEY_ALGO_UNSPECIFIED");
    }
    if (!isPqcWalletHash(tx.walletHash) || tx.salt.length !== MULTISIG_SALT_BYTES) {
      throw new Error("MultisigWalletRegistration requires valid walletHash (1..11) and 32-byte salt");
    }
    const { policyInput, canonicalHex, tiers, combinations } = reviewProtoMultisigPolicy(tx.policy);
    if (walletAddress(deriveMultisigAddressV2(policyInput, tx.salt, tx.walletHash)) !== owner) {
      throw new Error("MultisigWalletRegistration policy, salt, and walletHash do not derive the owner address");
    }
    const ownerBytes = getTransactionSigningBytes(tx, context);
    const registration = {
      ...terms,
      walletHash: tx.walletHash,
      salt: bytesToHex(tx.salt),
      canonicalPolicyHex: canonicalHex,
      policy: { tiers, combinations },
    };
    if (role.kind === "sponsor-multisig-registration") {
      const sigs = inspectMultisigSignatures(base.publicKey!.multisigSignatures);
      const evaluation = evaluateMultisigPolicy(policyInput, sigs.rawAddresses);
      if (!evaluation.satisfied) {
        throw new Error("MultisigWalletRegistration signatures do not satisfy any policy combination");
      }
      if (base.expiresAt && !evaluation.qualifiesForExpiry) {
        throw new Error("BaseTXN.expiresAt requires >= 2 valid signers and a satisfied >= 2-signer combination (M6b)");
      }
      const { sponsor, payer } = reviewSponsorHeader(base, owner);
      return {
        tx,
        bytes: getSponsorSigningBytes(tx, context),
        signer: sponsor,
        algorithm: payer.signatureAlgorithm as SupportedKeyAlgorithm,
        pendingBindings: [] as readonly PendingDirectBinding[],
        review: {
          ...registration,
          kind: role.kind,
          multisigSignatures: sigs.summary,
          sponsor,
          sponsorNonce: payer.nonce.toString(),
          sponsorAlgorithm: payer.signatureAlgorithm,
        },
      };
    }
    if (base.publicKey!.multisigSignatures.length || base.feePayer) {
      throw new Error("Expected unsigned MultisigWalletRegistration draft");
    }
    if (base.expiresAt && !policyAllowsMultisigExpiry(policyInput)) {
      throw new Error("MultisigPolicy has no >= 2-signer combination eligible for BaseTXN.expiresAt (M6b)");
    }
    return {
      tx,
      bytes: ownerBytes,
      signer: owner,
      algorithm: 0 as const,
      policy: policyInput,
      pendingBindings: [] as readonly PendingDirectBinding[],
      review: { ...registration, kind: role.kind },
    };
  }

  if (tx.$typeName === "kal_txn.UpdateMultisigTXN") {
    if (role.kind !== "multisig-update" && role.kind !== "sponsor-multisig-update") {
      throw new Error("Expected multisig-update or sponsor-multisig-update role");
    }
    if (base.nonce <= 0n || base.signatureAlgorithm !== 0 || base.signature !== undefined) {
      throw new Error("Expected 0x05 UpdateMultisigTXN with positive nonce and KEY_ALGO_UNSPECIFIED");
    }
    const nextPolicy = reviewProtoMultisigPolicy(tx.policy);
    const currentPolicySummary = role.currentPolicy ? reviewPolicyInput(role.currentPolicy) : null;
    if (base.expiresAt) {
      if (!role.currentPolicy) {
        throw new Error("Explicit BaseTXN.expiresAt on UpdateMultisigTXN requires role.currentPolicy to verify M6b eligibility");
      }
      if (!policyAllowsMultisigExpiry(role.currentPolicy)) {
        throw new Error("Current MultisigPolicy has no >= 2-signer combination eligible for BaseTXN.expiresAt (M6b)");
      }
    }
    const ownerBytes = getTransactionSigningBytes(tx, context);
    const update = {
      ...terms,
      newPolicy: {
        canonicalPolicyHex: nextPolicy.canonicalHex,
        tiers: nextPolicy.tiers,
        combinations: nextPolicy.combinations,
      },
      ...(currentPolicySummary === null ? {} : {
        currentPolicy: {
          canonicalPolicyHex: currentPolicySummary.canonicalHex,
          tiers: currentPolicySummary.tiers,
          combinations: currentPolicySummary.combinations,
        },
      }),
    };
    if (role.kind === "sponsor-multisig-update") {
      const sigs = inspectMultisigSignatures(base.publicKey!.multisigSignatures);
      if (role.currentPolicy) {
        const evaluation = evaluateMultisigPolicy(role.currentPolicy, sigs.rawAddresses);
        if (!evaluation.satisfied) {
          throw new Error("UpdateMultisigTXN signatures do not satisfy the current policy");
        }
        if (base.expiresAt && !evaluation.qualifiesForExpiry) {
          throw new Error("BaseTXN.expiresAt requires >= 2 valid signers and a satisfied >= 2-signer combination (M6b)");
        }
      }
      const { sponsor, payer } = reviewSponsorHeader(base, owner);
      return {
        tx,
        bytes: getSponsorSigningBytes(tx, context),
        signer: sponsor,
        algorithm: payer.signatureAlgorithm as SupportedKeyAlgorithm,
        pendingBindings: [] as readonly PendingDirectBinding[],
        review: {
          ...update,
          kind: role.kind,
          multisigSignatures: sigs.summary,
          sponsor,
          sponsorNonce: payer.nonce.toString(),
          sponsorAlgorithm: payer.signatureAlgorithm,
        },
      };
    }
    if (base.publicKey!.multisigSignatures.length || base.feePayer) {
      throw new Error("Expected unsigned UpdateMultisigTXN draft");
    }
    return {
      tx,
      bytes: ownerBytes,
      signer: owner,
      algorithm: 0 as const,
      ...(role.currentPolicy ? { policy: role.currentPolicy } : {}),
      pendingBindings: [] as readonly PendingDirectBinding[],
      review: { ...update, kind: role.kind },
    };
  }

  const auth = tx.auth;
  if ((role.kind !== "pay" && role.kind !== "multisig-pay") ||
      !Number.isSafeInteger(role.inputSlot) || !auth ||
      base.signature !== undefined || base.publicKey!.multisigSignatures.length > 0 ||
      base.feePayer || auth.signature.length || auth.allowanceAddress.length ||
      auth.allowanceNonce.length || !tx.outputTransfers.length || !auth.publicKey[role.inputSlot]) {
    throw new Error("Expected an unsigned wallet payment with a selected input");
  }
  if (auth.publicKey.length !== tx.inputTransfers.length ||
      auth.nonce.length !== tx.inputTransfers.length ||
      auth.signatureAlgorithm.length !== tx.inputTransfers.length) {
    throw new Error("Expected one authorization key, nonce, and signatureAlgorithm for every reviewed Coin input");
  }
  let hasMultisigInput = false;
  for (let i = 0; i < auth.publicKey.length; i += 1) {
    const algo = auth.signatureAlgorithm[i]!;
    if (algo === 0) {
      hasMultisigInput = true;
    } else if (!isSupportedKeyAlgorithm(algo)) {
      throw new Error("Expected signatureAlgorithm 0 (multisig) or 1..9 for every reviewed Coin input");
    }
    assertBasePublicKeyEnvelope(auth.publicKey[i]);
    if (auth.publicKey[i]!.multisigSignatures.length) {
      throw new Error("Expected unsigned Coin input authorizer");
    }
  }
  if (base.expiresAt && !hasMultisigInput) {
    throw new Error("CoinTXN without a 0x05 multisig input cannot carry BaseTXN.expiresAt (M6b)");
  }
  const paymentBytes = getTransactionSigningBytes(tx, context);
  const inputs = tx.inputTransfers.map((input, index) => {
    if (input.index !== BigInt(index) || !auth.nonce[index]) throw new Error("Invalid Coin input index or nonce");
    return {
      address: authorizer(auth.publicKey[index]),
      algorithm: auth.signatureAlgorithm[index]!,
      nonce: auth.nonce[index].toString(),
      amount: input.amount,
      feePercent: input.feePercent,
      contractFeePercent: input.contractFeePercent ?? null,
    };
  });
  const selectedInput = inputs[role.inputSlot];
  if (!selectedInput || inputs[0]?.address !== owner) throw new Error("Invalid Coin owner or signer");
  if (role.kind === "pay" && !isSupportedKeyAlgorithm(selectedInput.algorithm)) {
    throw new Error("Selected Coin pay input must specify a supported 0x04 KeyAlgorithm (1..9)");
  }
  let reviewedPolicySummary: ReturnType<typeof reviewPolicyInput> | null = null;
  if (role.kind === "multisig-pay") {
    if (selectedInput.algorithm !== 0) {
      throw new Error("Selected Coin multisig-pay input must have auth.signatureAlgorithm[inputSlot] === 0");
    }
    if (role.policy) {
      reviewedPolicySummary = reviewPolicyInput(role.policy);
      if (base.expiresAt && !policyAllowsMultisigExpiry(role.policy)) {
        throw new Error("MultisigPolicy has no >= 2-signer combination eligible for BaseTXN.expiresAt (M6b)");
      }
    } else if (base.expiresAt) {
      throw new Error("Explicit BaseTXN.expiresAt on multisig-pay requires role.policy to verify M6b eligibility");
    }
  }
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
    algorithm: selectedInput.algorithm === 0 ? (0 as const) : (selectedInput.algorithm as SupportedKeyAlgorithm),
    ...(role.kind === "multisig-pay" && role.policy ? { policy: role.policy } : {}),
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
      ...(reviewedPolicySummary === null ? {} : {
        policy: {
          canonicalPolicyHex: reviewedPolicySummary.canonicalHex,
          tiers: reviewedPolicySummary.tiers,
          combinations: reviewedPolicySummary.combinations,
        },
      }),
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
  if (isMultisigMemberRole(intent.role.kind)) {
    throw new Error("Use sign-multisig / validatedPqcMultisigBytes for 0x05 multisig intents");
  }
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
          rawPublicKey: decodeBase58Fast(k.publicKey),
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

/** Re-validates a reviewed 0x05 multisig intent and returns the exact canonical signing preimage. */
export function validatedPqcMultisigBytes(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  algorithm: SupportedKeyAlgorithm,
): Uint8Array {
  if (!isMultisigMemberRole(intent.role.kind)) {
    throw new Error("Expected a 0x05 multisig transaction role");
  }
  const descriptor = parsePqcWalletDescriptor(signer);
  if (!descriptor.keys.some((entry) => entry.algorithm === algorithm)) {
    throw new Error("The selected signing algorithm is not in the enrolled Multi-PQC descriptor");
  }
  const result = inspect(intent.transaction, intent.context, intent.role);
  if (result.algorithm !== 0 ||
      intent.signingDigest !== bytesToHex(sha256(result.bytes)) ||
      JSON.stringify(intent.review) !== JSON.stringify(result.review)) {
    throw new Error("Transaction differs from the reviewed 0x05 multisig intent");
  }
  const policy = "policy" in result ? result.policy : undefined;
  if (policy && !policy.tiers.some((tier) => tier.memberAddresses.some((addr) => encodeBase58Fast(addr) === descriptor.address))) {
    throw new Error("Multi-PQC wallet is not a member of the reviewed multisig policy");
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

/** For SDK SigningDraft.attach() on single 0x04 or FeePayer transactions. Registration sponsors countersign after the owner's proof. */
export function pqcDraftProof(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  proof: PqcTransactionSignature | Uint8Array,
  explicitAlgorithm?: SupportedKeyAlgorithm,
): DetachedTransactionProof {
  if (intent.role.kind === "sponsor-registration" ||
      intent.role.kind === "sponsor-activate-key" ||
      intent.role.kind === "sponsor-update-keys" ||
      intent.role.kind === "sponsor-multisig-registration" ||
      intent.role.kind === "sponsor-multisig-update") {
    throw new Error("A sponsor proof belongs in base.feePayer");
  }
  if (isMultisigMemberRole(intent.role.kind)) {
    throw new Error("Use pqcMultisigDraftProof for 0x05 multisig member contributions");
  }
  const algorithm = proof instanceof Uint8Array ? explicitAlgorithm : proof.algorithm;
  if (!isSupportedKeyAlgorithm(algorithm)) {
    throw new Error("Expected a supported Multi-PQC signing algorithm");
  }
  const signature = proof instanceof Uint8Array ? proof : proof.signature;
  const directBindings = proof instanceof Uint8Array ? undefined : proof.directBindings;
  const bytes = validatedPqcTransactionBytes(intent, signer, algorithm, directBindings);
  const key = signer.keys.find((entry) => entry.algorithm === algorithm);
  if (!key || !verifyPqcSignature(algorithm, decodeBase58Fast(key.publicKey), bytes, signature)) {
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

/** For SDK SigningDraft.attach() on 0x05 Tiered Multisig member contributions. */
export function pqcMultisigDraftProof(
  intent: ReviewedPqcTransaction,
  signer: PqcWalletDescriptor,
  contribution: PqcMultisigContribution,
): DetachedTransactionProof {
  if (!isMultisigMemberRole(intent.role.kind)) {
    throw new Error("pqcMultisigDraftProof requires a 0x05 multisig intent");
  }
  const descriptor = parsePqcWalletDescriptor(signer);
  decodePqcAddress(encodeBase58Fast(contribution.walletAddress), descriptor.walletHash);
  if (encodeBase58Fast(contribution.walletAddress) !== descriptor.address) {
    throw new Error("Multisig contribution walletAddress does not match signer descriptor");
  }
  const bytes = validatedPqcMultisigBytes(intent, descriptor, contribution.signatureAlgorithm);
  const key = descriptor.keys.find((entry) => entry.algorithm === contribution.signatureAlgorithm);
  if (!key || !verifyPqcSignature(contribution.signatureAlgorithm, decodeBase58Fast(key.publicKey), bytes, contribution.signature)) {
    throw new Error("Invalid Multi-PQC multisig signature contribution");
  }
  const authorizerAddress = intent.role.kind === "multisig-pay"
    ? (intent.review as { inputs: readonly { address: string }[] }).inputs[intent.role.inputSlot]!.address
    : (intent.review as { owner: string }).owner;
  return {
    authorizerAddress,
    signerAddress: descriptor.address,
    publicKey: key.publicKey,
    walletHash: descriptor.walletHash,
    algorithm: contribution.signatureAlgorithm,
    signature: bytesToHex(contribution.signature),
    ...(intent.role.kind === "multisig-pay" ? { inputSlot: intent.role.inputSlot } : {}),
  };
}
