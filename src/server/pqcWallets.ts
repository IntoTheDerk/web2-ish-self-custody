import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { decodeBase58Fast, encodeBase58Fast } from "../chains/base58.js";
import {
  parsePqcVault,
  parsePqcWalletDescriptor,
  pqcSignatureByteLength,
  samePqcWalletDescriptor,
  type PqcVault,
  type PqcWalletDescriptor,
  type SupportedKeyAlgorithm,
} from "../chains/kalvoraPqcFormat.js";
import { pqcEnrollmentMessage, pqcVaultDigest, type PqcEnrollmentChallenge } from "../pqcEnrollment.js";
import { verifyAccountSignature } from "./accountChangeSignature.js";
import { IdentityError } from "./errors.js";
import { assertUuid, requestNow } from "./records.js";
import { integerColumn, requireSingleRow, type SqlDriver } from "./sql.js";
import type { AuthenticatedIdentity, PqcWalletOptions, RequestContext, ResolvedIdentityServiceConfig } from "./types.js";

export type StoredPqcWallet = Readonly<{
  descriptor: PqcWalletDescriptor;
  vault: PqcVault | null;
  revision: number;
}>;

export type PqcEnrollmentRequest = Readonly<{
  descriptor: PqcWalletDescriptor;
  enrollmentAlgorithm: SupportedKeyAlgorithm;
  expectedRevision: number;
  vaultDigest: string | null;
}>;

export type PqcEnrollmentProofs = Readonly<{
  challengeId: string;
  accountSignature: string;
  pqcSignature: string;
  vault: PqcVault | null;
}>;

export interface PqcWalletService {
  challenge(token: string, input: PqcEnrollmentRequest, context?: RequestContext): Promise<PqcEnrollmentChallenge>;
  save(token: string, input: PqcEnrollmentProofs, context?: RequestContext): Promise<StoredPqcWallet>;
  get(token: string, address: string, context?: RequestContext): Promise<StoredPqcWallet>;
  list(token: string, after?: string, context?: RequestContext): Promise<readonly Omit<StoredPqcWallet, "vault">[]>;
}

const invalid = () => new IdentityError("Invalid Multi-PQC wallet enrollment.", "invalid-request");
const conflict = () => new IdentityError("The wallet revision or enrollment challenge changed.", "wallet-conflict");
const addressText = /^[1-9A-HJ-NP-Za-km-z]{32,1554}$/u;

function checkedDescriptor(value: unknown): PqcWalletDescriptor {
  try { return parsePqcWalletDescriptor(value); } catch { throw invalid(); }
}

function checkedVault(value: unknown): PqcVault | null {
  if (value === null) return null;
  try { return parsePqcVault(value); } catch { throw invalid(); }
}

export function pqcWalletOperations(
  sql: SqlDriver,
  config: ResolvedIdentityServiceConfig,
  options: PqcWalletOptions,
  verifySession: (token: string, context?: RequestContext) => Promise<AuthenticatedIdentity>,
): PqcWalletService {
  const p = config.tablePrefix;
  const { deploymentId } = options;
  const authenticate = async (token: string, context?: RequestContext) => {
    const identity = await verifySession(token, context);
    if (identity.account.status !== "active") throw new IdentityError("Account is unavailable.", "account-not-found");
    return identity;
  };
  const requireWrites = () => {
    if (options.allowWrites === false) throw new IdentityError("Multi-PQC wallet enrollment is closed.", "invalid-request");
  };
  return {
    async challenge(token, input, context) {
      requireWrites();
      const identity = await authenticate(token, context);
      const descriptor = checkedDescriptor(input.descriptor);
      if (input.vaultDigest !== null && options.storeVault !== true) throw invalid();
      const challenge: PqcEnrollmentChallenge = Object.freeze({
        accountId: identity.account.id,
        serviceProfileId: config.serviceProfileId,
        deploymentId,
        enrollmentAlgorithm: input.enrollmentAlgorithm,
        descriptor,
        expectedRevision: input.expectedRevision,
        vaultDigest: input.vaultDigest,
        challengeId: globalThis.crypto.randomUUID(),
        expiresAt: new Date((context?.now?.getTime() ?? Date.now()) + config.challengeTtlSeconds * 1000).toISOString(),
      });
      try { pqcEnrollmentMessage(challenge); } catch { throw invalid(); }
      await sql.query(`INSERT INTO ${p}_pqc_challenges (session_id, deployment_id, challenge_id, challenge, expires_at)
        VALUES ($1, $2, $3, $4::jsonb, $5)
        ON CONFLICT (session_id, deployment_id) DO UPDATE SET challenge_id = EXCLUDED.challenge_id,
          challenge = EXCLUDED.challenge, expires_at = EXCLUDED.expires_at`,
      [identity.session.id, deploymentId, challenge.challengeId, JSON.stringify(challenge), challenge.expiresAt]);
      return challenge;
    },
    async save(token, input, context) {
      requireWrites();
      const identity = await authenticate(token, context);
      const id = assertUuid(input.challengeId, "challenge-not-found");
      const now = requestNow(context);
      const row = requireSingleRow(await sql.query(`SELECT challenge FROM ${p}_pqc_challenges
        WHERE session_id = $1 AND deployment_id = $2 AND challenge_id = $3 AND expires_at > COALESCE($4::timestamptz, now())`,
      [identity.session.id, deploymentId, id, now]), conflict);
      const challenge = row["challenge"] as PqcEnrollmentChallenge;
      const d = checkedDescriptor(challenge.descriptor);
      const vault = checkedVault(input.vault);
      if (challenge.serviceProfileId !== config.serviceProfileId ||
          challenge.accountId !== identity.account.id ||
          challenge.deploymentId !== deploymentId ||
          challenge.challengeId !== id ||
          (vault !== null && (options.storeVault !== true || vault.accountId !== identity.account.id ||
            !samePqcWalletDescriptor(vault.descriptor, d))) ||
          pqcVaultDigest(vault) !== challenge.vaultDigest) {
        throw invalid();
      }

      const message = pqcEnrollmentMessage(challenge);
      const primary = identity.wallets.find((wallet) => wallet.isPrimary);
      if (!primary || primary.curve !== config.profile.curve ||
          !verifyAccountSignature(config.profile.curve, config.profile.codec.decodePublicKey(primary.publicKey), message, input.accountSignature)) {
        throw new IdentityError("The account enrollment signature is invalid.", "invalid-signature");
      }

      // The optional chain peer loads only for an authorized Multi-PQC write.
      const sdk = await import("kalvora.js/wallet");
      const enrollmentKey = d.keys.find((entry) => entry.algorithm === challenge.enrollmentAlgorithm);
      if (!enrollmentKey) throw invalid();
      let treeMatches = false;
      try {
        const tree = sdk.buildWalletMerkleTree(d.keys.map((entry) => ({
          algorithm: entry.algorithm,
          rawPublicKey: decodeBase58Fast(entry.publicKey),
          leafSalt: hexToBytes(entry.leafSalt),
        })));
        const derivedAddress = encodeBase58Fast(sdk.deriveMerkleWalletAddress(tree.root, d.walletHash));
        treeMatches = bytesToHex(tree.root) === d.merkleRoot &&
          derivedAddress === d.address &&
          tree.leaves.length === d.keys.length &&
          tree.leaves.every((leaf, index) => {
            const expectedLeaf = d.keys[index];
            return expectedLeaf !== undefined &&
              leaf.algorithm === expectedLeaf.algorithm &&
              leaf.leafIndex === expectedLeaf.leafIndex &&
              bytesToHex(leaf.leafSalt) === expectedLeaf.leafSalt &&
              encodeBase58Fast(leaf.rawPublicKey) === expectedLeaf.publicKey;
          });
      } catch { /* Invalid key, root, or hash cannot name a registered Multi-PQC wallet. */ }
      if (!treeMatches) {
        throw new IdentityError("PQC keys do not match the proposed Merkle root and address.", "invalid-address");
      }

      const expectedSigHexLength = 2 * pqcSignatureByteLength(challenge.enrollmentAlgorithm);
      if (typeof input.pqcSignature !== "string" ||
          input.pqcSignature.length !== expectedSigHexLength ||
          !/^[0-9a-f]+$/u.test(input.pqcSignature) ||
          !sdk.verifyPqcSignature(
            challenge.enrollmentAlgorithm,
            decodeBase58Fast(enrollmentKey.publicKey),
            message,
            hexToBytes(input.pqcSignature),
          )) {
        throw new IdentityError("The PQC wallet enrollment signature is invalid.", "invalid-signature");
      }

      const result = await sql.query(`WITH acct AS MATERIALIZED (
          SELECT id FROM ${p}_accounts WHERE id = $1 AND service_profile_id = $2 AND status = 'active' FOR SHARE
        ), signer AS MATERIALIZED (
          SELECT w.account_id FROM ${p}_account_wallets w JOIN acct ON acct.id = w.account_id
          WHERE w.is_primary AND w.public_key = $3 FOR SHARE OF w
        ), caller AS MATERIALIZED (
          SELECT s.id FROM ${p}_sessions s JOIN signer ON signer.account_id = s.account_id WHERE s.id = $4
          AND s.revoked_at IS NULL AND s.expires_at > COALESCE($5::timestamptz, now()) FOR SHARE OF s
        ), used AS (
          DELETE FROM ${p}_pqc_challenges c USING caller WHERE c.session_id = caller.id AND c.deployment_id = $6
          AND c.challenge_id = $7 AND c.expires_at > COALESCE($5::timestamptz, now()) RETURNING c.session_id
        ), added AS (
          INSERT INTO ${p}_pqc_wallets (account_id, deployment_id, address, descriptor, vault, revision)
          SELECT $1, $6, $8, $9::jsonb, $10::jsonb, 1 FROM used WHERE $11::int = 0
          ON CONFLICT DO NOTHING RETURNING revision
        ), updated AS (
          UPDATE ${p}_pqc_wallets SET vault = $10::jsonb, revision = revision + 1 FROM used
          WHERE account_id = $1 AND deployment_id = $6 AND address = $8 AND descriptor = $9::jsonb
            AND revision = $11 AND (vault IS NULL OR $10::jsonb IS NOT NULL) RETURNING revision
        ), saved AS (SELECT revision FROM added UNION ALL SELECT revision FROM updated),
        logged AS (
          INSERT INTO ${p}_audit_events (account_id, action, metadata)
          SELECT $1, 'wallet.pqc-save', jsonb_build_object('revision', revision) FROM saved
        ) SELECT revision FROM saved`, [
        identity.account.id,
        config.serviceProfileId,
        primary.publicKey,
        identity.session.id,
        now,
        deploymentId,
        id,
        d.address,
        JSON.stringify(d),
        vault === null ? null : JSON.stringify(vault),
        challenge.expectedRevision,
      ]);
      return { descriptor: d, vault, revision: integerColumn(requireSingleRow(result, conflict), "revision") };
    },
    async get(token, address, context) {
      const { account } = await authenticate(token, context);
      if (typeof address !== "string" || !addressText.test(address)) throw invalid();
      const row = requireSingleRow(await sql.query(`SELECT descriptor, vault, revision FROM ${p}_pqc_wallets
        WHERE account_id = $1 AND deployment_id = $2 AND address = $3`, [account.id, deploymentId, address]),
      () => new IdentityError("Multi-PQC wallet is unavailable.", "account-not-found"));
      return {
        descriptor: checkedDescriptor(row["descriptor"]),
        vault: checkedVault(row["vault"]),
        revision: integerColumn(row, "revision"),
      };
    },
    async list(token, after, context) {
      const { account } = await authenticate(token, context);
      if (after !== undefined && (typeof after !== "string" || !addressText.test(after))) throw invalid();
      const rows = await sql.query(`SELECT descriptor, revision FROM ${p}_pqc_wallets
        WHERE account_id = $1 AND deployment_id = $2 AND address > $3 ORDER BY address LIMIT 50`,
      [account.id, deploymentId, after ?? ""]);
      return rows.map((row) => ({
        descriptor: checkedDescriptor(row["descriptor"]),
        revision: integerColumn(row, "revision"),
      }));
    },
  };
}
