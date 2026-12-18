import { bytesToHex } from "@noble/hashes/utils.js";
import { falcon1024padded } from "@noble/post-quantum/falcon.js";
import { PqcWallet, KEY_ALGORITHM } from "kalvora.js/wallet";
import type { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildFalconAccountChangeMessage, type AccountChangeAction } from "../../src/accountChange.js";
import { PQC_HD_SCHEME, type PqcWalletDescriptor } from "../../src/chains/kalvoraPqcFormat.js";
import { generateFalconRecoverySeed, signInFalcon1024ExternalSalt as profile, withFalconRecoveryKey } from "../../src/falconAccount.js";
import { pqcEnrollmentMessage } from "../../src/pqcEnrollment.js";
import { createIdentityService, pgDriver, type IdentityService } from "../../src/server/public.js";

declare const process: { readonly env: Readonly<Record<string, string | undefined>> };
const url = process.env["W2SC_TEST_DATABASE_URL"];
const prefix = `fr_${crypto.randomUUID().replaceAll("-", "").slice(0, 10)}`;
const binding = { serviceProfileId: "falcon.accounts", applicationId: "test-client", networkId: "kal_proto" };
const deploymentId = "65".repeat(32);
const username = "ada@example.test";
const encoder = new TextEncoder();
let client: Client;
let service: IdentityService;

function newCredential() {
  const key = falcon1024padded.keygen();
  const publicKey = profile.codec.encodePublicKey(key.publicKey);
  return {
    enrolled: { publicKey, address: profile.codec.encodeAddress(key.publicKey) },
    principal: `key:${publicKey}`,
    sign: (message: string | Uint8Array) => bytesToHex(falcon1024padded.sign(
      typeof message === "string" ? encoder.encode(message) : message, key.secretKey,
    )),
    clear: () => key.secretKey.fill(0),
  };
}

async function change(action: AccountChangeAction, authorizer: string, subject: string) {
  const challenge = await service.createChallenge(username, "rotation");
  const message = buildFalconAccountChangeMessage({
    ...binding, action, authorizer, subject, usernameNormalized: challenge.usernameNormalized,
    nonceHex: challenge.message.split("\n")[6]!, expiresAt: challenge.expiresAt,
  });
  return { id: challenge.id, message };
}

describe.skipIf(!url)("Falcon account authority on PostgreSQL", () => {
  beforeAll(async () => {
    const { Client: PgClient } = await import("pg");
    client = new PgClient({ connectionString: url! });
    await client.connect();
    service = createIdentityService(pgDriver(client), {
      ...binding, tablePrefix: prefix, profile, accountSecurity: { signInKeyRotation: true, recoveryKeys: true },
      pqcWallets: { deploymentId },
    });
    await service.migrate();
  }, 60_000);

  afterAll(async () => {
    if (client) {
      const tables = ["pqc_wallets", "pqc_challenges", "second_factor_tickets", "account_resets", "account_recoveries",
        "account_recovery_keys", "wallet_setups", "wallet_policy", "audit_events", "rate_limits", "email_verifications",
        "sessions", "auth_challenges", "account_wallets", "accounts", "service_profile_bootstrap", "service_profiles", "schema_migrations"];
      const functions = ["delete_account", "audit_events_keep_deleted_account", "cancel_undelivered_email_reset",
        "start_email_reset", "reject_immutable_mutation"];
      try {
        await client.query(`DROP TABLE IF EXISTS ${tables.map(t => prefix + "_" + t).join(", ")} CASCADE`);
        for (const fn of functions) await client.query(`DROP FUNCTION IF EXISTS ${prefix}_${fn} CASCADE`);
      }
      finally { await client.end(); }
    }
  });

  it("rotates, recovers from a backed-up Falcon seed and keeps a separately enrolled chain wallet", async () => {
    const current = newCredential();
    const rotated = newCredential();
    const replacement = newCredential();
    const seed = generateFalconRecoverySeed();
    const recoveryPublicKey = withFalconRecoveryKey(seed, key => key.publicKeyHex);
    const recoveryPrincipal = `recovery-key:${recoveryPublicKey}`;
    const recoverSign = (message: string) => withFalconRecoveryKey(seed, key =>
      bytesToHex(key.signExactMessageUnsafe(encoder.encode(message))));
    try {
      const signup = await service.createChallenge(username, "registration");
      const registered = await service.register({
        username, ...current.enrolled, challengeId: signup.id, signature: current.sign(signup.message),
      });
      const token = registered.session.token;
      const wallets = service.pqcWallets!;
      const pqcWallet = PqcWallet.fromSeed(new Uint8Array(64).fill(5), { algorithms: [KEY_ALGORITHM.FN_DSA_1024], accountIndex: 0, walletHash: 1 });
      const descriptor: PqcWalletDescriptor = {
        scheme: PQC_HD_SCHEME,
        accountIndex: 0,
        walletHash: 1,
        merkleRoot: bytesToHex(pqcWallet.merkleRoot),
        address: pqcWallet.address,
        keys: pqcWallet.keys.map((entry, leafIndex) => ({
          algorithm: entry.algorithm,
          publicKey: entry.publicKey,
          leafSalt: bytesToHex(entry.leafSalt),
          leafIndex,
        })),
      };
      const enrollmentAlgorithm = KEY_ALGORITHM.FN_DSA_1024;
      const challenge = await wallets.challenge(token, { descriptor, enrollmentAlgorithm, vaultDigest: null, expectedRevision: 0 });
      const bytes = pqcEnrollmentMessage(challenge);
      const chainSignature = bytesToHex(await pqcWallet.getKey(enrollmentAlgorithm).sign(bytes));
      const walletProof = { challengeId: challenge.challengeId, accountSignature: current.sign(bytes),
        pqcSignature: chainSignature, vault: null };
      await expect(wallets.save(token, { ...walletProof, accountSignature: chainSignature }))
        .rejects.toMatchObject({ code: "invalid-signature" });
      expect(await wallets.save(token, walletProof)).toMatchObject({ descriptor, revision: 1 });

      const rotation = await change("sign-in-key-rotation", current.principal, rotated.principal);
      const updated = await service.rotateSignInKey(token, {
        challengeId: rotation.id, newKey: rotated.enrolled,
        authorizerSignature: current.sign(rotation.message), subjectSignature: rotated.sign(rotation.message),
      });
      expect(updated.wallets[0]).toMatchObject({ ...rotated.enrolled, curve: "falcon1024" });

      const enrollment = await change("recovery-key-enrollment", rotated.principal, recoveryPrincipal);
      await service.enrollRecoveryKey(token, {
        challengeId: enrollment.id, recoveryPublicKey, authorizerSignature: rotated.sign(enrollment.message),
        subjectSignature: recoverSign(enrollment.message),
      });
      expect((await service.recoveryStatus(token)).recoveryKey?.publicKey).toBe(recoveryPublicKey);
      const begin = await change("recovery-begin", recoveryPrincipal, "none");
      const recovery = await service.beginRecovery({
        username, challengeId: begin.id, recoveryPublicKey, signature: recoverSign(begin.message),
      });
      const reset = await change("recovery-reset", recoveryPrincipal, replacement.principal);
      const result = await service.completeRecovery(recovery.recoveryToken, {
        challengeId: reset.id, newKey: replacement.enrolled,
        authorizerSignature: recoverSign(reset.message), subjectSignature: replacement.sign(reset.message),
      });
      expect(result.wallets[0]).toMatchObject({ ...replacement.enrolled, curve: "falcon1024" });
      expect(result.revokedSessionIds).toContain(registered.session.session.id);
      await expect(service.authenticateRecovery(recovery.recoveryToken)).rejects.toMatchObject({ code: "invalid-signature" });
      const login = await service.createChallenge(username, "login");
      const loggedIn = await service.login({ username, challengeId: login.id, signature: replacement.sign(login.message) });
      expect(await wallets.get(loggedIn.session.token, descriptor.address)).toMatchObject({ descriptor, revision: 1 });
      const reauth = await change("reauthentication", replacement.principal, "host:test-settings");
      const authorized = await service.verifyReauthentication(loggedIn.session.token, {
        challengeId: reauth.id, label: "test-settings", authorizerSignature: replacement.sign(reauth.message),
      });
      expect(authorized.accountId).toBe(registered.account.id);
    } finally {
      for (const key of [current, rotated, replacement]) key.clear();
      seed.fill(0);
    }
  }, 60_000);
});
