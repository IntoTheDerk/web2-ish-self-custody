import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { KEY_ALGORITHM, PqcWallet } from "kalvora.js/wallet";
import { describe, expect, it } from "vitest";
import {
  pqcEnrollmentMessage,
  pqcVaultDigest,
  type PqcEnrollmentChallenge,
} from "../../src/pqcEnrollment.js";
import { executePqcOperation as execute } from "../../src/chains/kalvoraPqcCustody.js";
import { parsePqcWalletDescriptor } from "../../src/chains/kalvoraPqcFormat.js";
import {
  signInFalcon1024Codec,
  signInFalcon1024ExternalSalt,
  withDerivedWallet,
} from "../../src/index.js";
import {
  createIdentityRouter,
  createIdentityService,
  identityMigrations,
  type SqlDriver,
} from "../../src/server/index.js";

describe("registered Multi-PQC wallet enrollment", () => {
  const config = {
    serviceProfileId: "example.test",
    applicationId: "app",
    networkId: "test",
    profile: signInFalcon1024ExternalSalt,
  };
  const deploymentId = "ab".repeat(32);
  const noDb: SqlDriver = {
    kind: "pg",
    async query() { throw new Error("Unexpected database access"); },
  };

  it("mounts its authenticated routes and migration 18 only for an explicit chain pin", async () => {
    const disabled = createIdentityService(noDb, config);
    const enabled = createIdentityService(noDb, { ...config, pqcWallets: { deploymentId } });
    const url = "https://example.test/identity/pqc-wallets";
    expect((await createIdentityRouter(disabled)(new Request(url))).status).toBe(404);
    expect((await createIdentityRouter(enabled)(new Request(url))).status).toBe(401);
    expect((await createIdentityRouter(enabled)(new Request(url, { method: "PUT" }))).status).toBe(401);
    expect((await createIdentityRouter(enabled)(new Request(`${url}/challenges`, { method: "POST" }))).status).toBe(401);
    expect(identityMigrations(disabled.config).some((m) => m.version === 18)).toBe(false);
    expect(identityMigrations(enabled.config).at(-1)?.version).toBe(18);
    expect(() => createIdentityService(noDb, { ...config, pqcWallets: { deploymentId: "kal_main" } })).toThrow();
  });

  it("binds both proofs to enrollmentAlgorithm, full Multi-PQC descriptor, account and deployment fields", () => {
    const wallet = PqcWallet.fromSeed(new Uint8Array(64).fill(7), {
      algorithms: [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65],
      walletHash: 1,
      accountIndex: 0,
    });
    const descriptor = parsePqcWalletDescriptor({
      scheme: "Kalvora Multi-PQC HD v1",
      accountIndex: 0,
      walletHash: 1,
      merkleRoot: bytesToHex(wallet.merkleRoot),
      address: wallet.walletAddress,
      keys: wallet.keys.map((k) => ({
        algorithm: k.algorithm,
        publicKey: k.publicKey,
        leafSalt: bytesToHex(k.leafSalt),
        leafIndex: k.leafIndex,
      })),
    });
    const challenge: PqcEnrollmentChallenge = {
      challengeId: "3c44a009-17ea-450c-b577-3d01888128f3",
      accountId: "e4685fc9-7386-4f08-906d-61467f1132e0",
      serviceProfileId: config.serviceProfileId,
      deploymentId,
      enrollmentAlgorithm: KEY_ALGORITHM.ML_DSA_65,
      expectedRevision: 0,
      vaultDigest: null,
      descriptor,
      expiresAt: "2026-12-03T12:00:00.000Z",
    };
    const message = pqcEnrollmentMessage(challenge);
    for (const patch of [
      { serviceProfileId: "other.test" },
      { deploymentId: "00".repeat(32) },
      { accountId: challenge.challengeId },
      { challengeId: challenge.accountId },
      { expiresAt: "2026-12-03T12:00:01.000Z" },
      { expectedRevision: 1 },
      { vaultDigest: "00".repeat(32) },
      { enrollmentAlgorithm: KEY_ALGORITHM.FN_DSA_1024 },
      { descriptor: { ...descriptor, accountIndex: 1 } },
      {
        descriptor: {
          ...descriptor,
          keys: descriptor.keys.map((k, idx) => idx === 1 ? { ...k, leafSalt: "ff".repeat(32) } : k),
        },
      },
    ]) {
      expect(pqcEnrollmentMessage({ ...challenge, ...patch })).not.toEqual(message);
    }
    expect(() => pqcEnrollmentMessage({ ...challenge, vaultDigest: "tampered" })).toThrow();
    expect(() => pqcEnrollmentMessage({ ...challenge, enrollmentAlgorithm: KEY_ALGORITHM.SLH_DSA_SHA2_128S })).toThrow();
  });

  it("verifies Merkle root, address, account signature, and PQC signature on save()", async () => {
    const accountId = "e4685fc9-7386-4f08-906d-61467f1132e0";
    const sessionId = "77777777-7777-4777-8777-777777777777";
    const password = new TextEncoder().encode("pqc server fixture password");
    const salt = new Uint8Array(32).fill(9);
    let signInPub = "";
    let signInAddress = "";
    let signMessage!: (msg: Uint8Array) => string;
    const acctKeys = await withDerivedWallet({
      profile: signInFalcon1024ExternalSalt,
      username: "alice-pqc",
      password: new Uint8Array(password),
      salt,
      context: { applicationId: config.applicationId, networkId: config.networkId },
    }, (derived) => {
      signInPub = derived.identity.publicKey;
      signInAddress = derived.identity.address;
      return {
        pub: signInPub,
        addr: signInAddress,
        sign: (msg: Uint8Array) => bytesToHex(derived.signExactMessageUnsafe(msg)),
      };
    });
    signMessage = acctKeys.sign;

    const { vault } = await execute({
      operation: "create-vault",
      accountId,
      password: new Uint8Array(password),
      options: {
        accountIndex: 0,
        walletHash: 1,
        algorithms: [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65],
      },
      recoveryCodeCount: 1,
    });
    const descriptor = vault.descriptor;

    let storedChallenge: PqcEnrollmentChallenge | null = null;
    const storedWallets = new Map<string, { descriptor: unknown; vault: unknown; revision: number }>();

    const mockSql: SqlDriver = {
      kind: "pg",
      async query(text, params = []) {
        if (text.includes(`FROM w2sc_service_profiles`)) {
          return [{
            service_profile_id: config.serviceProfileId,
            profile_id: signInFalcon1024ExternalSalt.id,
            algorithm: signInFalcon1024ExternalSalt.algorithm,
            curve: signInFalcon1024ExternalSalt.curve,
            application_id: config.applicationId,
            network_id: config.networkId,
            public_salt_hex: bytesToHex(salt),
            kdf_n: signInFalcon1024ExternalSalt.kdf.N,
            kdf_r: signInFalcon1024ExternalSalt.kdf.r,
            kdf_p: signInFalcon1024ExternalSalt.kdf.p,
            kdf_dk_len: signInFalcon1024ExternalSalt.kdf.dkLen,
          }] as never;
        }
        if (text.includes(`UPDATE w2sc_sessions`)) {
          return [{
            session_id: sessionId,
            session_account_id: accountId,
            session_issued_at: new Date(),
            session_expires_at: new Date(Date.now() + 60_000),
            session_last_seen_at: new Date(),
            account_id: accountId,
            account_service_profile_id: config.serviceProfileId,
            account_username_normalized: "alice-pqc",
            account_display_name: null,
            account_email: null,
            account_email_verified_at: null,
            account_status: "active",
            account_created_at: new Date(),
            account_updated_at: new Date(),
          }] as never;
        }
        if (text.includes(`LEFT JOIN w2sc_account_wallets`)) {
          return [{
            id: "11111111-1111-4111-8111-111111111111",
            account_id: accountId,
            service_profile_id: config.serviceProfileId,
            profile_id: signInFalcon1024ExternalSalt.id,
            codec_id: signInFalcon1024Codec.id,
            curve: "falcon1024",
            application_id: config.applicationId,
            network_id: config.networkId,
            address: signInAddress,
            address_normalized: signInAddress,
            public_key: signInPub,
            fingerprint: "0000",
            is_primary: true,
            created_at: new Date(),
          }] as never;
        }
        if (text.includes(`INSERT INTO w2sc_pqc_challenges`)) {
          storedChallenge = JSON.parse(String(params[3])) as PqcEnrollmentChallenge;
          return [] as never;
        }
        if (text.includes(`SELECT challenge FROM w2sc_pqc_challenges`)) {
          if (!storedChallenge || storedChallenge.challengeId !== params[2]) return [] as never;
          return [{ challenge: storedChallenge }] as never;
        }
        if (text.includes(`DELETE FROM w2sc_pqc_challenges`)) {
          if (!storedChallenge || storedChallenge.challengeId !== params[6]) return [] as never;
          storedChallenge = null;
          const address = String(params[7]);
          const desc = JSON.parse(String(params[8]));
          const v = params[9] === null ? null : JSON.parse(String(params[9]));
          const expectedRev = Number(params[10]);
          const existing = storedWallets.get(address);
          if (expectedRev === 0 && !existing) {
            storedWallets.set(address, { descriptor: desc, vault: v, revision: 1 });
            return [{ revision: 1 }] as never;
          }
          if (existing && expectedRev === existing.revision) {
            const next = existing.revision + 1;
            storedWallets.set(address, { descriptor: desc, vault: v, revision: next });
            return [{ revision: next }] as never;
          }
          return [] as never;
        }
        if (text.includes(`SELECT descriptor, vault, revision FROM w2sc_pqc_wallets`)) {
          const entry = storedWallets.get(String(params[2]));
          return (entry ? [entry] : []) as never;
        }
        if (text.includes(`SELECT descriptor, revision FROM w2sc_pqc_wallets`)) {
          return [...storedWallets.values()].map(({ descriptor: d, revision }) => ({ descriptor: d, revision })) as never;
        }
        throw new Error(`Unexpected SQL: ${text}`);
      },
    };

    const service = createIdentityService(mockSql, {
      ...config,
      pqcWallets: { deploymentId, storeVault: true },
    });
    const token = "mock-session-token";
    const challenge = await service.pqcWallets!.challenge(token, {
      descriptor,
      enrollmentAlgorithm: KEY_ALGORITHM.ML_DSA_65,
      expectedRevision: 0,
      vaultDigest: pqcVaultDigest(vault),
    });

    const pqcSig = await execute({
      operation: "sign-enrollment",
      accountId,
      deploymentId,
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      challenge,
      enrollmentVault: vault,
      expected: descriptor,
      wallet: { accountId, vault, unlock: { password: new Uint8Array(password) } },
    });
    // Re-derive account key for signing the challenge message
    const accountProof = await withDerivedWallet({
      profile: signInFalcon1024ExternalSalt,
      username: "alice-pqc",
      password: new Uint8Array(password),
      salt,
      context: { applicationId: config.applicationId, networkId: config.networkId },
    }, (derived) => bytesToHex(derived.signExactMessageUnsafe(pqcEnrollmentMessage(challenge))));

    const saved = await service.pqcWallets!.save(token, {
      challengeId: challenge.challengeId,
      accountSignature: accountProof,
      pqcSignature: bytesToHex(pqcSig),
      vault,
    });
    expect(saved.revision).toBe(1);
    expect(saved.descriptor).toEqual(descriptor);
    expect((await service.pqcWallets!.get(token, descriptor.address)).revision).toBe(1);
    expect(await service.pqcWallets!.list(token)).toHaveLength(1);

    // Reject wrong algorithm signature (FN-DSA-1024 sig submitted for ML-DSA-65 challenge)
    const challenge2 = await service.pqcWallets!.challenge(token, {
      descriptor,
      enrollmentAlgorithm: KEY_ALGORITHM.ML_DSA_65,
      expectedRevision: 1,
      vaultDigest: null,
    });
    const accountProof2 = await withDerivedWallet({
      profile: signInFalcon1024ExternalSalt,
      username: "alice-pqc",
      password: new Uint8Array(password),
      salt,
      context: { applicationId: config.applicationId, networkId: config.networkId },
    }, (derived) => bytesToHex(derived.signExactMessageUnsafe(pqcEnrollmentMessage(challenge2))));
    const fnDsaSig = await execute({
      operation: "sign-enrollment",
      accountId,
      deploymentId,
      algorithm: KEY_ALGORITHM.FN_DSA_1024,
      challenge: { ...challenge2, enrollmentAlgorithm: KEY_ALGORITHM.FN_DSA_1024 },
      enrollmentVault: null,
      expected: descriptor,
      wallet: { accountId, vault, unlock: { password: new Uint8Array(password) } },
    });
    await expect(service.pqcWallets!.save(token, {
      challengeId: challenge2.challengeId,
      accountSignature: accountProof2,
      pqcSignature: bytesToHex(fnDsaSig),
      vault: null,
    })).rejects.toThrow(/signature is invalid/);
    void signMessage;
    void hexToBytes;
  }, 60_000);
});
