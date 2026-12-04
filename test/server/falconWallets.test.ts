import { FalconKey } from "kalvora.js/wallet";
import { describe, expect, it } from "vitest";
import { falconEnrollmentMessage, type FalconEnrollmentChallenge } from "../../src/falconEnrollment.js";
import { signInEd25519ExternalSalt } from "../../src/index.js";
import { createIdentityRouter, createIdentityService, identityMigrations, type SqlDriver } from "../../src/server/index.js";

describe("registered Falcon wallet enrollment", () => {
  const config = { serviceProfileId: "example.test", applicationId: "app", networkId: "test", profile: signInEd25519ExternalSalt };
  const deploymentId = "ab".repeat(32);
  const sql: SqlDriver = { kind: "pg", async query() { throw new Error("Unexpected database access"); } };

  it("mounts its authenticated routes and migration only for an explicit chain pin", async () => {
    const disabled = createIdentityService(sql, config);
    const enabled = createIdentityService(sql, { ...config, falconWallets: { deploymentId } });
    const url = "https://example.test/identity/falcon-wallets";
    expect((await createIdentityRouter(disabled)(new Request(url))).status).toBe(404);
    expect((await createIdentityRouter(enabled)(new Request(url))).status).toBe(401);
    expect((await createIdentityRouter(enabled)(new Request(url, { method: "PUT" }))).status).toBe(401);
    expect(identityMigrations(disabled.config).at(-1)?.version).toBe(14);
    expect(identityMigrations(enabled.config).at(-1)?.version).toBe(15);
    expect(() => createIdentityService(sql, { ...config, falconWallets: { deploymentId: "kal_main" } })).toThrow();
  });

  it("binds both proofs to all recovery, account and deployment fields", () => {
    const key = FalconKey.fromSeed(new Uint8Array(64), { variant: 2 });
    const challenge: FalconEnrollmentChallenge = {
      challengeId: "3c44a009-17ea-450c-b577-3d01888128f3", accountId: "e4685fc9-7386-4f08-906d-61467f1132e0",
      serviceProfileId: config.serviceProfileId, deploymentId, expectedRevision: 0, vaultDigest: null,
      descriptor: { scheme: "Kalvora Falcon HD v2", variant: 2, walletHash: 1, accountIndex: 0, address: key.address, publicKey: key.publicKey },
      expiresAt: "2026-12-03T12:00:00.000Z",
    };
    const message = falconEnrollmentMessage(challenge);
    for (const patch of [
      { serviceProfileId: "other.test" }, { deploymentId: "00".repeat(32) }, { accountId: challenge.challengeId },
      { challengeId: challenge.accountId }, { expiresAt: "2026-12-03T12:00:01.000Z" }, { expectedRevision: 1 },
      { vaultDigest: "00".repeat(32) }, { descriptor: { ...challenge.descriptor, accountIndex: 1 } },
      { descriptor: { ...challenge.descriptor, walletHash: 2 as const } },
    ]) expect(falconEnrollmentMessage({ ...challenge, ...patch })).not.toEqual(message);
    expect(() => falconEnrollmentMessage({ ...challenge, vaultDigest: "tampered" })).toThrow();
  });
});
