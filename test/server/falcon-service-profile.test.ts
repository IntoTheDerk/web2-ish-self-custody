import { describe, expect, it, vi } from "vitest";
import { signInFalcon512ExternalSalt } from "../../src/client.js";
import { signInEd25519ExternalSalt } from "../../src/signIn.js";
import * as api from "../../src/server/public.js";

const config: api.IdentityServiceConfig = {
  serviceProfileId: "example-falcon-v1", profile: signInFalcon512ExternalSalt,
  applicationId: "example", networkId: "kal_proto",
};

describe("public Falcon server configuration", () => {
  it("refuses retired profiles before contacting the database or binding HTTP routes", async () => {
    const query = vi.fn(() => { throw new Error("unexpected database access"); });
    const sql = { kind: "fixture", query };
    const neon = vi.fn(() => ({ query }));
    const error = expect.objectContaining({ code: "invalid-service-profile" });
    // An untyped host can still supply an older profile object.
    const old = { ...config, profile: signInEd25519ExternalSalt } as unknown as api.IdentityServiceConfig;
    const resolved = { ...api.resolveIdentityServiceConfig(config), profile: old.profile };
    const oldService = { config: resolved } as api.IdentityService;
    for (const operation of [
      () => api.createIdentityService(sql, old),
      () => api.createPgIdentityService({ pool: { query }, config: old }),
      () => api.createNeonIdentityService({ connectionString: "", neon, config: old }),
      () => api.resolveIdentityServiceConfig(old),
      () => api.identityMigrations(resolved),
      () => api.platformSaltMigration(old),
      () => api.createIdentityRouter(oldService),
      () => api.createSessionResponder(oldService),
    ]) {
      expect(operation).toThrowError(error);
    }
    await expect(api.runIdentityMigrations(sql, resolved)).rejects.toMatchObject({ code: "invalid-service-profile" });
    await expect(api.provisionPlatformSalt(sql, old)).rejects.toMatchObject({ code: "invalid-service-profile" });
    await expect(api.readPlatformSalt(sql, old)).rejects.toMatchObject({ code: "invalid-service-profile" });
    expect(query).not.toHaveBeenCalled();
    expect(neon).not.toHaveBeenCalled();
  });

  it("uses a fixed Falcon challenge domain and refuses retired key encodings", () => {
    const input: api.ChallengeMessageInput = {
      serviceProfileId: config.serviceProfileId, applicationId: config.applicationId, networkId: config.networkId,
      purpose: "login", usernameNormalized: "alice", nonceHex: "01".repeat(32), expiresAt: new Date(0),
    };
    expect(api.buildChallengeMessage(input).split("\n")[0]).toBe("web2-ish-self-custody auth challenge falcon512 v2");
    expect(() => api.buildChallengeMessage({ ...input, curve: "ed25519" } as unknown as api.ChallengeMessageInput))
      .toThrowError(expect.objectContaining({ code: "invalid-service-profile" }));
    const edKey = "S_" + "00".repeat(32);
    expect(() => api.canonicalWalletIdentity(signInEd25519ExternalSalt.codec, { address: edKey, publicKey: edKey }))
      .toThrowError(expect.objectContaining({ code: "invalid-public-key" }));
  });
});
