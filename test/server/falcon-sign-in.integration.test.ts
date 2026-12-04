import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { Client } from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { signInFalcon512ExternalSalt, withDerivedWallet } from "../../src/client.js";
import { signInEd25519ExternalSalt } from "../../src/signIn.js";
import * as serviceApi from "../../src/server/public.js";
import { createIdentityService as historicalService } from "../../src/server/service.js";

declare const process: { env: Readonly<Record<string, string | undefined>> };
const url = process.env["W2SC_TEST_DATABASE_URL"];
const suffix = crypto.randomUUID().slice(0, 8);
const config = {
  serviceProfileId: `falcon-account-${suffix}`,
  applicationId: "falcon-app",
  networkId: "kal_proto",
  tablePrefix: `wf_${suffix}`,
  profile: signInFalcon512ExternalSalt,
};
const username = "alice@example.com";
const encode = (s: string) => new TextEncoder().encode(s);

describe.skipIf(!url)("released Falcon identity service over PostgreSQL", () => {
  let pg: Client;
  let sql: serviceApi.SqlDriver;

  beforeAll(async () => {
    pg = new Client({ connectionString: url! });
    await pg.connect();
    sql = serviceApi.pgDriver(pg);
  });
  beforeEach(async () => { await pg.query("BEGIN"); });
  afterEach(async () => { await pg.query("ROLLBACK"); });
  afterAll(async () => { await pg.end(); });

  it("registers and authenticates through HTTP with a derived Falcon key and refuses downgraded proofs", async () => {
    const service = serviceApi.createPgIdentityService({ pool: pg, config });
    expect(await service.migrate()).toContain(16);
    expect(await service.migrate()).toEqual([]);
    const router = serviceApi.createIdentityRouter(service, { useCookies: false });
    const post = (path: string, body: unknown) => router(new Request("https://example.com/identity/" + path, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    }));
    const published = await serviceApi.readPlatformSalt(sql, config);
    expect(published).toMatchObject({ curve: "falcon512", profileId: config.profile.id, codecId: config.profile.codec.id });
    const profile = await router(new Request("https://example.com/identity/profile"));
    expect(await profile.json()).toMatchObject({ ...published, walletMode: "service-deterministic" });
    const getChallenge = async (purpose: "registration" | "login") => {
      const response = await post("challenges", { username, purpose });
      expect(response.status).toBe(200);
      const challenge = await response.json() as { id: string; message: string };
      expect(challenge.message.split("\n")[0]).toBe(serviceApi.CHALLENGE_DOMAIN);
      return challenge;
    };
    const registration = await getChallenge("registration");
    const login = await getChallenge("login");
    const oldDomain = await getChallenge("login");
    const edLogin = await getChallenge("login");
    const key = await withDerivedWallet({
      profile: config.profile, username, password: encode("a sufficiently long passphrase"),
      salt: hexToBytes(published.publicSaltHex),
      context: { applicationId: config.applicationId, networkId: config.networkId },
    }, (wallet) => {
      const sign = (message: string) => bytesToHex(wallet.signExactMessageUnsafe(encode(message)));
      return {
        publicKey: wallet.identity.publicKey, address: wallet.identity.address,
        registration: sign(registration.message), login: sign(login.message),
        oldDomain: sign(oldDomain.message.replace(serviceApi.CHALLENGE_DOMAIN, "web2-ish-self-custody auth challenge v1")),
      };
    });
    const legacySeed = ed25519.utils.randomSecretKey();
    const edKey = "S_" + bytesToHex(ed25519.getPublicKey(legacySeed));
    const edRegister = await post("accounts", { username, challengeId: registration.id, publicKey: edKey, address: edKey,
      signature: bytesToHex(ed25519.sign(encode(registration.message), legacySeed)) });
    expect(edRegister.ok).toBe(false);
    const registered = await post("accounts", { username, challengeId: registration.id, publicKey: key.publicKey,
      address: key.address, signature: key.registration });
    expect(registered.status).toBe(201);
    expect(await registered.json()).toMatchObject({ wallet: { curve: "falcon512", publicKey: key.publicKey, address: key.address } });
    const signedIn = await post("sessions", { username, challengeId: login.id, signature: key.login });
    expect(signedIn.status).toBe(200);
    const { token } = await signedIn.json() as { token: string };
    expect((await service.authenticate(token)).wallets[0]?.publicKey).toBe(key.publicKey);
    for (const [challengeId, signature] of [
      [oldDomain.id, key.oldDomain],
      [edLogin.id, bytesToHex(ed25519.sign(encode(edLogin.message), legacySeed))],
    ]) {
      const response = await post("sessions", { username, challengeId, signature });
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ error: { code: "invalid-signature" } });
    }
  }, 120_000);

  it("refuses to apply Falcon migrations on top of an Ed service and preserves its ledger and salt", async () => {
    const historical = historicalService(sql, { ...config, profile: signInEd25519ExternalSalt });
    await historical.migrate();
    const original = await historical.derivationProfile();
    const existing = await sql.query(`SELECT version FROM ${config.tablePrefix}_schema_migrations ORDER BY version`);
    const current = serviceApi.createIdentityService(sql, config);
    await expect(current.migrate()).rejects.toMatchObject({ code: "invalid-service-profile" });
    await expect(current.derivationProfile()).rejects.toMatchObject({ code: "invalid-service-profile" });
    await expect(current.createChallenge(username, "registration")).rejects.toMatchObject({ code: "invalid-service-profile" });
    await expect(current.authenticate("a-legacy-bearer-token")).rejects.toMatchObject({ code: "invalid-service-profile" });
    expect(await sql.query(`SELECT 1 FROM ${config.tablePrefix}_rate_limits`)).toEqual([]);
    await expect(serviceApi.provisionPlatformSalt(sql, config)).rejects.toMatchObject({ code: "invalid-service-profile" });
    expect(await sql.query(`SELECT version FROM ${config.tablePrefix}_schema_migrations ORDER BY version`)).toEqual(existing);
    expect(await historical.derivationProfile()).toEqual(original);
  }, 60_000);
});
