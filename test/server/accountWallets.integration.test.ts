import "../support/withHistoricalAccountKeys.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createRandomAccountWallet, withAccountWallet, openWalletVaultWithPassword, rewrapWalletVaultPassword, signInEd25519ExternalSalt, type AccountWalletSetup } from "../../src/index.js";
import { kalvoraEd25519ExternalSalt as profile, withKalvoraWalletFromMasterSeed } from "../../src/chains/kalvora.js";
import { createIdentityService, createIdentityRouter, pgDriver, type IdentityService, type SqlDriver, type SqlRow, type ServiceWalletMode } from "../../src/server/index.js";
import { executePqcOperation } from "../../src/chains/kalvoraPqcCustody.js";
import { PQC_APPLICATION_SECRET_LABEL } from "../../src/chains/kalvoraPqcFormat.js";
import { pqcEnrollmentMessage, pqcVaultDigest, type PqcEnrollmentChallenge } from "../../src/pqcEnrollment.js";

declare const process: { readonly env: Readonly<Record<string, string | undefined>> };
const url = process.env["W2SC_TEST_DATABASE_URL"];
const encoder = new TextEncoder();
const password = encoder.encode("correct horse battery staple");
const nextPassword = encoder.encode("another strong account password");
const suffix = crypto.randomUUID().replaceAll("-", "").slice(0, 10);
const prefixes = [`wd_${suffix}`, `wv_${suffix}`, `wo_${suffix}`, `ws_${suffix}`];
type Client = { connect(): Promise<void>; end(): Promise<void>; query(text: string, parameters?: readonly unknown[]): Promise<{ rows: SqlRow[] }> };
let client: Client;
let sql: SqlDriver;
let deterministic: IdentityService;
let vaultService: IdentityService;
let other: IdentityService;
let signInService: IdentityService;
const config = (tablePrefix: string, walletMode: ServiceWalletMode) => ({
  tablePrefix, walletMode, serviceProfileId: "example.identity", profile,
  applicationId: "example-app", networkId: "kalvora-testnet",
});
const sign = (setup: AccountWalletSetup, message: string, secret = password) =>
  withAccountWallet(setup, profile, secret, w => bytesToHex(w.signExactMessageUnsafe(encoder.encode(message))));

describe.skipIf(!url)("account wallet modes on PostgreSQL", () => {
  beforeAll(async () => {
    const moduleName: string = "pg";
    const pg = await import(moduleName) as { Client: new (options: { connectionString: string }) => Client };
    client = new pg.Client({ connectionString: url! });
    await client.connect();
    sql = pgDriver(client);
    deterministic = createIdentityService(sql, config(prefixes[0]!, "per-account-deterministic"));
    vaultService = createIdentityService(sql, config(prefixes[1]!, "random-vault"));
    other = createIdentityService(sql, config(prefixes[2]!, "per-account-deterministic"));
    signInService = createIdentityService(sql, { ...config(prefixes[3]!, "per-account-deterministic"), profile: signInEd25519ExternalSalt });
    for (const service of [deterministic, vaultService, other, signInService]) await service.migrate();
  }, 60_000);

  afterAll(async () => {
    if (!client) return;
    for (const prefix of prefixes) {
      const tables = ["pqc_wallets", "pqc_challenges", "account_resets", "account_recoveries", "account_recovery_keys", "wallet_setups", "wallet_policy", "audit_events", "rate_limits", "email_verifications", "sessions", "auth_challenges", "account_wallets", "accounts", "service_profile_bootstrap", "service_profiles", "schema_migrations"];
      await client.query(`DROP TABLE IF EXISTS ${tables.map(t => `${prefix}_${t}`).join(", ")} CASCADE`);
      await client.query(`DROP FUNCTION IF EXISTS ${prefix}_reject_immutable_mutation() CASCADE`);
    }
    await client.end();
  }, 60_000);

  async function register(username: string) {
    const challenge = await deterministic.createChallenge(username, "registration");
    const setup = challenge.walletSetup!;
    const identity = await withAccountWallet(setup, profile, password, w => w.identity);
    const registered = await deterministic.register({ username, address: identity.address, publicKey: identity.publicKey,
      challengeId: challenge.id, signature: await sign(setup, challenge.message) });
    return { setup, registered, identity };
  }

  it("adds a recoverable Multi-PQC wallet to a populated account with independent proofs and revisions", async () => {
    const { registered, setup } = await register("pqc-user");
    const serviceConfig = config(prefixes[0]!, "per-account-deterministic");
    const deploymentId = "ba".repeat(32);
    const enabled = createIdentityService(sql, { ...serviceConfig, pqcWallets: { deploymentId, storeVault: true } });
    expect(await enabled.migrate()).toEqual([18]);
    const wallets = enabled.pqcWallets!;
    const accountId = registered.account.id;
    const token = registered.session.token;
    const { vault, recoveryCodes } = await executePqcOperation({
      operation: "create-vault", password: password.slice(), accountId, options: { algorithms: [2], walletHash: 6 },
    });
    const expected = vault.descriptor;
    const enrollmentAlgorithm = expected.keys[0]!.algorithm;
    const recovered = { vault, accountId, unlock: { recoveryCode: recoveryCodes[0]! } };
    const prepare = async (envelope: typeof vault, revision: number) => {
      const challenge = await wallets.challenge(token, { descriptor: expected, enrollmentAlgorithm, expectedRevision: revision, vaultDigest: pqcVaultDigest(envelope) });
      const accountSignature = await withAccountWallet(setup, profile, password,
        w => bytesToHex(w.signExactMessageUnsafe(pqcEnrollmentMessage(challenge))));
      const pqcSignature = bytesToHex(await executePqcOperation({ operation: "sign-enrollment", wallet: { ...recovered, vault: envelope },
        expected, accountId, deploymentId, algorithm: enrollmentAlgorithm, challenge, enrollmentVault: envelope }));
      return { challengeId: challenge.challengeId, accountSignature, pqcSignature, vault: envelope };
    };
    const proof = await prepare(vault, 0);
    await expect(wallets.save(token, { ...proof, accountSignature: "00".repeat(64) })).rejects.toMatchObject({ code: "invalid-signature" });
    await expect(wallets.save(token, { ...proof, pqcSignature: "00".repeat(1280) })).rejects.toMatchObject({ code: "invalid-signature" });
    await expect(wallets.save(token, { ...proof, vault: { ...vault, accountId: crypto.randomUUID() } })).rejects.toMatchObject({ code: "invalid-request" });
    expect(await wallets.save(token, proof)).toEqual({ revision: 1, descriptor: expected, vault });
    await expect(wallets.save(token, proof)).rejects.toMatchObject({ code: "wallet-conflict" });
    const stale = await prepare(vault, 0);
    await expect(wallets.save(token, stale)).rejects.toMatchObject({ code: "wallet-conflict" });
    const replacement = await executePqcOperation({ operation: "rewrap", wallet: recovered, expected, newPassword: nextPassword.slice() });
    const next = await prepare(replacement, 1);
    const attempts = await Promise.allSettled([wallets.save(token, next), wallets.save(token, next)]);
    expect(attempts.filter(x => x.status === "fulfilled")).toHaveLength(1);
    expect(await wallets.list(token)).toEqual([{ descriptor: expected, revision: 2 }]);
    const login = await enabled.createChallenge("pqc-user", "login");
    const otherDevice = await enabled.login({ username: "pqc-user", challengeId: login.id, signature: await sign(setup, login.message) });
    const downloaded = await wallets.get(otherDevice.session.token, expected.address);
    expect(await executePqcOperation({ operation: "recover", expected,
      wallet: { accountId, vault: downloaded.vault!, unlock: { password: nextPassword.slice() } } })).toEqual(expected);
    expect((await enabled.authenticate(token)).wallets).toEqual([registered.wallet]);
    const foreign = await register("other-pqc-user");
    await expect(wallets.get(foreign.registered.session.token, expected.address)).rejects.toMatchObject({ code: "account-not-found" });
    const readOnly = createIdentityService(sql, { ...serviceConfig, pqcWallets: { deploymentId, allowWrites: false } }).pqcWallets!;
    expect((await readOnly.get(token, expected.address)).revision).toBe(2);
    await expect(readOnly.save(token, next)).rejects.toMatchObject({ code: "invalid-request" });
    const elsewhere = createIdentityService(sql, { ...serviceConfig, pqcWallets: { deploymentId: "42".repeat(32) } }).pqcWallets!;
    expect(await elsewhere.list(token)).toEqual([]);
    await expect(elsewhere.challenge(token, { descriptor: expected, enrollmentAlgorithm, expectedRevision: 0, vaultDigest: pqcVaultDigest(vault) }))
      .rejects.toMatchObject({ code: "invalid-request" });
  }, 120_000);

  it("persists one random salt before registration, even with concurrent requests", async () => {
    const [a, b] = await Promise.all([deterministic.createChallenge("same-user", "registration"), deterministic.createChallenge("same-user", "login")]);
    expect(a.walletSetup).toEqual(b.walletSetup);
    const c = await other.createChallenge("same-user", "registration");
    expect(c.walletSetup!.publicSaltHex).not.toBe(a.walletSetup!.publicSaltHex);
    expect(await withAccountWallet(a.walletSetup!, profile, password, w => w.identity.address))
      .not.toBe(await withAccountWallet(c.walletSetup!, profile, password, w => w.identity.address));
    const { setup, registered } = await register("alice");
    expect(registered.account.id).toBe(setup.accountId);
    expect((await deterministic.createChallenge("alice", "login")).walletSetup).toEqual(setup);
    await expect(client.query(`UPDATE ${prefixes[0]}_wallet_setups SET public_salt = gen_random_bytes(32)`)).rejects.toMatchObject({ code: "55000" });
    await expect(createIdentityService(sql, config(prefixes[0]!, "random-vault")).migrate()).rejects.toMatchObject({ code: "invalid-service-profile" });
  });

  it("does not reserve account metadata for registration without a valid challenge", async () => {
    const c = await deterministic.createChallenge("existing-setup", "registration");
    const identity = await withAccountWallet(c.walletSetup!, profile, password, w => w.identity);
    await expect(deterministic.register({ username: "unprovisioned-user", address: identity.address, publicKey: identity.publicKey,
      challengeId: crypto.randomUUID(), signature: "00".repeat(64),
    })).rejects.toMatchObject({ code: "challenge-not-found" });
    expect((await client.query(`SELECT id FROM ${prefixes[0]}_wallet_setups WHERE username_normalized = $1`, ["unprovisioned-user"])).rows).toEqual([]);
  });

  it("does not reassign a deterministic account when its password input changes", async () => {
    const { setup, registered, identity } = await register("unchanged-user");
    const next = await withAccountWallet(setup, profile, nextPassword, w => w.identity);
    expect(next.address).not.toBe(identity.address);
    const login = await deterministic.createChallenge("unchanged-user", "login");
    await expect(deterministic.login({ username: "unchanged-user", challengeId: login.id,
      signature: await sign(setup, login.message, nextPassword),
    })).rejects.toMatchObject({ code: "invalid-signature" });
    expect((await deterministic.listWallets(registered.account.id)).map(w => w.address)).toEqual([identity.address]);
    const originalLogin = await deterministic.createChallenge("unchanged-user", "login");
    expect((await deterministic.login({ username: "unchanged-user", challengeId: originalLogin.id,
      signature: await sign(setup, originalLogin.message),
    })).account.id).toBe(registered.account.id);

    const router = createIdentityRouter(deterministic, { useCookies: false });
    for (const path of ["wallet-replacement-challenges", "wallet-replacements", "wallet-replacements/recovery"]) {
      expect((await router(new Request(`https://example.test/identity/${path}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
      }))).status).toBe(404);
    }
  });

  it("stores vaults, authorizes downloads, and updates the password without changing the signing identity", async () => {
    const challenge = await vaultService.createChallenge("vault-user", "registration");
    const { vault, recoveryCode } = await createRandomAccountWallet(challenge.walletSetup!, profile, password);
    const signature = await openWalletVaultWithPassword(vault, password, profile.codec, w => bytesToHex(w.signExactMessageUnsafe(encoder.encode(challenge.message))));
    const registered = await vaultService.register({ username: "vault-user", address: vault.address, publicKey: vault.publicKey, challengeId: challenge.id, signature, vault });
    const deniedRouter = createIdentityRouter(vaultService, { useCookies: false });
    const request = () => new Request("https://example.test/identity/wallet-vault", { method: "POST" });
    expect((await deniedRouter(request())).status).toBe(401);
    const router = createIdentityRouter(vaultService, { useCookies: false, authorizeVaultRead: async () => registered.account.id });
    const response = await router(request());
    expect(response.status).toBe(200);
    const downloaded = await response.json() as { vault: typeof vault; revision: number };
    expect(downloaded).toEqual({ vault, revision: 1 });
    const changed = await rewrapWalletVaultPassword(downloaded.vault, { recoveryCode }, nextPassword, recoveryCode);
    await expect(vaultService.updateWalletVault("bad-token", changed, 1)).rejects.toMatchObject({ code: "session-not-found" });
    await expect(vaultService.updateWalletVault(registered.session.token, { ...changed, address: "wrong" }, 1)).rejects.toMatchObject({ code: "wallet-conflict" });
    const saveResponse = await router(new Request("https://example.test/identity/wallet-vault", {
      method: "PUT", headers: { "Content-Type": "application/json", Authorization: `Bearer ${registered.session.token}` },
      body: JSON.stringify({ vault: changed, expectedRevision: 1 }),
    }));
    expect(saveResponse.status).toBe(200);
    const saved = await saveResponse.json() as { vault: typeof vault; revision: number };
    expect(saved.revision).toBe(2);
    expect(saved.vault.address).toBe(vault.address);
    await expect(vaultService.updateWalletVault(registered.session.token, vault, 1)).rejects.toMatchObject({ code: "wallet-conflict" });
    const login = await vaultService.createChallenge("vault-user", "login");
    const proof = await openWalletVaultWithPassword(saved.vault, nextPassword, profile.codec, w => bytesToHex(w.signExactMessageUnsafe(encoder.encode(login.message))));
    expect((await vaultService.login({ username: "vault-user", challengeId: login.id, signature: proof })).account.id).toBe(registered.account.id);
  });

  it("enrolls the sign-in key from a per-account setup and keeps the wallet off the service", async () => {
    const label = "example-wallet-seed-v1";
    const challenge = await signInService.createChallenge("sign-in-user", "registration");
    const setup = challenge.walletSetup!;
    expect(setup).toMatchObject({ mode: "per-account-deterministic", profileId: signInEd25519ExternalSalt.id, codecId: signInEd25519ExternalSalt.codec.id });
    const proof = await withAccountWallet(setup, signInEd25519ExternalSalt, password, (signIn, secrets) => ({
      address: signIn.identity.address, publicKey: signIn.identity.publicKey,
      signature: bytesToHex(signIn.signExactMessageUnsafe(encoder.encode(challenge.message))),
      wallet: withKalvoraWalletFromMasterSeed(secrets.get(label)!, w => w.identity.address),
    }), { applicationSecrets: [label] });
    expect(proof.publicKey).toMatch(/^S_[0-9a-f]{64}$/u);
    const { wallet, ...registration } = proof;
    const registered = await signInService.register({ username: "sign-in-user", challengeId: challenge.id, ...registration });
    expect(registered.account.id).toBe(setup.accountId);
    expect((await signInService.listWallets(registered.account.id)).map(w => w.publicKey)).toEqual([proof.publicKey]);
    const stored = await client.query(`SELECT address, public_key, vault FROM ${prefixes[3]}_account_wallets`);
    expect(JSON.stringify(stored.rows)).not.toContain(wallet);

    const login = await signInService.createChallenge("sign-in-user", "login");
    expect(login.walletSetup).toEqual(setup);
    const signature = await withAccountWallet(login.walletSetup!, signInEd25519ExternalSalt, password,
      signIn => bytesToHex(signIn.signExactMessageUnsafe(encoder.encode(login.message))));
    expect((await signInService.login({ username: "sign-in-user", challengeId: login.id, signature })).account.id).toBe(registered.account.id);
    await expect(signInService.getWalletVault(registered.account.id)).rejects.toMatchObject({ code: "invalid-request" });
  });

  it.each(["sign-in", "legacy-vault"] as const)("authorizes an additional address with the existing %s credential", async (mode) => {
    const service = mode === "sign-in" ? signInService : vaultService;
    const credentialProfile = service.config.profile;
    const username = "falcon-credential";
    const signup = await service.createChallenge(username, "registration");
    const setup = signup.walletSetup!;
    const oldVault = mode === "legacy-vault" ? (await createRandomAccountWallet(setup, credentialProfile, password)).vault : null;
    const signAccount = (message: Uint8Array) => oldVault === null
      ? withAccountWallet(setup, credentialProfile, password, w => bytesToHex(w.signExactMessageUnsafe(message)))
      : openWalletVaultWithPassword(oldVault, password, credentialProfile.codec, w => bytesToHex(w.signExactMessageUnsafe(message)));
    const old = oldVault ?? await withAccountWallet(setup, credentialProfile, password, w => w.identity);
    const registered = await service.register({ username, address: old.address, publicKey: old.publicKey, challengeId: signup.id,
      signature: await signAccount(encoder.encode(signup.message)), ...(oldVault === null ? {} : { vault: oldVault }) });
    const deploymentId = "fa".repeat(32);
    const enabled = createIdentityService(sql, { ...service.config, pqcWallets: { deploymentId, storeVault: true } });
    expect(await enabled.migrate()).toEqual([18]);
    const accountId = registered.account.id;
    const token = registered.session.token;
    const appSecret = oldVault === null ? await withAccountWallet(setup, credentialProfile, password, (_w, secrets) =>
      secrets.get(PQC_APPLICATION_SECRET_LABEL)!.slice(), { applicationSecrets: [PQC_APPLICATION_SECRET_LABEL] }) : undefined;
    const created = appSecret === undefined
      ? await executePqcOperation({ operation: "create-vault", accountId, password: password.slice() }) : null;
    const descriptor = created?.vault.descriptor ?? await executePqcOperation({ operation: "derive", applicationSecret: appSecret!.slice() });
    const enrollmentAlgorithm = descriptor.keys[0]!.algorithm;
    const wallet = created === null ? { applicationSecret: appSecret! } : { accountId, vault: created.vault, unlock: { recoveryCode: created.recoveryCodes[0]! } };
    const router = createIdentityRouter(enabled, { useCookies: false });
    const fetch = (path: string, method: string, body?: unknown) => router(new Request(`https://unit.test/identity/${path}`, {
      method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }));
    const vault = created?.vault ?? null;
    const issued = await fetch("pqc-wallets/challenges", "POST", { descriptor, enrollmentAlgorithm, expectedRevision: 0, vaultDigest: pqcVaultDigest(vault) });
    expect(issued.status).toBe(200);
    const challenge = await issued.json() as PqcEnrollmentChallenge;
    const signature = await executePqcOperation({ operation: "sign-enrollment", accountId, deploymentId, expected: descriptor,
      algorithm: enrollmentAlgorithm, challenge, enrollmentVault: vault, wallet });
    const saved = await fetch("pqc-wallets", "PUT", { challengeId: challenge.challengeId, vault,
      accountSignature: await signAccount(pqcEnrollmentMessage(challenge)), pqcSignature: bytesToHex(signature) });
    expect(saved.status).toBe(200);
    expect(await (await fetch(`pqc-wallets?address=${descriptor.address}`, "GET")).json()).toEqual({ revision: 1, descriptor, vault });
    expect((await service.listWallets(accountId))[0]!.publicKey).toBe(old.publicKey);
    if (oldVault !== null) expect((await service.getWalletVault(accountId)).vault).toEqual(oldVault);
  }, 90_000);
});
