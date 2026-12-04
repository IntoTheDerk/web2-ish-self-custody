import "../support/withHistoricalAccountKeys.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import { decodeWalletAddress, deriveFalconAddress, FalconKey, verifyFalconSignature } from "kalvora.js/wallet";
import { describe, expect, it, vi } from "vitest";
import { signInEd25519ExternalSalt, withDerivedWallet } from "../../src/index.js";
import { executeFalconOperation as execute } from "../../src/chains/kalvoraFalconCustody.js";
import {
  FALCON_APPLICATION_SECRET_LABEL, falconEnrollmentMessage, falconVaultDigest, parseFalconDescriptor, parseFalconVault, runFalconOperation,
} from "../../src/chains/kalvoraFalcon.js";
import vector from "../../vectors/kalvora-falcon-v1.json" with { type: "json" };
import currentVector from "../../vectors/kalvora-falcon1024-hd-v2.json" with { type: "json" };

const accountId = "00000000-0000-4000-8000-000000000001";
const deploymentId = "ab".repeat(32);
const password = () => new TextEncoder().encode("local fixture password");
const applicationSecret = () => hexToBytes(vector.deterministic.applicationSecretHex);

describe("Web2ish Falcon HD v2 custody", () => {
  it("reproduces the deterministic wallet from its sign-in credentials and dedicated label", async () => {
    const v = vector.deterministic;
    const secret = await withDerivedWallet({
      profile: signInEd25519ExternalSalt, username: v.username, password: new TextEncoder().encode(v.password),
      salt: hexToBytes(v.saltHex), context: { applicationId: v.applicationId, networkId: v.networkId },
    }, (_wallet, secrets) => Uint8Array.from(secrets.get(FALCON_APPLICATION_SECRET_LABEL)!),
    { applicationSecrets: [FALCON_APPLICATION_SECRET_LABEL] });
    expect(bytesToHex(secret)).toBe(v.applicationSecretHex);
    const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
    expect(bytesToHex(new Uint8Array(await crypto.subtle.deriveBits({
      name: "HKDF", hash: "SHA-512", info: new TextEncoder().encode(v.info), salt: hexToBytes(v.hkdfSaltHex) as BufferSource,
    }, key, 512)))).toBe(v.rootHex);
    expect(await execute({ operation: "derive", applicationSecret: secret })).toMatchObject({
      scheme: currentVector.scheme, variant: currentVector.variant, walletHash: currentVector.walletHash,
      accountIndex: currentVector.deterministic.accountIndex, address: currentVector.deterministic.address,
    });
    expect(secret.every((b) => b === 0)).toBe(true);
    await expect(execute({ operation: "derive", applicationSecret: secret })).rejects.toThrow("active");
  }, 30_000);

  it("recovers a random vault on another device and rewraps it without rotating its codes", async () => {
    const v = vector.randomRoot;
    const getRandomValues = crypto.getRandomValues.bind(crypto);
    const rng = vi.spyOn(crypto, "getRandomValues").mockImplementation((bytes) => {
      if (bytes instanceof Uint8Array && bytes.length === 64) {
        bytes.set(hexToBytes(v.rootHex));
        return bytes;
      }
      return getRandomValues(bytes);
    });
    const { vault, recoveryCodes } = await execute({ operation: "create-vault", accountId, password: password(),
      options: { accountIndex: 1 }, recoveryCodeCount: 2 }).finally(() => rng.mockRestore());
    const expected = vault.descriptor;
    expect(expected.address).toBe(v.address);
    expect(expected).toMatchObject(currentVector.randomRoot);
    const access = { accountId, vault: parseFalconVault(JSON.parse(JSON.stringify(vault))), unlock: { recoveryCode: recoveryCodes[0]! } };
    expect(await execute({ operation: "recover", wallet: access, expected })).toEqual(expected);
    const newPassword = () => new TextEncoder().encode("a different fixture password");
    const rewrapped = await execute({ operation: "rewrap", wallet: access, expected, newPassword: newPassword() });
    expect(rewrapped).toEqual({ ...vault, password: rewrapped.password });
    expect(rewrapped.password).not.toEqual(vault.password);
    const wallet = { ...access, vault: rewrapped };
    for (const unlock of [{ password: newPassword() }, { recoveryCode: recoveryCodes[1]! }]) {
      expect(await execute({ operation: "recover", wallet: { ...wallet, unlock }, expected })).toEqual(expected);
    }
    const reused = newPassword();
    const samePasswordVault = await execute({
      operation: "rewrap", wallet: { ...wallet, unlock: { password: reused } }, expected, newPassword: reused,
    });
    expect(await execute({
      operation: "recover", wallet: { ...wallet, vault: samePasswordVault, unlock: { password: newPassword() } }, expected,
    })).toEqual(expected);
    await expect(execute({ operation: "recover", wallet: { ...wallet, unlock: { password: password() } }, expected })).rejects.toThrow();
    await expect(execute({ operation: "recover", wallet: { ...wallet, accountId: crypto.randomUUID() }, expected })).rejects.toThrow();
    await expect(execute({ operation: "recover", wallet: { ...wallet, vault: { ...rewrapped, source: "application-secret-v1" } }, expected })).rejects.toThrow();
    for (const changed of [{ accountIndex: 2 }, { walletHash: 7 as const }]) {
      await expect(execute({ operation: "recover", wallet, expected: { ...expected, ...changed } })).rejects.toThrow();
    }
    for (const n of [95, 97, 159, 161]) {
      expect(() => parseFalconVault({ ...vault, root: { ...vault.root, ciphertextHex: "0".repeat(n) } })).toThrow();
    }
    expect(() => parseFalconVault({ ...vault, password: { ...vault.password, ciphertextHex: "0".repeat(160) } })).toThrow();
    expect(() => parseFalconVault({ ...vault, version: 2 })).toThrow();
    expect(() => parseFalconVault({ ...vault, secretKey: "plaintext" })).toThrow();
  }, 60_000);

  it("seals the original deterministic wallet and signs only its bound enrollment", async () => {
    const { vault, recoveryCodes } = await execute({ operation: "create-vault", applicationSecret: applicationSecret(),
      accountId, password: password(), recoveryCodeCount: 1 });
    const expected = vault.descriptor;
    expect(expected.address).toBe(currentVector.deterministic.address);
    const wallet = { accountId, vault, unlock: { recoveryCode: recoveryCodes[0]! } };
    const challenge = { accountId, deploymentId, descriptor: expected, expectedRevision: 0, serviceProfileId: "fixture",
      expiresAt: new Date(Date.now() + 120_000).toISOString(), challengeId: crypto.randomUUID(), vaultDigest: falconVaultDigest(vault) };
    const op = { operation: "sign-enrollment" as const, wallet, expected, accountId, deploymentId, enrollmentVault: vault, challenge };
    const signature = await execute(op);
    expect(signature.length).toBe(1280);
    expect(verifyFalconSignature(bs58.decode(expected.publicKey), falconEnrollmentMessage(challenge), signature)).toBe(true);
    for (const changed of [{ accountId: crypto.randomUUID() }, { deploymentId: "cc".repeat(32) }, { enrollmentVault: null },
      { challenge: { ...challenge, expiresAt: "2025-01-01T00:00:00.000Z" } }]) {
      await expect(execute({ ...op, ...changed })).rejects.toThrow();
    }
    const cipher = vault.root.ciphertextHex;
    const corrupted = { ...vault, root: { ...vault.root, ciphertextHex: (cipher[0] === "0" ? "1" : "0") + cipher.slice(1) } };
    const invalidReplacement = { ...op, enrollmentVault: corrupted, challenge: { ...challenge, vaultDigest: falconVaultDigest(corrupted) } };
    await expect(execute(invalidReplacement)).rejects.toThrow("Open the proposed");
    await expect(execute({ ...invalidReplacement, wallet: { ...wallet, vault: corrupted } })).rejects.toThrow("unlock");
    await expect(execute({ ...op, wallet: { applicationSecret: applicationSecret() } })).rejects.toThrow("Open the proposed");
    const publicOnly = { ...op, enrollmentVault: null, challenge: { ...challenge, vaultDigest: null } };
    expect(await execute({ ...publicOnly, wallet: { applicationSecret: applicationSecret() } })).toHaveLength(1280);
  }, 30_000);

  it("refuses legacy 512 generation, descriptors and mislabeled vaults", async () => {
    const legacy = FalconKey.fromSeed(new Uint8Array(64), { variant: 1 });
    const descriptor = { scheme: "Kalvora Falcon HD v2", variant: 1, accountIndex: 0, walletHash: 1,
      publicKey: legacy.publicKey, address: legacy.address };
    expect(() => parseFalconDescriptor(descriptor)).toThrow();
    expect(() => parseFalconDescriptor({ ...descriptor, variant: 2 })).toThrow();
    const { vault } = await execute({ operation: "create-vault", accountId, password: password(), recoveryCodeCount: 1 });
    expect(() => parseFalconVault({ ...vault, descriptor })).toThrow();
    await expect(execute({ operation: "derive", applicationSecret: applicationSecret(), options: {
      // @ts-expect-error Old JavaScript callers can still request variant 1.
      variant: 1,
    } })).rejects.toThrow(/1024/);
  }, 30_000);

  it("preserves all 11 canonical address hashes for Falcon-1024", async () => {
    for (const walletHash of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] as const) {
      const descriptor = await execute({ operation: "derive", applicationSecret: applicationSecret(), options: { walletHash } });
      const bytes = deriveFalconAddress(bs58.decode(descriptor.publicKey), walletHash);
      expect(decodeWalletAddress(descriptor.address)).toEqual(bytes);
      if (walletHash === 6) {
        expect(bytes.length).toBe(1126);
        expect(bytes[1125]! & 0x7f).toBe(0);
      }
    }
  }, 60_000);

  it("terminates the one-shot worker on cancel, error, clone failure, or success", async () => {
    let created = 0;
    let failClone = false;
    let worker: StubWorker;
    class StubWorker {
      terminate = vi.fn();
      onmessage!: (event: { data: unknown }) => void;
      onerror!: () => void;
      postMessage() { if (failClone) throw new DOMException("bad clone", "DataCloneError"); }
      constructor() { created++; worker = this; }
    }
    vi.stubGlobal("Worker", StubWorker);
    try {
      const request = { operation: "derive" as const, applicationSecret: applicationSecret() };
      const aborted = new AbortController();
      aborted.abort();
      await expect(runFalconOperation(request, aborted.signal)).rejects.toThrow();
      expect(created).toBe(0);
      const active = new AbortController();
      const cancelled = runFalconOperation(request, active.signal);
      active.abort();
      await expect(cancelled).rejects.toThrow();
      expect(worker!.terminate).toHaveBeenCalledOnce();
      failClone = true;
      await expect(runFalconOperation(request)).rejects.toThrow("bad clone");
      expect(worker!.terminate).toHaveBeenCalledOnce();
      failClone = false;
      const failed = runFalconOperation(request);
      worker!.onerror();
      await expect(failed).rejects.toThrow();
      expect(worker!.terminate).toHaveBeenCalledOnce();
      const completed = runFalconOperation(request);
      worker!.onmessage({ data: { ok: true, value: "public" } });
      await expect(completed).resolves.toBe("public");
      expect(worker!.terminate).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
