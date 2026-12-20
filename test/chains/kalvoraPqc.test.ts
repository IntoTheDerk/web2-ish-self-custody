import "../support/withHistoricalAccountKeys.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import {
  deriveMerkleWalletAddress,
  KEY_ALGORITHM,
  PqcWallet,
  verifyDirectKeyBinding,
  verifyPqcSignature,
} from "kalvora.js/wallet";
import { describe, expect, it, vi } from "vitest";
import { signInFalcon1024ExternalSalt, withDerivedWallet } from "../../src/index.js";
import { executePqcOperation as execute } from "../../src/chains/kalvoraPqcCustody.js";
import {
  decodePqcAddress,
  parsePqcVault,
  parsePqcWalletDescriptor,
  PQC_APPLICATION_SECRET_LABEL,
  PQC_HD_SCHEME,
  PQC_ROOT_HKDF_INFO,
  pqcEnrollmentMessage,
  pqcVaultDigest,
  runPqcOperation,
  selectPqcSigningAlgorithm,
  type SupportedKeyAlgorithm,
} from "../../src/chains/kalvoraPqc.js";
import vector from "../../vectors/kalvora-multi-pqc-hd-v1.json" with { type: "json" };

const accountId = "00000000-0000-4000-8000-000000000001";
const deploymentId = "ab".repeat(32);
const password = () => new TextEncoder().encode("local fixture password");
const applicationSecret = () => hexToBytes(vector.deterministic.applicationSecretHex);

describe("Web2ish Multi-PQC HD v1 custody", () => {
  it("reproduces the deterministic single-key and multi-key wallets from sign-in credentials and frozen vector", async () => {
    const v = vector.deterministic;
    const secret = await withDerivedWallet({
      profile: signInFalcon1024ExternalSalt,
      username: v.username,
      password: new TextEncoder().encode(v.password),
      salt: hexToBytes(v.saltHex),
      context: { applicationId: v.applicationId, networkId: v.networkId },
    }, (_wallet, secrets) => Uint8Array.from(secrets.get(PQC_APPLICATION_SECRET_LABEL)!),
    { applicationSecrets: [PQC_APPLICATION_SECRET_LABEL] });
    expect(bytesToHex(secret)).toBe(v.applicationSecretHex);

    const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
    const derivedRoot = new Uint8Array(await crypto.subtle.deriveBits({
      name: "HKDF",
      hash: "SHA-512",
      info: new TextEncoder().encode(PQC_ROOT_HKDF_INFO),
      salt: hexToBytes(v.hkdfSaltHex) as BufferSource,
    }, key, 512));
    expect(bytesToHex(derivedRoot)).toBe(v.rootHex);

    const single = await execute({
      operation: "derive",
      applicationSecret: Uint8Array.from(secret),
      options: { accountIndex: v.singleKey.accountIndex, walletHash: v.singleKey.walletHash as 1 },
    });
    expect(single).toEqual(v.singleKey.descriptor);

    const multi = await execute({
      operation: "derive",
      applicationSecret: secret,
      options: {
        accountIndex: v.multiKey.accountIndex,
        walletHash: v.multiKey.walletHash as 1,
        algorithms: [
          KEY_ALGORITHM.FN_DSA_1024,
          KEY_ALGORITHM.ML_DSA_65,
          KEY_ALGORITHM.SLH_DSA_SHA2_128S,
        ],
      },
    });
    expect(multi).toEqual(v.multiKey.descriptor);
    expect(secret.every((b) => b === 0)).toBe(true);
    await expect(execute({ operation: "derive", applicationSecret: secret })).rejects.toThrow("active");
  }, 60_000);

  it("recovers a random Multi-PQC vault on another device, rewraps it, and rejects descriptor tampering", async () => {
    const v = vector.randomRoot;
    const getRandomValues = crypto.getRandomValues.bind(crypto);
    const rng = vi.spyOn(crypto, "getRandomValues").mockImplementation((bytes) => {
      if (bytes instanceof Uint8Array && bytes.length === 64) {
        bytes.set(hexToBytes(v.rootHex));
        return bytes;
      }
      return getRandomValues(bytes);
    });
    const { vault, recoveryCodes } = await execute({
      operation: "create-vault",
      accountId,
      password: password(),
      options: {
        accountIndex: v.accountIndex,
        walletHash: v.walletHash as 1,
        algorithms: [
          KEY_ALGORITHM.FN_DSA_1024,
          KEY_ALGORITHM.ML_DSA_65,
          KEY_ALGORITHM.SLH_DSA_SHA2_128S,
        ],
      },
      recoveryCodeCount: 2,
    }).finally(() => rng.mockRestore());

    const expected = vault.descriptor;
    expect(expected).toEqual(v.descriptor);

    const access = {
      accountId,
      vault: parsePqcVault(JSON.parse(JSON.stringify(vault))),
      unlock: { recoveryCode: recoveryCodes[0]! },
    };
    expect(await execute({ operation: "recover", wallet: access, expected })).toEqual(expected);

    const newPassword = () => new TextEncoder().encode("a different fixture password");
    const rewrapped = await execute({
      operation: "rewrap",
      wallet: access,
      expected,
      newPassword: newPassword(),
    });
    expect(rewrapped).toEqual({ ...vault, password: rewrapped.password });
    expect(rewrapped.password).not.toEqual(vault.password);

    const wallet = { ...access, vault: rewrapped };
    for (const unlock of [{ password: newPassword() }, { recoveryCode: recoveryCodes[1]! }]) {
      expect(await execute({ operation: "recover", wallet: { ...wallet, unlock }, expected })).toEqual(expected);
    }

    await expect(execute({ operation: "recover", wallet: { ...wallet, unlock: { password: password() } }, expected })).rejects.toThrow();
    await expect(execute({ operation: "recover", wallet: { ...wallet, accountId: crypto.randomUUID() }, expected })).rejects.toThrow();
    await expect(execute({ operation: "recover", wallet: { ...wallet, vault: { ...rewrapped, source: "application-secret-v1" } }, expected })).rejects.toThrow();
    for (const changed of [
      { accountIndex: 2 },
      { walletHash: 7 as const },
      { merkleRoot: "11".repeat(32) },
      { keys: expected.keys.map((k, idx) => idx === 0 ? { ...k, leafSalt: "ff".repeat(32) } : k) },
    ]) {
      await expect(execute({ operation: "recover", wallet, expected: { ...expected, ...changed } })).rejects.toThrow();
    }
    for (const n of [95, 97, 159, 161]) {
      expect(() => parsePqcVault({ ...vault, root: { ...vault.root, ciphertextHex: "0".repeat(n) } })).toThrow();
    }
    expect(() => parsePqcVault({ ...vault, password: { ...vault.password, ciphertextHex: "0".repeat(160) } })).toThrow();
    expect(() => parsePqcVault({ ...vault, extra: true })).toThrow();
    expect(() => parsePqcWalletDescriptor({ ...expected, merkleRoot: "0".repeat(64) })).toThrow();
    expect(() => parsePqcWalletDescriptor({ ...expected, keys: [...expected.keys].reverse() })).toThrow();
  }, 60_000);

  it("seals a deterministic Multi-PQC wallet and signs enrollment for any active algorithm", async () => {
    const { vault, recoveryCodes } = await execute({
      operation: "create-vault",
      applicationSecret: applicationSecret(),
      accountId,
      password: password(),
      options: {
        algorithms: [KEY_ALGORITHM.FN_DSA_1024, KEY_ALGORITHM.ML_DSA_65],
      },
      recoveryCodeCount: 1,
    });
    const expected = vault.descriptor;
    const wallet = { accountId, vault, unlock: { recoveryCode: recoveryCodes[0]! } };
    const challenge = {
      accountId,
      deploymentId,
      enrollmentAlgorithm: KEY_ALGORITHM.ML_DSA_65,
      descriptor: expected,
      expectedRevision: 0,
      serviceProfileId: "fixture",
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
      challengeId: crypto.randomUUID(),
      vaultDigest: pqcVaultDigest(vault),
    };
    const op = {
      operation: "sign-enrollment" as const,
      wallet,
      expected,
      accountId,
      deploymentId,
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      enrollmentVault: vault,
      challenge,
    };
    const sig = await execute(op);
    const mlDsaKey = expected.keys.find((k) => k.algorithm === KEY_ALGORITHM.ML_DSA_65)!;
    expect(verifyPqcSignature(KEY_ALGORITHM.ML_DSA_65, bs58.decode(mlDsaKey.publicKey), pqcEnrollmentMessage(challenge), sig)).toBe(true);

    for (const changed of [
      { accountId: crypto.randomUUID() },
      { deploymentId: "cc".repeat(32) },
      { algorithm: KEY_ALGORITHM.FN_DSA_1024 },
      { enrollmentVault: null },
      { challenge: { ...challenge, expiresAt: "2025-01-01T00:00:00.000Z" } },
    ]) {
      await expect(execute({ ...op, ...changed })).rejects.toThrow();
    }
    await expect(execute({ ...op, wallet: { applicationSecret: applicationSecret() } })).rejects.toThrow("Open the proposed");
    const publicOnly = { ...op, enrollmentVault: null, challenge: { ...challenge, vaultDigest: null } };
    const publicSig = await execute({ ...publicOnly, wallet: { applicationSecret: applicationSecret() } });
    expect(verifyPqcSignature(KEY_ALGORITHM.ML_DSA_65, bs58.decode(mlDsaKey.publicKey), pqcEnrollmentMessage(publicOnly.challenge), publicSig)).toBe(true);
  }, 60_000);

  it("supports all 9 PQC schemes and all 11 canonical Merkle address hashes", async () => {
    const allAlgorithms: readonly SupportedKeyAlgorithm[] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    const descriptor = await execute({
      operation: "derive",
      applicationSecret: applicationSecret(),
      options: { algorithms: allAlgorithms, walletHash: 1 },
    });
    expect(descriptor.scheme).toBe(PQC_HD_SCHEME);
    expect(descriptor.keys.map((k) => k.algorithm)).toEqual(allAlgorithms);
    expect(descriptor.keys.map((k) => k.leafIndex)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8]);

    for (const walletHash of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] as const) {
      const hashed = await execute({
        operation: "derive",
        applicationSecret: applicationSecret(),
        options: { algorithms: [KEY_ALGORITHM.ML_DSA_44], walletHash },
      });
      const bytes = deriveMerkleWalletAddress(hexToBytes(hashed.merkleRoot), walletHash);
      expect(decodePqcAddress(hashed.address, walletHash)).toEqual(bytes);
      if (walletHash === 6) {
        expect(bytes.length).toBe(1126);
        expect(bytes[1125]! & 0x7f).toBe(0);
      }
    }
    void PqcWallet;
  }, 120_000);

  it("terminates the one-shot PQC worker on cancel, error, clone failure, or success", async () => {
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
      await expect(runPqcOperation(request, aborted.signal)).rejects.toThrow();
      expect(created).toBe(0);
      const active = new AbortController();
      const cancelled = runPqcOperation(request, active.signal);
      active.abort();
      await expect(cancelled).rejects.toThrow();
      expect(worker!.terminate).toHaveBeenCalledOnce();
      failClone = true;
      await expect(runPqcOperation(request)).rejects.toThrow("bad clone");
      expect(worker!.terminate).toHaveBeenCalledOnce();
      failClone = false;
      const failed = runPqcOperation(request);
      worker!.onerror();
      await expect(failed).rejects.toThrow();
      expect(worker!.terminate).toHaveBeenCalledOnce();
      const completed = runPqcOperation(request);
      worker!.onmessage({ data: { ok: true, value: "public" } });
      await expect(completed).resolves.toBe("public");
      expect(worker!.terminate).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("signs standalone DirectKeyBinding proofs and selects non-retired or backup algorithms", async () => {
    const multi = await execute({
      operation: "derive",
      applicationSecret: applicationSecret(),
      options: {
        algorithms: [KEY_ALGORITHM.FN_DSA_512, KEY_ALGORITHM.ML_DSA_65, KEY_ALGORITHM.SLH_DSA_SHA2_128S],
      },
    });
    const chainId = new Uint8Array(32).fill(0x55);
    const walletAddress = bs58.decode(multi.address);
    const bindingNonce = new Uint8Array(32).fill(0x99);
    const binding = await execute({
      operation: "sign-direct-key-binding",
      wallet: { applicationSecret: applicationSecret() },
      expected: multi,
      algorithm: KEY_ALGORITHM.ML_DSA_87,
      chainId,
      walletAddress,
      nonce: 4n,
      bindingNonce,
    });
    expect(binding.algorithm).toBe(KEY_ALGORITHM.ML_DSA_87);
    expect(binding.publicKey).toBe(bs58.encode(binding.rawPublicKey));
    expect(verifyDirectKeyBinding({
      chainId,
      walletAddress,
      baseNonce: 4n,
      algorithm: binding.algorithm,
      rawPublicKey: binding.rawPublicKey,
      bindingNonce: binding.bindingNonce,
    }, binding.ownershipSignature)).toBe(true);

    expect(selectPqcSigningAlgorithm(
      multi,
      [KEY_ALGORITHM.FN_DSA_512, KEY_ALGORITHM.ML_DSA_65],
      [],
      KEY_ALGORITHM.FN_DSA_512,
    )).toEqual({ status: "ready", algorithm: KEY_ALGORITHM.FN_DSA_512, fallbackUsed: false });

    expect(selectPqcSigningAlgorithm(
      multi,
      [KEY_ALGORITHM.FN_DSA_512, KEY_ALGORITHM.ML_DSA_65],
      [KEY_ALGORITHM.FN_DSA_512],
      KEY_ALGORITHM.FN_DSA_512,
    )).toEqual({
      status: "ready",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      fallbackUsed: true,
      retiredPreferred: KEY_ALGORITHM.FN_DSA_512,
    });

    expect(selectPqcSigningAlgorithm(
      multi,
      [KEY_ALGORITHM.FN_DSA_512],
      [KEY_ALGORITHM.FN_DSA_512],
    )).toEqual({
      status: "activation-required",
      algorithm: KEY_ALGORITHM.ML_DSA_65,
      retiredAlgorithms: [KEY_ALGORITHM.FN_DSA_512],
    });

    expect(selectPqcSigningAlgorithm(
      multi,
      [KEY_ALGORITHM.FN_DSA_512],
      [KEY_ALGORITHM.FN_DSA_512, KEY_ALGORITHM.ML_DSA_65, KEY_ALGORITHM.SLH_DSA_SHA2_128S],
    )).toEqual({
      status: "exhausted",
      retiredAlgorithms: [KEY_ALGORITHM.FN_DSA_512],
    });
  }, 60_000);
});
