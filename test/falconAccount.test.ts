import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { falcon1024padded } from "@noble/post-quantum/falcon.js";
import bs58 from "bs58";
import { describe, expect, it, vi } from "vitest";
import * as client from "../src/client.js";
import { PQC_APPLICATION_SECRET_LABEL, PQC_HD_SCHEME } from "../src/chains/kalvoraPqc.js";
import { executePqcOperation } from "../src/chains/kalvoraPqcCustody.js";
import fixture from "../vectors/sign-in-ed25519-external-salt-v2.json" with { type: "json" };
import vector from "../vectors/sign-in-falcon1024-external-salt-v1.json" with { type: "json" };

vi.mock("@noble/curves/ed25519.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("@noble/curves/ed25519.js")>();
  const fail = () => { throw new Error("Falcon account flow used an Ed25519 key"); };
  return { ...original, ed25519: { ...original.ed25519, getPublicKey: fail, sign: fail, verify: fail } };
});

const text = new TextEncoder();
const message = text.encode("Falcon account fixture challenge");
const credentials = {
  username: fixture.username, password: text.encode(fixture.passwordUtf8),
  context: { applicationId: fixture.applicationId, networkId: fixture.networkId },
  salt: hexToBytes(fixture.saltHex),
};

describe("Falcon account signing and recovery", () => {
  it("derives and signs with the pinned account and wallet from one password entry", async () => {
    expect(client.signInFalcon1024ExternalSalt.id).toBe(vector.profile);
    const result = await client.withDerivedWallet(credentials, (wallet, secrets) => ({
      wallet,
      signature: wallet.signExactMessageUnsafe(message),
      walletSecret: Uint8Array.from(secrets.get(PQC_APPLICATION_SECRET_LABEL)!),
    }), { applicationSecrets: [PQC_APPLICATION_SECRET_LABEL] });
    const { wallet, signature } = result;
    const { identity } = wallet;
    expect(identity.curve).toBe("falcon1024");
    expect(identity.publicKeyBytes.length).toBe(1793);
    expect(identity.publicKeyBytes[0]).toBe(10);
    expect(identity.address).toBe(vector.signInAddress);
    expect(identity.publicKey).toBe("F_" + bytesToHex(identity.publicKeyBytes));
    expect(client.signInFalcon1024Codec.decodePublicKey(identity.publicKey)).toEqual(identity.publicKeyBytes);
    expect(signature.length).toBe(1280);
    expect(falcon1024padded.verify(signature, message, identity.publicKeyBytes)).toBe(true);
    expect(falcon1024padded.verify(signature, Uint8Array.of(1), identity.publicKeyBytes)).toBe(false);
    expect(() => wallet.signExactMessageUnsafe(message)).toThrowError(expect.objectContaining({ code: "wallet-scope-closed" }));

    const chainWallet = await executePqcOperation({ operation: "derive", applicationSecret: result.walletSecret });
    expect(chainWallet.scheme).toBe(PQC_HD_SCHEME);
    expect(chainWallet.keys).toHaveLength(1);
    expect(chainWallet.keys[0]!.algorithm).toBe(2);
    expect(chainWallet.address.length).toBeGreaterThanOrEqual(32);
    expect(bs58.decode(chainWallet.keys[0]!.publicKey)).not.toEqual(identity.publicKeyBytes);
  }, 60_000);

  it("restores an independent recovery signer from its backup and bounds signing to the callback", () => {
    expect(vector.recoverySeedFixtureField).toBe("saltHex");
    client.withFalconRecoveryKey(hexToBytes(fixture.saltHex), key => {
      expect(client.signInFalcon1024Codec.encodeAddress(hexToBytes(key.publicKeyHex))).toBe(vector.recoveryPublicKeySha256);
    });
    const seed = client.generateFalconRecoverySeed();
    const backup = Uint8Array.from(seed);
    expect(seed).not.toEqual(client.generateFalconRecoverySeed());
    const signInKey = client.deriveIdentityFromSeed(seed);
    const recovery = client.withFalconRecoveryKey(seed, key => ({
      key,
      signature: key.signExactMessageUnsafe(message),
    }));
    expect(recovery.key.publicKeyHex).toMatch(/^[0-9a-f]{3586}$/u);
    expect(recovery.key.publicKeyHex).not.toBe(signInKey.publicKey.slice(2));
    expect(seed).toEqual(backup);
    seed.fill(0);
    client.withFalconRecoveryKey(backup, (restored) => {
      expect(restored.publicKeyHex).toBe(recovery.key.publicKeyHex);
      const publicKey = hexToBytes(restored.publicKeyHex);
      expect(falcon1024padded.verify(recovery.signature, message, publicKey)).toBe(true);
      expect(falcon1024padded.verify(restored.signExactMessageUnsafe(message), message, publicKey)).toBe(true);
      expect(falcon1024padded.verify(recovery.signature, message, hexToBytes(signInKey.publicKey.slice(2)))).toBe(false);
      expect(() => restored.signExactMessageUnsafe(new Uint8Array())).toThrowError(expect.objectContaining({ code: "invalid-message" }));
    });
    expect(() => recovery.key.signExactMessageUnsafe(message)).toThrowError(expect.objectContaining({ code: "wallet-scope-closed" }));
    expect(() => client.withFalconRecoveryKey(backup, () => Promise.resolve())).toThrowError(expect.objectContaining({ code: "async-wallet-scope" }));
    backup.fill(0);
  }, 30_000);

  it("restores a default 1024 vault and rejects the previous account profile and codec", async () => {
    const seed = client.generateFalconRecoverySeed();
    try {
      const { vault, recoveryCodes } = await client.createWalletVaultWithRecoveryCodes({
        ...credentials, seed, recoveryCodeCount: 1,
      });
      expect(vault.profileId).toBe(vector.profile);
      const signature = await client.openWalletVaultWithRecoveryCode(vault, recoveryCodes[0]!, client.signInFalcon1024Codec,
        wallet => wallet.signExactMessageUnsafe(message));
      expect(falcon1024padded.verify(signature, message, client.signInFalcon1024Codec.decodePublicKey(vault.publicKey))).toBe(true);
      expect(() => client.parseWalletVault({
        ...vault, codecId: "web2ish-sign-in-falcon512-hex-v1", profileId: "web2ish-sign-in-falcon512-external-salt-v1",
      })).toThrow();
    } finally {
      seed.fill(0);
    }
  }, 60_000);

  it("rejects malformed keys, Falcon-512 and Ed25519 at the public boundary", async () => {
    const codec = client.signInFalcon1024Codec;
    const raw = new Uint8Array(1793);
    raw[0] = 10;
    const id = codec.encodePublicKey(raw);
    for (const bad of [id + "\n", id.slice(0, -1), id.replace("F_", "S_"), id.replace("0a", "09"), "F_0affff" + id.slice(8)]) {
      expect(() => codec.decodePublicKey(bad)).toThrowError(expect.objectContaining({ code: "invalid-public-key" }));
    }
    const retiredKey = "F_09" + "00".repeat(896);
    expect(() => codec.decodePublicKey(retiredKey)).toThrowError(expect.objectContaining({ code: "invalid-public-key" }));
    for (const curve of ["ed25519", "falcon512"]) {
      const legacy = { ...client.signInFalcon1024ExternalSalt, curve } as unknown as client.DerivationProfile;
      expect(() => client.defineDerivationProfile(legacy)).toThrowError(expect.objectContaining({ code: "invalid-profile" }));
      await expect(client.derivePublicIdentity({ ...credentials, profile: legacy })).rejects.toMatchObject({ code: "invalid-profile" });
      await expect(client.withDerivedWallet({ ...credentials, profile: legacy }, () => false)).rejects.toMatchObject({ code: "invalid-profile" });
    }
    expect(Object.keys(client).some((name) => /ed25519|falcon512/iu.test(name))).toBe(false);
  });
});
