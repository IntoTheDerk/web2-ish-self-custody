import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { falcon512padded } from "@noble/post-quantum/falcon.js";
import bs58 from "bs58";
import { describe, expect, it, vi } from "vitest";
import * as client from "../src/client.js";
import { FALCON_APPLICATION_SECRET_LABEL } from "../src/chains/kalvoraFalcon.js";
import { executeFalconOperation } from "../src/chains/kalvoraFalconCustody.js";
import fixture from "../vectors/sign-in-ed25519-external-salt-v2.json" with { type: "json" };
import vector from "../vectors/sign-in-falcon512-external-salt-v1.json" with { type: "json" };

vi.mock("@noble/curves/ed25519.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("@noble/curves/ed25519.js")>();
  const fail = () => { throw new Error("Falcon account flow used an Ed25519 key"); };
  return { ...original, ed25519: { ...original.ed25519, getPublicKey: fail, sign: fail, verify: fail } };
});

const text = new TextEncoder();
const message = text.encode("Falcon account fixture challenge");
const credentials = {
  profile: client.signInFalcon512ExternalSalt,
  username: fixture.username, password: text.encode(fixture.passwordUtf8),
  context: { applicationId: fixture.applicationId, networkId: fixture.networkId },
  salt: hexToBytes(fixture.saltHex),
};

describe("Falcon account signing and recovery", () => {
  it("derives and signs with the pinned account and wallet from one password entry", async () => {
    expect(credentials.profile.id).toBe(vector.profile);
    expect(FALCON_APPLICATION_SECRET_LABEL).toBe(vector.walletLabel);
    const result = await client.withDerivedWallet(credentials, (wallet, secrets) => ({
      wallet,
      signature: wallet.signExactMessageUnsafe(message),
      walletSecret: Uint8Array.from(secrets.get(FALCON_APPLICATION_SECRET_LABEL)!),
    }), { applicationSecrets: [FALCON_APPLICATION_SECRET_LABEL] });
    const { wallet, signature } = result;
    const { identity } = wallet;
    expect(identity.curve).toBe("falcon512");
    expect(identity.address).toBe(vector.signInAddress);
    expect(identity.publicKey).toBe("F_" + bytesToHex(identity.publicKeyBytes));
    expect(client.signInFalcon512Codec.decodePublicKey(identity.publicKey)).toEqual(identity.publicKeyBytes);
    expect(signature.length).toBe(666);
    expect(falcon512padded.verify(signature, message, identity.publicKeyBytes)).toBe(true);
    expect(falcon512padded.verify(signature, Uint8Array.of(1), identity.publicKeyBytes)).toBe(false);
    expect(() => wallet.signExactMessageUnsafe(message)).toThrowError(expect.objectContaining({ code: "wallet-scope-closed" }));

    const chainWallet = await executeFalconOperation({ operation: "derive", applicationSecret: result.walletSecret });
    expect(chainWallet.address).toBe(vector.walletAddress);
    expect(bs58.decode(chainWallet.publicKey)).not.toEqual(identity.publicKeyBytes);
  }, 60_000);

  it("restores an independent recovery signer from its backup and bounds signing to the callback", () => {
    const seed = client.generateFalconRecoverySeed();
    const backup = Uint8Array.from(seed);
    expect(seed).not.toEqual(client.generateFalconRecoverySeed());
    const signInKey = client.deriveIdentityFromSeed(seed);
    const recovery = client.withFalconRecoveryKey(seed, key => ({
      key,
      signature: key.signExactMessageUnsafe(message),
    }));
    expect(recovery.key.publicKeyHex).toMatch(/^[0-9a-f]{1794}$/u);
    expect(recovery.key.publicKeyHex).not.toBe(signInKey.publicKey.slice(2));
    expect(seed).toEqual(backup);
    seed.fill(0);
    client.withFalconRecoveryKey(backup, (restored) => {
      expect(restored.publicKeyHex).toBe(recovery.key.publicKeyHex);
      const publicKey = hexToBytes(restored.publicKeyHex);
      expect(falcon512padded.verify(recovery.signature, message, publicKey)).toBe(true);
      expect(falcon512padded.verify(restored.signExactMessageUnsafe(message), message, publicKey)).toBe(true);
      expect(falcon512padded.verify(recovery.signature, message, hexToBytes(signInKey.publicKey.slice(2)))).toBe(false);
      expect(() => restored.signExactMessageUnsafe(new Uint8Array())).toThrowError(expect.objectContaining({ code: "invalid-message" }));
    });
    expect(() => recovery.key.signExactMessageUnsafe(message)).toThrowError(expect.objectContaining({ code: "wallet-scope-closed" }));
    expect(() => client.withFalconRecoveryKey(backup, () => Promise.resolve())).toThrowError(expect.objectContaining({ code: "async-wallet-scope" }));
    backup.fill(0);
  }, 30_000);

  it("rejects malformed public keys and Ed25519 profiles at the public boundary", async () => {
    const codec = client.signInFalcon512Codec;
    const raw = new Uint8Array(897);
    raw[0] = 9;
    const id = codec.encodePublicKey(raw);
    for (const bad of [id + "\n", id.slice(0, -1), id.replace("F_", "S_"), id.replace("09", "0a"), "F_09ffff" + id.slice(8)]) {
      expect(() => codec.decodePublicKey(bad)).toThrowError(expect.objectContaining({ code: "invalid-public-key" }));
    }
    const legacy = { ...credentials.profile, curve: "ed25519" } as unknown as client.DerivationProfile;
    expect(() => client.defineDerivationProfile(legacy)).toThrowError(expect.objectContaining({ code: "invalid-profile" }));
    await expect(client.derivePublicIdentity({ ...credentials, profile: legacy })).rejects.toMatchObject({ code: "invalid-profile" });
    await expect(client.withDerivedWallet({ ...credentials, profile: legacy }, () => false)).rejects.toMatchObject({ code: "invalid-profile" });
    expect(Object.keys(client).some((name) => name.toLowerCase().includes("ed25519"))).toBe(false);
  });
});
