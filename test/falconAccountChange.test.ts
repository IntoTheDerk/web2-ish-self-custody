import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { falcon1024padded } from "@noble/post-quantum/falcon.js";
import { describe, expect, it } from "vitest";
import { buildFalconAccountChangeMessage, type FalconAccountChangeMessageInput } from "../src/accountChange.js";
import { verifyAccountSignature } from "../src/server/accountChangeSignature.js";
import vector from "../vectors/falcon1024-account-change-v3.json" with { type: "json" };

const encoder = new TextEncoder();
const input: FalconAccountChangeMessageInput = {
  serviceProfileId: vector.serviceProfileId, applicationId: vector.applicationId, networkId: vector.networkId,
  action: "recovery-key-enrollment", usernameNormalized: vector.usernameNormalized, nonceHex: vector.nonceHex,
  expiresAt: new Date(vector.expiresAt),
  authorizer: `key:F_0a${vector.keys.accountFillByteHex.repeat(1792)}`,
  subject: `recovery-key:0a${vector.keys.recoveryFillByteHex.repeat(1792)}`,
};

describe("Falcon account-change proofs", () => {
  it("pins the v3 UTF-8 transcript and canonical account and recovery principals", () => {
    const message = buildFalconAccountChangeMessage(input);
    const bytes = encoder.encode(message);
    expect(message.split("\n")[0]).toBe(vector.domain);
    expect(input.action).toBe(vector.action);
    expect(bytes).toHaveLength(vector.messageBytes);
    expect(bytesToHex(sha256(bytes))).toBe(vector.messageSha256Hex);
    for (const change of [
      { authorizer: `key:S_${"01".repeat(32)}` }, { subject: `recovery-key:${"02".repeat(32)}` },
      { subject: `recovery-key:0a${"ff".repeat(1792)}` }, { curve: "ed25519" },
      { subject: `recovery-key:09${"02".repeat(896)}` }, { curve: "falcon512" },
    ]) {
      expect(() => buildFalconAccountChangeMessage({ ...input, ...change } as FalconAccountChangeMessageInput)).toThrow();
    }
  });

  it("accepts only a padded Falcon-1024 signature over the exact message with the pinned key", () => {
    const key = falcon1024padded.keygen();
    try {
      const message = buildFalconAccountChangeMessage(input);
      const signature = bytesToHex(falcon1024padded.sign(encoder.encode(message), key.secretKey));
      const verify = (sig: string, msg = message) => verifyAccountSignature("falcon1024", key.publicKey, msg, sig);
      expect(verify(signature)).toBe(true);
      expect(verify(signature, message.replace("change falcon1024 v3", "change v2"))).toBe(false);
      for (const bad of ["00".repeat(64), "00".repeat(666), signature.toUpperCase(), signature.slice(2), signature + "00"]) {
        expect(verify(bad)).toBe(false);
      }
      expect(verifyAccountSignature("falcon1024", new Uint8Array(32), message, signature)).toBe(false);
    } finally {
      key.secretKey.fill(0);
    }
  });
});
