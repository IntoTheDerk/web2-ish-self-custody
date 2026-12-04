import { vi } from "vitest";

// v0.18 vectors and archived service flows can explicitly opt into the retired primitive.
vi.mock("../../src/retiredAccountKeys.js", async () => {
  const { ed25519 } = await import("@noble/curves/ed25519.js");
  const { hexToBytes } = await import("@noble/hashes/utils.js");
  const { utf8 } = await import("../../src/encoding.js");
  const { isStrictEd25519PublicKey, verifyAccountChangeSignature } = await import("./historicalAccountSignatures.js");
  return {
    retiredAccountKeys: {
      keypair(seed: Uint8Array) {
        const secretKey = Uint8Array.from(seed);
        try {
          return { publicKey: ed25519.getPublicKey(secretKey), secretKey };
        } catch (error) {
          secretKey.fill(0);
          throw error;
        }
      },
      sign: ed25519.sign,
      acceptsPublicKey: isStrictEd25519PublicKey,
      verifyChange: verifyAccountChangeSignature,
      verifyChallenge(signature: string, message: string, publicKey: Uint8Array) {
        try {
          const normalized = signature.trim().toLowerCase();
          return /^[0-9a-f]{128}$/u.test(normalized) && ed25519.verify(hexToBytes(normalized), utf8(message), publicKey);
        } catch {
          return false;
        }
      },
    },
  };
});
