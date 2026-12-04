// Copy into an isolated consumer directory before running so imports use its installed peers.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { withDerivedWallet } from "web2-ish-self-custody";
import { createIdentityService } from "web2-ish-self-custody/server";
import "web2-ish-self-custody/server/adapters/node";
import "web2-ish-self-custody/server/adapters/neon";

assert.equal(typeof createIdentityService, "function");
if (process.argv[2] === "none") {
  await assert.rejects(import("kalvora.js/wallet"), { code: "ERR_MODULE_NOT_FOUND" });
} else {
  const { kalvoraEd25519ExternalSalt } = await import("web2-ish-self-custody/chains/kalvora");
  const vector = JSON.parse(await readFile(new URL("../vectors/kalvora-ed25519-external-salt-v1.json",
    import.meta.resolve("web2-ish-self-custody")), "utf8"));
  const identity = await withDerivedWallet({
    profile: kalvoraEd25519ExternalSalt, username: vector.username,
    password: new TextEncoder().encode(vector.passwordUtf8),
    salt: Uint8Array.from(Buffer.from(vector.saltHex, "hex")),
    context: { applicationId: vector.applicationId, networkId: vector.networkId },
  }, wallet => wallet.identity);
  assert.equal(identity.address, vector.address);
  assert.equal(identity.publicKey, vector.publicKeyIdentifier);
  if (process.argv[2] === "0.0.2-alpha.1") {
    const { runFalconOperation } = await import("web2-ish-self-custody/chains/kalvora-falcon");
    const { prepareFalconTransaction } = await import("web2-ish-self-custody/chains/kalvora-intent");
    assert.equal(typeof runFalconOperation, "function");
    assert.equal(typeof prepareFalconTransaction, "function");
    await readFile(new URL("./kalvoraFalconWorker.js", import.meta.resolve("web2-ish-self-custody/chains/kalvora-falcon")));
  }
}
console.log("Packed consumer passed with Kalvora peer " + process.argv[2]);
