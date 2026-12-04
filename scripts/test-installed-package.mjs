// Run from an isolated consumer so Node resolves only published exports and dependencies.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import * as core from "web2-ish-self-custody";
import * as server from "web2-ish-self-custody/server";
import { createPgIdentityService } from "web2-ish-self-custody/server/adapters/node";
import { createNeonIdentityService } from "web2-ish-self-custody/server/adapters/neon";

assert.ok(Object.keys(core).every(name => !/ed25519|falcon512/i.test(name)));
await assert.rejects(import("web2-ish-self-custody/chains/kalvora"), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
const config = { serviceProfileId: "packed-falcon", applicationId: "packed", networkId: "kal_proto" };
assert.equal(server.resolveIdentityServiceConfig(config).profile.id, core.signInFalcon1024ExternalSalt.id);
for (const curve of ["ed25519", "falcon512"]) {
  const old = { ...config, profile: { ...core.signInFalcon1024ExternalSalt, curve } };
  assert.throws(() => server.resolveIdentityServiceConfig(old));
  assert.throws(() => createPgIdentityService({ config: old, pool: {} }));
  assert.throws(() => createNeonIdentityService({ config: old, connectionString: "fixture", neon: () => ({}) }));
}

const seed = core.generateFalconRecoverySeed();
try {
  const { publicKey } = core.deriveIdentityFromSeed(seed);
  assert.match(publicKey, /^F_0a[0-9a-f]{3584}$/u);
  const recovery = core.withFalconRecoveryKey(seed, key => key.publicKeyHex);
  assert.match(recovery, /^0a[0-9a-f]{3584}$/u);
  assert.notEqual(recovery, publicKey.slice(2));
} finally {
  seed.fill(0);
}

if (process.argv[2] === "none") {
  await assert.rejects(import("kalvora.js/wallet"), { code: "ERR_MODULE_NOT_FOUND" });
} else {
  const { runFalconOperation } = await import("web2-ish-self-custody/chains/kalvora-falcon");
  const { prepareFalconTransaction } = await import("web2-ish-self-custody/chains/kalvora-intent");
  assert.equal(typeof runFalconOperation, "function");
  assert.equal(typeof prepareFalconTransaction, "function");
  await readFile(new URL("./kalvoraFalconWorker.js", import.meta.resolve("web2-ish-self-custody/chains/kalvora-falcon")));
}
console.log("Packed Falcon-only SDK passed with Kalvora peer " + process.argv[2]);
