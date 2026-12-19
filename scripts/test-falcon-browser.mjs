import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { build, preview } from "vite";
import { signInFalcon1024Codec, signInFalcon1024ExternalSalt } from "web2-ish-self-custody";
import { buildChallengeMessage, canonicalWalletIdentity, verifyChallengeSignature } from "web2-ish-self-custody/server";

// Test the distributed JS in a production browser bundle, including its module worker.
const outDir = await mkdtemp(join(tmpdir(), "web2ish-falcon-browser-"));
const config = { root: resolve("test/browser-falcon"), configFile: false, logLevel: "warn",
  build: { outDir, emptyOutDir: true }, preview: { host: "127.0.0.1", port: 0 } };
let server;
let browser;
try {
  await build(config);
  server = await preview(config);
  browser = await chromium.launch({ executablePath: process.env.W2SC_CHROMIUM });
  const url = server.resolvedUrls.local[0];
  const first = await browser.newPage();
  await first.goto(url);
  await first.waitForFunction(() => !!window.falconTest);
  const setup = {
    accountId: "a62109ed-858b-42a9-a7cb-35180acd119f", mode: "per-account-deterministic",
    profileId: signInFalcon1024ExternalSalt.id, codecId: signInFalcon1024Codec.id,
    normalizedUsername: "browser-alice", applicationId: "browser-test", networkId: "kal_proto",
    publicSaltHex: "5c".repeat(32),
  };
  const challenge = buildChallengeMessage({ serviceProfileId: "browser-falcon", applicationId: setup.applicationId,
    networkId: setup.networkId, purpose: "registration", usernameNormalized: setup.normalizedUsername,
    nonceHex: "ba".repeat(32), expiresAt: new Date(Date.now() + 300_000) });
  const login = await first.evaluate(([s, m]) => window.falconTest.authenticate(s, m), [setup, challenge]);
  function verify(input) {
    assert.equal(input.signature.length, 1280);
    const pub = canonicalWalletIdentity(signInFalcon1024Codec, input);
    assert.equal(verifyChallengeSignature(pub, challenge, Buffer.from(input.signature).toString("hex")), true);
  }
  verify(login);
  const { proof, backup: accountBackup } = await first.evaluate(m => window.falconTest.recoverAccount(m), challenge);
  const recoveryId = "F_" + proof.publicKey;
  verify({ ...proof, publicKey: recoveryId, address: signInFalcon1024Codec.encodeAddress(signInFalcon1024Codec.decodePublicKey(recoveryId)) });
  verify(accountBackup);
  assert.notEqual(recoveryId, accountBackup.publicKey);
  assert.equal(await first.evaluate(() => window.falconTest.cancel()), true);
  const backup = await first.evaluate(() => window.falconTest.enroll());
  assert.equal(backup.vault.descriptor.scheme, "Kalvora Multi-PQC HD v1");
  assert.equal(backup.vault.descriptor.keys[0].algorithm, 2);
  await first.close();
  const second = await browser.newPage();
  await second.goto(url);
  await second.waitForFunction(() => !!window.falconTest);
  const restored = await second.evaluate(([s, m]) => window.falconTest.authenticate(s, m), [setup, challenge]);
  verify(restored);
  assert.equal(restored.publicKey, login.publicKey);
  const result = await second.evaluate(saved => window.falconTest.recoverAndPay(saved), backup);
  assert.equal(result.address, backup.vault.descriptor.address);
  for (const name of ["registration", "coin"]) {
    const bytes = Buffer.from(result[name], "base64");
    assert.ok(bytes.length > 1280);
    // Optional output for the native validator's offline settlement and restart test.
    if (process.argv[2]) await writeFile(join(process.argv[2], name + ".pb"), bytes);
  }
  const multisigPb = await second.evaluate(saved => window.falconTest.multisigRegister(saved), backup);
  assert.ok(Buffer.from(multisigPb, "base64").length > 1280);
  console.log("Browser Falcon account derivation, signatures, backup, recovery, registration, Coin and Multisig signing passed.");
} finally {
  await browser?.close();
  if (server) await server.close();
  await rm(outDir, { recursive: true, force: true });
}
