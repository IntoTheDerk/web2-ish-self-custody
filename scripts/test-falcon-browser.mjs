import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { build, preview } from "vite";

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
  assert.equal(await first.evaluate(() => window.falconTest.cancel()), true);
  const backup = await first.evaluate(() => window.falconTest.enroll());
  await first.close();
  const second = await browser.newPage();
  await second.goto(url);
  await second.waitForFunction(() => !!window.falconTest);
  const result = await second.evaluate(saved => window.falconTest.recoverAndPay(saved), backup);
  assert.equal(result.address, backup.vault.descriptor.address);
  for (const name of ["registration", "coin"]) {
    const bytes = Buffer.from(result[name], "base64");
    assert.ok(bytes.length > 666);
    // Optional output for the native validator's offline settlement and restart test.
    if (process.argv[2]) await writeFile(join(process.argv[2], name + ".pb"), bytes);
  }
  console.log("Browser worker cancellation, recovery, registration and Coin signing passed.");
} finally {
  await browser?.close();
  if (server) await server.close();
  await rm(outDir, { recursive: true, force: true });
}
