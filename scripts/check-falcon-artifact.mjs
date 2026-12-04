import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const files = (await readdir(dist, { recursive: true })).filter((name) => name.endsWith(".js"));
assert.ok(files.includes("client.js"), "Build the package before checking its contents.");
for (const name of files) {
  const source = await readFile(path.join(dist, name), "utf8");
  // The salt OPRF is the sole permitted import from noble's Edwards module.
  const withoutOprf = source.replaceAll('import { ristretto255_oprf } from "@noble/curves/ed25519.js";', "");
  assert.doesNotMatch(withoutOprf, /@noble\/curves\/ed25519|ed25519\s*\.\s*(?:getPublicKey|keygen|sign|verify|Point)|deriveHDPrivateKey|KEY_TYPE\.ED25519/u, name);
  assert.doesNotMatch(source, /\bfalcon512(?:padded)?\s*(?:[,.}]|as\b)|FALCON_VARIANT\.FALCON_512/u, name);
  assert.doesNotMatch(name.replaceAll("\\", "/"), /^(?:chains\/kalvora|index)\.js$/u, "Historical entry point in build");
}
console.log("Falcon artifact check passed for " + files.length + " modules.");
