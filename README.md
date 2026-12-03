# web2-ish-self-custody

**Sign in with a username and password. Hold your own keys.**
Ed25519 signing identities created in the browser, with a choice of per-account
deterministic keys or random keys protected by an encrypted vault.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#versioning-and-releases)
[![Node >= 22](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)

> **Security warning:** anyone who knows a public identity and its public salt can test password guesses offline. Deterministic password-derived custody is not equivalent to a randomly generated wallet seed. Use only high-entropy, password-manager-generated credentials and complete an independent security review before funded use.

> **Kalvora registered wallets (unpublished candidate).** New Kalvora accounts can keep their existing sign-in credentials and enroll a Falcon wallet for the registered-wallet network. Use `kalvora.js@0.0.2-alpha.1` and pin the deployment's genesis before signing. [Registration and first payment](docs/INTEGRATION.md#register-a-falcon-wallet-and-make-a-payment)

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [The model](#the-model)
- [Install](#install)
- [Quick start](#quick-start)
- [Account wallet modes](docs/WALLET_MODES.md)
- [Wallet vault and recovery code](#wallet-vault-and-recovery-code)
- [Random-seed identity](#random-seed-identity)
- [Identity server](#identity-server)
- [Adding a chain](#adding-a-chain)
- [API surface](#api-surface)
- [Immutable profiles and codecs](#immutable-profiles-and-codecs)
- [Security model](#security-model)
- [What it does not do](#what-it-does-not-do)
- [Used by](#used-by)
- [Migrating from v0.9.x](#migrating-from-v09x)
- [Development](#development)
- [Versioning and releases](#versioning-and-releases)
- [License](#license)

## Why

People know how to sign in with a username and a password. Self-custody usually
asks them to do something else entirely: write down a seed phrase, install an
extension, or trust a custodian with their keys.

Choose `walletMode: "per-account-deterministic"` to recreate a signing identity
from credentials and a saved account salt, or `"random-vault"` to encrypt a random
key and preserve it through password changes. These identities can be used
without holding funds; the platform handles fee sponsorship separately.
A vault keeps its key through a password change. With deterministic keys a new
password is a new key, and the identity service can rebind the account to it
(opt-in sign-in-key rotation) or recover the account with a recovery key the
user enrolled (opt-in recovery keys). See the
[account wallet modes guide](docs/WALLET_MODES.md).

- **No stored plaintext secrets.** Passwords, plaintext seeds, private keys,
  recovery codes and application secrets stay on the client; no server holds a
  plaintext seed or private key, a password, or a password hash. The wallet
  exists only while a callback runs.
- **No custodian.** The identity service holds public material: a public salt
  (one per service, or one per account), public keys, addresses, and session
  hashes. `random-vault` mode also stores each account's encrypted vault, which
  the service cannot open. A full database dump does not yield a wallet, but it
  does allow offline password guessing against public keys or vaults, so every
  mode depends on strong passwords.
- **A sign-in key apart from the wallet, when you need one.** Under the
  chain-neutral [sign-in profile](#a-sign-in-key-separate-from-the-wallet) the
  key the service enrolls is not a wallet, and the wallet is an application
  secret of the same password entry that the service never sees. It is served
  in the deterministic wallet modes.
- **One implementation.** Products that adopt it share one versioned,
  vector-tested implementation instead of each maintaining its own
  cryptographic copy.

The package has two halves:

- a **generic Ed25519 deterministic-custody core** that recreates a signing
  identity from a username and password without storing any wallet secret, and
- a **portable identity service** (`web2-ish-self-custody/server`) that owns the
  public salt such a derivation needs, verifies signatures over single-use
  challenges, and issues sessions.

The Kalvora integration uses a dedicated browser worker for Falcon key creation,
recovery and signing. A host can link a new wallet to an existing account and
keep the earlier wallet available with its original history. The historical
Ed25519 helper continues to derive SLIP-0010 keys at coin type 5258.

## How it works

A derivation is a fixed transcript. For the bundled Kalvora profile
(`web2ish-kalvora-ed25519-external-salt-v1`):

```text
  username ─────────► 1. normalize        ASCII trim + ASCII lowercase, 3–120 printable ASCII
                                │
  password bytes ───► 2. password hash    SHA-512( "…password hash v1\n" ‖ password )
                                │
  applicationId ────┐           ▼
  networkId ────────┴► 3. entropy          SHA-512( domain \n app \n network \n username \n hex(hash) )
                                │
  service's public ─► 4. scrypt           N=65536, r=8, p=1, dkLen=32  →  32-byte master seed
  32-byte salt                  │
                                ▼
                      5. key derivation   SLIP-0010 Ed25519 at m/44'/5258'/0'/0'/0'  (kalvora.js)
                                │
                                ▼
                      6. Ed25519 identity RFC 8032 public key from the 32-byte key
                                │
                                ▼
                      7. codec            address = base58(publicKey), identifier = "A_" ‖ address
```

1. **Normalize the username.** ASCII whitespace is trimmed and ASCII letters are
   lowercased (deliberately locale-independent). The result must be 3–120
   printable ASCII characters.
2. **Hash the password.** `SHA-512(utf8(passwordHashDomain) ‖ passwordBytes)`.
   The password is never normalized, and must be at least 10 Unicode code points
   and at most 1,024 UTF-8 bytes.
3. **Bind the context.** `SHA-512` over five newline-joined lines: the entropy
   domain, `applicationId`, `networkId`, the normalized username, and the
   password hash as lowercase hex. Two applications with the same credentials
   get different wallets.
4. **Stretch with scrypt**, using the 64-byte entropy as the scrypt password and
   the service's public 32-byte salt as the scrypt salt. The profile's KDF floor
   is enforced at definition time.
5. **Derive the chain key.** The profile's `keyDerivation` step turns the scrypt
   output into the wallet key. For Kalvora this is kalvora.js's SLIP-0010 at
   `m/44'/5258'/0'/0'/0'`, so coin type 5258 is part of every key.
6. **Compute the Ed25519 identity** from that 32-byte key.
7. **Encode it** through the profile's `IdentityCodec`: for Kalvora, the
   address is the base58 of the raw public key and the wire identifier is that
   address behind an `A_` tag.

Every intermediate buffer the package owns (password copy, hashes, salt copy,
scrypt output, key) is zeroed when the derivation finishes. The full byte-level
specification, including a committed test vector, is in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## The model

Four pieces, in order of how much they know:

| piece | what it is | who owns it |
| --- | --- | --- |
| **core** | username/password → 32-byte Ed25519 key → public identity, inside a callback scope | this package |
| **`IdentityCodec`** | how a 32-byte public key becomes an address and a wire identifier, and how that identifier decodes back | a chain |
| **`DerivationProfile`** | one immutable derivation transcript: curve, KDF parameters, salt policy, domain-separation strings, an optional key-derivation step, and the codec to encode with | a chain |
| **`KeyDerivation`** | an optional `{ id, deriveKey(masterSeed) }` step from the 32-byte scrypt output to the 32-byte wallet key, such as HD derivation at the chain's path | a chain |

Nothing in the derivation path or in the identity service contains the words
base58, bech32, or hex. Those live in a codec. Adding a chain is a new codec and
a new profile; it is never a patch to the core.

A profile is a protocol, not configuration. Its domain strings and KDF
parameters are part of the definition of every wallet derived under it, so a
change to any of them is a new profile id, never an edit. See
[the protocol](docs/PROTOCOL.md).

What the core guarantees:

- Derives a wallet only inside a callback scope, and zeroes the key on exit.
- Exposes the public identity and an exact-message signer, never a private-key
  export.
- Clears package-owned password, entropy, salt, and seed buffers on completion.
- Validates a profile at definition time, including a hard KDF floor, and a
  codec at definition time; the identity service round-trips the codec at
  startup.
- Ships stable test vectors and an independent Python reproduction of them.
- Uses no network, filesystem, storage, telemetry, or Node-only runtime APIs on
  the client path.

## Install

The package is not published to npm. Depend on an immutable, reviewed Git
commit — the form every current consumer uses:

```json
{
  "dependencies": {
    "web2-ish-self-custody": "git+https://github.com/IntoTheDerk/web2-ish-self-custody.git#<reviewed-commit-sha>"
  }
}
```

Pin a full 40-character commit SHA rather than a branch or a tag name. The
package builds itself through its `prepare` script during the Git install.
Node 22 or later is required.

Install the optional Kalvora peer in applications that use registered wallets.
The reviewed SDK for validator v47 (header `200044`) is published on npm.

```json
{
  "dependencies": {
    "web2-ish-self-custody": "git+https://github.com/IntoTheDerk/web2-ish-self-custody.git#<reviewed-commit-sha>",
    "kalvora.js": "0.0.2-alpha.1"
  }
}
```

The historical Ed25519 entry point also supports SDK versions
`0.0.1-alpha.1`, `.2` and `.3`. Applications using only sign-in, legacy vaults
and ordinary identity routes can omit the chain peer. A server accepting Falcon
enrollment proofs needs the current SDK.

| entry point | contents |
| --- | --- |
| `web2-ish-self-custody` | the chain-agnostic core, the sign-in profile, and the wallet vault |
| `web2-ish-self-custody/chains/kalvora-falcon` | browser worker for creating, recovering and using a registered Falcon wallet |
| `web2-ish-self-custody/chains/kalvora-intent` | review registration and Coin transactions and attach verified proofs to an SDK draft |
| `web2-ish-self-custody/chains/kalvora` | historical Ed25519 codec, profile and master-seed helpers |
| `web2-ish-self-custody/server` | the identity service, router, email delivery, and migrations |
| `web2-ish-self-custody/server/adapters/neon` | `createNeonIdentityService` on its own |
| `web2-ish-self-custody/server/adapters/node` | `createPgIdentityService` and `nodeRequestListener` on their own |

## Quick start

For a registered Kalvora wallet, start with [Falcon custody](docs/WALLET_MODES.md#registered-kalvora-wallets)
and [transaction signing](docs/INTEGRATION.md#register-a-falcon-wallet-and-make-a-payment).
The example below reproduces the historical Ed25519 sign-in flow.

A derivation takes a profile **object**, not a profile id. The core has no
profile registry — the chain package is the registry.

```ts
import { withDerivedWallet } from "web2-ish-self-custody";
import { kalvoraEd25519ExternalSalt } from "web2-ish-self-custody/chains/kalvora";

const password = new TextEncoder().encode(userSuppliedPassword);
try {
  const proof = await withDerivedWallet(
    {
      profile: kalvoraEd25519ExternalSalt,
      username,
      password,
      // Exactly 32 bytes, published by your own service. Public metadata.
      salt: publicSaltFromYourService,
      context: {
        applicationId: "example-app",
        networkId: "kalvora-mainnet",
      },
      // Optional: signal (AbortSignal) and onProgress (0..1) for the scrypt step.
    },
    // Must be synchronous. The signer stops working when it returns.
    (wallet) => ({
      identity: wallet.identity, // address, publicKey, publicKeyBytes, fingerprint, …
      signature: wallet.signExactMessageUnsafe(exactTypedMessageBytes),
    }),
  );
} finally {
  password.fill(0);
}
```

`derivePublicIdentity(credentials)` runs the same derivation and returns only
the public identity, for discovery or enrollment.

The salt is public derivation metadata, not a password or a custody secret. It
must remain byte-for-byte stable for the lifetime of the wallet: losing,
rotating, or returning the wrong service salt derives a different wallet. Pin
the profile in source and validate the salt source rather than accepting KDF
parameters from a server response. Run derivation in a short-lived dedicated
worker; see [Deriving in a client](docs/INTEGRATION.md#deriving-in-a-client).

### Application secrets

An application that needs a password-derived secret of its own, such as the
root of a key-encryption key, requests it by label in the same derivation
instead of running a second KDF:

```ts
const root = await withDerivedWallet(
  credentials,
  // Copy it out: the map's arrays are zeroed when this callback returns.
  (_wallet, secrets) => Uint8Array.from(secrets.get("example-secret-v1")!),
  { applicationSecrets: ["example-secret-v1"] },
);
try {
  // Import `root` as a non-extractable key, then let the bytes go.
} finally {
  root.fill(0);
}
```

Each secret is 32 bytes of HKDF-SHA256 from the scrypt output, bound to the
profile, context, username and label. It is independent of the wallet key for
any profile whose key-derivation step is one-way, as Kalvora's is: a holder of
the wallet key cannot compute it. Secrets are zeroed when the callback returns,
so copy one inside the callback if it must outlive it; returning a secret
itself fails (`wallet-scope-closed`). Labels match
`^[a-z0-9][a-z0-9._:-]{2,79}$` and are unique per request
(`invalid-secret-label`). A profile without a key-derivation step, or with one
that returns the scrypt output unchanged, refuses them (`secret-unavailable`);
the core cannot check that any other step is one-way. A password change gives
every label a new secret.
See [the protocol](docs/PROTOCOL.md#application-secrets).

### A sign-in key separate from the wallet

Under the historical Kalvora profile the key that signs in to your identity service is the
user's wallet. To keep them apart, derive under the chain-neutral sign-in
profile, whose key (`S_` and hex) is what the service enrolls, and open the
historical Ed25519 wallet from an application secret of the same run:

```ts
import { signInEd25519ExternalSalt, withDerivedWallet } from "web2-ish-self-custody";
import { withKalvoraWalletFromMasterSeed } from "web2-ish-self-custody/chains/kalvora";

const signed = await withDerivedWallet(
  { profile: signInEd25519ExternalSalt, username, password, salt, context },
  (signIn, secrets) => {
    // Check the password first: the wallet has no check value of its own.
    if (signIn.identity.publicKey !== enrolledSignInPublicKey) throw new Error("wrong password");
    return withKalvoraWalletFromMasterSeed(secrets.get("example-wallet-seed-v1")!, (wallet) =>
      wallet.signExactMessageUnsafe(exactTypedMessageBytes),
    );
  },
  { applicationSecrets: ["example-wallet-seed-v1"] },
);
```

`withKalvoraWalletFromMasterSeed` is synchronous, takes exactly 32 bytes in a
plain `Uint8Array` (not a Buffer or other subclass) and refuses an all-zero
seed, which is what a secret holds after its `withDerivedWallet` scope has
ended (`invalid-seed`). It works on its own copy and zeroes the wallet key when
its callback returns. Open the wallet inside the `withDerivedWallet` callback,
as above. This sign-in flow sends only the sign-in proof. Opt-in Falcon
enrollment also shares the public wallet descriptor and, if enabled, its
encrypted backup. The sign-in public key is still a password oracle, and so
is the wallet's address once it is public. A password change gives a new
wallet unless the application keeps its own encrypted backup of the master
seed. See [the pattern](docs/INTEGRATION.md#a-sign-in-key-separate-from-the-wallet)
and [the protocol](docs/PROTOCOL.md#part-3--the-sign-in-profile).

### The signer is deliberately named unsafe

`signExactMessageUnsafe` signs precisely the bytes it is handed (1 byte to
1 MiB), with no framing or prehashing. It is the primitive needed for exact
on-chain transaction bytes, not permission to sign bytes supplied by a server or
an untrusted renderer. A consuming application must locally reconstruct a typed
intent, show a trusted confirmation, and only then pass the exact verified bytes
to the scoped signer.

## Wallet vault and recovery code

Deterministic derivation alone cannot survive a password change: a new password
is a new wallet, and a forgotten password is a lost one. (The identity service's
opt-in [account changes](docs/SERVER_API.md#account-changes-and-recovery-keys-opt-in)
can rebind an account to the new password's key, or recover the account with a
recovery key, and its opt-in [account resets](docs/SERVER_API.md#account-resets-opt-in)
with an emailed code or from a signed-in session, but the old key stays lost.) A wallet vault
(`src/vault.ts`, since v0.5.0) decouples the two by storing the seed encrypted
under two independent wrappers.

```ts
import {
  createWalletVaultFromCredentials,
  openWalletVaultWithPassword,
  parseWalletVault,
  rewrapWalletVaultPassword,
} from "web2-ish-self-custody";
import { kalvoraEd25519Codec, kalvoraEd25519ExternalSalt } from "web2-ish-self-custody/chains/kalvora";

// Enrol the wallet these credentials already derive; its address is preserved.
// vaultPassword is the UTF-8 encoding of at least 10 characters (at most 1,024
// bytes) and may differ from the derivation password.
const { vault, recoveryCode } = await createWalletVaultFromCredentials(
  { profile: kalvoraEd25519ExternalSalt, username, password, salt, context },
  vaultPassword,
);
// Show recoveryCode to the user once so they can write it down. Store `vault`
// (a plain JSON-serializable object) wherever the application keeps it.

// Later: parse what came back from storage, then open it inside a scope.
const signature = await openWalletVaultWithPassword(
  parseWalletVault(storedVault),
  vaultPassword,
  kalvoraEd25519Codec,
  (wallet) => wallet.signExactMessageUnsafe(exactTypedMessageBytes),
);

// Password forgotten: unlock with the recovery code and set a new password.
// The seed, and therefore the address, does not change.
const rotated = await rewrapWalletVaultPassword(
  parseWalletVault(storedVault),
  { recoveryCode },
  newVaultPassword,
  recoveryCode,
);
```

How it works:

- A random 32-byte data key encrypts the seed with AES-256-GCM (WebCrypto).
  The data key is wrapped twice: once under a key stretched from the vault
  password with scrypt at the profile's KDF parameters and a fresh random salt,
  and once under a key derived by HKDF-SHA-256 from the recovery code.
- `generateRecoveryCode()` produces a 256-bit code in a 32-symbol alphabet
  without `I`, `O`, `0`, or `1`, grouped in fours, and is what the create
  functions use by default. The recovery wrapper does no stretching, so a code
  must always come from this function and never be user-chosen; the optional
  `recoveryCode` parameters exist only to re-seal a kit the user already holds.
  `normalizeRecoveryCode` accepts any case and grouping when it is typed back.
- The format, version, profile id, codec id, application id, network id,
  normalized username, address, and public key are authenticated as AES-GCM
  associated data, so a relabelled envelope does not open. On open, the
  decrypted seed is re-derived to its address and compared with the envelope.
- A wrong password, a wrong recovery code, and a tampered envelope all fail with
  the same error code, `vault-authentication-failed`.
- Opening follows the same scope rules as derivation: the callback must be
  synchronous, and the signer stops working when it returns.

The entry points:

| export | purpose |
| --- | --- |
| `createWalletVault({ profile, context, username, password, seed, recoveryCode? })` | seals any 32-byte seed the application already has, such as a random one |
| `createWalletVaultFromCredentials(credentials, vaultPassword, recoveryCode?)` | derives the deterministic seed and seals it without ever returning it |
| `openWalletVaultWithPassword(vault, password, codec, useWallet)` | opens with the password |
| `openWalletVaultWithRecoveryCode(vault, recoveryCode, codec, useWallet)` | opens with the recovery code |
| `rewrapWalletVaultPassword(vault, unlock, newPassword, recoveryCode)` | re-seals the same seed under a new password; `unlock` is `{ password }` or `{ recoveryCode }` |
| `parseWalletVault(value)` | strict structural validation of a stored vault before any key work |
| `generateRecoveryCode()` / `normalizeRecoveryCode(code)` | recovery-code generation and input normalization |

Limits worth stating plainly:

- Losing **both** the vault password and the recovery code loses the wallet.
  There is no server-side reset, by design.
- The vault does not store its recovery code. `rewrapWalletVaultPassword`
  re-seals with whatever code it is given, without checking it against the old
  wrapper, so pass the user's existing code to keep their written-down kit
  valid. Unlocking with `{ recoveryCode }` and passing that same code, as above,
  checks it first.
- Anyone holding a vault can test password guesses against it offline at the
  scrypt cost recorded in the envelope (the profile's cost when the vault was
  created here), much as anyone holding a public address can against a
  deterministic wallet. A strong vault password still matters.
- The vault header (username, address, public key, application, network) is
  readable by whoever stores it. Only the seed and data key are encrypted.
- Client helpers return vaults without persisting or transmitting them. The
  optional identity service stores encrypted vaults in `random-vault` mode;
  the host supplies access authorization, backups, and recovery-code delivery.

### Several recovery codes (vault v2)

A v1 vault has one recovery code, and every re-seal rebuilds its wrapper, so a
user who changes the password without the code gets a new one. The v2 envelope
(since v0.18.0) holds a set of codes, 5 by default and 10 at most. Each code
wraps the same data key in its own slot, and v2 keeps that data key across
changes: a new password leaves every code working, and the set can be replaced
with any one code.

```ts
import {
  createWalletVaultWithRecoveryCodes,
  openWalletVaultWithRecoveryCode,
  recoveryCodeHints,
  removeWalletVaultRecoveryCode,
  replaceWalletVaultRecoveryCodes,
  rewrapWalletVaultPasswordV2,
  upgradeWalletVaultRecoveryCodes,
} from "web2-ish-self-custody";

// A new wallet: show all the codes once, to be kept in separate places.
const { vault, recoveryCodes } = await createWalletVaultWithRecoveryCodes({
  profile, context, username, password: vaultPassword, seed,
});

// Any one code opens the wallet, as often as needed.
await openWalletVaultWithRecoveryCode(vault, recoveryCodes[2], codec, useWallet);

// A new password touches no code.
const rotated = await rewrapWalletVaultPasswordV2(vault, { recoveryCode: recoveryCodes[0] }, newVaultPassword);

// Retire one code by its public hint (its first four characters), or replace the set.
const fewer = removeWalletVaultRecoveryCode(vault, recoveryCodeHints(vault)[1]);
const fresh = await replaceWalletVaultRecoveryCodes(vault, { password: vaultPassword });

// Move an existing v1 vault onto a code set. Its single code stops working.
const upgraded = await upgradeWalletVaultRecoveryCodes(storedV1Vault, { password: vaultPassword }, vaultPassword);
```

| export | purpose |
| --- | --- |
| `createWalletVaultWithRecoveryCodes({ profile, context, username, password, seed, recoveryCodeCount? })` | seals a seed into a v2 vault and returns its codes |
| `createRandomAccountWalletWithRecoveryCodes(setup, profile, password, recoveryCodeCount?)` | the `random-vault` account wallet, sealed as v2 |
| `upgradeWalletVaultRecoveryCodes(vault, unlock, password, recoveryCodeCount?)` | re-seals a v1 or v2 vault from scratch as v2 with a fresh set; `password` is what the result opens with |
| `replaceWalletVaultRecoveryCodes(vault, unlock, recoveryCodeCount?)` | replaces every code of a v2 vault; the password is neither needed nor changed |
| `removeWalletVaultRecoveryCode(vault, hint)` | drops one slot; refuses to remove the last |
| `rewrapWalletVaultPasswordV2(vault, unlock, newPassword)` | new password, same codes |
| `generateRecoveryCodes(count?)` / `recoveryCodeHint(code)` / `recoveryCodeHints(vault)` | a set with distinct hints, a code's hint, a vault's hints |
| `parseWalletVault(value)` / `parseWalletVaultV1` / `parseWalletVaultV2` | strict validation of either format, or of one |

`openWalletVaultWithPassword`, `openWalletVaultWithRecoveryCode` and
`parseWalletVault` accept both formats. The v1 functions are unchanged and
refuse a v2 vault.

What the set is and is not:

- The codes are spare keys, not one-time codes. Using one does not spend it, and
  each is a full key to the wallet, so more codes are more copies to protect.
- Removing or replacing a code changes the envelope it is applied to. Anyone who
  kept an older copy of the vault can still open that copy with the old code. A
  host must stop serving old copies, and a compromised key still needs a
  separate key migration.
- Each slot's `hint`, the first four characters of its code, is stored in the
  clear so a person can tell their codes apart. It discloses 20 of the code's
  256 bits.
- Losing the password and every code loses the wallet.

The exact envelope is in
[docs/PROTOCOL.md](docs/PROTOCOL.md#wallet-vault-envelope-v2).

See [Encrypted-vault integrations](docs/INTEGRATION.md#encrypted-vault-integrations).

## Random-seed identity

For wallets that are not password-derived, the package standardizes only the
public-key derivation and address encoding of a seed the application already
owns:

```ts
import { deriveKalvoraEd25519IdentityFromSeed } from "web2-ish-self-custody/chains/kalvora";

const seed = crypto.getRandomValues(new Uint8Array(32));
try {
  const identity = deriveKalvoraEd25519IdentityFromSeed(seed);
  console.log(identity.address, identity.codecId);
} finally {
  seed.fill(0);
}
```

The seed is used as the Ed25519 private key directly, with no SLIP-0010 step.
This entry point does not derive the seed from credentials and does not store,
encrypt, recover, or sign with it. The generic form is
`deriveIdentityFromSeed(seed, codec)`; the Kalvora helper is that function with
`kalvoraEd25519Codec` applied. To encrypt such a seed, seal it in a
[wallet vault](#wallet-vault-and-recovery-code) with `createWalletVault`.

## Identity server

`web2-ish-self-custody/server` is the server half of any `external-32` profile,
and the only stateful part of the package. It takes the same profile object the
client derives with, so addresses are encoded through the client's codec rather
than a convention hardcoded in the server.

| the server holds | the server never holds |
| --- | --- |
| the per-service or per-account 32-byte public salt and the pinned scrypt parameters | a password or recovery code, or any hash or transform of a password other than the enrolled public key and, in `random-vault` mode, the vault's password wrapper |
| normalized usernames, display names, optional emails and verification state | a plaintext seed, private key, secret scalar, or application secret |
| the enrolled key's public material: address, encoded public key, codec id, fingerprint (a wallet only under a chain wallet profile; a sign-in key under the sign-in profile) | in the deterministic modes, any ciphertext, encrypted vault, or key-escrow blob |
| the encrypted vault and its revision, only in `random-vault` mode | |
| single-use challenge nonces, SHA-256 hashes of session tokens and email codes, append-only audit rows | |
| per session: hashes of the user agent and of the caller's IP (unless `storeSessionClientHashes` is `false`) and an optional coarse client label | |
| rate-limit buckets derived from the caller's IP hash, whatever `storeSessionClientHashes` says, until `pruneExpired` removes them 24 hours after their last update | |
| with recovery keys enabled, recovery public keys and SHA-256 digests of recovery tokens | |

There is no password column, and the recovery tables hold public keys and
token digests only. In the deterministic modes,
under a chain wallet profile a stolen database gives an attacker exactly what
any holder of a public address already has. Under the sign-in profile it also
gives an offline password oracle, the enrolled sign-in public key, for every
account, including accounts whose wallet address was never published. In
`random-vault` mode the stored vault is that oracle for every account. The work
per guess is the same scrypt cost in every case; see
[the server API](docs/SERVER_API.md#why-a-stolen-database-yields-no-wallet).
Configure vault download authorization and follow
[the wallet modes guide](docs/WALLET_MODES.md).

### The challenge flow

The client derives; the server verifies. No step reverses that.

```text
client                                                   server
  │ GET  /profile ──────────────────────────────────────► │  publish salt + pinned profile
  │ ◄── pin-check profileId, codecId, kdf, app, network   │
  │ POST /challenges { purpose, username } ─────────────► │  mint single-use 32-byte nonce
  │ ◄── exact message to sign                             │
  │ validate message field by field                       │
  │ derive in a worker, sign the message bytes            │
  │ POST /accounts  (registration) ─────────────────────► │  recompute address from key,
  │ POST /sessions  (login) ────────────────────────────► │  verify signature, consume
  │ ◄── account + session (HttpOnly cookie or bearer)     │  challenge, issue session
```

Only a SHA-256 hash of the session token is stored. Challenges are minted for
unknown usernames too, so the flow does not enumerate accounts. The full
[registration](docs/SERVER_API.md#registration-sequence) and
[login](docs/SERVER_API.md#login-sequence) sequences, the wire format, and the
challenge message format are in [docs/SERVER_API.md](docs/SERVER_API.md).

### Deploying on Vercel with Neon

```ts
// app/api/identity/[...path]/route.ts
import { neon } from "@neondatabase/serverless";
import { kalvoraEd25519ExternalSalt } from "web2-ish-self-custody/chains/kalvora";
import {
  createIdentityRouter,
  createNeonIdentityService,
} from "web2-ish-self-custody/server";

const service = createNeonIdentityService({
  neon,
  connectionString: process.env.DATABASE_URL!,
  config: {
    serviceProfileId: "example-app-password-wallet-v1",
    profile: kalvoraEd25519ExternalSalt,
    applicationId: "example-app",
    networkId: "kalvora-mainnet",
  },
});

const handler = createIdentityRouter(service, {
  basePath: "/api/identity",
  trustedOrigins: ["https://app.example.com"],
});

export { handler as GET, handler as POST, handler as PATCH, handler as DELETE };
```

### Self-hosted with Node and `pg`

```ts
import { createServer } from "node:http";
import { Pool } from "pg";
import { kalvoraEd25519ExternalSalt } from "web2-ish-self-custody/chains/kalvora";
import {
  createIdentityRouter,
  createPgIdentityService,
  nodeRequestListener,
} from "web2-ish-self-custody/server";

const service = createPgIdentityService({
  pool: new Pool({ connectionString: process.env.DATABASE_URL, max: 10 }),
  config: {
    serviceProfileId: "example-app-password-wallet-v1",
    profile: kalvoraEd25519ExternalSalt,
    applicationId: "example-app",
    networkId: "kalvora-mainnet",
  },
});

const handler = createIdentityRouter(service, {
  basePath: "/api/identity",
  trustedOrigins: ["https://app.example.com"],
});

createServer(nodeRequestListener(handler)).listen(8080);
```

`createIdentityRouter` returns a plain Fetch handler, and `nodeRequestListener`
wraps that same handler, so the two deployments run identical service code, SQL,
and schema. Neither `@neondatabase/serverless` nor `pg` is a dependency of this
package; both adapters take an already-constructed client injected by the host.

Run `service.migrate()` from a deploy step, not from request handling. Its first
successful run against a new database is the moment that service's public salt
comes into existence, and the schema then refuses to change it: the database is
the wallet namespace, so back it up. Schedule `service.pruneExpired()` for
maintenance. Optional config includes `tablePrefix`, session, challenge, and
email-verification TTLs, `requireVerifiedEmail`, and `storeSessionClientHashes`.
A sessions list with signing out of one or every other session is opt-in: the
router's `accountSecurityRoutes` option mounts it, and its `clientLabel` hook
stores a coarse label per session (see
[Session management](docs/SERVER_API.md#session-management-opt-in)). Sign-in-key
rotation, the signed email change, recovery keys and the security-event list are
service methods a host routes itself; `accountSecurity` turns on rotation and
recovery keys (see
[Account changes](docs/SERVER_API.md#account-changes-and-recovery-keys-opt-in)).
Account recovery by email, the signed-in reset (a 72-hour wait that any other
session, a password sign-in or a password change aborts) and reauthentication
for a host label are service methods too; `accountSecurity.emailReset` and
`accountSecurity.signedInReset` turn the resets on (see
[Account resets](docs/SERVER_API.md#account-resets-opt-in)).

### Email verification delivery

Since v0.9.1 the router can deliver verification codes itself. Without the
`emailVerification` option, `POST /email-verifications` still mints and stores
a code, but nobody receives it (suitable only for a host that calls
`service.startEmailVerification(...)` and sends the code itself).

```ts
import {
  createEmailSender,
  createIdentityRouter,
} from "web2-ish-self-custody/server";

const handler = createIdentityRouter(service, {
  basePath: "/api/identity",
  trustedOrigins: ["https://app.example.com"],
  emailVerification: {
    sender: createEmailSender({ provider: "resend", apiKey: process.env.RESEND_API_KEY! }),
    from: "Example <verify@example.com>",
    replyTo: "support@example.com", // optional
    theme: { productName: "Example", accentColor: "#2f6fed" },
    onFailure: (failure) => console.warn("verification email not sent", failure),
  },
});
```

| `provider` | factory | credential option |
| --- | --- | --- |
| `resend` | `createResendEmailSender` | `apiKey` |
| `postmark` | `createPostmarkEmailSender` | `serverToken` (and `messageStream`, default `outbound`) |
| `sendgrid` | `createSendGridEmailSender` | `apiKey` |

- Each provider is a single HTTPS `POST` through `fetch` with no added
  dependency; `baseUrl`, `fetch`, and `timeoutMs` (default 10 s) are optional.
  Any object with a `provider` label and a `send(message)` method is an
  `EmailSender`, so another transport plugs in without a change here.
- Style the built-in template with `theme` (`productName` is required), or
  replace it entirely with `render(input) → { subject, text, html }`. A rendered
  message that does not carry the code in both its text and HTML parts is
  refused rather than sent.
- A provider credential is held in a closure, never on the sender object.
  Nothing in the delivery path logs; `onFailure` receives only `provider`,
  `reason`, and HTTP `status`. A failed send answers `email-delivery-failed`
  (502).

See [Email delivery](docs/SERVER_API.md#email-delivery) for every theme field,
and [Rate limits](docs/SERVER_API.md#rate-limits) before exposing the route.

### Serviceable profiles

Serviceability is a policy, not a list: any profile whose `saltPolicy` is
`external-32` and whose codec round-trips can be configured. A profile that
derives its own salt has nothing for a server to own, and the service rejects it
at construction with `invalid-service-profile`. Both bundled profiles qualify:
the Kalvora profile, whose enrolled key is the wallet, and the sign-in profile,
whose enrolled key is not, and which refuses a Kalvora key at registration.
`random-vault` mode serves chain wallet profiles only and refuses the sign-in
profile.

## Adding a chain

A chain is one file: a codec, one or more profiles, and nothing else. Below is a
complete working example for a hypothetical chain whose address is the
lowercase hex of the public key behind an `0x` tag.

```ts
import {
  DerivationError,
  assertCodecRoundTrip,
  defineDerivationProfile,
  defineIdentityCodec,
  withDerivedWallet,
  type DerivationProfile,
  type IdentityCodec,
} from "web2-ish-self-custody";

const HEX_ADDRESS = /^0x[0-9a-f]{64}$/u;

const toHexAddress = (publicKeyBytes: Uint8Array): string =>
  `0x${Array.from(publicKeyBytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;

export const exampleCodec: IdentityCodec = defineIdentityCodec({
  id: "example-ed25519-hex-v1",

  encodeAddress: toHexAddress,
  encodePublicKey: toHexAddress,

  // Must throw on anything malformed. Callers rely on this to reject junk
  // before it reaches signature verification.
  decodePublicKey(identifier) {
    const trimmed = identifier.trim().toLowerCase();
    if (!HEX_ADDRESS.test(trimmed)) {
      throw new DerivationError(
        "Example public keys must be 0x followed by 64 lowercase hex characters.",
        "invalid-public-key",
      );
    }
    const bytes = new Uint8Array(32);
    for (let index = 0; index < 32; index += 1) {
      const start = 2 + index * 2;
      bytes[index] = Number.parseInt(trimmed.slice(start, start + 2), 16);
    }
    return bytes;
  },
});

// Cheap, and it is the property the identity service depends on.
assertCodecRoundTrip(exampleCodec, new Uint8Array(32).fill(7));

export const exampleEd25519ExternalSalt: DerivationProfile = defineDerivationProfile({
  id: "example-ed25519-external-salt-v1",
  curve: "ed25519",
  algorithm: "scrypt-sha512-ed25519-external-32-v1",
  saltPolicy: "external-32",
  kdf: { N: 65_536, r: 8, p: 1, dkLen: 32 },
  domains: {
    // Concatenated with the raw password bytes; keep the trailing newline.
    passwordHash: "example password hash v1\n",
    entropy: "example Ed25519 external salt entropy v1",
  },
  codec: exampleCodec,
});

const address = await withDerivedWallet(
  {
    profile: exampleEd25519ExternalSalt,
    username,
    password,
    salt: publicSaltFromYourService,
    context: { applicationId: "example-app", networkId: "example-mainnet" },
  },
  (wallet) => wallet.identity.address,
);
```

`defineDerivationProfile` rejects the profile rather than trusting it:
`kdf.N` must be a power of two and at least 65536, `kdf.r` at least 8, `kdf.p`
at least 1, and `kdf.dkLen` exactly 32. A profile using `saltPolicy:
"derived-from-username"` must supply `domains.salt`; one using `"external-32"`
must not, because it never derives a salt. `defineIdentityCodec` requires an id
matching `[a-z0-9][a-z0-9._-]{2,63}` and all three methods.

Pick domain strings that are unique to your chain and profile. They are the only
thing separating your transcript from every other one, and they are frozen the
moment a wallet is derived under them.

**Key derivation.** If your chain derives keys from a master seed, such as HD
derivation at its own SLIP-44 path, add a
`keyDerivation: { id, deriveKey(masterSeed) }` step to the profile. The core
passes it a copy of the 32-byte scrypt output, requires exactly 32 bytes back,
reports a failure as `invalid-profile`, and zeroes both buffers. Name the scheme
and path in `id` and pin the path in your chain file rather than reading it from
a dependency. The Kalvora chain is the worked example: `kalvoraSlip10Ed25519`
has id `slip10-ed25519:m/44'/5258'/0'/0'/0'` and calls kalvora.js.

See [New chain, or new profile?](docs/INTEGRATION.md#new-chain-or-new-profile)
before defining either.

## API surface

### `web2-ish-self-custody`

| export | kind | purpose |
| --- | --- | --- |
| `withDerivedWallet(credentials, useWallet, options?)` | function | derives a wallet, scopes it to a synchronous callback, zeroes the key on exit; `options.applicationSecrets` adds [application secrets](#application-secrets) as the callback's second parameter |
| `derivePublicIdentity(credentials)` | function | the same derivation, returning only public identity material |
| `withAccountWallet(setup, profile, password, useWallet, options?)` | function | reconstructs a deterministic account wallet from its saved setup; `options.applicationSecrets` is passed to `withDerivedWallet` |
| `createRandomAccountWallet(setup, profile, password)` | function | generates a random wallet and returns its encrypted vault and recovery code; refuses the sign-in profile |
| `defineDerivationProfile(profile)` | function | validates and freezes a profile |
| `defineIdentityCodec(codec)` | function | validates and freezes a codec |
| `assertCodecRoundTrip(codec, publicKeyBytes)` | function | throws unless `decodePublicKey` inverts `encodePublicKey` |
| `deriveIdentityFromSeed(seed, codec)` | function | public identity for an existing 32-byte Ed25519 seed |
| `normalizeUsername(username)` | function | the exact username normalization derivation applies |
| `buildAccountChangeMessage(input)` | function | the ten-line [account-change message](docs/PROTOCOL.md#part-4--the-account-change-message) a client signs to change its account |
| `normalizeEmail(address)` | function | the identity service's email normalization, for an `email:` subject |
| `ACCOUNT_CHANGE_DOMAIN` / `accountChangeActions` | constant / list | `"web2-ish-self-custody account change v1"` and this release's eleven actions |
| `signInEd25519ExternalSalt` | `DerivationProfile` | `web2ish-sign-in-ed25519-external-salt-v1`: service-salted sign-in key, not a wallet ([sign-in profile](#a-sign-in-key-separate-from-the-wallet)) |
| `signInEd25519ExternalSaltV2` | `DerivationProfile` | `web2ish-sign-in-ed25519-external-salt-v2`: the sign-in profile at scrypt N=2^18, four times v1's cost ([protocol](docs/PROTOCOL.md#the-sign-in-profile-v2)) |
| `signInEd25519Codec` | `IdentityCodec` | `web2ish-sign-in-ed25519-hex-v1`: `S_` and 64 lowercase hex digits, decoded strictly |
| `signInHkdfEd25519` | `KeyDerivation` | `hkdf-sha256-sign-in-key-v1`: the sign-in profile's HKDF-SHA256 step |
| `SIGN_IN_KEY_DOMAIN` | constant | `"web2-ish-self-custody sign-in key v1"`, that step's salt and info |
| `ED25519_SEED_BYTES` | constant | `32` |
| `MINIMUM_PASSWORD_CHARACTERS` / `MAXIMUM_PASSWORD_BYTES` | constants | 10 characters (Unicode code points) and 1,024 UTF-8 bytes |
| `DerivationError` / `DerivationErrorCode` | class / type | every failure the client side throws |
| `createWalletVault`, `createWalletVaultFromCredentials`, `openWalletVaultWithPassword`, `openWalletVaultWithRecoveryCode`, `rewrapWalletVaultPassword`, `parseWalletVault` | functions | the [wallet vault](#wallet-vault-and-recovery-code) |
| `generateRecoveryCode` / `normalizeRecoveryCode` | functions | vault recovery codes |
| `WALLET_VAULT_FORMAT` | constant | `"web2-ish-self-custody-wallet-vault-v1"` |

Exported types: `AccountChangeAction`, `AccountChangeMessageInput`, `AccountWalletMode`, `AccountWalletSetup`, `CreateWalletVaultOptions`, `DerivationContext`,
`DerivationCredentials`, `DerivationProfile`, `DerivedIdentity`,
`DerivedWallet`, `IdentityCodec`, `KeyDerivation`, `ProfileDomains`,
`SaltPolicy`, `SealedBox`, `SeedIdentity`, and `WalletVault`.

### `web2-ish-self-custody/chains/kalvora`

| export | kind | purpose |
| --- | --- | --- |
| `kalvoraEd25519Codec` | `IdentityCodec` | `kalvora-ed25519-base58-v1`: base58 address, `A_<base58>` public-key identifier |
| `kalvoraEd25519ExternalSalt` | `DerivationProfile` | `web2ish-kalvora-ed25519-external-salt-v1`: service-salted, SLIP-0010 at `m/44'/5258'/0'/0'/0'` |
| `kalvoraSlip10Ed25519` | `KeyDerivation` | the profile's SLIP-0010 step, computed by kalvora.js |
| `kalvoraProfiles` | record | the bundled profiles, keyed by id |
| `deriveKalvoraEd25519IdentityFromSeed(seed)` | function | Kalvora public identity for a random 32-byte key (no HD step) |
| `withKalvoraWalletFromMasterSeed(masterSeed, useWallet)` | function | the Kalvora wallet (SLIP-0010 at `m/44'/5258'/0'/0'/0'`) of a 32-byte master seed, scoped to a synchronous callback; type `KalvoraMasterSeedWallet` |
| `KALVORA_SLIP44_COIN_TYPE` / `KALVORA_DERIVATION_PATH` | constants | `5258` and `m/44'/5258'/0'/0'/0'` |

There is no private-key export anywhere in the package.

### `web2-ish-self-custody/server`

| group | exports |
| --- | --- |
| service | `createIdentityService`, `createNeonIdentityService`, `createPgIdentityService` |
| transport | `createIdentityRouter`, `createSessionResponder`, `jsonResponse`, `nodeRequestListener` |
| SQL drivers | `neonDriver`, `pgDriver` |
| challenges | `CHALLENGE_DOMAIN`, `buildChallengeMessage`, `canonicalWalletIdentity`, `verifyChallengeSignature` |
| email delivery | `createEmailSender`, `createResendEmailSender`, `createPostmarkEmailSender`, `createSendGridEmailSender`, `emailProviders`, `deliverEmailVerification`, `assertEmailVerificationDelivery`, `renderVerificationEmail`, `resolveVerificationEmailTheme`, `formatVerificationCode`, `parseMailbox`, `escapeHtml`, `EmailDeliveryError` |
| config | `identityServiceDefaults`, `resolveIdentityServiceConfig` |
| migrations | `identityMigrations`, `runIdentityMigrations` |
| platform salt only | `platformSaltMigration`, `provisionPlatformSalt`, `readPlatformSalt` |
| errors | `IdentityError`, `identityErrorStatus`, `enumerationSensitiveCodes` |
| constants | `challengePurposes` |

The `IdentityService` contract type and the account, wallet, challenge,
session, email, router, and config types are exported alongside these. See
[docs/SERVER_API.md](docs/SERVER_API.md) for the full reference.

## Immutable profiles and codecs

Published profiles are protocols. Never edit a profile's normalization, domain
strings, salt policy, KDF settings, curve, key derivation, or codec. Never edit
a codec's encoding. Any behavioral change requires a new id and a migration
plan, because a wallet is defined by the profile that produced it.

The bundled Kalvora profile is `web2ish-kalvora-ed25519-external-salt-v1`:
Ed25519, a 32-byte salt the service owns, SLIP-0010 at `m/44'/5258'/0'/0'/0'`,
and the `kalvora-ed25519-base58-v1` codec. Its test vector is committed in
[`vectors/`](vectors/kalvora-ed25519-external-salt-v1.json); a refactor that
changes it is wrong. The chain-neutral sign-in profile,
`web2ish-sign-in-ed25519-external-salt-v1`, has its own vector,
[`vectors/sign-in-ed25519-external-salt-v1.json`](vectors/sign-in-ed25519-external-salt-v1.json),
under the same rule, as does its successor at a higher scrypt cost,
`web2ish-sign-in-ed25519-external-salt-v2`
([`vectors/sign-in-ed25519-external-salt-v2.json`](vectors/sign-in-ed25519-external-salt-v2.json)),
and so do the account-change message's,
[`vectors/account-change-v1.json`](vectors/account-change-v1.json) and
[`vectors/account-change-resets-v1.json`](vectors/account-change-resets-v1.json):
a release that adds actions adds a vector file beside the released ones. Retired profile ids are listed in
[the protocol](docs/PROTOCOL.md#retired-profiles). The generic
`derived-from-username` salt policy remains available to chains that define
their own profile.

## Security model

- **The public key is a password-verification oracle.** Anyone with a public
  identity and the public salt can guess passwords offline. scrypt raises the
  cost of each guess; it adds no entropy. Only high-entropy,
  password-manager-generated credentials are appropriate.
- **The password floor is not a strength check.** The package rejects passwords
  under 10 code points or over 1,024 UTF-8 bytes. The application owns the
  strength policy where a password is created or changed, and should not
  re-apply a stricter one at sign-in.
- **The username is context, not a secret.** It must not be counted as entropy.
- **A sign-in key is still an oracle.** Under the sign-in profile the service
  holds no wallet, but the enrolled sign-in public key tests password guesses
  just as a wallet address does, and a correct guess gives the wallet too.
- **Account changes need the password, not a session.** Sign-in-key rotation,
  the signed email change (`changeEmail`) and recovery-key changes each need a
  fresh, strictly verified signature by the enrolled key. `updateAccount` and
  `PATCH /accounts/me` still change the email with a session alone and report
  nothing to `onSecurityEvent`, so a host that treats the email as a security
  channel refuses `email` there and changes it only through `changeEmail`. A
  recovery key is a full account credential, single use, and the service holds
  only its public half.
- **Account resets trade a credential for a channel.** With account recovery by
  email on, the verified inbox can replace the enrolled key; with the signed-in
  reset, a session can after 72 hours unless another session aborts it or the
  owner signs in with the password or changes it. Both are opt-in for the
  deployment, and the settings that turn them on or off need the key's
  signature. Any email change turns account recovery by email off.
- **Pin the profile in source.** A client that accepts a profile id, codec id,
  or KDF parameters from a server has handed that server a downgrade lever.
- **Isolate derivation.** Run it in a fresh dedicated worker, one derivation at
  a time, and terminate the worker for immediate cancellation.
- **Trust boundary.** The origin, browser, extensions, and operating system must
  be trusted while a password is entered and a wallet is active. Memory
  cleanup in JavaScript is best effort.
- **Codecs are trusted for custody.** A codec that does not round-trip, or that
  maps two keys to one address, breaks custody, not just presentation.
- **Unaudited.** This is an alpha, pre-1.0 implementation without an independent
  cryptographic audit. Do not represent it as audited or production-qualified.

Read [SECURITY.md](SECURITY.md) for the security policy and codec trust
boundary, and [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for assumptions
and failure modes.

## What it does not do

These describe the client-side entry points (derivation and the wallet vault).
The server module is the one part of this package that holds state, and it
holds public identity material and, in vault mode, encrypted vaults.

- Recover a forgotten password. A deterministic wallet is a function of its
  password; the only recovery path is the recovery code of a wallet vault
  created *before* the password was lost.
- Recover a vault whose password and recovery code are both lost.
- Recover a deterministic key. The identity service's opt-in sign-in-key
  rotation and recovery keys rebind an account to a new key; nothing recovers
  the old one or what was derived from it.
- Preserve a derived wallet when the username, password, context, salt, or
  profile changes. (A vault preserves the seed across password changes, but
  re-deriving from new credentials still yields a different wallet.)
- Prevent offline password guessing.
- Protect against malicious same-origin JavaScript, browser extensions, a
  compromised browser, or a compromised operating system.
- Store sessions, challenges, wallets, vaults, or account records on the client.
  A vault is returned as a plain object; persisting it is the host's job.
- Build or submit transactions.

## Used by

| consumer | what it uses |
| --- | --- |
| [DemocracyOS-web](https://github.com/IntoTheDerk/DemocracyOS-web) | the browser password wallet (`withDerivedWallet`) and the wallet-vault workers |
| [DemocracyOS-backend](https://github.com/IntoTheDerk/DemocracyOS-backend) | the platform salt and server identity configuration: `provisionPlatformSalt` / `readPlatformSalt` from `/server` |

Both currently pin a reviewed v0.9.x release commit by its full SHA (see
[Install](#install)); moving to the 0.10 line is a new wallet family for them
(see [Migrating from v0.9.x](#migrating-from-v09x)). DemocracyOS uses
`serviceProfileId: "democracyos-password-wallet-v1"` with
`applicationId: "democracy-os"`. Any other application on the same profile has
its own application id and its own public salt, so the same username and
password derive a **different** wallet there. That is by design — see
[Two services, one identity format](docs/INTEGRATION.md#two-services-one-identity-format).

## Migrating from v0.9.x

In v0.10.0-alpha.0 the ZERA chain was replaced by Kalvora
(`web2-ish-self-custody/chains/kalvora`). The Kalvora profile is a new wallet
family: the same credentials derive a different address, and an identity
service needs a new `serviceProfileId` or a fresh database. See the
[changelog](CHANGELOG.md#migrating-from-v09x) for the step-by-step migration.

## Development

```bash
npm ci
npm run verify      # typecheck, tests, Python vector verifier, build
```

To reproduce what `.github/workflows/ci.yml` checks without GitHub Actions:

```bash
npm run verify:ci   # scripts/verify-ci.sh
```

`scripts/verify-ci.sh` runs every CI gate that can run on a developer machine —
the Node matrix membership check, the `npm ci` lockfile-sync check, typecheck,
tests, the Python vectors, and the build — reporting PASS/FAIL per gate and
exiting with the number of failures. Gates that cannot run locally (the second
Node matrix arm, CI's linux-x86_64 hash-pinned `pip install`, the PostgreSQL
suites) print SKIP with a reason; pass `--pip` or `--pg` (with
`W2SC_TEST_DATABASE_URL` exported) to run them where possible.

**Python vector verifier.** `npm run verify:vectors:python` runs
`scripts/verify_kalvora_external_salt_vector.py`, an independent reproduction of
the committed Kalvora vector, its application-secret vector and the sign-in
vector using Python's
`hashlib` and `hmac`, the `cryptography` package, and its own SLIP-0010 and
HKDF implementations; it does not execute the TypeScript code. Local development therefore requires Python 3.12 and
`cryptography==46.0.3`; CI installs it from exact, hash-pinned wheels
(`scripts/requirements-vector-verifier-ci.txt`). See
[the protocol](docs/PROTOCOL.md#independent-vector-verification) for the
assurance boundary.

## Versioning and releases

Releases are Git tags (`v0.10.0-alpha.0`, …), each described in
[CHANGELOG.md](CHANGELOG.md). The package is not published to npm; consumers
pin a reviewed release commit by its full SHA.

The current line is an **alpha pre-release**, `0.10.0-alpha.x`. Any alpha
release may change the Kalvora chain surface. A change to a profile's
transcript or a codec's encoding is always a new id, never an edit in place;
see [Versioning](docs/PROTOCOL.md#versioning) and
[Updating the shared dependency](docs/INTEGRATION.md#updating-the-shared-dependency).

## License

[MIT](LICENSE) © 2026 IntoTheDerk
