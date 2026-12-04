# Account wallet modes

## Registered Kalvora wallets

Keep the account's enrolled Ed25519 key for login. A Falcon wallet is a
separate association with the account UUID and deployment. Choose how to
recover the Falcon root when the user enrolls.

| Recovery source | Creation | What to keep |
| --- | --- | --- |
| Random root | Call `runFalconOperation({ operation: "create-vault", accountId, password })`. The worker creates 64 random bytes and encrypts them locally. | The encrypted envelope and either its password or one of the separately delivered recovery codes |
| Deterministic root | Request `FALCON_APPLICATION_SECRET_LABEL` under the original account profile and dispatch the 32-byte secret to the worker. | The complete descriptor, original enrollment name, secret label, profile, salt, application/network labels, password and any OPRF setup |

To enroll a deterministic wallet from an existing sign-in flow, dispatch while
the application secret is in scope. Await the worker after the synchronous callback.

```ts
import { withDerivedWallet } from "web2-ish-self-custody";
import {
  FALCON_APPLICATION_SECRET_LABEL, runFalconOperation, type FalconDescriptor,
} from "web2-ish-self-custody/chains/kalvora-falcon";

let pending!: Promise<FalconDescriptor>;
await withDerivedWallet(enrolledDerivationInputs, (signIn, secrets) => {
  if (signIn.identity.publicKey !== enrolledSignInPublicKey) throw new Error("Wrong credential");
  pending = runFalconOperation({
    operation: "derive", applicationSecret: secrets.get(FALCON_APPLICATION_SECRET_LABEL)!,
  });
}, { applicationSecrets: [FALCON_APPLICATION_SECRET_LABEL] });
const descriptor = await pending;
```

Use `create-vault` with the same application secret to preserve a deterministic
root through an upcoming password or sign-in-key change. Use the enrolled
variant, hash and account index and compare the complete descriptor before
saving. A password reset alone can restore account access while leaving the
original wallet locked. Each backup code unlocks the matching encrypted envelope.

For an existing account, keep the old wallet selected while enrolling the new
address. Record the full descriptor and keep a local backup before requesting
the two enrollment proofs. Recover from a fresh browser profile and compare
the full address before selecting it for deposits. After a dropped response,
read back the saved revision and descriptor before retrying. Use a separate
history per deployment and address. Allocation of old assets or permissions
requires an explicit chain or operator process. [Account enrollment routes](SERVER_API.md)

## Identity wallet modes

These wallets can serve as signing identities without holding funds. The
platform keeps its own account UUID, maps it to the current signing key, and
pays transaction fees through its own transaction integration. This SDK does
not submit transactions or implement fee sponsorship.

Choose one mode per identity-service namespace:

| `walletMode` | Key creation | Password change | What the platform saves |
| --- | --- | --- | --- |
| `per-account-deterministic` | Password, username, context, and a random account salt | A different password derives a different key; the opt-in sign-in-key rotation rebinds the account to it | Public account setup and enrolled public keys |
| `random-vault` | Random 32-byte Ed25519 seed generated on the client | Re-encrypt the same wallet | Public account setup and encrypted vault |

Omitting `walletMode` preserves the older `service-deterministic` behavior.
Existing profile IDs, derivation transcripts, codecs, and test vectors are
unchanged. New deployments should choose explicitly. Do not switch a populated
namespace to a new mode: migration 5 preserves legacy accounts, and the stored
policy rejects subsequent configuration changes. Use a new namespace and an
explicit enrollment/migration process instead.

## Server setup

```ts
import { createIdentityService, createIdentityRouter } from "web2-ish-self-custody/server";
import { kalvoraEd25519ExternalSalt as profile } from "web2-ish-self-custody/chains/kalvora";

const service = createIdentityService(sql, {
  serviceProfileId: "my-platform.identity",
  profile,
  applicationId: "my-platform",
  networkId: "kalvora-testnet",
  walletMode: "per-account-deterministic", // or "random-vault"
});
await service.migrate();
const route = createIdentityRouter(service, {
  trustedOrigins: ["https://my-platform.example"],
  // Supply hashRequestIp from the platform's trusted request metadata.
});
```

`createChallenge(username, purpose)` / `POST /identity/challenges` returns
`walletSetup` in either new mode. The first request atomically reserves a random
UUID and a separate random 32-byte salt for the normalized username. Concurrent
requests converge on the same record. Registration uses that UUID as the actual
account ID. Requests for unknown usernames also receive setup metadata, so
issuing a challenge does not prove that an account exists.

The UUID identifies the account; it is **not** the salt. Separate random salt
bytes fit the existing `external-32` profile exactly. Equal credentials on
separately provisioned accounts/platforms therefore produce different keys
with overwhelming probability, even if application/network labels coincide.
Duplicating the same database and context intentionally duplicates the namespace.

Back up the setup table together with accounts. Never regenerate a salt during
login, password change, or database recovery. Setup records are immutable,
including pending registrations, and are not removed by `pruneExpired`.
Rate-limit/gate enrollment at the platform edge as well as using the SDK's IP
buckets; supply a trustworthy `hashRequestIp` to avoid one shared default bucket.

## Deterministic enrollment and login

Pin the expected profile, codec, application, network, and mode in your client.
Check the challenge's purpose, username, service identity, and expiry before
signing; never blindly sign arbitrary server text. The helpers validate the
setup's profile/codec and mode, but cannot know which platform the user intended.

```ts
import { withAccountWallet } from "web2-ish-self-custody";
import { bytesToHex } from "@noble/hashes/utils.js";

// challenge comes from POST /identity/challenges, after the checks above.
const proof = await withAccountWallet(challenge.walletSetup, profile, passwordBytes, wallet => ({
  address: wallet.identity.address,
  publicKey: wallet.identity.publicKey,
  signature: bytesToHex(wallet.signExactMessageUnsafe(new TextEncoder().encode(challenge.message))),
}));
```

For registration, send `{ username, challengeId: challenge.id, ...proof }` to
`POST /identity/accounts`. For login, send only `{ username, challengeId,
signature }` to `POST /identity/sessions`. The server receives neither the
password nor a private key. Clear caller-owned password buffers in `finally`;
run expensive derivation in a dedicated worker as described in
[INTEGRATION.md](INTEGRATION.md).

Another device obtains the same setup from a fresh challenge and repeats this
flow. There is no encrypted key file to synchronize in deterministic mode.

### Application secrets and the sign-in profile

`withAccountWallet` takes `withDerivedWallet`'s options as a fifth argument and
passes `applicationSecrets` through unchanged, so the callback receives the
secrets of the same scrypt run as its second parameter, under the same rules
([protocol](PROTOCOL.md#application-secrets)). That is what lets this mode serve
the sign-in profile: configure the service with `signInEd25519ExternalSalt`, and
the application opens its wallet from an application secret in the same
callback ([pattern](INTEGRATION.md#a-sign-in-key-separate-from-the-wallet)).
The service enrolls only the `S_` sign-in key. Random-vault mode refuses the
sign-in profile, at service configuration (`invalid-service-profile`) and in
`createRandomAccountWallet` (`invalid-profile`): its key is random, so there is
no application secret to derive a wallet from.

### Password changes and recovery in the deterministic modes

Calling `withAccountWallet` with a different password derives a different key;
on its own that changes nothing at the service. Two opt-in operations of the
identity service rebind the account, both in `service-deterministic` and
`per-account-deterministic` mode only
([server API](SERVER_API.md#account-changes-and-recovery-keys-opt-in)):

- **Sign-in-key rotation** (`accountSecurity.signInKeyRotation`). The client
  derives the new key with the new password, signs the
  [account-change message](PROTOCOL.md#part-4--the-account-change-message)
  with the current key (proof of the current password) and with the new key
  (proof of possession), and calls `rotateSignInKey`. One statement updates the
  account's one enrolled-key row in place and revokes every other session; the
  caller's session stays.
- **Recovery keys** (`accountSecurity.recoveryKeys`). A signed-in user enrolls
  the public half of a recovery key derived from a secret the application gives
  them (for example a phrase). After losing the password they prove that key
  (`beginRecovery`, which spends nothing), then sign the new password's key
  with it (`completeRecovery`): one statement replaces the enrolled key, marks
  the recovery key used, revokes every session and issues a new one.
- **Account resets** (`accountSecurity.emailReset`,
  `accountSecurity.signedInReset`). Account recovery by email replaces the key
  with an emailed code (`startAccountReset`, `completeAccountReset`) for an
  account whose owner turned it on with a verified email; the signed-in reset
  replaces it from a session after a 72-hour wait that any other session, a
  password sign-in or a password change aborts (`startSignedInReset`,
  `completeSignedInReset`)
  ([server API](SERVER_API.md#account-resets-opt-in)). The new key alone signs.

Each replaces the key; none recovers the old one, and under a chain wallet
profile the replaced key is a wallet that the account no longer signs in with.
The platform updates anything else that names the old key, including on-chain
authorization where applicable, and keeps its own account UUID throughout.
`random-vault` mode refuses them all (`invalid-request`): there a password change
is a vault re-wrap that keeps the wallet, and the vault has its own recovery
code. A platform that wants a different flow can still build its own; the
service's are off unless configured.

## Random wallet and encrypted vault

```ts
import { createRandomAccountWallet, openWalletVaultWithPassword } from "web2-ish-self-custody";

const { vault, recoveryCode } = await createRandomAccountWallet(
  challenge.walletSetup, profile, passwordBytes,
);
const signature = await openWalletVaultWithPassword(vault, passwordBytes, profile.codec,
  wallet => bytesToHex(wallet.signExactMessageUnsafe(new TextEncoder().encode(challenge.message))),
);
// POST /identity/accounts:
const registration = {
  username, challengeId: challenge.id,
  address: vault.address, publicKey: vault.publicKey, signature, vault,
};
```

Show the recovery code once and ask the user to save it separately. Send only
`registration`, **never** `recoveryCode`, a password, or a seed. The SDK generates
and clears the seed internally. Random mode uses a direct Ed25519 seed; the
profile supplies the codec and password-wrapper KDF, not a password-to-wallet
derivation or the Kalvora SLIP-0010 path.

The server validates the envelope, identity headers, and KDF settings, then saves
the ciphertext atomically with account enrollment. It cannot prove that the
ciphertext decrypts correctly. Before uploading a new or rewrapped vault, open
it locally and check the expected address. Keep an export/backup of the encrypted
vault too: a recovery code without the corresponding vault cannot reconstruct
the random seed.

### Another device

Downloading a vault requires platform authorization independent of a wallet
signature, because the new device needs the vault before it can sign. Configure
the router's `authorizeVaultRead(request)` hook to verify an existing platform
session or a short-lived account-recovery grant and return its account UUID.
Return `null` for an unauthorized request. Do not simply read a user-supplied
UUID from a header and trust it.

`POST /identity/wallet-vault` then returns `{ vault, revision }` for the authorized
account. With no hook, downloads return 401. Trusted server integrations can
call `service.getWalletVault(verifiedAccountId)` directly after the same access
check. Hosts must rate-limit their authorization hook as well as vault reads.
Users can alternatively import a previously exported vault locally.

Decrypt on the device with the password or recovery code, then sign a normal
login challenge. Platform authorization permits fetching ciphertext; it does
not decrypt it or replace either unlocking secret.

### Password change and recovery

Use `rewrapWalletVaultPassword` with either `{ password: oldPasswordBytes }` or
`{ recoveryCode }`, the new password, and the saved recovery code. Verify the
result locally, then upload it through `PUT /identity/wallet-vault` with
`{ vault: updatedVault, expectedRevision: downloadedRevision }` and the wallet
session cookie/bearer token. Direct callers use
`service.updateWalletVault(token, updatedVault, expectedRevision)`.

The same address is retained. Concurrent or stale updates return
`wallet-conflict` (409); fetch the latest envelope before retrying. An old
password can still open an **old copy** of the vault, so rewrapping is not key
revocation and does not invalidate signatures made with that seed. A compromised
key needs a separate authorization/key migration.

Losing both the password and recovery code loses access to this wallet. A
platform login or password reset cannot decrypt it. Rewrapping requires a
recovery code to create the replacement recovery wrapper; a user who lost their
code but knows the password can generate a new code with `generateRecoveryCode`.

### A set of recovery codes

`createRandomAccountWalletWithRecoveryCodes` seals the same random wallet in a
v2 vault and returns a set of codes (5 by default, 10 at most) instead of one.
Any code opens the wallet. With v2, `rewrapWalletVaultPasswordV2` changes the
password and leaves every code working, `replaceWalletVaultRecoveryCodes`
issues a fresh set from the password or any one code, and
`removeWalletVaultRecoveryCode` retires a single code by its hint.
`upgradeWalletVaultRecoveryCodes` moves a stored v1 vault onto a set. Each of
these returns a new envelope to verify locally and upload with
`PUT /identity/wallet-vault` exactly as above; the service accepts both formats.

The codes are spare keys, not one-time codes, and an old copy of the vault
still opens with a code retired later. See the
[README](../README.md#several-recovery-codes-vault-v2).

## Mutable login names and a stable wallet

For an account whose email, public username and password may change, prefer a
persistent vault over deriving its wallet anew at every sign-in:

- Keep one permanent platform account UUID. Treat email addresses and public
  usernames as verified lookup aliases for that account, not key material.
- Generate a random wallet once for a new account. The vault generates its own
  random password-wrapper salt; two accounts choosing the same password do not
  share a wallet or an encryption key. A UUID identifies the account but does
  not replace random salt bytes.
- Keep the SDK's `usernameNormalized` / setup `normalizedUsername` immutable.
  It is an enrollment identifier, not a mutable display name. A host may choose
  an opaque identifier at enrollment and maintain its login aliases separately.
  A legacy identifier that happens to look like an email must remain unchanged
  when the contact email changes. The SDK's separate `email` field is not a
  derivation input.
- Keep a vault's `normalizedUsername` header unchanged too: it is authenticated
  encryption metadata. Editing that JSON field invalidates the envelope. An
  application must bind the historical header, profile, context and wallet key
  to the permanent account, rather than compare it to today's login alias.
- Change passwords by rewrapping and persisting the same vault with a revision
  check. Change aliases through a separately authorized account operation with
  fresh proof and email verification. Update aliases, invalidate stale grants
  and sessions, and record the change atomically in the host application.

On another device, resolve the alias to the same account, authorize a vault read
as described above, decrypt locally and prove possession of the enrolled key.
Never publish vaults by email/username, trust a caller-supplied account UUID, or
fall back to creating a wallet when decryption fails. Email verification grants
access to ciphertext only; it is not permission to replace a wallet or bypass its
unlocking secret. Hosts needing password-only fresh-device authentication can
instead enroll a separate sign-in key and keep the wallet encrypted behind that
session; see [the sign-in pattern](INTEGRATION.md#a-sign-in-key-separate-from-the-wallet).

### Existing deterministic accounts

`createWalletVaultFromCredentials` seals the existing derived signing seed and
preserves its address. Before accepting a migration, locally open that envelope,
check its address and public key against the enrolled wallet, and submit fresh
proof for that same account. Commit the envelope and explicit access-mode change
atomically; keep the old flow usable if the commit fails. Subsequent sign-in must
open the saved vault instead of deriving again from the new alias or password.
This is an application migration, not a configuration switch on a populated SDK
identity-service namespace. `createRandomAccountWallet` creates a new key and
must not be used to migrate an existing wallet.

Keep the participant UUID, wallet identity, credentials and ballot ownership
unchanged during this migration. Back up the encrypted vault as well as the
recovery code; a kit containing only a code is insufficient for offline recovery.

Migration does **not** revoke the original deterministic credentials. They can
still reconstruct the original key, just as an old vault copy can still be opened
by its old password. If those credentials or the key are compromised, preserving
the same wallet cannot revoke the attacker's key; perform an explicit key and
asset/authorization migration instead. Changing a login alias is not key revocation.

## Security and deployment boundaries

Both modes require strong passwords. A known deterministic public key permits
offline password guessing. A stolen password-encrypted vault also permits
offline guessing even though its seed was random. Salt uniqueness separates
accounts; it does not add password entropy.

Keep ciphertext out of logs, analytics, URLs, and public endpoints. Back up
vaults and their revisions, limit access, and restore-test the database. Configure
HTTPS, trusted origins, secure sessions, and request limits. Browser-native and
mobile integrations need secure randomness and Web Crypto support; the published
package is a JavaScript/TypeScript SDK, not a native SDK for every language.
