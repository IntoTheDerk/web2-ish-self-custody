# web2-ish-self-custody

Web2ish gives an application username/password sign-in and a self-custodied Kalvora wallet. Account sign-in, account recovery and registered wallet transactions all use padded Falcon-1024. Each uses a separate key.

## Install

Pin the full reviewed Git commit in both the client and server lockfiles. The package builds from Git using Node.js 22 or later. Applications that use registered wallets or verify their enrollment proofs also install the exact Kalvora peer.

```json
{
  "dependencies": {
    "web2-ish-self-custody": "git+https://github.com/IntoTheDerk/web2-ish-self-custody.git#<reviewed-40-character-commit>",
    "kalvora.js": "0.0.2-alpha.1"
  }
}
```

For an existing Falcon-512 account, recovery credential, or chain wallet, keep the v0.19 client and server pinned to `95fc0eda0560aa6b9f259f9db13bfa85a8cb64b6`. Enroll new Falcon-1024 accounts in a fresh service namespace. On chain, a new 1024 key has a different address and requires its own registration. Funds at a 512 address remain controlled by its original wallet. [v0.19 documentation](https://github.com/IntoTheDerk/web2-ish-self-custody/tree/v0.19.0-alpha.0)

Existing variant-2 (Falcon-1024) chain wallets can still be opened with their original descriptor and encrypted envelope, or their original application secret. Ed25519 applications can continue to use [v0.18](https://github.com/IntoTheDerk/web2-ish-self-custody/tree/v0.18.0-alpha.0).

## Quick start

Configure the identity service with a distinct PostgreSQL table prefix and service profile ID. Run migrations before serving requests.

```ts
import { createIdentityService, pgDriver } from "web2-ish-self-custody/server";

const service = createIdentityService(pgDriver(pool), {
  serviceProfileId: "ka-falcon1024-v1",
  tablePrefix: "ka_falcon1024",
  applicationId: "ka",
  networkId: "kal_proto",
  walletMode: "per-account-deterministic",
  accountSecurity: { signInKeyRotation: true, recoveryKeys: true },
});
await service.migrate();
```

For registration and login, pin the service, application, network and profile in the client. Check the returned challenge purpose, normalized username, nonce, expiry and the account setup against those pins. Sign its exact UTF-8 bytes after validating it. The server expects lowercase hex.

```ts
import { signInFalcon1024ExternalSalt, withAccountWallet } from "web2-ish-self-custody";

const password = new TextEncoder().encode(userSuppliedPassword);
try {
  const proof = await withAccountWallet(
    checkedChallenge.walletSetup, signInFalcon1024ExternalSalt, password,
    wallet => ({
      address: wallet.identity.address,
      publicKey: wallet.identity.publicKey,
      signature: Array.from(wallet.signExactMessageUnsafe(
        new TextEncoder().encode(checkedChallenge.message)
      ), b => b.toString(16).padStart(2, "0")).join(""),
    }),
  );
  // Submit the proof with the username and challenge ID using the identity API.
} finally {
  password.fill(0);
}
```

Use `generateFalconRecoverySeed()` to create an independent recovery credential on the client. Save its 32 bytes in the user's private backup. `withFalconRecoveryKey(seed, callback)` exposes the raw public key as lowercase hex and a scoped signer. Enroll it with both signatures over the same `recovery-key-enrollment` message. Account recovery changes who can sign in. Recovering wallet funds requires the original wallet derivation inputs or its encrypted wallet envelope and an unlock secret. [Account wallet modes](docs/WALLET_MODES.md) · [Server API](docs/SERVER_API.md)

## Package entry points

| Import | Use |
| --- | --- |
| `web2-ish-self-custody` | Falcon account derivation, scoped signing, account-change transcripts, recovery credentials and local account vaults |
| `web2-ish-self-custody/server` | Challenge verification, account recovery, sessions, HTTP router and database migrations |
| `web2-ish-self-custody/server/adapters/node` or `/server/adapters/neon` | Host the service with PostgreSQL or Neon |
| `web2-ish-self-custody/chains/kalvora-falcon` | Create, recover or use a registered v1 Falcon-1024 wallet inside a dedicated browser worker |
| `web2-ish-self-custody/chains/kalvora-intent` | Review v1 registration and Coin transactions and attach proofs to a Kalvora SDK signing draft |
| `web2-ish-self-custody/chains/kalvora-pqc` | Create, recover, enroll or sign with a Milestone 1 Multi-PQC wallet (`1..9` schemes, Dynamic Salted Merkle Tree) inside a dedicated browser worker |
| `web2-ish-self-custody/chains/kalvora-pqc-intent` | Review `WalletRegistration` (`MultiKeyRegistration`), `ActivateWalletKeyTXN`, `UpdateWalletKeysTXN` (with `DirectKeyBinding`), and `CoinTXN` intents |

Wallet registration and payments use the pinned network chain ID and the wallet's full descriptor. The account identifier beginning with `F_` is for the identity API. Use the registered wallet's Base58 address for deposits. [Registration and first payment](docs/INTEGRATION.md#register-a-falcon-wallet-and-make-a-payment)

## Security and development

A public account key and public salt allow offline password guessing at the profile's scrypt cost. Use high-entropy passwords. The optional server-keyed salt uses a Ristretto255 OPRF. Its group operations serve salt derivation. All account and wallet signatures use Falcon. The SDK is unaudited. [Security policy](SECURITY.md) · [Protocol](docs/PROTOCOL.md)

Run `npm ci` and `npm run verify`. Set `W2SC_TEST_DATABASE_URL` to a disposable PostgreSQL instance to exercise the identity service. The production browser test uses `W2SC_CHROMIUM=/path/to/chrome node scripts/test-falcon-browser.mjs`. [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
