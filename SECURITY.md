# Security policy

## Current status

This package is an unaudited pre-1.0 implementation. Do not represent it as audited or production-qualified.

## Account signatures and recovery

The identity service pins the padded Falcon-1024 sign-in profile. Registration, login, recovery and
reset verify signatures against the enrolled key for the operation. Store a recovery seed separately
from the sign-in password and wallet recovery material. Whoever controls an enrolled account
recovery seed can replace the account's sign-in key.

The optional keyed-salt service uses a Ristretto255 OPRF. The OPRF group serves a different
purpose from the Falcon signature scheme. A password-derived public key still allows offline
guessing by anyone who obtains the effective salt. The Falcon account profile uses scrypt
N=262144, r=8, p=1. Run the derivation off the UI thread and use high-entropy passwords.

## Registered Multi-PQC wallets

The trusted client checks the account UUID and full descriptor on restore.
Each Multi-PQC custody operation owns a dedicated worker for the lifetime of the SDK key.
The host supplies an independently trusted chain ID, shows the complete intent
in trusted UI and checks the finalized receipt before recording a payment.
Browser-origin script integrity is essential because a script running alongside
the wallet UI can read inputs or change the confirmation it presents.

The service can store an authenticated backup only when ciphertext storage is
enabled. A recovery code needs the matching envelope. A copy of the encrypted
vault permits offline password guessing. The account recovery key authorizes
account recovery and confers no ability to decrypt a Multi-PQC root.

## The codec trust boundary

An `IdentityCodec` is supplied by a chain package, and the core and the identity
service both take it on trust for one thing: that an address identifies exactly
one public key, and that the identifier for a key decodes back to that key. Two
codec defects break that, and both break custody rather than presentation.

**A codec that does not round-trip.** If `decodePublicKey` does not invert
`encodePublicKey` — it truncates, coerces, accepts a non-canonical form, or
returns something for input it should have rejected — then the service can
enroll a wallet under an identifier it can never resolve again, and that account
becomes unauthenticatable. Worse, a decode that silently accepts a *different*
key than the one encoded moves the address-to-key binding off the key the user
actually controls. `decodePublicKey` must therefore throw on anything malformed;
returning a partial or best-effort result is the defect.

`assertCodecRoundTrip(codec, publicKeyBytes)` checks this property directly, and
`resolveIdentityServiceConfig` runs it at service construction against a fixed
Falcon-format public key. A codec that fails it takes the deployment down at startup with
`invalid-service-profile` rather than failing the thousandth login. Chain
authors should also assert it in their own tests over a range of keys, including
keys with leading zero bytes, which are exactly where length-sensitive encodings
break.

**A codec that maps two distinct keys to one address.** The server binds an
account to an address, so an address collision is a custody failure: whoever
enrolls first owns the address, and the second key's holder is locked out — or,
depending on ordering, authenticates against a record that was not theirs.
Address uniqueness within a service is enforced by a UNIQUE constraint on
`(service_profile_id, address_normalized)`, where `address_normalized` is
`lower(address)` and a CHECK constraint holds it to exactly that. That index is
the last line of defense and it fails closed: a colliding enrollment is
rejected with `wallet-registered` rather than silently overwriting.

Note that the index is case-insensitive by construction. For a case-sensitive
encoding such as base58 this is *stricter* than the chain's own rule — two
addresses differing only in case would be rejected as duplicates. That is the
correct direction of error: it refuses a legitimate enrollment rather than
letting two keys share one identity.

Neither check makes a codec correct. They convert two specific classes of
codec bug into loud, early failures. Reviewing a new codec is reviewing custody
code, and it deserves committed vectors before any wallet is derived under it.

## Direct-seed identity helper

The public `deriveIdentityFromSeed(seed)` helper derives a Falcon account identity from a
32-byte signing seed. The caller owns the seed and clears it after use.

Using this helper does not make browser storage secure. The consuming
application must keep random generation, authenticated encryption, KDF
isolation, origin binding, recovery, persistence checks, and lifecycle
invalidation inside its own reviewed custody boundary.

## Server module threat boundary

`web2-ish-self-custody/server` is the only part of this package that touches a
database. Its boundary is deliberately narrow.

The server never receives, and therefore cannot store or leak:

- a plaintext wallet password or recovery code
- a plaintext wallet seed, private key, or secret scalar

The service stores the public sign-in key and recovery key. A host can opt into storing
the chain wallet's descriptor and encrypted envelope. Clients decrypt locally with their
password or wallet recovery code. For the sign-in account, the service offers opt-in sign-in-key rotation and recovery keys, and
opt-in account resets by an emailed code or from a signed-in session after a
72-hour wait (docs/SERVER_API.md); each rebinds an account to a new key,
authorized by strictly verified signatures (and, for a reset, the code or the
wait), and none recovers the old key.

The public salt is public but integrity-critical. It is a namespace separator,
not a secret: publishing it is required for clients to derive at all, and
knowing it grants no custody. Its integrity and availability are what matter.
A changed, substituted, or lost salt derives a different wallet for every user
of that service, which is indistinguishable from destroying the accounts. The
schema makes the service-profile row immutable and refuses to reissue a salt
whose row has disappeared, but that only converts silent loss into a loud
failure. The salt must be in backups and its restore must be tested.

Session tokens are stored only as SHA-256 hashes. The plaintext token is
returned once, at issuance, and never again. The `token_hash` column is
constrained to 64 hex characters, so it cannot structurally hold a plaintext
token. Database read access therefore does not yield a usable bearer token, and
email verification codes are stored the same way.

The router's default cookie mode carries the usual ambient-credential exposure.
Its origin gate is opt-in: leaving `trustedOrigins` unset disables the CSRF
check, which is safe only for a deployment with no browser clients. Any
browser-facing deployment must set it. See
[the server API reference](docs/SERVER_API.md#csrf-and-cors).

What database access does yield: normalized usernames, display names, emails
and their verification state, wallet addresses, public keys, codec ids,
fingerprints, service/account public salts, hashed session tokens; per session,
hashed IP and user-agent values supplied by the caller (unless
`storeSessionClientHashes` is `false`) and an optional coarse client label;
rate-limit buckets derived from the caller's IP hash; and audit rows. An unkeyed
IP hash, and a bucket derived from one, can be reversed by enumerating the IPv4
space; a host that wants no reversible IP-derived data at rest should key its
`hashRequestIp` with a server secret. When encrypted chain vault storage is enabled
it also yields encrypted vaults and revisions. An operator with write access can suspend accounts,
delete sessions, and enroll an attacker-controlled public key against an
existing account — so wallet enrollment records deserve the same monitoring as
any other privileged write. What that operator cannot do is recover, derive, or
sign with any user's key from database access alone: no material that produces
one without the password is present. Each stored chain wallet envelope needs its password
or a matching recovery code. A public sign-in key and effective salt allow offline guessing
against every account, including users who never published a wallet address. A stored
encrypted wallet also permits guessing at its password wrapper's scrypt cost.

## Reporting

Do not open a public issue for a suspected vulnerability. Report it privately through the repository's **Security** tab ("Report a vulnerability").

Include:

- affected profile id, codec id, and package version
- minimal reproduction
- expected impact
- whether any real wallet material was involved

Never send a real username/password pair, seed, private key, recovery secret, signed transaction, or funded test vector.

## Non-vulnerability limitations

These are intentional properties, not bugs:

- public identities make offline password verification possible
- the 10-character password floor is a length check, not a strength check; the
  consuming application owns the strength policy when a password is chosen
- forgotten credentials are not recoverable by this package, except through the
  recovery code of a wallet vault created before they were forgotten
- the recovery codes of a v2 vault are spare keys, not one-time codes: using one
  does not spend it, and each one alone opens the wallet
- removing or replacing a recovery code changes only the envelope it is applied
  to; an older copy of the vault that someone kept still opens with the old code
- a v2 recovery slot stores its code's first four characters as a public hint,
  which discloses 20 of the code's 256 bits
- credential, profile, or codec changes derive a different wallet or a different
  address for the same key
- JavaScript strings cannot be reliably zeroized
- callers can copy callback-scoped data before cleanup
- exact-byte signing is unsafe unless the consumer locally reconstructs and confirms a typed operation
- hostile same-origin code, extensions, browsers, or operating systems are outside the SDK trust boundary

## Release requirements

Before funded use:

1. independently review the exact source and locked dependency graph, including
   the codec and profile of every chain you configure
2. reproduce vectors in an independent implementation, and round-trip the codec
   over a range of keys including ones with leading zero bytes
3. benchmark KDF denial-of-service and memory behavior on minimum supported devices
4. run the SDK only inside a short-lived dedicated worker; SDK cancellation waits for the current KDF to cleanly finish, while immediate cancellation requires terminating that worker
5. provide a trusted, typed signing confirmation surface
6. pin an immutable package commit or verified package provenance
