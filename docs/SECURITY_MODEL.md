# Security model

## Security objective

Web2ish derives a Falcon-1024 account key on the client for sign-in. The optional account recovery key uses its own independently generated 32-byte seed. Each synchronous signing callback limits how long SDK-owned secret buffers remain accessible. The browser and application must be trusted while they hold those secrets.

A separate Falcon HD v2 key authorizes chain transactions. A wallet vault can preserve its root through an account password change or reset. Recovering an account rebinds its sign-in key. Restoring its chain wallet still requires the original derivation inputs or the encrypted root and a valid unlock credential. [Wallet modes](WALLET_MODES.md)

## Fundamental tradeoff

With a public salt, the sign-in public key or an address of a password-derived chain wallet allows someone with the derivation inputs to test password guesses offline. Scrypt increases the cost of each guess. A random-root wallet's encrypted password wrapper also permits offline guessing by anyone who obtains its ciphertext.

The username is domain and identity context, not a secret. It must not be counted as password entropy.

## Offline guessing cost

The Falcon account profile uses scrypt with `N = 262144, r = 8, p = 1` and a 32-byte output, requiring about 256 MiB of working memory per derivation. Falcon key generation also runs on the client. Password entropy determines how many guesses an attacker must try. [Account sign-in profile](PROTOCOL.md#account-sign-in-profile)

<details>
<summary>Historical KDF measurements for selecting the scrypt work factor</summary>

The following v1 and v2 labels refer to retired v0.18 Ed25519 profiles. These measurements describe their password-stretching costs. They do not measure full Falcon account derivation latency.

**Measured** on an Apple M5 Max laptop, Node 24.21.0, one derivation at a time,
`@noble/hashes` 2.0.1 (the SDK's KDF code, pure JavaScript, in a
`worker_threads` worker unless noted) against Node's native OpenSSL scrypt and
Argon2id (`crypto.scrypt`, `crypto.argon2`) as a stand-in for an attacker's
optimized code, p = 1 and a 32-byte output throughout. "Attacker cost" is the
memory a guess needs times the native time it takes, a proxy for the
area-time cost of guessing in parallel on dedicated hardware.

| KDF | memory | SDK (JS) | native | JS / native | attacker cost (MiB·s per guess) |
| --- | --- | --- | --- | --- | --- |
| scrypt N=2^16, r=8 (v1, Kalvora) | 64 MiB | 0.11 s | 0.097 s | 1.2 | 6 |
| scrypt N=2^17, r=8 | 128 MiB | 0.22 s | 0.20 s | 1.1 | 25 |
| **scrypt N=2^18, r=8 (v2)** | **256 MiB** | **0.45 s** | **0.41 s** | **1.1** | **105** |
| scrypt N=2^19, r=8 (not chosen) | 512 MiB | 0.90 s | — | — | — |
| Argon2id m=64 MiB, t=2 | 64 MiB | 0.93 s | 0.056 s | 17 | 4 |
| Argon2id m=64 MiB, t=3 | 64 MiB | 1.30 s | 0.081 s | 16 | 5 |
| Argon2id m=64 MiB, t=4 | 64 MiB | 1.80 s | 0.12 s | 15 | 8 |
| Argon2id m=128 MiB, t=2 | 128 MiB | 1.90 s | 0.13 s | 15 | 16 |
| Argon2id m=128 MiB, t=3 | 128 MiB | 2.65 s | 0.18 s | 15 | 23 |
| Argon2id m=128 MiB, t=4 | 128 MiB | 3.66 s | 0.31 s | 12 | 39 |
| Argon2id m=256 MiB, t=2 | 256 MiB | 4.20 s | 0.31 s | 14 | 79 |
| Argon2id m=256 MiB, t=3 | 256 MiB | 5.44 s | 0.35 s | 16 | 89 |
| Argon2id m=256 MiB, t=4 | 256 MiB | 7.69 s | 0.61 s | 13 | 155 |

The Argon2id rows and every native column were measured on the main thread;
a worker gave the same times (Argon2id t=3: 1.33 s at 64 MiB, 2.63 s at
128 MiB; scrypt on the main thread: 0.11, 0.23 and 0.50 s).

**Why scrypt at N = 2^18.** The SDK's scrypt runs within about 1.2 times of
native code, its Argon2id about 15 times slower, because pure JavaScript has no
fast 64-bit arithmetic for Argon2's BLAKE2b rounds. Even at a fraction of the
user wait, scrypt buys several times the attacker cost: at 0.45 s here, scrypt
N=2^18 costs a native attacker 105 MiB·s per guess, while the Argon2id setting
nearest a 2-3 s budget on this, a fast, laptop (m=128 MiB, t=3, 2.6 s) costs
23, and the only one within 2-3 s on a typical laptop (m=64 MiB, t=2) costs 4,
less than v1. Argon2id would win with a native or WebAssembly implementation;
that is a new dependency, so it is left to a later profile. N = 2^19 doubles
the cost again but needs a single 512 MiB allocation per derivation, which a
mid-range phone's browser may refuse or answer by killing the tab, and an
application that runs two derivations in one entry (a password change) would
double the wait.

**Estimated wait for v2** (not measured; scaled from the M5 Max by typical
single-thread JavaScript ratios): a typical laptop 0.9-1.4 s; a recent iPhone
0.7-0.9 s; a mid-range Android phone 1.8-2.7 s; a low-end phone about 4-5 s,
with 256 MiB allocated in the worker in every case. v1 takes a quarter of
that.

**What v2 buys.** A guess costs four times the scrypt work of v1 (2 bits), and
four times the memory too, about 16 times the area-time (4 bits) for an
attacker who keeps the whole table in memory. scrypt allows trading memory for
recomputation, so the 4-times work is the floor, not the 16. The gain is the
same for every holder of an oracle: the service's database (the sign-in public
key) and anyone with a published wallet address and the username. It is a
constant factor: a password an attacker would guess in a day against v1 falls
in about four days against v2 on the same hardware. Only password entropy
changes the order of magnitude, so the application's strength policy (below)
remains the main defence.

</details>

## Password floor

Every derivation, vault creation, and vault password change requires a password of at least 10 characters (Unicode code points of well-formed UTF-8) and at most 1,024 UTF-8 bytes. That floor exists to reject the obviously unusable; it is not a strength guarantee. Length says little about guessability — a ten-character dictionary word with a digit appended falls early to an offline attacker who holds the public identity.

The strength policy therefore belongs to the application at the moment a password is chosen: when an account is created and when a password is set or changed. There it should estimate strength, refuse common and breached passwords, and encourage password-manager-generated or long passphrase credentials. It should not re-apply that policy on sign-in, because the wallet already exists and a policy that tightens later would lock its owner out of it.

## Server-keyed salt

The public key or address is a password oracle (above). The server-keyed salt
(`startOprfSalt`, `createOprfServer`; [protocol](PROTOCOL.md#server-keyed-salt))
removes that oracle from everyone who lacks the service's OPRF key, without the
service learning the password or being able to compute a key.

This optional salt exchange uses the Ristretto255 group. Falcon provides the account and wallet signatures. The salt exchange has its own cryptographic assumptions.

| property | consequence |
| --- | --- |
| A guess needs the service | The salt depends on an OPRF output that only the service's per-account key can produce. A holder of a database dump, or of a published address and the username, cannot test guesses offline; each guess is a request to the service, which the host rate-limits per account and per client. |
| The service learns nothing | It sees a blinded group element, uniformly random to it, and never the password, the OPRF output, the salt or any key. It cannot compute a sign-in key or a wallet without the password. |
| Not custody | The master key plus a password guess is what an operator could always attempt against a public identity; the service gains no ability to compute a key without the password. |
| The master key is the new secret | Someone with the master key *and* a database dump or an address is back to offline guessing at scrypt cost. Keep it outside the database, with its own access, and back it up: losing it makes every key and wallet derived under it unreachable. There is no per-account table and no rotation path in this version. |
| An unknown username answers the same | The per-account key is derived from the username, so the service answers any username with an evaluation. Availability limits (rate limits) must not differ by whether the account exists. |
| The service can degrade it | A service that answers with a fixed element, or the same key for everyone, removes the protection for its users but learns nothing more than a service without the layer. A client pins the exchange's shape (32-byte elements, the domain strings) but not the key; a verifiable OPRF would add a pinned public key and is left to a later version. |
| A password change moves the salt | As with any input of the run, a different password gives a different salt and so different keys; the salt is requested again on every entry. |
| Availability | Every derivation needs one request to the service first. If the service is unreachable, no key can be derived. |

## Assumptions

- Passwords are generated and retained by a password manager or comparably strong process, and the application enforces a strength policy when a password is chosen; the SDK's 10-character floor alone does not provide one.
- Consuming applications pin one known profile rather than accepting arbitrary KDF settings from a server.
- Applications run derivation and signing in a fresh dedicated worker.
- Applications permit only one active derivation, terminate the worker for immediate cancellation, and do not await UI or network work inside the synchronous wallet callback.
- The origin, browser, extensions, and operating system are trusted while the password is entered and the wallet is active.
- Servers treat salts as public metadata.
- Services store external salts as immutable public wallet metadata and return them only under the expected pinned profile and derivation context.

## Failure modes

Account access and chain custody can fail independently. An authorized rotation or recovery binds a replacement account key. The encrypted Multi-PQC wallet root and its unlock credentials are what preserve access to an existing wallet after those changes.

- Forgotten password or username: permanent wallet loss, unless the wallet was enrolled in a wallet vault beforehand and its recovery code is still held.
- Loss of the vault password and all valid vault recovery codes prevents unlocking a random-root wallet. A deterministic wallet may also be reconstructed with its complete original derivation inputs.
- Retired or replaced recovery code: it stops opening the current envelope only. A copy of the vault from before the change still opens with it.
- Password or username change during deterministic derivation: different wallet identity; no automatic account update.
- Profile/context change: different wallet identity.
- External salt loss, rotation, or substitution: different wallet identity.
- Weak password: feasible offline wallet recovery by an attacker.
- Malicious same-origin JavaScript: password or signature theft before SDK cleanup.
- Retained callback references: public data remains available; a malicious caller can copy data it is given.
- Process crash: JavaScript and browser memory cleanup is best effort.
- Raw-signature confusion: the low-level exact-byte method can sign malicious bytes unless the product locally reconstructs and confirms a typed operation.
- Copied application secret: a secret copied out of its callback, or read there by malicious same-origin JavaScript, exposes whatever the application protects with it. It does not expose the wallet key, the scrypt output, or another label's secret.

## Application secrets

`withDerivedWallet` can also return application secrets: 32-byte HKDF-SHA256 outputs of the same scrypt run, one per application-chosen label ([protocol](PROTOCOL.md#application-secrets)).

| property | consequence |
| --- | --- |
| Password-derived | A secret has exactly the wallet's offline-guessing exposure and adds no entropy; the public key stays the cheaper oracle for the password. An application that uses one as a key-encryption key should also mix in a random per-account salt that it stores, so the key cannot be computed from the password alone and changes whenever that salt is replaced. |
| Independent keys | Distinct HKDF domains separate the sign-in root and each labeled application secret. Possession of a sign-in private key does not disclose a wallet's application secret. Compromise of a wallet's application secret exposes all chain keys derived under that secret. |
| Bounded lifetime | The intermediate key is zeroed before the callback runs and the secrets when it returns or throws, and the core keeps no other copy of a secret. A callback that returns a secret's bytes rather than a copy fails (`wallet-scope-closed`). A copy kept beyond the callback is the application's to protect and zero. The vault path never computes them. |
| Tied to the credentials | A password, username, salt, context or profile-id change gives every label a different secret, so whatever an application sealed under a secret must be re-protected before the old password is gone. |

## Sign-in profile

`signInFalcon1024ExternalSalt` derives the sign-in key. The account service binds its `F_` public identifier, SHA-256 address, profile and codec. Optional wallet enrollment independently proves possession of both the sign-in and chain keys, and can store the encrypted chain-wallet envelope when explicitly enabled. [Protocol](PROTOCOL.md#account-sign-in-profile)

| Property | Consequence |
| --- | --- |
| Password guessing | With a public salt, an attacker who has the necessary username, context and sign-in public key can test guesses offline. A public deterministic wallet address can serve the same purpose when the attacker knows its derivation inputs. |
| Key separation | The sign-in key, an application's labeled secrets and a randomly generated recovery key have different roles. Learning the password and the complete derivation inputs exposes the deterministic branches. Recovery of the sign-in account alone does not decrypt an independently protected vault. |
| Profile changes | The password, username, application, network, external salt and profile domains determine the sign-in key. Pin each deployment's inputs. Compare the derived sign-in identity to the enrolled one before using a derived chain wallet. |
| Client memory | Run one password derivation at a time in a dedicated worker. The SDK clears secret-key and intermediate buffers that it owns after a synchronous operation. Copies made by application code are the application's responsibility. |
| Historical accounts | Falcon-512 account credentials belong to v0.19, and Ed25519 credentials to v0.18. Each can be used with its original pinned SDK. A Falcon-1024 enrollment creates a new key and uses its own profile namespace. |

## Account changes

`rotateSignInKey`, `changeEmail`, `enrollRecoveryKey`, `removeRecoveryKey`,
`beginRecovery` and `completeRecovery` change what signs in to an account, so
each is authorized by signatures over the
[account-change message](PROTOCOL.md#account-change-message).

| property | consequence |
| --- | --- |
| Pinned Falcon-1024 proofs | Account and recovery proofs cover the v3 message under the service's pinned account profile. The current service accepts canonical 1,793-byte Falcon-1024 public keys and 1,280-byte padded signatures in lowercase hex. Account enrollment and changes requiring a new key also verify proof of possession. |
| Proof of the password, not a session | A stolen session token alone cannot rotate the key, make a signed email change (`changeEmail`), or add or remove a recovery key: each needs a fresh signature by the enrolled key over a single-use challenge. `updateAccount` and the router's `PATCH /accounts/me` still change the email with a session alone and report nothing to `onSecurityEvent`; a host that treats the email as a security channel refuses `email` there and changes it only through `changeEmail`. A session can still list and revoke sessions. |
| One statement | Each change re-checks its session or recovery token, the account's `active` status and the enrolled key under row locks, and revokes sessions in the same statement. A signed-in change whose enrolled key a rotation or a recovery moved before its statement locked the key is refused (`stale-key`), and of two completions of one recovery the second gets the uniform `invalid-signature`. Other concurrent changes apply one after the other ([details](SERVER_API.md#statements-and-lock-order)). |
| Other sessions end | A rotation revokes every other session of the account and a recovery revokes every session. Login locks the account and rechecks the enrolled key before issuing a session, so a concurrent key replacement cannot leave a newly issued old-key session outside the completion's revocation snapshot. |
| Recovery seed | A holder of the independent 32-byte recovery seed and username can authorize replacement of the account's sign-in key. Back up this seed privately. The server stores only its public key. Successful completion consumes the recovery key and revokes prior sessions. A fresh enrollment replaces the previous recovery factor. |
| Wallet continuity | Completion binds a replacement sign-in key. An enrolled Multi-PQC wallet descriptor stays linked to the account. Opening that wallet requires the original deterministic inputs or a recovery code or password for its encrypted root. |
| The server is trusted for account control | An operator with database write access can bind any key or recovery key, as it always could bind any enrolled key; audit rows and the alerts in [SERVER_API.md](SERVER_API.md#what-an-operator-with-database-access-can-and-cannot-do) make that visible, not impossible. |
| Uniform refusals | Every recovery failure an unauthenticated caller can cause is one `invalid-signature`; no code is added to `enumerationSensitiveCodes`. |

## Account resets

`startAccountReset`, `completeAccountReset`, `startSignedInReset`,
`abortSignedInReset`, `completeSignedInReset`, `setAccountResetSetting` and
`verifyReauthentication` (migration 8). The resets need their opt-ins,
`accountSecurity.emailReset` and `accountSecurity.signedInReset`, both off by
default ([server API](SERVER_API.md#account-resets-opt-in)).

| property | consequence |
| --- | --- |
| The email inbox becomes a credential | With account recovery by email on, whoever reads the account's verified inbox can replace the enrolled key with a 15-minute, 5-attempt code and no password. The code is 80 bits, so a database read of its SHA-256 digest does not yield it within those 15 minutes. It is off for every account until its owner turns it on with a signature by the key and a verified email. |
| A session becomes a credential after a wait | With the signed-in reset (on for every account once the deployment opts in), a stolen session can replace the enrolled key after 72 hours unless another session aborts it, the owner signs in with the password or changes it, or an email or recovery factor changes. The password change aborts it even when made on the session that started it, which a rotation keeps, so a stolen copy of the owner's own session cannot outlast a new password. While it waits, that session cannot sign out the others (`reset-pending`), and the start is reported to `onSecurityEvent` with `availableAt` so the owner can be told. A start from a session that expires before the wait ends is refused, and no session is extended. Turning it off needs the key's signature and another reset method; a reset counts as pending, and completes, only while it is on. |
| Reset is not key recovery | As with a recovery key, a reset binds a new key and recovers nothing derived from the old password. |
| The email-change interlock | Any address change, signed or not (`updateAccount` too), turns account recovery by email off and closes its live codes in the same statement, so a session alone cannot point the recovery channel at another inbox; a code also stops working once the address is re-verified after it was sent. |
| The settings bind their value | A setting is changed only by a fresh signature over `setting:on` or `setting:off`, so a stolen session cannot turn either reset on or off, and a signature for one value or one setting is useless for another. |
| Uniform start | `startAccountReset` answers every username with a fresh decoy id and the same expiry, whether or not a code is issued. The usable id and code go only to the verified mailbox; an open challenge is coalesced without spending recipient quota. Its per-recipient cap is a bucket of its own that nothing else reads, so email verification's `429` for an address neither reveals an eligible account nor silences its codes. The delivery, and so the response time, is the host's: it must pad every response to one fixed time and never surface a delivery failure. |
| Uniform refusals | Every failure of `completeAccountReset` an unauthenticated caller can cause is one `invalid-signature`; no code is added to `enumerationSensitiveCodes`. |
| Reauthentication is a proof, not a change | `verifyReauthentication` proves a fresh current-password run for a host label and audits it (`account.reauth`); what it unlocks is the host's own statement. |
| One statement, one lock order | Each reset is one statement that re-checks its code or wait, the session, the status and the enrolled key under row locks, in the account changes' lock order with the resets before the sessions. Abort, password login, password change, and email or recovery-factor changes advance a durable account generation. A signed-in reset completes only when its stored generation still matches, so a cancellation also stops a concurrent start invisible to its SQL snapshot. Revoking the initiating session stops its reset except for a completion already in flight. |

## Second sign-in factor

With `secondFactor` (a `SecondFactorIdentityServiceConfig`), a password proof
that the host's `required` says is not enough (a login signature, an emailed
reset code, a recovery key) yields a ticket, not a session, and the session is
issued only once the host's `verify` accepts a code
([server API](SERVER_API.md#second-sign-in-factor-opt-in)).

| property | consequence |
| --- | --- |
| The factor is the host's | The SDK stores no secret, no code and no factor state; it passes the submitted code to `verify` and keeps nothing of it. The strength of the factor (TOTP window, recovery codes, replay of a code) is the verifier's. |
| No path issues a session around it | Login, account recovery by email and recovery-key completion all ask `required` and insert the ticket in the statement that would have inserted the session. The signed-in reset issues no session, and registration's new account has no factor. |
| Fails closed | A `required` that answers anything but `false` gates; one that throws refuses the sign-in. A `verify` answer other than `"ok"` or `"locked"` is a wrong code; one that throws refuses the attempt, which stays counted. |
| A ticket is short-lived and bound | 32 random bytes, 5 minutes, 5 attempts, stored only as a domain-separated SHA-256, one per challenge. It issues a session only while its account is active and the key its proof was for is still enrolled (for an email reset that waits, while the key it would replace is unchanged since the ticket was issued), so a rotation or a recovery in between ends it, and a consumed ticket never issues a second session. |
| Guessing is bounded per account | Five codes per ticket, 25 wrong codes per account and ticket purpose an hour (`login-account`, whatever the ticket or the IP), and 5 of those per IP (`login-account-client`). Each code is counted before `verify` sees it and given back only on `"ok"` or `"locked"`, and a full bucket refuses every outstanding ticket it covers, so abandoning tickets early gains nothing: a holder of the password gets at most 25 wrong guesses an hour, 600 a day. Tickets are issued whatever the buckets hold, and one address spends at most 5, so the owner's right code on a fresh ticket from another address is still checked; keeping the owner out for the hour takes wrong codes from at least five addresses every hour, and needs the password. Email reset and recovery tickets count apart from the sign-in's. |
| `required` is no existence oracle for the email reset | Account recovery by email consults `required` (and prepares a ticket) only for a caller who names a live email reset of the username. Its real `resetId` reaches only the delivered email, and an anonymous start answers a decoy, so the timing of a completion cannot tell anyone else whether the account exists or has a factor. |
| An email reset waits for the factor | Account recovery by email proves only the inbox, so for an account that needs the factor it replaces nothing before the code passes: the key, the sessions and the account's other resets stay as they were, and the statement that accepts the code replaces the key, revokes the sessions and closes the resets. Whoever reads the inbox without the factor neither signs in nor locks the owner out, and its wrong codes never spend the sign-in's budget. A recovery-key completion, which proves a key the owner enrolled, still replaces the key and revokes the sessions before the factor is asked; only its new session waits. |
| The ticket is a bearer secret | Between the two steps it stands for the password proof. It is returned in the response body, never set as a cookie; a client keeps it in memory only. |

## Email verification codes

An emailed verification code proves only that an address received mail: it
stamps the address as verified, or lets a registration that requires a
verified email proceed, and never replaces a key. It is 8 symbols (about 40
bits) by default, or 6 digits (about 20 bits) with
`emailVerificationCodeFormat: "digits6"`
([server API](SERVER_API.md#post-email-verificationsconfirm)).

| property | consequence |
| --- | --- |
| Uniform digits | `digits6` codes are drawn by rejection sampling: a random byte of 250 or more is discarded rather than folded, so each digit is exactly 1 in 10. |
| Guessing is bounded per code | 5 attempts (`emailVerificationMaxAttempts`) within 15 minutes, counted in the statement that reads the row: at most 5 in 10^6 against one `digits6` code. |
| Guessing is bounded per day | 20 wrong codes per 24 hours per username at one recipient address (`email-verification-account-failures`) and per recipient address (`email-verification-recipient-failures`), in both formats, across every verification and caller. Each comparison is counted before the digests are compared and a match gives it back, so parallel guesses cannot overshoot; a full bucket refuses every confirmation, the right code included, and every new start. A `digits6` guesser's chance of confirming an address it does not read is at most about 20 / 10^6 a day per address. The address bucket is what holds when the username is the guesser's own choice, before registration. |
| The budgets can be spent by anyone | Neither needs a credential, so spending one denies email verification to that address for a day. That adds little: anyone who can name an address can already spend its 8 starts an hour, and both mail the address. Wrong codes on, or new starts of, a username's codes at another address neither spend nor expire its codes at its own address. |
| Not offline-resistant | Codes are stored as unkeyed, domain-separated SHA-256 digests bound to the verification id. A database read yields a `digits6` code at once and a `symbols8` code within minutes; neither replaces a key. Account reset codes, which do, stay 16 symbols (80 bits) in either format. |
| Formats do not mix | Confirm normalizes to the configured format (`digits6` keeps only 0-9, `symbols8` uppercases and keeps A-Z and 0-9), so a format switch strands codes issued in the other format until they expire. |

## Account deletion

`deleteAccount` is a server-side operator call; nothing routes it.

| property | consequence |
| --- | --- |
| Complete and atomic | One statement deletes the account and every row the service keys to it or to its username, rate-limit counters aside (below), live sessions included only when the caller asks (`revokeLiveSessions`), so a refused or failed deletion changes nothing. The live-session check runs after the account lock in a fresh snapshot, so a session committed while the deletion waited for that lock is counted, never cascaded away unseen. |
| Audit without personal data | Kept audit rows lose their account link but keep `deleted_account_id`; the `account.deleted` row holds counts only. `email.verification-start` rows keep an address's domain and are outside `auditRetentionDays`'s rule, as for every account. |
| What stays | `<p>_wallet_setups` (per-account public salts, keyed by username and immutable) is never deleted: a wallet derived under it may hold funds outside the service. Rate-limit rows stay until `pruneExpired` removes them, within a day of their last use: those keyed with an IP hash, those keyed by the account's email address (`email-verification`, with the username; `email-verification-recipient`; `account-reset-recipient`; `email-verification-recipient-failures`), and the username's daily wrong-code budget at each address (`email-verification-account-failures`). Those keyed by the address or the username are unsalted SHA-256 digests that anyone who knows it can recompute; they are kept because deleting the recipient caps would let a caller reset a mail-flood cap by deleting and re-registering, and deleting a wrong-code budget would hand a guesser a fresh one. Backups and database history are the operator's to bound. |
| A freed username | The username can be registered again as a new account, which inherits nothing. Under a per-account wallet mode the same password then derives the same wallet, because the salt row stays. |

## Server boundary

The identity service stores the public sign-in key, profile and salt, session records and one-use challenges. With account recovery enabled it also stores the recovery public key and SHA-256 digests of short-lived recovery tokens. Email resets and optional second-factor tickets store digests of their codes and tokens. The SDK leaves the host's second-factor secrets with the host.

An explicit Multi-PQC wallet enrollment adds the descriptor and, if enabled, an encrypted root envelope. A database read can expose the password verifier and ciphertext for offline guessing. A database writer can change service-controlled account records. It still takes the wallet signing key to authorize an on-chain transaction. The client keeps passwords, recovery seeds, wallet roots, vault recovery codes and plaintext application secrets local.

A server pepper used to generate an external salt is not wallet custody, but it introduces server dependency and does not stop the server from testing password guesses against a known public identity.
