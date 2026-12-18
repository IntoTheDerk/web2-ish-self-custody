import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { fingerprint, utf8 } from "../encoding.js";
import { normalizeUsername as normalizeSdkUsername } from "../normalization.js";
import {
  buildChallengeMessage,
  canonicalWalletIdentity,
  verifyChallengeSignature,
} from "./challenge.js";
import { resolveIdentityServiceConfig } from "./config.js";
import { accountChangeOperations, type RateLimitName } from "./accountChanges.js";
import { accountResetOperations } from "./accountResets.js";
import { assertAccountPublicKey } from "./accountChangeSignature.js";
import { accountWalletOperations } from "./accountWallets.js";
import { falconWalletOperations } from "./falconWallets.js";
import { pqcWalletOperations } from "./pqcWallets.js";
import { secondFactorGate } from "./secondFactor.js";
import type { IdentityService, LoginResult } from "./contract.js";
import { IdentityError } from "./errors.js";
import { runIdentityMigrations } from "./migrations.js";
import { readPlatformSalt } from "./serviceProfile.js";
import {
  assertUuid,
  booleanColumn,
  mapAccount,
  mapSession,
  mapWallet,
  metadataJson,
  normalizeEmail,
  requestNow,
  sanitizeContextHash,
  sqlStateOf,
  uuidPattern,
  type ConsumedChallenge,
} from "./records.js";
import {
  instantColumn,
  integerColumn,
  optionalInstantColumn,
  optionalRow,
  optionalTextColumn,
  requireSingleRow,
  textColumn,
  type SqlDriver,
  type SqlParameter,
  type SqlRow,
} from "./sql.js";
import {
  constantTimeEqualHex,
  generateSessionToken,
  generateVerificationCode,
  hashSessionToken,
  hashVerificationCode,
  normalizeVerificationCode,
  randomNonceHex,
} from "./tokens.js";
import {
  acceptedClientLabel,
  challengePurposes,
  type AuthenticatedIdentity,
  type ChallengePurpose,
  type EmailVerificationRequest,
  type IdentityAccount,
  type IdentityChallenge,
  type IdentityServiceConfig,
  type IdentityWallet,
  type IssuedEmailVerification,
  type AccountDeletion,
  type AccountDeletionOptions,
  type IssuedSession,
  type ListedSession,
  type LoginInput,
  type PublishedDerivationProfile,
  type RegistrationInput,
  type RequestContext,
  type ResolvedIdentityServiceConfig,
  type SecondFactorIdentityServiceConfig,
} from "./types.js";

const tablePrefixPattern = /^[a-z][a-z0-9_]{0,31}$/u;
const controlCharacters = /[\u0000-\u001f\u007f]/u;

const MIN_USERNAME_LENGTH = 3;
const MAX_USERNAME_LENGTH = 320;
const MAX_DISPLAY_NAME_LENGTH = 120;

/** The most rows `listSessions` returns; `liveSessionIds` has no cap. */
const MAX_LISTED_SESSIONS = 50;

/** Rate-limit rows outlive their window only long enough to stay auditable. */
const RATE_LIMIT_RETENTION_SECONDS = 86_400;

const RATE_LIMIT_BUCKET_DOMAIN = "web2-ish-self-custody rate limit bucket v1";
const RATE_LIMIT_MISSING_IP_HASH = "missing-ip-hash";

type RateLimitRule = Readonly<{
  id: string;
  limit: number;
  windowSeconds: number;
}>;

const rateLimitRules: Readonly<Record<string, RateLimitRule>> = Object.freeze({
  challenge: Object.freeze({ id: "challenge", limit: 20, windowSeconds: 300 }),
  register: Object.freeze({ id: "register", limit: 10, windowSeconds: 3_600 }),
  login: Object.freeze({ id: "login", limit: 15, windowSeconds: 300 }),
  walletRead: Object.freeze({ id: "wallet-read", limit: 20, windowSeconds: 300 }),
  walletIp: Object.freeze({ id: "wallet-ip", limit: 100, windowSeconds: 300 }),
  emailVerification: Object.freeze({
    id: "email-verification",
    limit: 5,
    windowSeconds: 3_600,
  }),
  // A delivered code is mail to an address the caller merely names, so the
  // pair bucket alone would let one caller rotate usernames at one inbox.
  emailVerificationRecipient: Object.freeze({
    id: "email-verification-recipient",
    limit: 8,
    windowSeconds: 3_600,
  }),
  emailVerificationIp: Object.freeze({
    id: "email-verification-ip",
    limit: 20,
    windowSeconds: 3_600,
  }),
  // Wrong email verification codes per normalized username and recipient
  // address, across all their verifications and callers, in either code
  // format. Each confirmation of a live verification reserves a unit before
  // comparing and gives it back on a match, so only wrong codes stay counted.
  // A full bucket refuses every confirmation and every new start for that
  // username at that address until the window passes: with `digits6` a
  // guesser gets at most 20 tries in 10^6 a day at one username and address.
  // Keyed by the pair, not the username alone: a start may name any address,
  // so wrong codes sent to a stranger's own mailbox must not keep the
  // username from verifying its owner's address.
  emailVerificationAccountFailures: Object.freeze({
    id: "email-verification-account-failures",
    limit: 20,
    windowSeconds: 86_400,
  }),
  // The same budget per recipient address, whatever the username. A
  // verification may precede registration, so its username is the caller's
  // to choose: without this bucket, rotating usernames at one address would
  // buy 20 more guesses at that address per username, bounded only by the
  // recipient's 8 starts an hour (960 guesses a day). It denies nothing new:
  // whoever can name the address can already spend its 8 starts every hour.
  emailVerificationRecipientFailures: Object.freeze({
    id: "email-verification-recipient-failures",
    limit: 20,
    windowSeconds: 86_400,
  }),
  // Every signed account change of one account (rotation, email change,
  // recovery-key enrollment and removal, recovery completion), per caller.
  accountChange: Object.freeze({ id: "account-change", limit: 10, windowSeconds: 300 }),
  // Beginning a recovery: per caller and username, and per caller alone.
  recoveryBegin: Object.freeze({ id: "recovery-begin", limit: 5, windowSeconds: 3_600 }),
  recoveryBeginIp: Object.freeze({ id: "recovery-begin-ip", limit: 20, windowSeconds: 3_600 }),
  // Anonymous starts are limited per caller. The database coalesces one
  // active challenge per account and caps actual mail per recipient.
  accountResetStartIp: Object.freeze({ id: "account-reset-start-ip", limit: 20, windowSeconds: 3_600 }),
  // The codes an account recovery by email sends to one address, whatever
  // the username. Counted only inside the start's statement, for an eligible
  // account, and read by nothing else: sharing email verification's
  // recipient bucket would let `startEmailVerification`'s 429 reveal that a
  // start found an eligible account at that address, and would let anyone
  // who knows the address silence its reset codes with verification
  // requests.
  accountResetRecipient: Object.freeze({
    id: "account-reset-recipient",
    limit: 8,
    windowSeconds: 3_600,
  }),
  // Codes submitted to the second factor of one account on one kind of
  // ticket (a login, an email reset, a recovery), whatever the ticket or the
  // caller's address. Only used with the `secondFactor` option. Each
  // submission reserves a unit before the host's `verify` runs and gives it
  // back when the verdict is `ok` or `locked`, so only wrong codes (and
  // verifier failures) stay counted. A full bucket refuses every submission
  // on every outstanding ticket of that kind: a holder of the password gets
  // at most 25 wrong codes an hour at sign-in, and wrong codes on email reset
  // tickets never spend the sign-in's. Tickets are issued whatever it holds.
  loginAccount: Object.freeze({ id: "login-account", limit: 25, windowSeconds: 3_600 }),
  // The same count per caller address, when the host supplies one: one
  // address can spend at most 5 of an account's 25 an hour (one ticket's
  // worth), so whoever holds the password cannot, from one address, keep the
  // owner's right code on a fresh ticket from being checked.
  loginClient: Object.freeze({ id: "login-account-client", limit: 5, windowSeconds: 3_600 }),
});

function requireRule(name: string): RateLimitRule {
  const rule = rateLimitRules[name];
  if (rule === undefined) {
    throw new IdentityError("Unknown rate limit rule.", "invalid-request");
  }
  return rule;
}

/**
 * The table prefix is the only caller-supplied value that reaches SQL text
 * rather than a bind parameter, so it is held to a strict identifier shape.
 */
function assertTablePrefix(value: string): string {
  if (!tablePrefixPattern.test(value)) {
    throw new IdentityError(
      "tablePrefix must be lowercase snake_case, 1-32 characters.",
      "invalid-service-profile",
    );
  }
  return value;
}

function assertChallengePurpose(value: string): ChallengePurpose {
  const match = challengePurposes.find((purpose) => purpose === value);
  if (match === undefined) {
    throw new IdentityError(
      `purpose must be one of: ${challengePurposes.join(", ")}.`,
      "invalid-purpose",
    );
  }
  return match;
}

function normalizeDisplayName(value: string): string {
  const candidate = value.trim();
  if (
    candidate.length === 0 ||
    candidate.length > MAX_DISPLAY_NAME_LENGTH ||
    controlCharacters.test(candidate)
  ) {
    throw new IdentityError(
      "displayName must be 1-120 characters and contain no control characters.",
      "invalid-display-name",
    );
  }
  return candidate;
}

/**
 * Session ids reach a `::uuid` cast, so they are shape-checked first. A
 * malformed id is the caller's input error, which says nothing about whether
 * any session exists.
 */
function assertSessionId(value: unknown): string {
  const normalized = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (!uuidPattern.test(normalized)) {
    throw new IdentityError("sessionId must be a session id (a UUID).", "invalid-request");
  }
  return normalized;
}

function assertSessionToken(token: unknown): string {
  if (typeof token !== "string" || token.trim().length === 0) {
    throw new IdentityError("Session token is missing.", "session-not-found");
  }
  return token;
}

function rateLimitIpHash(context: RequestContext | undefined): string {
  return sanitizeContextHash(context?.ipHash) ?? RATE_LIMIT_MISSING_IP_HASH;
}

/**
 * Whether the session `s` of the account `a` started a pending signed-in
 * reset (in a statement with a `clock` CTE). A reset is pending only while
 * the account's signed-in reset is on, as it completes only then. A read,
 * never a lock: the revocations that use it keep their lock order. It runs
 * through the live-reset index.
 */
function resetPendingSql(p: string): string {
  return `(a.signed_in_reset_enabled AND EXISTS (
            SELECT 1 FROM ${p}_account_resets r
             WHERE r.account_id = s.account_id
               AND r.session_id = s.id
               AND r.kind = 'signed-in'
               AND r.reset_generation = a.reset_generation
               AND r.completed_at IS NULL
               AND r.aborted_at IS NULL
               AND r.expires_at > (SELECT at FROM clock)
          ))`;
}

function resetPendingRevocation(): IdentityError {
  return new IdentityError(
    "This session started a password reset that is still pending; it cannot sign out other sessions until the reset completes or is aborted.",
    "reset-pending",
  );
}

/**
 * The identity service over one SQL driver. Given a
 * `SecondFactorIdentityServiceConfig` it is an `IdentityService<true>`, whose
 * sign-in steps may answer with a second-factor ticket; otherwise every
 * sign-in step answers with a session, exactly as before the option existed.
 */
export function createIdentityService(
  sql: SqlDriver,
  config: SecondFactorIdentityServiceConfig,
): IdentityService<true>;
export function createIdentityService(
  sql: SqlDriver,
  config: IdentityServiceConfig,
): IdentityService;
export function createIdentityService(
  sql: SqlDriver,
  config: IdentityServiceConfig | SecondFactorIdentityServiceConfig,
): IdentityService<boolean>;
export function createIdentityService(
  database: SqlDriver,
  config: IdentityServiceConfig | SecondFactorIdentityServiceConfig,
): IdentityService<boolean> {
  const resolved: ResolvedIdentityServiceConfig =
    resolveIdentityServiceConfig(config);
  const p = assertTablePrefix(resolved.tablePrefix);
  const serviceProfileId = resolved.serviceProfileId;
  // The stored profile is immutable. Check it once per service before exposing
  // any account table, including bearer sessions on a server that skipped migrate().
  let publishedProfile: Promise<PublishedDerivationProfile> | undefined;
  function loadProfile(): Promise<PublishedDerivationProfile> {
    return publishedProfile ??= readPlatformSalt(database, resolved).catch((error: unknown) => {
      publishedProfile = undefined;
      throw error;
    });
  }
  const sql: SqlDriver = resolved.profile.curve === "falcon1024" ? {
    kind: database.kind,
    async query<T extends SqlRow>(text: string, params?: readonly SqlParameter[]): Promise<T[]> {
      await loadProfile();
      return database.query<T>(text, params);
    },
  } : database;
  const accountWallets = accountWalletOperations(sql, resolved);

  const normalizeUsername = (username: string): string => {
    let normalized: string;
    try {
      normalized = normalizeSdkUsername(username);
    } catch {
      throw new IdentityError(
        "username failed normalization for this service profile.",
        "invalid-username",
      );
    }
    // The accounts table constrains the stored username to 3-320 characters;
    // enforcing it here keeps challenges from being minted for usernames that
    // could never register.
    if (
      normalized.length < MIN_USERNAME_LENGTH ||
      normalized.length > MAX_USERNAME_LENGTH
    ) {
      throw new IdentityError(
        "username must be 3-320 characters after normalization.",
        "invalid-username",
      );
    }
    return normalized;
  };

  /**
   * `enforceRateLimit`'s count, which also answers the window it counted in,
   * exactly, so `releaseRateLimitUnit` can find it again. For a rule that
   * counts only failures: reserve before the check, release on success.
   */
  const reserveRateLimitUnit = async (
    rule: RateLimitRule,
    subject: readonly string[],
    context: RequestContext | undefined,
  ): Promise<string> => {
    const row = requireSingleRow(
      await sql.query(
        `WITH clock AS (SELECT COALESCE($4::timestamptz, now()) AS at)
         INSERT INTO ${p}_rate_limits AS rl (bucket, rule_id, count, window_start, updated_at)
         SELECT $1::text, $2::text, 1, clock.at, clock.at FROM clock
         ON CONFLICT (bucket) DO UPDATE
           SET count = CASE
                 WHEN rl.window_start + (interval '1 second' * $3::double precision) <= excluded.updated_at
                 THEN 1
                 ELSE rl.count + 1
               END,
               window_start = CASE
                 WHEN rl.window_start + (interval '1 second' * $3::double precision) <= excluded.updated_at
                 THEN excluded.window_start
                 ELSE rl.window_start
               END,
               updated_at = excluded.updated_at
         RETURNING count, window_start, to_char(window_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS window_key`,
        [rateLimitBucket(rule, subject), rule.id, rule.windowSeconds, requestNow(context)],
      ),
      () => new IdentityError("Rate limit bookkeeping failed.", "invalid-request"),
    );
    if (integerColumn(row, "count") > rule.limit) {
      throw rateLimited(rule, instantColumn(row, "window_start"), context);
    }
    return textColumn(row, "window_key");
  };

  /**
   * Only in the window the unit was counted in: a window that rolled over
   * since then never counted it.
   */
  const releaseRateLimitUnit = async (
    rule: RateLimitRule,
    subject: readonly string[],
    windowKey: string,
  ): Promise<void> => {
    await sql.query(
      `UPDATE ${p}_rate_limits
          SET count = count - 1
        WHERE bucket = $1::text AND window_start = $2::timestamptz AND count > 0`,
      [rateLimitBucket(rule, subject), windowKey],
    );
  };

  /**
   * One statement: insert-or-bump, resetting the window when it has elapsed.
   * The bucket is hashed so unregistered usernames probed by an attacker are
   * not persisted in the clear.
   */
  const rateLimitBucket = (rule: RateLimitRule, subject: readonly string[]): string =>
    bytesToHex(
      sha256(
        utf8(
          [RATE_LIMIT_BUCKET_DOMAIN, serviceProfileId, rule.id, ...subject].join(
            "\n",
          ),
        ),
      ),
    );

  const rateLimited = (
    rule: RateLimitRule,
    windowStart: Date,
    context: RequestContext | undefined,
  ): IdentityError => {
    const reference = context?.now ?? new Date();
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil(
        (windowStart.getTime() + rule.windowSeconds * 1_000 - reference.getTime()) / 1_000,
      ),
    );
    return new IdentityError("Too many requests; retry later.", "rate-limited", {
      rule: rule.id,
      retryAfterSeconds,
    });
  };

  /**
   * Reads a bucket without counting: refuses while its window holds `limit`
   * or more. For a rule counted by something other than the call it guards
   * (the email verification wrong-code budgets also guard starts).
   */
  const checkRateLimit = async (
    rule: RateLimitRule,
    subject: readonly string[],
    context: RequestContext | undefined,
  ): Promise<void> => {
    const row = optionalRow(
      await sql.query(
        `SELECT count, window_start
           FROM ${p}_rate_limits
          WHERE bucket = $1::text
            AND window_start + (interval '1 second' * $2::double precision)
                > COALESCE($3::timestamptz, now())`,
        [rateLimitBucket(rule, subject), rule.windowSeconds, requestNow(context)],
      ),
    );
    if (row !== null && integerColumn(row, "count") >= rule.limit) {
      throw rateLimited(rule, instantColumn(row, "window_start"), context);
    }
  };

  const enforceRateLimit = async (
    rule: RateLimitRule,
    subject: readonly string[],
    context: RequestContext | undefined,
  ): Promise<void> => {
    const bucket = rateLimitBucket(rule, subject);
    const rows = await sql.query(
      `WITH clock AS (SELECT COALESCE($4::timestamptz, now()) AS at)
       INSERT INTO ${p}_rate_limits AS rl (bucket, rule_id, count, window_start, updated_at)
       SELECT $1::text, $2::text, 1, clock.at, clock.at FROM clock
       ON CONFLICT (bucket) DO UPDATE
         SET count = CASE
               WHEN rl.window_start + (interval '1 second' * $3::double precision) <= excluded.updated_at
               THEN 1
               ELSE rl.count + 1
             END,
             window_start = CASE
               WHEN rl.window_start + (interval '1 second' * $3::double precision) <= excluded.updated_at
               THEN excluded.window_start
               ELSE rl.window_start
             END,
             updated_at = excluded.updated_at
       RETURNING count, window_start`,
      [bucket, rule.id, rule.windowSeconds, requestNow(context)],
    );
    const row = requireSingleRow(
      rows,
      () => new IdentityError("Rate limit bookkeeping failed.", "invalid-request"),
    );
    if (integerColumn(row, "count") > rule.limit) {
      throw rateLimited(rule, instantColumn(row, "window_start"), context);
    }
  };

  /**
   * Atomic consumption. The single UPDATE is the authorization gate: if it
   * returns no row the challenge was already spent or has expired, and no
   * signature verification may happen against it.
   */
  const consumeChallenge = async (
    challengeId: string,
    purpose: ChallengePurpose,
    context: RequestContext | undefined,
  ): Promise<ConsumedChallenge> => {
    const id = assertUuid(challengeId, "challenge-not-found");
    const nowParam = requestNow(context);
    const rows = await sql.query(
      `UPDATE ${p}_auth_challenges
         SET consumed_at = COALESCE($4::timestamptz, now())
       WHERE id = $1::uuid
         AND service_profile_id = $2::text
         AND purpose = $3::text
         AND consumed_at IS NULL
         AND expires_at > COALESCE($4::timestamptz, now())
       RETURNING id, purpose, username_normalized,
                 encode(nonce, 'hex') AS nonce_hex, expires_at`,
      [id, serviceProfileId, purpose, nowParam],
    );
    const row = optionalRow(rows);
    if (row === null) {
      throw await classifyChallengeFailure(id, purpose, nowParam);
    }
    return Object.freeze({
      id: textColumn(row, "id"),
      purpose: assertChallengePurpose(textColumn(row, "purpose")),
      usernameNormalized: textColumn(row, "username_normalized"),
      nonceHex: textColumn(row, "nonce_hex"),
      expiresAt: instantColumn(row, "expires_at"),
    });
  };

  const classifyChallengeFailure = async (
    id: string,
    purpose: ChallengePurpose,
    nowParam: string | null,
  ): Promise<IdentityError> => {
    const rows = await sql.query(
      `SELECT purpose, consumed_at, expires_at,
              expires_at <= COALESCE($3::timestamptz, now()) AS is_expired
         FROM ${p}_auth_challenges
        WHERE id = $1::uuid AND service_profile_id = $2::text`,
      [id, serviceProfileId, nowParam],
    );
    const row = optionalRow(rows);
    if (row === null) {
      return new IdentityError("Challenge does not exist.", "challenge-not-found");
    }
    if (textColumn(row, "purpose") !== purpose) {
      return new IdentityError(
        "Challenge was issued for a different purpose.",
        "invalid-purpose",
      );
    }
    if (optionalInstantColumn(row, "consumed_at") !== null) {
      return new IdentityError(
        "Challenge has already been used.",
        "challenge-consumed",
      );
    }
    if (booleanColumn(row, "is_expired")) {
      return new IdentityError("Challenge has expired.", "challenge-expired");
    }
    return new IdentityError("Challenge is no longer usable.", "challenge-not-found");
  };

  const challengeMessageFor = (challenge: ConsumedChallenge): string =>
    buildChallengeMessage({
      curve: resolved.profile.curve,
      serviceProfileId,
      applicationId: resolved.applicationId,
      networkId: resolved.networkId,
      purpose: challenge.purpose,
      usernameNormalized: challenge.usernameNormalized,
      nonceHex: challenge.nonceHex,
      expiresAt: challenge.expiresAt,
    });

  /**
   * What a new session row stores about its client. The hashes are kept only
   * while `storeSessionClientHashes` is on; rate limits read the context
   * directly and never these columns. A label the CHECK would refuse is
   * dropped rather than failing the sign-in it describes.
   */
  const sessionClientColumns = (
    context: RequestContext | undefined,
  ): Readonly<{ ipHash: string | null; userAgentHash: string | null; clientLabel: string | null }> =>
    Object.freeze({
      ipHash: resolved.storeSessionClientHashes ? sanitizeContextHash(context?.ipHash) : null,
      userAgentHash: resolved.storeSessionClientHashes
        ? sanitizeContextHash(context?.userAgentHash)
        : null,
      clientLabel: acceptedClientLabel(context?.clientLabel) ?? null,
    });

  /**
   * Why a token did not resolve to a live session: revoked or unknown is
   * `session-not-found`, past its expiry `session-expired`. Read-only, and run
   * only after the statement that needed the session found none.
   */
  const sessionFailure = async (
    tokenHash: string,
    nowParam: string | null,
  ): Promise<IdentityError> => {
    const existing = await sql.query(
      `SELECT revoked_at,
              expires_at <= COALESCE($2::timestamptz, now()) AS is_expired
         FROM ${p}_sessions
        WHERE token_hash = $1::text`,
      [tokenHash, nowParam],
    );
    const session = optionalRow(existing);
    if (session === null || optionalInstantColumn(session, "revoked_at") !== null) {
      return new IdentityError("Session is not valid.", "session-not-found");
    }
    if (booleanColumn(session, "is_expired")) {
      return new IdentityError("Session has expired.", "session-expired");
    }
    return new IdentityError("Session is not valid.", "session-not-found");
  };

  /**
   * Issues a login session only while `verifiedPublicKey` is still enrolled.
   * Lock the account before the key and before inserting the session. Reset
   * completion holds FOR SHARE on the account: if login goes first, its
   * generation increment makes completion's old reset unusable even when
   * completion's snapshot cannot see the new session; if completion goes
   * first, login rechecks the moved key after waiting for the account lock.
   *
   * The same statement aborts the account's pending signed-in reset: a
   * sign-in with the password proves it is not forgotten. Advancing the
   * account generation also invalidates a concurrent start invisible to this
   * statement's snapshot.
   */
  const issueSession = async (
    accountId: string,
    action: string,
    metadata: Readonly<Record<string, string | number | boolean | null>>,
    context: RequestContext | undefined,
    verifiedPublicKey: string,
  ): Promise<Readonly<{ issued: IssuedSession; abortedResets: number; occurredAt: Date }>> => {
    const token = generateSessionToken();
    const client = sessionClientColumns(context);
    const rows = await sql.query(
      `WITH clock AS (SELECT COALESCE($1::timestamptz, now()) AS at),
            acct AS (
              SELECT a.id
                FROM ${p}_accounts a
               WHERE a.id = $2::uuid
                 AND a.service_profile_id = $11::text
                 AND a.status = 'active'
                 FOR NO KEY UPDATE OF a
            ),
            keyed AS (
              SELECT w.account_id
                FROM ${p}_account_wallets w, acct
               WHERE w.account_id = acct.id AND w.public_key = $10::text
               FOR SHARE OF w
            ),
            new_session AS (
              INSERT INTO ${p}_sessions (
                account_id, token_hash, issued_at, expires_at, last_seen_at,
                ip_hash, user_agent_hash, client_label
              )
              SELECT keyed.account_id, $3::text, clock.at,
                     date_trunc('milliseconds', clock.at + (interval '1 second' * $4::double precision)),
                     clock.at, $5::text, $6::text, $9::text
              FROM clock, keyed
              RETURNING id, account_id, issued_at, expires_at, last_seen_at
            ),
            fenced AS (
              UPDATE ${p}_accounts a
                 SET reset_generation = a.reset_generation + 1
                FROM new_session
               WHERE a.id = new_session.account_id
               RETURNING a.id
            ),
            logged AS (
              INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
              SELECT $2::uuid, $7::text,
                     $8::jsonb || jsonb_build_object('sessionId', new_session.id),
                     clock.at
                FROM clock, new_session
              RETURNING 1
            ),
            aborted_resets AS (
              UPDATE ${p}_account_resets r
                 SET aborted_at = (SELECT at FROM clock)
                FROM fenced
               WHERE r.account_id = fenced.id
                 AND r.kind = 'signed-in'
                 AND r.completed_at IS NULL
                 AND r.aborted_at IS NULL
                 AND r.expires_at > (SELECT at FROM clock)
               RETURNING r.id, r.account_id
            ),
            logged_abort AS (
              INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
              SELECT aborted_resets.account_id, 'account.signed-in-reset.abort',
                     jsonb_build_object('abortedBy', 'login', 'sessionId', new_session.id),
                     (SELECT at FROM clock)
                FROM aborted_resets, new_session
              RETURNING 1
            )
       SELECT id, account_id, issued_at, expires_at, last_seen_at,
              (SELECT count(*) FROM aborted_resets)::int AS aborted_resets,
              (SELECT at FROM clock) AS occurred_at
         FROM new_session`,
      [
        requestNow(context),
        accountId,
        hashSessionToken(token),
        resolved.sessionTtlSeconds,
        client.ipHash,
        client.userAgentHash,
        action,
        metadataJson(metadata),
        client.clientLabel,
        verifiedPublicKey,
        serviceProfileId,
      ],
    );
    const row = requireSingleRow(
      rows,
      () =>
        new IdentityError(
          "Challenge signature did not verify against any registered wallet.",
          "invalid-signature",
        ),
    );
    return Object.freeze({
      issued: Object.freeze({ session: mapSession(row, ""), token }),
      abortedResets: integerColumn(row, "aborted_resets"),
      occurredAt: instantColumn(row, "occurred_at"),
    });
  };

  const loadAccount = async (accountId: string): Promise<IdentityAccount> => {
    const id = assertUuid(accountId, "account-not-found");
    const rows = await sql.query(
      `SELECT id, service_profile_id, username_normalized, display_name, email,
              email_verified_at, status, created_at, updated_at
         FROM ${p}_accounts
        WHERE id = $1::uuid AND service_profile_id = $2::text`,
      [id, serviceProfileId],
    );
    return mapAccount(
      requireSingleRow(
        rows,
        () => new IdentityError("Account does not exist.", "account-not-found"),
      ),
      "",
    );
  };

  const listWalletsForAccount = async (
    accountId: string,
  ): Promise<readonly IdentityWallet[]> => {
    const id = assertUuid(accountId, "account-not-found");
    const rows = await sql.query(
      `SELECT w.id, w.account_id, w.service_profile_id, w.profile_id, w.codec_id,
              w.curve, w.application_id, w.network_id, w.address,
              w.address_normalized, w.public_key, w.fingerprint, w.is_primary,
              w.created_at
         FROM ${p}_accounts a
         LEFT JOIN ${p}_account_wallets w ON w.account_id = a.id
        WHERE a.id = $1::uuid AND a.service_profile_id = $2::text
        ORDER BY w.is_primary DESC NULLS LAST, w.created_at ASC`,
      [id, serviceProfileId],
    );
    if (rows.length === 0) {
      throw new IdentityError("Account does not exist.", "account-not-found");
    }
    return Object.freeze(
      rows
        .filter((row) => row["id"] !== null && row["id"] !== undefined)
        .map((row) => mapWallet(row, "")),
    );
  };

  /**
   * Most recent consumed, still-unexpired verification for this address. Used
   * only to decide whether registration may proceed; it never unlocks
   * anything else.
   */
  const findVerifiedEmailStamp = async (
    usernameNormalized: string,
    email: string,
    nowParam: string | null,
  ): Promise<string | null> => {
    const rows = await sql.query(
      `SELECT consumed_at
         FROM ${p}_email_verifications
        WHERE service_profile_id = $1::text
          AND username_normalized = $2::text
          AND email = $3::text
          AND consumed_at IS NOT NULL
          AND expires_at > COALESCE($4::timestamptz, now())
        ORDER BY consumed_at DESC
        LIMIT 1`,
      [serviceProfileId, usernameNormalized, email, nowParam],
    );
    const row = optionalRow(rows);
    if (row === null) {
      return null;
    }
    return instantColumn(row, "consumed_at").toISOString();
  };

  const registrationConflict = async (
    usernameNormalized: string,
    addressNormalized: string,
  ): Promise<IdentityError> => {
    const rows = await sql.query(
      `SELECT
         EXISTS (
           SELECT 1 FROM ${p}_accounts
            WHERE service_profile_id = $1::text AND username_normalized = $2::text
         ) AS username_taken,
         EXISTS (
           SELECT 1 FROM ${p}_account_wallets
            WHERE service_profile_id = $1::text AND address_normalized = $3::text
         ) AS address_taken`,
      [serviceProfileId, usernameNormalized, addressNormalized],
    );
    const row = optionalRow(rows);
    if (row !== null && booleanColumn(row, "username_taken")) {
      return new IdentityError(
        "That username is already registered.",
        "account-exists",
      );
    }
    if (row !== null && booleanColumn(row, "address_taken")) {
      return new IdentityError(
        "That wallet address is already registered.",
        "wallet-registered",
      );
    }
    return new IdentityError(
      "Registration conflicted with an existing record.",
      "account-exists",
    );
  };

  const loginAccountRule = requireRule("loginAccount");
  const loginClientRule = requireRule("loginClient");
  const accountFailuresRule = requireRule("emailVerificationAccountFailures");
  const recipientFailuresRule = requireRule("emailVerificationRecipientFailures");
  const codeFormat = resolved.emailVerificationCodeFormat ?? "symbols8";
  const secondFactor = secondFactorGate({
    sql,
    config: resolved,
    p,
    sessionClientColumns,
    async reserveGuess(accountId, purpose, context) {
      // A login keeps the account-only key of earlier releases, so its count
      // carries across an upgrade and `deleteAccount` still clears it.
      const account = purpose === "login" ? [accountId] : [accountId, purpose];
      const ipHash = sanitizeContextHash(context?.ipHash);
      // Without a host-supplied address hash every caller would share one bucket.
      const client = ipHash === null ? null : [...account, ipHash];
      const clientWindow = client === null ? null : await reserveRateLimitUnit(loginClientRule, client, context);
      const releaseClient = async (): Promise<void> => {
        if (client !== null && clientWindow !== null) {
          await releaseRateLimitUnit(loginClientRule, client, clientWindow);
        }
      };
      let accountWindow: string;
      try {
        accountWindow = await reserveRateLimitUnit(loginAccountRule, account, context);
      } catch (error) {
        // Refused before any comparison: only a wrong code stays counted.
        await releaseClient();
        throw error;
      }
      return async () => {
        await releaseRateLimitUnit(loginAccountRule, account, accountWindow);
        await releaseClient();
      };
    },
    // Called only after construction, once `accountChanges` exists.
    notify: (action, accountId, occurredAt, context, extra) =>
      accountChanges.notify(action, accountId, occurredAt, context, extra),
  });

  const recipientRule = requireRule("accountResetRecipient");
  const accountChangeDependencies = Object.freeze({
    secondFactor,
    sql,
    config: resolved,
    p,
    normalizeUsername,
    rateLimit: (rule: RateLimitName, subject: readonly string[], context: RequestContext | undefined) =>
      enforceRateLimit(requireRule(rule), subject, context),
    rateLimitIpHash,
    consumeChallenge,
    sessionFailure,
    sessionClientColumns,
    recipientCap: Object.freeze({
      ruleId: recipientRule.id,
      limit: recipientRule.limit,
      windowSeconds: recipientRule.windowSeconds,
      // `enforceRateLimit`'s bucket text for the subject [address], up to the address.
      bucketPrefix: `${[RATE_LIMIT_BUCKET_DOMAIN, serviceProfileId, recipientRule.id].join("\n")}\n`,
    }),
  });
  const accountChanges = accountChangeOperations(accountChangeDependencies);
  const accountResets = accountResetOperations(accountChangeDependencies);

  /**
   * Permanently deletes one account and everything this service stores for
   * it, in ONE statement. Lock order, that of the account changes: the
   * account (FOR NO KEY UPDATE, never FOR UPDATE first; the row is deleted
   * last), then its enrolled keys, recovery keys, recovery tokens, resets and
   * second-factor tickets, then its sessions in id order, as revoke-others
   * and `rotateSignInKey` lock them; then the deletes. The children are
   * locked explicitly before the account row goes, so the cascade finds them
   * already held and never takes a session lock after the account's.
   */
  const deleteAccount = async (
    accountId: string,
    options: AccountDeletionOptions | undefined,
    context: RequestContext | undefined,
  ): Promise<AccountDeletion> => {
    if (typeof accountId !== "string" || !uuidPattern.test(accountId.trim().toLowerCase())) {
      throw new IdentityError("accountId must be an account id (a UUID).", "invalid-request");
    }
    const id = accountId.trim().toLowerCase();
    if (options !== undefined && (typeof options !== "object" || options === null)) {
      throw new IdentityError("options must be an object.", "invalid-request");
    }
    const revokeLive = options?.revokeLiveSessions ?? false;
    if (typeof revokeLive !== "boolean") {
      throw new IdentityError("revokeLiveSessions must be a boolean.", "invalid-request");
    }
    // One statement: the function locks the account first and then reads the
    // sessions in a fresh snapshot (migration 13), so a session committed
    // while the deletion waited for the lock is counted, not cascaded away.
    const rows = await sql.query(
      `SELECT account_found AS found, live_sessions, account_deleted AS deleted,
              revoked_sessions AS revoked, deletion_logged AS logged
         FROM ${p}_delete_account($1::uuid, $2::text, $3::timestamptz, $4::boolean, $5::integer, $6::text)`,
      [
        id,
        serviceProfileId,
        requestNow(context),
        revokeLive,
        resolved.auditRetentionDays,
        rateLimitBucket(loginAccountRule, [id]),
      ],
    );
    const row = requireSingleRow(
      rows,
      () => new IdentityError("Account deletion did not report counts.", "invalid-request"),
    );
    if (integerColumn(row, "found") === 0) {
      return Object.freeze({ deleted: false, revokedSessions: 0 });
    }
    if (integerColumn(row, "deleted") === 0) {
      throw new IdentityError(
        "The account still has live sessions; pass revokeLiveSessions to revoke them with the deletion.",
        "account-has-sessions",
        { liveSessions: integerColumn(row, "live_sessions") },
      );
    }
    return Object.freeze({ deleted: true, revokedSessions: integerColumn(row, "revoked") });
  };

  const service: IdentityService<boolean> = Object.freeze<IdentityService<boolean>>({
    config: resolved,
    ...(resolved.falconWallets === undefined ? {} : {
      falconWallets: falconWalletOperations(sql, resolved, resolved.falconWallets, (token, context) => service.authenticate(token, context)),
    }),
    ...(resolved.pqcWallets === undefined ? {} : {
      pqcWallets: pqcWalletOperations(sql, resolved, resolved.pqcWallets, (token, context) => service.authenticate(token, context)),
    }),

    async migrate(): Promise<readonly number[]> {
      const versions = await runIdentityMigrations(database, resolved);
      await accountWallets.checkPolicy();
      return versions;
    },

    async derivationProfile(): Promise<PublishedDerivationProfile> {
      await accountWallets.checkPolicy();
      return Object.freeze({ ...await loadProfile(), walletMode: resolved.walletMode });
    },

    async createChallenge(
      username: string,
      purpose: ChallengePurpose,
      context?: RequestContext,
    ): Promise<IdentityChallenge> {
      const usernameNormalized = normalizeUsername(username);
      const checkedPurpose = assertChallengePurpose(purpose);
      await enforceRateLimit(
        requireRule("challenge"),
        [rateLimitIpHash(context), usernameNormalized, checkedPurpose],
        context,
      );

      if (resolved.walletMode !== "service-deterministic") {
        await enforceRateLimit(requireRule("walletIp"), [rateLimitIpHash(context)], context);
      }
      const walletSetup = await accountWallets.prepare(usernameNormalized);

      // Both known and unknown usernames receive the same challenge shape.
      const nonceHex = randomNonceHex();
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($5::timestamptz, now()) AS at)
         INSERT INTO ${p}_auth_challenges (
           service_profile_id, username_normalized, purpose, nonce, expires_at, created_at
         )
         SELECT $1::text, $2::text, $3::text, decode($4::text, 'hex'),
                date_trunc('milliseconds', clock.at + (interval '1 second' * $6::double precision)),
                clock.at
         FROM clock
         RETURNING id, expires_at`,
        [
          serviceProfileId,
          usernameNormalized,
          checkedPurpose,
          nonceHex,
          requestNow(context),
          resolved.challengeTtlSeconds,
        ],
      );
      const row = requireSingleRow(
        rows,
        () =>
          new IdentityError("Challenge could not be issued.", "invalid-request"),
      );
      const expiresAt = instantColumn(row, "expires_at");
      return Object.freeze({
        id: textColumn(row, "id"),
        purpose: checkedPurpose,
        usernameNormalized,
        message: buildChallengeMessage({
          curve: resolved.profile.curve,
          serviceProfileId,
          applicationId: resolved.applicationId,
          networkId: resolved.networkId,
          purpose: checkedPurpose,
          usernameNormalized,
          nonceHex,
          expiresAt,
        }),
        expiresAt,
        ...(walletSetup === undefined ? {} : { walletSetup }),
      });
    },

    async register(
      input: RegistrationInput,
      context?: RequestContext,
    ): Promise<{
      account: IdentityAccount;
      wallet: IdentityWallet;
      session: IssuedSession;
    }> {
      const usernameNormalized = normalizeUsername(input.username);
      const wallet = canonicalWalletIdentity(resolved.profile.codec, {
        publicKey: input.publicKey,
        address: input.address,
      }, resolved.profile.curve);
      // A small-order or non-canonical key could be "signed for" without any
      // private key (noble's default zip215 rule accepts R = identity, S = 0
      // under a small-order key), so it is never enrolled.
      assertAccountPublicKey(wallet.curve, wallet.publicKeyBytes);
      // Deliberately NOT defaulted to the username: an unset friendly name has
      // to stay distinguishable from one the user actually chose.
      const displayName =
        input.displayName === undefined ? null : normalizeDisplayName(input.displayName);
      const email = input.email === undefined ? null : normalizeEmail(input.email);
      const nowParam = requestNow(context);

      await enforceRateLimit(
        requireRule("register"),
        [rateLimitIpHash(context), usernameNormalized],
        context,
      );

      const vault = resolved.walletMode === "random-vault"
        ? accountWallets.validateVault(input.vault, usernameNormalized, wallet)
        : null;
      if (resolved.walletMode !== "random-vault" && input.vault !== undefined) {
        throw new IdentityError("This wallet mode does not accept a vault.", "invalid-request");
      }

      const emailVerifiedAt =
        email === null
          ? null
          : await findVerifiedEmailStamp(usernameNormalized, email, nowParam);
      if (resolved.requireVerifiedEmail && emailVerifiedAt === null) {
        throw new IdentityError(
          "This service requires a verified email address before registration.",
          email === null ? "invalid-email" : "email-verification-failed",
        );
      }

      const challenge = await consumeChallenge(
        input.challengeId,
        "registration",
        context,
      );
      if (challenge.usernameNormalized !== usernameNormalized) {
        throw new IdentityError(
          "Challenge was issued for a different username.",
          "wallet-mismatch",
        );
      }
      if (
        !verifyChallengeSignature(
          wallet,
          challengeMessageFor(challenge),
          input.signature,
        )
      ) {
        throw new IdentityError(
          "Challenge signature did not verify against the submitted wallet.",
          "invalid-signature",
        );
      }

      // Invalid registration attempts must not allocate durable salt records.
      // A valid challenge already provisioned this setup; preserve it exactly.
      const walletSetup = await accountWallets.prepare(usernameNormalized);
      const token = generateSessionToken();
      const client = sessionClientColumns(context);
      const parameters: readonly SqlParameter[] = [
        nowParam,
        serviceProfileId,
        usernameNormalized,
        displayName,
        email,
        emailVerifiedAt,
        resolved.profile.id,
        resolved.profile.codec.id,
        wallet.curve,
        resolved.applicationId,
        resolved.networkId,
        wallet.address,
        wallet.addressNormalized,
        wallet.publicKey,
        fingerprint(wallet.address),
        hashSessionToken(token),
        resolved.sessionTtlSeconds,
        client.ipHash,
        client.userAgentHash,
        metadataJson({
          profileId: resolved.profile.id,
          curve: wallet.curve,
          walletFingerprint: fingerprint(wallet.address),
          emailProvided: email !== null,
          emailVerified: emailVerifiedAt !== null,
        }),
        walletSetup?.accountId ?? null,
        vault === null ? null : JSON.stringify(vault),
        client.clientLabel,
      ];

      // Account, primary wallet, session, and audit row land in ONE statement:
      // Neon's HTTP transport has no interactive transactions, so atomicity has
      // to come from the statement itself.
      let rows: SqlRow[];
      try {
        rows = await sql.query(
          `WITH clock AS (SELECT COALESCE($1::timestamptz, now()) AS at),
                new_account AS (
                  INSERT INTO ${p}_accounts (
                    id, service_profile_id, username_normalized, display_name, email,
                    email_verified_at, created_at, updated_at
                  )
                  SELECT COALESCE($21::uuid, gen_random_uuid()), $2::text, $3::text, $4::text, $5::text, $6::timestamptz,
                         clock.at, clock.at
                  FROM clock
                  RETURNING id, service_profile_id, username_normalized, display_name,
                            email, email_verified_at, status, created_at, updated_at
                ),
                new_wallet AS (
                  INSERT INTO ${p}_account_wallets (
                    account_id, service_profile_id, profile_id, codec_id, curve,
                    application_id, network_id, address, address_normalized,
                    public_key, fingerprint, is_primary, created_at, vault,
                    sign_in_key_bound_at
                  )
                  SELECT new_account.id, $2::text, $7::text, $8::text, $9::text,
                         $10::text, $11::text, $12::text, $13::text, $14::text,
                         $15::text, true, clock.at, $22::jsonb, clock.at
                  FROM new_account, clock
                  RETURNING id, account_id, service_profile_id, profile_id, codec_id,
                            curve, application_id, network_id, address,
                            address_normalized, public_key, fingerprint, is_primary,
                            created_at
                ),
                new_session AS (
                  INSERT INTO ${p}_sessions (
                    account_id, token_hash, issued_at, expires_at, last_seen_at,
                    ip_hash, user_agent_hash, client_label
                  )
                  SELECT new_account.id, $16::text, clock.at,
                         date_trunc('milliseconds', clock.at + (interval '1 second' * $17::double precision)),
                         clock.at, $18::text, $19::text, $23::text
                  FROM new_account, clock
                  RETURNING id, account_id, issued_at, expires_at, last_seen_at
                ),
                logged AS (
                  INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                  SELECT new_account.id, 'account.register',
                         $20::jsonb || jsonb_build_object('sessionId', new_session.id),
                         clock.at
                  FROM new_account, new_session, clock
                  RETURNING 1
                )
           SELECT a.id AS account_id,
                  a.service_profile_id AS account_service_profile_id,
                  a.username_normalized AS account_username_normalized,
                  a.display_name AS account_display_name,
                  a.email AS account_email,
                  a.email_verified_at AS account_email_verified_at,
                  a.status AS account_status,
                  a.created_at AS account_created_at,
                  a.updated_at AS account_updated_at,
                  w.id AS wallet_id,
                  w.account_id AS wallet_account_id,
                  w.service_profile_id AS wallet_service_profile_id,
                  w.profile_id AS wallet_profile_id,
                  w.codec_id AS wallet_codec_id,
                  w.curve AS wallet_curve,
                  w.application_id AS wallet_application_id,
                  w.network_id AS wallet_network_id,
                  w.address AS wallet_address,
                  w.address_normalized AS wallet_address_normalized,
                  w.public_key AS wallet_public_key,
                  w.fingerprint AS wallet_fingerprint,
                  w.is_primary AS wallet_is_primary,
                  w.created_at AS wallet_created_at,
                  s.id AS session_id,
                  s.account_id AS session_account_id,
                  s.issued_at AS session_issued_at,
                  s.expires_at AS session_expires_at,
                  s.last_seen_at AS session_last_seen_at
             FROM new_account a, new_wallet w, new_session s`,
          parameters,
        );
      } catch (error) {
        if (sqlStateOf(error) === "23505") {
          throw await registrationConflict(
            usernameNormalized,
            wallet.addressNormalized,
          );
        }
        if (sqlStateOf(error) === "23503") {
          throw new IdentityError(
            "Service derivation profile has not been provisioned; run migrations.",
            "service-profile-missing",
          );
        }
        throw error;
      }

      const row = requireSingleRow(
        rows,
        () =>
          new IdentityError("Registration did not produce an account.", "invalid-request"),
      );
      return Object.freeze({
        account: mapAccount(row, "account_"),
        wallet: mapWallet(row, "wallet_"),
        session: Object.freeze({ session: mapSession(row, "session_"), token }),
      });
    },

    async login(input: LoginInput, context?: RequestContext): Promise<LoginResult> {
      const usernameNormalized = normalizeUsername(input.username);
      await enforceRateLimit(
        requireRule("login"),
        [rateLimitIpHash(context), usernameNormalized],
        context,
      );

      const challenge = await consumeChallenge(input.challengeId, "login", context);
      if (challenge.usernameNormalized !== usernameNormalized) {
        throw new IdentityError(
          "Challenge was issued for a different username.",
          "wallet-mismatch",
        );
      }

      const rows = await sql.query(
        `SELECT a.id AS account_id,
                a.service_profile_id AS account_service_profile_id,
                a.username_normalized AS account_username_normalized,
                a.display_name AS account_display_name,
                a.email AS account_email,
                a.email_verified_at AS account_email_verified_at,
                a.status AS account_status,
                a.created_at AS account_created_at,
                a.updated_at AS account_updated_at,
                w.public_key AS wallet_public_key,
                w.address AS wallet_address
           FROM ${p}_accounts a
           LEFT JOIN ${p}_account_wallets w ON w.account_id = a.id
          WHERE a.service_profile_id = $1::text AND a.username_normalized = $2::text
          ORDER BY w.is_primary DESC NULLS LAST, w.created_at ASC`,
        [serviceProfileId, usernameNormalized],
      );

      // An unknown account and a bad signature must be one outcome: anything
      // else turns login into an account-existence oracle.
      const invalidSignature = new IdentityError(
        "Challenge signature did not verify against any registered wallet.",
        "invalid-signature",
      );
      const first = optionalRow(rows);
      if (first === null) {
        throw invalidSignature;
      }
      const account = mapAccount(first, "account_");
      if (account.status !== "active") {
        // Suspension takes effect at the next login; existing sessions are cut
        // with `revokeAllSessions`, which is the operator-facing control.
        throw new IdentityError("Account is not active.", "invalid-signature");
      }

      const message = challengeMessageFor(challenge);
      let verified: string | null = null;
      for (const row of rows) {
        const publicKey = optionalTextColumn(row, "wallet_public_key");
        const address = optionalTextColumn(row, "wallet_address");
        if (publicKey === null || address === null) {
          continue;
        }
        try {
          const identity = canonicalWalletIdentity(resolved.profile.codec, {
            publicKey,
            address,
          }, resolved.profile.curve);
          if (verifyChallengeSignature(identity, message, input.signature)) {
            // The stored text, which the session insert re-checks as enrolled.
            verified = publicKey;
            break;
          }
        } catch {
          // A stored wallet row that no longer canonicalizes cannot authorize
          // anyone; skip it rather than failing the whole login.
          continue;
        }
      }
      if (verified === null) {
        throw invalidSignature;
      }

      // Only with the `secondFactor` option, and only after the signature
      // verified: an account that needs the factor gets a ticket, no session.
      if (await secondFactor.required(account.id, "login", context)) {
        const ticket = await secondFactor.issueLoginTicket(account.id, challenge.id, verified, context);
        return Object.freeze({ account, ...ticket });
      }

      const issued = await issueSession(
        account.id,
        "account.login",
        { profileId: resolved.profile.id, challengePurpose: challenge.purpose },
        context,
        verified,
      );
      if (issued.abortedResets > 0) {
        await accountChanges.notify("account.signed-in-reset.abort", account.id, issued.occurredAt, context, {
          abortedBy: "login",
        });
      }
      return Object.freeze({ account, session: issued.issued });
    },

    async authenticate(
      token: string,
      context?: RequestContext,
    ): Promise<AuthenticatedIdentity> {
      if (typeof token !== "string" || token.trim().length === 0) {
        throw new IdentityError("Session token is missing.", "session-not-found");
      }
      const tokenHash = hashSessionToken(token);
      const nowParam = requestNow(context);
      const rows = await sql.query(
        `WITH touched AS (
           UPDATE ${p}_sessions
              SET last_seen_at = COALESCE($2::timestamptz, now())
            WHERE token_hash = $1::text
              AND revoked_at IS NULL
              AND expires_at > COALESCE($2::timestamptz, now())
            RETURNING id, account_id, issued_at, expires_at, last_seen_at
         )
         SELECT t.id AS session_id,
                t.account_id AS session_account_id,
                t.issued_at AS session_issued_at,
                t.expires_at AS session_expires_at,
                t.last_seen_at AS session_last_seen_at,
                a.id AS account_id,
                a.service_profile_id AS account_service_profile_id,
                a.username_normalized AS account_username_normalized,
                a.display_name AS account_display_name,
                a.email AS account_email,
                a.email_verified_at AS account_email_verified_at,
                a.status AS account_status,
                a.created_at AS account_created_at,
                a.updated_at AS account_updated_at
           FROM touched t
           JOIN ${p}_accounts a
             ON a.id = t.account_id AND a.service_profile_id = $3::text`,
        [tokenHash, nowParam, serviceProfileId],
      );
      const row = optionalRow(rows);
      if (row === null) {
        throw await sessionFailure(tokenHash, nowParam);
      }

      const account = mapAccount(row, "account_");
      return Object.freeze({
        account,
        wallets: await listWalletsForAccount(account.id),
        session: mapSession(row, "session_"),
      });
    },

    async revokeSession(token: string, context?: RequestContext): Promise<void> {
      if (typeof token !== "string" || token.trim().length === 0) {
        throw new IdentityError("Session token is missing.", "session-not-found");
      }
      const tokenHash = hashSessionToken(token);
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($2::timestamptz, now()) AS at),
              revoked AS (
                UPDATE ${p}_sessions
                   SET revoked_at = (SELECT at FROM clock)
                 WHERE token_hash = $1::text AND revoked_at IS NULL
                 RETURNING id, account_id
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT revoked.account_id, 'session.revoke',
                       $3::jsonb || jsonb_build_object('sessionId', revoked.id),
                       (SELECT at FROM clock)
                FROM revoked
                RETURNING 1
              )
         SELECT id FROM revoked`,
        [
          tokenHash,
          requestNow(context),
          metadataJson({ scope: "single" }),
        ],
      );
      if (optionalRow(rows) !== null) {
        return;
      }
      // Already revoked is a success; unknown token is not.
      const existing = await sql.query(
        `SELECT 1 AS present FROM ${p}_sessions WHERE token_hash = $1::text`,
        [tokenHash],
      );
      if (optionalRow(existing) === null) {
        throw new IdentityError("Session is not valid.", "session-not-found");
      }
    },

    async revokeAllSessions(
      accountId: string,
      context?: RequestContext,
    ): Promise<number> {
      const id = assertUuid(accountId, "account-not-found");
      // Locks its rows in id order, like `revokeOtherSessions`, so the two
      // multi-row revocations take their locks in one order.
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($3::timestamptz, now()) AS at),
              acct AS (
                SELECT id FROM ${p}_accounts
                 WHERE id = $1::uuid AND service_profile_id = $2::text
              ),
              targets AS (
                SELECT s.id
                  FROM ${p}_sessions s
                 WHERE s.account_id IN (SELECT id FROM acct)
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
                 ORDER BY s.id
                 FOR NO KEY UPDATE OF s
              ),
              revoked AS (
                UPDATE ${p}_sessions s
                   SET revoked_at = (SELECT at FROM clock)
                  FROM targets
                 WHERE s.id = targets.id
                 RETURNING s.id
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT acct.id, 'session.revoke-all',
                       jsonb_build_object('scope', 'all', 'revoked', (SELECT count(*) FROM revoked)),
                       (SELECT at FROM clock)
                FROM acct
                RETURNING 1
              )
         SELECT (SELECT count(*) FROM acct)::int AS account_found,
                (SELECT count(*) FROM revoked)::int AS revoked`,
        [id, serviceProfileId, requestNow(context)],
      );
      const row = requireSingleRow(
        rows,
        () => new IdentityError("Account does not exist.", "account-not-found"),
      );
      if (integerColumn(row, "account_found") === 0) {
        throw new IdentityError("Account does not exist.", "account-not-found");
      }
      return integerColumn(row, "revoked");
    },

    async listSessions(
      token: string,
      context?: RequestContext,
    ): Promise<readonly ListedSession[]> {
      const tokenHash = hashSessionToken(assertSessionToken(token));
      const nowParam = requestNow(context);
      // The caller's row is slid like `authenticate` does and always kept in
      // the page, whatever the other rows' activity; the lateral read sees the
      // pre-update snapshot, so the caller's new `last_seen_at` is substituted.
      // The filter runs through `<p>_sessions_account_idx`; the few rows left
      // are sorted in memory, deliberately without an index on `last_seen_at`.
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($2::timestamptz, now()) AS at),
              caller AS (
                UPDATE ${p}_sessions s
                   SET last_seen_at = (SELECT at FROM clock)
                  FROM ${p}_accounts a
                 WHERE s.token_hash = $1::text
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
                   AND a.id = s.account_id
                   AND a.service_profile_id = $3::text
                 RETURNING s.id, s.account_id, s.last_seen_at
              )
         SELECT l.id, l.issued_at, l.expires_at, l.client_label, l.is_current,
                CASE WHEN l.is_current THEN caller.last_seen_at ELSE l.last_seen_at END
                  AS seen_at
           FROM caller
           CROSS JOIN LATERAL (
             SELECT s.id, s.issued_at, s.expires_at, s.last_seen_at, s.client_label,
                    s.id = caller.id AS is_current
               FROM ${p}_sessions s
              WHERE s.account_id = caller.account_id
                AND s.revoked_at IS NULL
                AND s.expires_at > (SELECT at FROM clock)
              ORDER BY s.id = caller.id DESC, s.last_seen_at DESC, s.id
              LIMIT $4::integer
           ) l
          ORDER BY seen_at DESC, l.id`,
        [tokenHash, nowParam, serviceProfileId, MAX_LISTED_SESSIONS],
      );
      if (rows.length === 0) {
        throw await sessionFailure(tokenHash, nowParam);
      }
      return Object.freeze(
        rows.map((row) =>
          Object.freeze({
            id: textColumn(row, "id"),
            issuedAt: instantColumn(row, "issued_at"),
            lastSeenAt: instantColumn(row, "seen_at"),
            expiresAt: instantColumn(row, "expires_at"),
            clientLabel: optionalTextColumn(row, "client_label"),
            current: booleanColumn(row, "is_current"),
          }),
        ),
      );
    },

    async liveSessionIds(
      token: string,
      context?: RequestContext,
    ): Promise<readonly string[]> {
      const tokenHash = hashSessionToken(assertSessionToken(token));
      const nowParam = requestNow(context);
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($2::timestamptz, now()) AS at),
              caller AS (
                SELECT s.id, s.account_id
                  FROM ${p}_sessions s
                  JOIN ${p}_accounts a
                    ON a.id = s.account_id AND a.service_profile_id = $3::text
                 WHERE s.token_hash = $1::text
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
              )
         SELECT caller.id AS caller_id, s.id
           FROM caller
           LEFT JOIN ${p}_sessions s
             ON s.account_id = caller.account_id
            AND s.revoked_at IS NULL
            AND s.expires_at > (SELECT at FROM clock)
          ORDER BY s.issued_at, s.id`,
        [tokenHash, nowParam, serviceProfileId],
      );
      if (rows.length === 0) {
        throw await sessionFailure(tokenHash, nowParam);
      }
      return Object.freeze(
        rows
          .map((row) => optionalTextColumn(row, "id"))
          .filter((id): id is string => id !== null),
      );
    },

    async revokeSessionById(
      token: string,
      sessionId: string,
      context?: RequestContext,
    ): Promise<{ revoked: boolean }> {
      const tokenHash = hashSessionToken(assertSessionToken(token));
      const targetId = assertSessionId(sessionId);
      const nowParam = requestNow(context);
      // The caller is read, not updated: the statement locks at most one row,
      // the target, so two sessions revoking each other at once cannot
      // deadlock.
      // The target must be another live session of the caller's own account;
      // every other case matches no row and answers the same `false`.
      // A session that started a pending signed-in reset revokes nothing
      // (`reset-pending`): the other sessions are where the reset shows.
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($2::timestamptz, now()) AS at),
              caller AS (
                SELECT s.id, s.account_id, ${resetPendingSql(p)} AS reset_pending
                  FROM ${p}_sessions s
                  JOIN ${p}_accounts a
                    ON a.id = s.account_id AND a.service_profile_id = $3::text
                 WHERE s.token_hash = $1::text
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
              ),
              revoked AS (
                UPDATE ${p}_sessions s
                   SET revoked_at = (SELECT at FROM clock)
                  FROM caller
                 WHERE s.id = $4::uuid
                   AND s.account_id = caller.account_id
                   AND s.id <> caller.id
                   AND NOT caller.reset_pending
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
                 RETURNING s.id, s.account_id
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT revoked.account_id, 'session.revoke',
                       $5::jsonb || jsonb_build_object('sessionId', caller.id),
                       (SELECT at FROM clock)
                  FROM revoked, caller
                RETURNING 1
              )
         SELECT caller.id AS caller_id, caller.reset_pending,
                (SELECT count(*) FROM revoked)::int AS revoked
           FROM caller`,
        [tokenHash, nowParam, serviceProfileId, targetId, metadataJson({ scope: "other" })],
      );
      const row = optionalRow(rows);
      if (row === null) {
        throw await sessionFailure(tokenHash, nowParam);
      }
      if (textColumn(row, "caller_id") === targetId) {
        // Nothing was changed: the UPDATE excludes the caller's own row.
        throw new IdentityError(
          "That is the calling session; sign out with revokeSession instead.",
          "invalid-request",
        );
      }
      if (booleanColumn(row, "reset_pending")) {
        throw resetPendingRevocation();
      }
      return Object.freeze({ revoked: integerColumn(row, "revoked") === 1 });
    },

    async revokeOtherSessions(
      token: string,
      context?: RequestContext,
    ): Promise<{ revokedSessionIds: readonly string[] }> {
      const tokenHash = hashSessionToken(assertSessionToken(token));
      const nowParam = requestNow(context);
      // `targets` locks the rows in id order before the UPDATE touches them.
      // A plain multi-row UPDATE locks in scan order, which follows each
      // statement's snapshot of where the row versions sit; `authenticate`
      // moves them, so two concurrent revoke-others could lock the same rows
      // in different orders and deadlock. The lock's READ COMMITTED recheck
      // drops a row another statement revoked first, and the caller's own row
      // is read, never locked, so two sessions revoking each other both end
      // revoked.
      // A session that started a pending signed-in reset revokes nothing
      // (`reset-pending`), so it cannot sign out the sessions that show it.
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($2::timestamptz, now()) AS at),
              caller AS (
                SELECT s.id, s.account_id, ${resetPendingSql(p)} AS reset_pending
                  FROM ${p}_sessions s
                  JOIN ${p}_accounts a
                    ON a.id = s.account_id AND a.service_profile_id = $3::text
                 WHERE s.token_hash = $1::text
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
              ),
              targets AS (
                SELECT s.id
                  FROM ${p}_sessions s, caller
                 WHERE s.account_id = caller.account_id
                   AND s.id <> caller.id
                   AND NOT caller.reset_pending
                   AND s.revoked_at IS NULL
                   AND s.expires_at > (SELECT at FROM clock)
                 ORDER BY s.id
                 FOR NO KEY UPDATE OF s
              ),
              revoked AS (
                UPDATE ${p}_sessions s
                   SET revoked_at = (SELECT at FROM clock)
                  FROM targets
                 WHERE s.id = targets.id
                 RETURNING s.id
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT caller.account_id, 'session.revoke-others',
                       jsonb_build_object(
                         'scope', 'others',
                         'revoked', (SELECT count(*) FROM revoked),
                         'sessionId', caller.id
                       ),
                       (SELECT at FROM clock)
                  FROM caller
                 WHERE NOT caller.reset_pending
                RETURNING 1
              )
         SELECT caller.id AS caller_id, caller.account_id, caller.reset_pending,
                (SELECT at FROM clock) AS occurred_at, revoked.id AS revoked_id
           FROM caller
           LEFT JOIN revoked ON true
          ORDER BY revoked.id`,
        [tokenHash, nowParam, serviceProfileId],
      );
      const first = optionalRow(rows);
      if (first === null) {
        throw await sessionFailure(tokenHash, nowParam);
      }
      if (booleanColumn(first, "reset_pending")) {
        throw resetPendingRevocation();
      }
      const revokedSessionIds = Object.freeze(
        rows
          .map((row) => optionalTextColumn(row, "revoked_id"))
          .filter((id): id is string => id !== null),
      );
      if (revokedSessionIds.length > 0) {
        await accountChanges.notify(
          "session.revoke-others",
          textColumn(first, "account_id"),
          instantColumn(first, "occurred_at"),
          context,
          { revokedSessions: revokedSessionIds.length },
        );
      }
      return Object.freeze({ revokedSessionIds });
    },

    async completeSecondFactor(input, context) {
      return secondFactor.completeSecondFactor(input, context);
    },

    async deleteAccount(accountId, options, context) {
      return deleteAccount(accountId, options, context);
    },

    rotateSignInKey: accountChanges.rotateSignInKey,
    changeEmail: accountChanges.changeEmail,
    enrollRecoveryKey: accountChanges.enrollRecoveryKey,
    removeRecoveryKey: accountChanges.removeRecoveryKey,
    recoveryStatus: accountChanges.recoveryStatus,
    beginRecovery: accountChanges.beginRecovery,
    authenticateRecovery: accountChanges.authenticateRecovery,
    completeRecovery: accountChanges.completeRecovery,
    listSecurityEvents: accountChanges.listSecurityEvents,
    revokeRecoveryKeys: accountChanges.revokeRecoveryKeys,

    setAccountResetSetting: accountResets.setAccountResetSetting,
    accountResetStatus: accountResets.accountResetStatus,
    startAccountReset: accountResets.startAccountReset,
    cancelUndeliveredAccountReset: accountResets.cancelUndeliveredAccountReset,
    completeAccountReset: accountResets.completeAccountReset,
    startSignedInReset: accountResets.startSignedInReset,
    abortSignedInReset: accountResets.abortSignedInReset,
    completeSignedInReset: accountResets.completeSignedInReset,
    verifyReauthentication: accountResets.verifyReauthentication,

    async getAccount(accountId: string): Promise<IdentityAccount> {
      return loadAccount(accountId);
    },

    async getWalletVault(accountId, context) {
      const id = assertUuid(accountId, "account-not-found");
      await enforceRateLimit(requireRule("walletRead"), [rateLimitIpHash(context), id], context);
      await enforceRateLimit(requireRule("walletIp"), [rateLimitIpHash(context)], context);
      return accountWallets.getVault(id);
    },

    async updateWalletVault(token, vault, expectedRevision, context) {
      await service.authenticate(token, context);
      return accountWallets.updateVault(token, vault, expectedRevision, requestNow(context));
    },

    async updateAccount(
      accountId: string,
      changes: Readonly<{ displayName?: string | null; email?: string }>,
      context?: RequestContext,
    ): Promise<IdentityAccount> {
      const id = assertUuid(accountId, "account-not-found");
      // `undefined` leaves it alone; an explicit `null` clears it back to
      // unset, which is the only way a user can remove a name they once chose.
      const clearDisplayName = changes.displayName === null;
      const displayName =
        changes.displayName === undefined || changes.displayName === null
          ? null
          : normalizeDisplayName(changes.displayName);
      const email =
        changes.email === undefined ? null : normalizeEmail(changes.email);
      if (displayName === null && email === null && !clearDisplayName) {
        return loadAccount(id);
      }

      // An address change here is the same interlock as in `changeEmail`:
      // account recovery by email goes off and its live codes, sent to the
      // old address, are closed, so a session alone can never point the
      // recovery channel at another inbox. The account row is locked first
      // (FOR NO KEY UPDATE, as `changeEmail` locks it), then the resets.
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($5::timestamptz, now()) AS at),
              prior AS (
                SELECT id, email, email_reset_enabled
                  FROM ${p}_accounts
                 WHERE id = $1::uuid AND service_profile_id = $2::text
                   FOR NO KEY UPDATE
              ),
              updated AS (
                UPDATE ${p}_accounts a
                   SET display_name = CASE
                         WHEN $7::boolean THEN NULL
                         ELSE COALESCE($3::text, a.display_name)
                       END,
                       email = COALESCE($4::text, a.email),
                       email_verified_at = CASE
                         WHEN $4::text IS NOT NULL AND $4::text IS DISTINCT FROM a.email
                         THEN NULL
                         ELSE a.email_verified_at
                       END,
                       email_reset_enabled = CASE
                         WHEN $4::text IS NOT NULL AND $4::text IS DISTINCT FROM a.email
                         THEN false
                         ELSE a.email_reset_enabled
                       END,
                       reset_generation = CASE
                         WHEN $4::text IS NOT NULL AND $4::text IS DISTINCT FROM a.email
                         THEN a.reset_generation + 1 ELSE a.reset_generation
                       END,
                       updated_at = (SELECT at FROM clock)
                  FROM prior
                 WHERE a.id = prior.id
                 RETURNING a.id, a.service_profile_id, a.username_normalized, a.display_name,
                           a.email, a.email_verified_at, a.status, a.created_at, a.updated_at,
                           a.email IS DISTINCT FROM prior.email AS email_changed,
                           prior.email_reset_enabled AND NOT a.email_reset_enabled
                             AS email_reset_disabled
              ),
              closed_resets AS (
                UPDATE ${p}_account_resets r
                   SET aborted_at = (SELECT at FROM clock)
                  FROM updated
                 WHERE r.account_id = updated.id
                   AND updated.email_changed
                   AND r.kind IN ('email', 'signed-in')
                   AND r.completed_at IS NULL
                   AND r.aborted_at IS NULL
                   AND r.expires_at > (SELECT at FROM clock)
                 RETURNING r.id
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT updated.id, 'account.update',
                       $6::jsonb || jsonb_build_object(
                         'emailResetDisabled', updated.email_reset_disabled,
                         'closedResets', (SELECT count(*) FROM closed_resets)
                       ),
                       (SELECT at FROM clock)
                FROM updated
                RETURNING 1
              )
         SELECT id, service_profile_id, username_normalized, display_name, email,
                email_verified_at, status, created_at, updated_at
           FROM updated`,
        [
          id,
          serviceProfileId,
          displayName,
          email,
          requestNow(context),
          // Field names only. The values themselves (display name, address)
          // are user data and have no business in an audit trail.
          metadataJson({
            displayNameChanged: displayName !== null || clearDisplayName,
            displayNameCleared: clearDisplayName,
            emailChanged: email !== null,
          }),
          clearDisplayName,
        ],
      );
      return mapAccount(
        requireSingleRow(
          rows,
          () => new IdentityError("Account does not exist.", "account-not-found"),
        ),
        "",
      );
    },

    async listWallets(accountId: string): Promise<readonly IdentityWallet[]> {
      return listWalletsForAccount(accountId);
    },

    async startEmailVerification(
      input: EmailVerificationRequest,
      context?: RequestContext,
    ): Promise<IssuedEmailVerification> {
      const usernameNormalized = normalizeUsername(input.username);
      const email = normalizeEmail(input.email);
      // Read, not counted: wrong codes fill these buckets, starts never do. A
      // username at an address, or an address, that has spent its daily
      // budget gets no new code to guess.
      await checkRateLimit(accountFailuresRule, [usernameNormalized, email], context);
      await checkRateLimit(recipientFailuresRule, [email], context);
      await enforceRateLimit(
        requireRule("emailVerification"),
        [usernameNormalized, email],
        context,
      );
      await enforceRateLimit(requireRule("emailVerificationRecipient"), [email], context);
      // Without a host-supplied address hash every caller would share one
      // bucket, which would throttle the whole deployment rather than a caller.
      const ipHash = sanitizeContextHash(context?.ipHash);
      if (ipHash !== null) {
        await enforceRateLimit(requireRule("emailVerificationIp"), [ipHash], context);
      }

      // The id is minted client-side so the code hash can bind to it before
      // the row exists.
      const verificationId = globalThis.crypto.randomUUID();
      const code = generateVerificationCode(codeFormat);
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($7::timestamptz, now()) AS at),
              superseded AS (
                UPDATE ${p}_email_verifications
                   SET expires_at = (SELECT at FROM clock)
                 WHERE service_profile_id = $2::text
                   AND username_normalized = $3::text
                   AND email = $4::text
                   AND consumed_at IS NULL
                   AND expires_at > (SELECT at FROM clock)
                 RETURNING 1
              ),
              issued AS (
                INSERT INTO ${p}_email_verifications (
                  id, service_profile_id, username_normalized, email, code_hash,
                  expires_at, created_at
                )
                SELECT $1::uuid, $2::text, $3::text, $4::text, $5::text,
                       date_trunc('milliseconds', clock.at + (interval '1 second' * $6::double precision)),
                       clock.at
                FROM clock
                RETURNING id, email, expires_at
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT (
                         SELECT id FROM ${p}_accounts
                          WHERE service_profile_id = $2::text
                            AND username_normalized = $3::text
                       ),
                       'email.verification-start', $8::jsonb, clock.at
                FROM clock
                RETURNING 1
              )
         SELECT id, email, expires_at FROM issued`,
        [
          verificationId,
          serviceProfileId,
          usernameNormalized,
          email,
          hashVerificationCode(serviceProfileId, verificationId, code),
          resolved.emailVerificationTtlSeconds,
          requestNow(context),
          metadataJson({ emailDomain: email.slice(email.lastIndexOf("@") + 1) }),
        ],
      );
      const row = requireSingleRow(
        rows,
        () =>
          new IdentityError(
            "Email verification could not be issued.",
            "email-verification-failed",
          ),
      );
      return Object.freeze({
        verificationId: textColumn(row, "id"),
        code,
        email: textColumn(row, "email"),
        expiresAt: instantColumn(row, "expires_at"),
      });
    },

    async confirmEmailVerification(
      verificationId: string,
      code: string,
      context?: RequestContext,
    ): Promise<{ email: string; usernameNormalized: string; verifiedAt: Date }> {
      const id = assertUuid(verificationId, "email-verification-failed");
      const submitted = normalizeVerificationCode(code, codeFormat);
      const nowParam = requestNow(context);

      // The attempt counter increments in the same statement that reads the
      // row, so a burst of parallel guesses cannot share one attempt.
      const attemptRows = await sql.query(
        `UPDATE ${p}_email_verifications
            SET attempts = attempts + 1
          WHERE id = $1::uuid
            AND service_profile_id = $2::text
            AND consumed_at IS NULL
            AND expires_at > COALESCE($4::timestamptz, now())
            AND attempts < $3::integer
          RETURNING id, username_normalized, email, code_hash, attempts`,
        [id, serviceProfileId, resolved.emailVerificationMaxAttempts, nowParam],
      );
      const attempt = optionalRow(attemptRows);
      if (attempt === null) {
        const existing = await sql.query(
          `SELECT consumed_at, attempts,
                  expires_at <= COALESCE($3::timestamptz, now()) AS is_expired
             FROM ${p}_email_verifications
            WHERE id = $1::uuid AND service_profile_id = $2::text`,
          [id, serviceProfileId, nowParam],
        );
        const row = optionalRow(existing);
        if (row !== null && booleanColumn(row, "is_expired")) {
          throw new IdentityError(
            "Verification code has expired.",
            "email-verification-expired",
          );
        }
        throw new IdentityError(
          "Verification code is not valid.",
          "email-verification-failed",
        );
      }

      // Counted against the username's daily budget at this address before
      // the comparison and given back on a match, so parallel wrong guesses
      // cannot all pass a read of the bucket. Past the budget even the right
      // code is refused.
      const accountSubject = [textColumn(attempt, "username_normalized"), textColumn(attempt, "email")];
      const recipientSubject = [textColumn(attempt, "email")];
      const accountWindow = await reserveRateLimitUnit(accountFailuresRule, accountSubject, context);
      // A full address budget refuses before any comparison, so the
      // username's unit is given back: only a wrong code stays counted.
      let recipientWindow: string;
      try {
        recipientWindow = await reserveRateLimitUnit(recipientFailuresRule, recipientSubject, context);
      } catch (error) {
        await releaseRateLimitUnit(accountFailuresRule, accountSubject, accountWindow);
        throw error;
      }
      const expected = textColumn(attempt, "code_hash");
      const provided = hashVerificationCode(serviceProfileId, id, submitted);
      if (!constantTimeEqualHex(expected, provided)) {
        throw new IdentityError(
          "Verification code is not valid.",
          "email-verification-failed",
        );
      }
      await releaseRateLimitUnit(accountFailuresRule, accountSubject, accountWindow);
      await releaseRateLimitUnit(recipientFailuresRule, recipientSubject, recipientWindow);

      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($3::timestamptz, now()) AS at),
              consumed AS (
                UPDATE ${p}_email_verifications
                   SET consumed_at = (SELECT at FROM clock)
                 WHERE id = $1::uuid
                   AND service_profile_id = $2::text
                   AND consumed_at IS NULL
                   AND expires_at > (SELECT at FROM clock)
                 RETURNING id, username_normalized, email, consumed_at
              ),
              acct AS (
                UPDATE ${p}_accounts
                   SET email_verified_at = (SELECT consumed_at FROM consumed),
                       reset_generation = reset_generation + 1,
                       updated_at = (SELECT consumed_at FROM consumed)
                 WHERE service_profile_id = $2::text
                   AND username_normalized = (SELECT username_normalized FROM consumed)
                   AND email = (SELECT email FROM consumed)
                 RETURNING id
              ),
              closed_resets AS (
                UPDATE ${p}_account_resets r
                   SET aborted_at = (SELECT at FROM clock)
                  FROM acct
                 WHERE r.account_id = acct.id
                   AND r.kind = 'signed-in'
                   AND r.completed_at IS NULL AND r.aborted_at IS NULL
                 RETURNING r.id
              ),
              logged AS (
                INSERT INTO ${p}_audit_events (account_id, action, metadata, created_at)
                SELECT (SELECT id FROM acct), 'email.verified', $4::jsonb, consumed.consumed_at
                FROM consumed
               WHERE (SELECT count(*) FROM closed_resets) >= 0
                RETURNING 1
              )
         SELECT username_normalized, email, consumed_at FROM consumed`,
        [
          id,
          serviceProfileId,
          nowParam,
          metadataJson({ accountStamped: true }),
        ],
      );
      const row = requireSingleRow(
        rows,
        () =>
          new IdentityError(
            "Verification code is not valid.",
            "email-verification-failed",
          ),
      );
      return Object.freeze({
        email: textColumn(row, "email"),
        usernameNormalized: textColumn(row, "username_normalized"),
        verifiedAt: instantColumn(row, "consumed_at"),
      });
    },

    async pruneExpired(context?: RequestContext): Promise<{
      challenges: number;
      sessions: number;
      emailVerifications: number;
      rateLimits: number;
      recoveryTokens: number;
      accountResets: number;
      auditEvents: number;
      secondFactorTickets: number;
    }> {
      // Dead sessions are deleted only if no other statement holds their row
      // lock (SKIP LOCKED): maintenance never waits on a revocation, so it can
      // never close a deadlock with one. A skipped row goes on the next run.
      const rows = await sql.query(
        `WITH clock AS (SELECT COALESCE($1::timestamptz, now()) AS at),
              expired_challenges AS (
                DELETE FROM ${p}_auth_challenges
                 WHERE service_profile_id = $2::text
                   AND expires_at <= (SELECT at FROM clock)
                 RETURNING 1
              ),
              dead_sessions AS (
                DELETE FROM ${p}_sessions
                 WHERE id IN (
                   SELECT s.id
                     FROM ${p}_sessions s
                    WHERE (s.expires_at <= (SELECT at FROM clock) OR s.revoked_at IS NOT NULL)
                      AND s.account_id IN (
                        SELECT id FROM ${p}_accounts WHERE service_profile_id = $2::text
                      )
                      FOR UPDATE OF s SKIP LOCKED
                 )
                 RETURNING 1
              ),
              expired_verifications AS (
                DELETE FROM ${p}_email_verifications
                 WHERE service_profile_id = $2::text
                   AND expires_at <= (SELECT at FROM clock)
                 RETURNING 1
              ),
              stale_rate_limits AS (
                DELETE FROM ${p}_rate_limits
                 WHERE updated_at <= (SELECT at FROM clock) - (interval '1 second' * $3::double precision)
                 RETURNING 1
              ),
              -- A recovery token row is kept one day past its expiry, then
              -- deleted, unless another statement holds it locked.
              expired_recoveries AS (
                DELETE FROM ${p}_account_recoveries
                 WHERE id IN (
                   SELECT r.id
                     FROM ${p}_account_recoveries r
                    WHERE r.expires_at <= (SELECT at FROM clock) - interval '1 day'
                      AND r.account_id IN (
                        SELECT id FROM ${p}_accounts WHERE service_profile_id = $2::text
                      )
                      FOR UPDATE OF r SKIP LOCKED
                 )
                 RETURNING 1
              ),
              -- A reset row likewise, whatever its state: its outcome is in
              -- the audit rows.
              expired_resets AS (
                DELETE FROM ${p}_account_resets
                 WHERE id IN (
                   SELECT r.id
                     FROM ${p}_account_resets r
                    WHERE r.expires_at <= (SELECT at FROM clock) - interval '1 day'
                      AND r.account_id IN (
                        SELECT id FROM ${p}_accounts WHERE service_profile_id = $2::text
                      )
                      FOR UPDATE OF r SKIP LOCKED
                 )
                 RETURNING 1
              ),
              -- Only with auditRetentionDays: this service's account and
              -- session events older than it. A row whose account was
              -- deleted (account_id SET NULL) names no service profile, so no
              -- service prunes it; the operator deletes it with the account.
              expired_audit AS (
                DELETE FROM ${p}_audit_events e
                 WHERE $4::integer IS NOT NULL
                   AND e.created_at <= (SELECT at FROM clock) - (interval '1 day' * $4::integer)
                   AND (e.action LIKE 'account.%' OR e.action LIKE 'session.%')
                   AND (
                     e.account_id IN (
                       SELECT id FROM ${p}_accounts WHERE service_profile_id = $2::text
                     )
                     -- The rows deleteAccount kept (migration 13), and those
                     -- the cascade detached from an account it deleted.
                     OR e.deleted_service_profile_id = $2::text
                     OR e.deleted_account_id IN (
                       SELECT d.deleted_account_id
                         FROM ${p}_audit_events d
                        WHERE d.action = 'account.deleted'
                          AND d.deleted_service_profile_id = $2::text
                     )
                   )
                 RETURNING 1
              ),
              -- A second-factor ticket a day past its expiry, unless another
              -- statement holds it locked.
              expired_tickets AS (
                DELETE FROM ${p}_second_factor_tickets
                 WHERE id IN (
                   SELECT t.id
                     FROM ${p}_second_factor_tickets t
                    WHERE t.expires_at <= (SELECT at FROM clock) - interval '1 day'
                      AND t.account_id IN (
                        SELECT id FROM ${p}_accounts WHERE service_profile_id = $2::text
                      )
                      FOR UPDATE OF t SKIP LOCKED
                 )
                 RETURNING 1
              )
         SELECT (SELECT count(*) FROM expired_challenges)::int AS challenges,
                (SELECT count(*) FROM dead_sessions)::int AS sessions,
                (SELECT count(*) FROM expired_verifications)::int AS email_verifications,
                (SELECT count(*) FROM stale_rate_limits)::int AS rate_limits,
                (SELECT count(*) FROM expired_recoveries)::int AS recovery_tokens,
                (SELECT count(*) FROM expired_resets)::int AS account_resets,
                (SELECT count(*) FROM expired_audit)::int AS audit_events,
                (SELECT count(*) FROM expired_tickets)::int AS second_factor_tickets`,
        [
          requestNow(context),
          serviceProfileId,
          RATE_LIMIT_RETENTION_SECONDS,
          resolved.auditRetentionDays,
        ],
      );
      const row = requireSingleRow(
        rows,
        () => new IdentityError("Prune did not report counts.", "invalid-request"),
      );
      return {
        challenges: integerColumn(row, "challenges"),
        sessions: integerColumn(row, "sessions"),
        emailVerifications: integerColumn(row, "email_verifications"),
        rateLimits: integerColumn(row, "rate_limits"),
        recoveryTokens: integerColumn(row, "recovery_tokens"),
        accountResets: integerColumn(row, "account_resets"),
        auditEvents: integerColumn(row, "audit_events"),
        secondFactorTickets: integerColumn(row, "second_factor_tickets"),
      };
    },
  });
  return service;
}
