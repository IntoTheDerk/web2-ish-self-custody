/** The Falcon account service API published at /server. */
import type { IdentityCodec } from "../codec.js";
import { signInFalcon512Codec, signInFalcon512ExternalSalt } from "../falconAccount.js";
import * as internal from "./index.js";
import { falconAccountConfig } from "./config.js";
import { IdentityError } from "./errors.js";

export type * from "./index.js";
export {
  createPgIdentityService, createNeonIdentityService, nodeRequestListener,
  FALCON_CHALLENGE_DOMAIN,
  createOprfServer, OPRF_KEY_INFO, OPRF_MASTER_KEY_BYTES, OPRF_USER_KEY_DOMAIN,
  identityServiceDefaults, challengePurposes, pgDriver, neonDriver, jsonResponse,
  IdentityError, enumerationSensitiveCodes, identityErrorStatus,
  EmailDeliveryError, assertEmailVerificationDelivery, deliverEmailVerification, escapeHtml,
  formatVerificationCode, parseMailbox, renderVerificationEmail, resolveVerificationEmailTheme,
  createEmailSender, createPostmarkEmailSender, createResendEmailSender, createSendGridEmailSender,
  emailProviders,
} from "./index.js";

type FalconConfig<T> = Omit<T, "profile"> & { readonly profile: typeof signInFalcon512ExternalSalt };
export type ServiceWalletMode = Exclude<internal.ServiceWalletMode, "random-vault">;
export type IdentityServiceConfig = FalconConfig<internal.IdentityServiceConfig> & { readonly walletMode?: ServiceWalletMode };
export type SecondFactorIdentityServiceConfig = FalconConfig<internal.SecondFactorIdentityServiceConfig> & { readonly walletMode?: ServiceWalletMode };
export type ResolvedIdentityServiceConfig = FalconConfig<internal.ResolvedIdentityServiceConfig> & { readonly walletMode: ServiceWalletMode };
export type PlatformSaltConfig = FalconConfig<internal.PlatformSaltConfig>;
export type ChallengeMessageInput = Omit<internal.ChallengeMessageInput, "curve"> & { readonly curve?: "falcon512" };
export type CanonicalWalletIdentity = internal.CanonicalWalletIdentity & { readonly curve: "falcon512" };
export type PublishedDerivationProfile = internal.PublishedDerivationProfile<"falcon512">;
export type IdentityWallet = internal.IdentityWallet<"falcon512">;
export type AuthenticatedIdentity = internal.AuthenticatedIdentity<"falcon512">;
export type ResetCompletionResult = internal.ResetCompletionResult<"falcon512">;
export type IdentityService<SecondFactor extends boolean = false> = internal.IdentityService<SecondFactor, "falcon512">;

export const CHALLENGE_DOMAIN = internal.FALCON_CHALLENGE_DOMAIN;

export function buildChallengeMessage(input: ChallengeMessageInput): string {
  if (input.curve !== undefined && input.curve !== "falcon512") {
    throw new IdentityError("The challenge requires Falcon-512.", "invalid-service-profile");
  }
  return internal.buildChallengeMessage({ ...input, curve: "falcon512" });
}

export function canonicalWalletIdentity(codec: IdentityCodec, input: internal.WalletIdentityInput): CanonicalWalletIdentity {
  if (codec.id !== signInFalcon512Codec.id) {
    throw new IdentityError("This account requires the Falcon-512 identity codec.", "invalid-public-key");
  }
  return internal.canonicalWalletIdentity(signInFalcon512Codec, input, "falcon512") as CanonicalWalletIdentity;
}

export function verifyChallengeSignature(identity: CanonicalWalletIdentity, message: string, signature: string): boolean {
  return identity.curve === "falcon512" && identity.codecId === signInFalcon512Codec.id &&
    internal.verifyChallengeSignature(identity, message, signature);
}

type ServiceConfig = IdentityServiceConfig | SecondFactorIdentityServiceConfig;

export function resolveIdentityServiceConfig(config: ServiceConfig): ResolvedIdentityServiceConfig {
  return internal.resolveIdentityServiceConfig(falconAccountConfig(config)) as ResolvedIdentityServiceConfig;
}

export function createIdentityService(sql: internal.SqlDriver, config: SecondFactorIdentityServiceConfig): IdentityService<true>;
export function createIdentityService(sql: internal.SqlDriver, config: IdentityServiceConfig): IdentityService;
export function createIdentityService(sql: internal.SqlDriver, config: ServiceConfig): IdentityService<boolean>;
export function createIdentityService(sql: internal.SqlDriver, config: ServiceConfig): IdentityService<boolean> {
  return internal.createIdentityService(sql, falconAccountConfig(config)) as IdentityService<boolean>;
}

export function identityMigrations(config: ResolvedIdentityServiceConfig): readonly internal.IdentityMigration[] {
  return internal.identityMigrations(falconAccountConfig(config));
}

export async function runIdentityMigrations(sql: internal.SqlDriver, config: ResolvedIdentityServiceConfig): Promise<readonly number[]> {
  return internal.runIdentityMigrations(sql, falconAccountConfig(config));
}

export function platformSaltMigration(config: PlatformSaltConfig): internal.IdentityMigration {
  return internal.platformSaltMigration(falconAccountConfig(config));
}

export async function provisionPlatformSalt(sql: internal.SqlDriver, config: PlatformSaltConfig): Promise<PublishedDerivationProfile> {
  return await internal.provisionPlatformSalt(sql, falconAccountConfig(config)) as PublishedDerivationProfile;
}

export async function readPlatformSalt(sql: internal.SqlDriver, config: PlatformSaltConfig): Promise<PublishedDerivationProfile> {
  return await internal.readPlatformSalt(sql, falconAccountConfig(config)) as PublishedDerivationProfile;
}

export function createIdentityRouter(service: IdentityService<boolean>, options?: internal.IdentityRouterOptions) {
  falconAccountConfig(service.config);
  return internal.createIdentityRouter(service, options);
}

export function createSessionResponder(service: IdentityService<boolean>, options?: internal.IdentityRouterOptions) {
  falconAccountConfig(service.config);
  return internal.createSessionResponder(service, options);
}
