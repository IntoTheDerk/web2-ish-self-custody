/** The Falcon account service API published at /server. */
import type { IdentityCodec } from "../codec.js";
import { signInFalcon1024Codec, signInFalcon1024ExternalSalt } from "../falconAccount.js";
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

type FalconConfig<T> = Omit<T, "profile"> & { readonly profile?: typeof signInFalcon1024ExternalSalt };
export type ServiceWalletMode = Exclude<internal.ServiceWalletMode, "random-vault">;
export type IdentityServiceConfig = FalconConfig<internal.IdentityServiceConfig> & { readonly walletMode?: ServiceWalletMode };
export type SecondFactorIdentityServiceConfig = FalconConfig<internal.SecondFactorIdentityServiceConfig> & { readonly walletMode?: ServiceWalletMode };
export type ResolvedIdentityServiceConfig = internal.ResolvedIdentityServiceConfig & { readonly profile: typeof signInFalcon1024ExternalSalt; readonly walletMode: ServiceWalletMode };
export type PlatformSaltConfig = FalconConfig<internal.PlatformSaltConfig>;
export type ChallengeMessageInput = Omit<internal.ChallengeMessageInput, "curve"> & { readonly curve?: "falcon1024" };
export type CanonicalWalletIdentity = internal.CanonicalWalletIdentity & { readonly curve: "falcon1024" };
export type PublishedDerivationProfile = internal.PublishedDerivationProfile<"falcon1024">;
export type IdentityWallet = internal.IdentityWallet<"falcon1024">;
export type AuthenticatedIdentity = internal.AuthenticatedIdentity<"falcon1024">;
export type ResetCompletionResult = internal.ResetCompletionResult<"falcon1024">;
export type IdentityService<SecondFactor extends boolean = false> = internal.IdentityService<SecondFactor, "falcon1024">;

export const CHALLENGE_DOMAIN = internal.FALCON_CHALLENGE_DOMAIN;

export function buildChallengeMessage(input: ChallengeMessageInput): string {
  if (input.curve !== undefined && input.curve !== "falcon1024") {
    throw new IdentityError("The challenge requires Falcon-1024.", "invalid-service-profile");
  }
  return internal.buildChallengeMessage({ ...input, curve: "falcon1024" });
}

export function canonicalWalletIdentity(codec: IdentityCodec, input: internal.WalletIdentityInput): CanonicalWalletIdentity {
  if (codec.id !== signInFalcon1024Codec.id) {
    throw new IdentityError("This account requires the Falcon-1024 identity codec.", "invalid-public-key");
  }
  return internal.canonicalWalletIdentity(signInFalcon1024Codec, input, "falcon1024") as CanonicalWalletIdentity;
}

export function verifyChallengeSignature(identity: CanonicalWalletIdentity, message: string, signature: string): boolean {
  return identity.curve === "falcon1024" && identity.codecId === signInFalcon1024Codec.id &&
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
