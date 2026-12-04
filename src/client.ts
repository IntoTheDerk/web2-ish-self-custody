import { withDerivedWallet as withWallet } from "./derive.js";
import { signInFalcon512Codec } from "./falconAccount.js";
import { DerivationError } from "./errors.js";
import { requireFalconProfile, type FalconDerivationProfile } from "./profile.js";
import { deriveIdentityFromSeed as identityFromSeed, type SeedIdentity as InternalSeedIdentity } from "./seed.js";
import type * as internal from "./types.js";
import type { IdentityCodec } from "./codec.js";

export {
  FALCON_ACCOUNT_CHANGE_DOMAIN,
  FALCON_ACCOUNT_CHANGE_DOMAIN as ACCOUNT_CHANGE_DOMAIN,
  accountChangeActions,
  buildFalconAccountChangeMessage as buildAccountChangeMessage,
  normalizeEmail,
} from "./accountChange.js";
export type { AccountChangeAction, FalconAccountChangeMessageInput as AccountChangeMessageInput } from "./accountChange.js";
export { assertCodecRoundTrip, defineIdentityCodec } from "./codec.js";
export type { IdentityCodec } from "./codec.js";
export { DerivationError } from "./errors.js";
export type { DerivationErrorCode } from "./errors.js";
export {
  generateFalconRecoverySeed,
  signInFalcon512Codec,
  signInFalcon512ExternalSalt,
  withFalconRecoveryKey,
} from "./falconAccount.js";
export type { FalconRecoveryKey } from "./falconAccount.js";
export {
  createWalletVault,
  createWalletVaultFromCredentials,
  createWalletVaultWithRecoveryCodes,
  openWalletVaultWithPassword,
  openWalletVaultWithRecoveryCode,
  parseWalletVault,
  parseWalletVaultV1,
  parseWalletVaultV2,
  removeWalletVaultRecoveryCode,
  replaceWalletVaultRecoveryCodes,
  rewrapWalletVaultPassword,
  rewrapWalletVaultPasswordV2,
  upgradeWalletVaultRecoveryCodes,
  withAccountWallet,
} from "./falconVault.js";
export type { AccountWalletMode, AccountWalletSetup } from "./accountWallet.js";
export type { AnyWalletVault, RecoverySlot, SealedBox, WalletVault, WalletVaultV2 } from "./vault.js";
export {
  DEFAULT_RECOVERY_CODE_COUNT, MAX_RECOVERY_CODES, generateRecoveryCode, generateRecoveryCodes,
  normalizeRecoveryCode, recoveryCodeHint,
} from "./vault.js";
export { MAXIMUM_PASSWORD_BYTES, MINIMUM_PASSWORD_CHARACTERS, normalizeUsername } from "./normalization.js";
export { OPRF_ELEMENT_BYTES, OPRF_INPUT_DOMAIN, OPRF_SALT_DOMAIN, startOprfSalt } from "./oprf.js";
export type { OprfSaltRequest } from "./oprf.js";
export type { KeyDerivation, ProfileDomains, SaltPolicy } from "./profile.js";
export type { DerivationContext } from "./types.js";

export type DerivationProfile = FalconDerivationProfile;
export type DerivationCredentials = Omit<internal.DerivationCredentials, "profile"> & { readonly profile: DerivationProfile };
export type DerivedIdentity = internal.DerivedIdentity & { readonly curve: "falcon512" };
export type DerivedWallet = internal.DerivedWallet & { readonly identity: DerivedIdentity };
export type SeedIdentity = InternalSeedIdentity & { readonly curve: "falcon512" };

export function defineDerivationProfile(profile: DerivationProfile): DerivationProfile {
  return requireFalconProfile(profile);
}

export async function withDerivedWallet<T>(
  credentials: DerivationCredentials,
  useWallet: (wallet: DerivedWallet, secrets: ReadonlyMap<string, Uint8Array>) => T,
  options?: Readonly<{ applicationSecrets?: readonly string[] }>,
): Promise<T> {
  const profile = requireFalconProfile(credentials.profile);
  return withWallet({ ...credentials, profile }, (wallet, secrets) => useWallet(wallet as DerivedWallet, secrets), options);
}

export function derivePublicIdentity(credentials: DerivationCredentials): Promise<DerivedIdentity> {
  return withDerivedWallet(credentials, (wallet) => wallet.identity);
}

export function deriveIdentityFromSeed(seed: Uint8Array, codec: IdentityCodec = signInFalcon512Codec): SeedIdentity {
  if (codec !== signInFalcon512Codec) {
    throw new DerivationError("A Falcon signing seed requires the Falcon sign-in codec.", "invalid-codec");
  }
  return identityFromSeed(seed, signInFalcon512Codec) as SeedIdentity;
}
