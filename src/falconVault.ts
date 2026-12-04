import { withAccountWallet as openAccount, type AccountWalletSetup } from "./accountWallet.js";
import { DerivationError } from "./errors.js";
import { signInFalcon1024Codec, signInFalcon1024ExternalSalt } from "./falconAccount.js";
import type { IdentityCodec } from "./codec.js";
import * as vaults from "./vault.js";
import type { DerivationCredentials, DerivationProfile, DerivedWallet } from "./client.js";

type VaultOptions = Omit<vaults.CreateWalletVaultOptions, "profile"> & { readonly profile?: DerivationProfile };
type Unlock = { password: Uint8Array } | { recoveryCode: string };

function accountProfile(profile: DerivationProfile = signInFalcon1024ExternalSalt) {
  if (profile !== signInFalcon1024ExternalSalt) {
    throw new DerivationError("Select the built-in Falcon account profile.", "invalid-profile");
  }
  return signInFalcon1024ExternalSalt;
}

export function withAccountWallet<T>(
  setup: AccountWalletSetup, profile: DerivationProfile, password: Uint8Array,
  use: (wallet: DerivedWallet, secrets: ReadonlyMap<string, Uint8Array>) => T,
  options?: Readonly<{ applicationSecrets?: readonly string[] }>,
): Promise<T> {
  return openAccount(setup, accountProfile(profile), password, (wallet, secrets) => use(wallet as DerivedWallet, secrets), options);
}

export function createWalletVault(options: VaultOptions) {
  return vaults.createWalletVault({ ...options, profile: accountProfile(options.profile) });
}

export function createWalletVaultWithRecoveryCodes(
  options: Omit<VaultOptions, "recoveryCode"> & { recoveryCodeCount?: number },
) {
  return vaults.createWalletVaultWithRecoveryCodes({ ...options, profile: accountProfile(options.profile) });
}

export function createWalletVaultFromCredentials(
  credentials: DerivationCredentials, password: Uint8Array, recoveryCode?: string,
) {
  return vaults.createWalletVaultFromCredentials(
    { ...credentials, profile: accountProfile(credentials.profile) }, password, recoveryCode,
  );
}

/** Validate the public header and pin the cost before stretching a supplied password. */
export function parseWalletVault(input: unknown): vaults.AnyWalletVault {
  const vault = vaults.parseWalletVault(input);
  const expected = signInFalcon1024ExternalSalt;
  const kdf = vault.password.kdf;
  if (vault.profileId !== expected.id || vault.codecId !== expected.codec.id ||
      kdf.N !== expected.kdf.N || kdf.r !== expected.kdf.r || kdf.p !== expected.kdf.p ||
      kdf.dkLen !== expected.kdf.dkLen ||
      expected.codec.encodeAddress(expected.codec.decodePublicKey(vault.publicKey)) !== vault.address) {
    throw new DerivationError("The envelope does not match the Falcon account profile.", "invalid-vault");
  }
  return vault;
}

export function parseWalletVaultV1(input: unknown) {
  const vault = parseWalletVault(input);
  if (vault.version !== 1) throw new DerivationError("Expected a v1 account vault.", "invalid-vault");
  return vault;
}

export function parseWalletVaultV2(input: unknown) {
  const vault = parseWalletVault(input);
  if (vault.version !== 2) throw new DerivationError("Expected a v2 account vault.", "invalid-vault");
  return vault;
}

export function rewrapWalletVaultPassword(vault: vaults.WalletVault, unlock: Unlock, newPassword: Uint8Array, code: string) {
  return vaults.rewrapWalletVaultPassword(parseWalletVaultV1(vault), unlock, newPassword, code);
}

export function rewrapWalletVaultPasswordV2(vault: vaults.WalletVaultV2, unlock: Unlock, newPassword: Uint8Array) {
  return vaults.rewrapWalletVaultPasswordV2(parseWalletVaultV2(vault), unlock, newPassword);
}

export function upgradeWalletVaultRecoveryCodes(vault: vaults.AnyWalletVault, unlock: Unlock, password: Uint8Array, count?: number) {
  return vaults.upgradeWalletVaultRecoveryCodes(parseWalletVault(vault), unlock, password, count);
}

export function replaceWalletVaultRecoveryCodes(vault: vaults.WalletVaultV2, unlock: Unlock, count?: number) {
  return vaults.replaceWalletVaultRecoveryCodes(parseWalletVaultV2(vault), unlock, count);
}

export function removeWalletVaultRecoveryCode(vault: vaults.WalletVaultV2, hint: string) {
  return vaults.removeWalletVaultRecoveryCode(parseWalletVaultV2(vault), hint);
}

function openInputs(vault: vaults.AnyWalletVault, codec: IdentityCodec) {
  if (codec !== signInFalcon1024Codec) {
    throw new DerivationError("The account vault requires its Falcon codec.", "vault-identity-mismatch");
  }
  return parseWalletVault(vault);
}

export function openWalletVaultWithPassword<T>(
  vault: vaults.AnyWalletVault, password: Uint8Array, codec: IdentityCodec, use: (wallet: DerivedWallet) => T,
) {
  return vaults.openWalletVaultWithPassword(openInputs(vault, codec), password, signInFalcon1024Codec,
    wallet => use(wallet as DerivedWallet));
}

export function openWalletVaultWithRecoveryCode<T>(
  vault: vaults.AnyWalletVault, code: string, codec: IdentityCodec, use: (wallet: DerivedWallet) => T,
) {
  return vaults.openWalletVaultWithRecoveryCode(openInputs(vault, codec), code, signInFalcon1024Codec,
    wallet => use(wallet as DerivedWallet));
}
