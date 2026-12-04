import bs58 from "bs58";
import {
  createWalletVaultWithRecoveryCodes, generateFalconRecoverySeed, openWalletVaultWithRecoveryCode,
  signInFalcon1024Codec, signInFalcon1024ExternalSalt, withAccountWallet, withFalconRecoveryKey,
} from "web2-ish-self-custody";
import { runFalconOperation } from "web2-ish-self-custody/chains/kalvora-falcon";
import { prepareFalconTransaction, falconDraftProof } from "web2-ish-self-custody/chains/kalvora-intent";
import { KALVORA_NATIVE_TOKEN, serializeTransaction } from "kalvora.js/native";
import { buildWalletRegistration } from "kalvora.js/dist/src/wallet-registration/index.js";
import { buildCoinTXN } from "kalvora.js/dist/src/coin-txn/transaction.js";
import { deriveChainId } from "kalvora.js/dist/src/shared/network/chain-id.js";
import { createSigningDraft } from "kalvora.js/dist/src/sign/draft.js";

const accountId = "a62109ed-858b-42a9-a7cb-35180acd119f";
// Public synthetic deployment and amounts fixed by the validator's --client-interop fixture.
const context = { chainId: deriveChainId("kal_main", "47".repeat(32)), validatorVersion: 200044 };
const grpcConfig = { transactionContext: context };
const feeCap = "1000000000000000000";

window.falconTest = {
  async authenticate(setup, challenge) {
    const password = new TextEncoder().encode("Browser-only credential for the Falcon fixture");
    const message = new TextEncoder().encode(challenge);
    try {
      return await withAccountWallet(setup, signInFalcon1024ExternalSalt, password, wallet => ({
        address: wallet.identity.address, publicKey: wallet.identity.publicKey,
        signature: Array.from(wallet.signExactMessageUnsafe(message)),
      }));
    } finally { password.fill(0); }
  },
  async recoverAccount(challenge) {
    const recoverySeed = generateFalconRecoverySeed();
    const vaultSeed = crypto.getRandomValues(new Uint8Array(32));
    const unlock = new TextEncoder().encode("Browser-only backup for the Falcon fixture");
    const message = new TextEncoder().encode(challenge);
    try {
      const proof = withFalconRecoveryKey(recoverySeed, key => ({
        publicKey: key.publicKeyHex, signature: Array.from(key.signExactMessageUnsafe(message)),
      }));
      const { vault, recoveryCodes } = await createWalletVaultWithRecoveryCodes({
        seed: vaultSeed, profile: signInFalcon1024ExternalSalt, username: "browser-alice",
        context: { applicationId: "browser-test", networkId: "kal_proto" }, password: unlock, recoveryCodeCount: 1,
      });
      const backup = await openWalletVaultWithRecoveryCode(vault, recoveryCodes[0], signInFalcon1024Codec,
        wallet => ({ address: wallet.identity.address, publicKey: wallet.identity.publicKey,
          signature: Array.from(wallet.signExactMessageUnsafe(message)) }));
      return { proof, backup };
    } finally { recoverySeed.fill(0); vaultSeed.fill(0); unlock.fill(0); }
  },
  async enroll() {
    const password = new TextEncoder().encode("Browser test fixture credentials");
    const { vault, recoveryCodes } = await runFalconOperation({
      operation: "create-vault", accountId, password, recoveryCodeCount: 1,
    });
    return { vault, recoveryCode: recoveryCodes[0] };
  },
  async cancel() {
    const controller = new AbortController();
    const result = runFalconOperation({
      operation: "derive", applicationSecret: crypto.getRandomValues(new Uint8Array(32)),
    }, controller.signal);
    controller.abort();
    try { await result; } catch (error) { return error.name === "AbortError"; }
    return false;
  },
  async recoverAndPay({ vault, recoveryCode }) {
    const expected = vault.descriptor;
    const wallet = { accountId, vault, unlock: { recoveryCode } };
    const owner = await runFalconOperation({ operation: "recover", wallet, expected });
    const recipient = await runFalconOperation({
      operation: "derive", applicationSecret: crypto.getRandomValues(new Uint8Array(32)),
    });
    const registration = await buildWalletRegistration({
      rawPublicKey: bs58.decode(owner.publicKey), variant: owner.variant, walletHash: owner.walletHash,
    }, { nonce: 1, feeAmountParts: feeCap, grpcConfig });
    const token = { contractId: KALVORA_NATIVE_TOKEN, denomination: "1000000000" };
    const coin = await buildCoinTXN(
      [{ publicKey: owner.address, nonce: 2, amount: "0.000000007" }],
      [{ to: recipient.address, amount: "0.000000007" }], token.contractId, { baseFeeParts: feeCap },
      "", grpcConfig, { tokenInfoMap: new Map([[token.contractId, token]]) },
    );
    async function sign(transaction, role) {
      const intent = prepareFalconTransaction(serializeTransaction(transaction), context, role);
      const signature = await runFalconOperation({ operation: "sign-transaction", wallet, expected, intent });
      const draft = createSigningDraft(transaction, { context });
      draft.attach(falconDraftProof(intent, expected, signature));
      return serializeTransaction(draft.finalize()).data;
    }
    return { address: owner.address,
      registration: await sign(registration, { kind: "register" }),
      coin: await sign(coin, { kind: "pay", inputSlot: 0 }),
    };
  },
};
