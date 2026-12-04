import { DerivationError } from "./errors.js";

function retired(): never {
  throw new DerivationError("This release requires Falcon account keys.", "invalid-profile");
}

/** Historical data can be recognized, but the release has no implementation for its account keys. */
export const retiredAccountKeys = Object.freeze({
  keypair(_seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } { return retired(); },
  sign(_message: Uint8Array, _key: Uint8Array): Uint8Array { return retired(); },
  acceptsPublicKey(_publicKey: Uint8Array): boolean { return false; },
  verifyChange(_signature: string, _message: string | Uint8Array, _publicKey: Uint8Array): boolean { return false; },
  verifyChallenge(_signature: string, _message: string, _publicKey: Uint8Array): boolean { return false; },
});
