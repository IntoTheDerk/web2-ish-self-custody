import bs58 from "bs58";
import { describe, expect, it } from "vitest";
import { decodeBase58Fast, encodeBase58Fast } from "../../src/chains/base58.js";
import { decodePqcAddress, decodePqcPublicKey, parsePqcWalletDescriptor } from "../../src/chains/kalvoraPqcFormat.js";
import vector from "../../vectors/kalvora-multi-pqc-hd-v1.json" with { type: "json" };

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 0x100000000;
  };
}

function randomBytes(rng: () => number, length: number, leadingZeros = 0): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = leadingZeros; i < length; i += 1) {
    out[i] = Math.floor(rng() * 256);
  }
  return out;
}

function randomBase58String(rng: () => number, length: number): string {
  let out = "";
  for (let i = 0; i < length; i += 1) {
    out += BASE58_ALPHABET[Math.floor(rng() * 58)]!;
  }
  return out;
}

function expectDecodeParity(input: string): void {
  let refError: unknown;
  let refBytes: Uint8Array | undefined;
  try {
    refBytes = bs58.decode(input);
  } catch (err) {
    refError = err;
  }

  let fastError: unknown;
  let fastBytes: Uint8Array | undefined;
  try {
    fastBytes = decodeBase58Fast(input);
  } catch (err) {
    fastError = err;
  }

  if (refError !== undefined) {
    expect(fastError).toBeInstanceOf(Error);
    expect((fastError as Error).message).toBe((refError as Error).message);
    expect(fastError?.constructor).toBe(refError?.constructor);
  } else {
    expect(fastError).toBeUndefined();
    expect(fastBytes).toEqual(refBytes);
  }
}

function expectEncodeParity(input: Uint8Array): void {
  expect(encodeBase58Fast(input)).toBe(bs58.encode(input));
}

describe("fast Base58 differential parity vs bs58", () => {
  it("matches bs58 on empty, all-'1', leading-zero, and chunk-boundary cases", () => {
    expectDecodeParity("");
    expectEncodeParity(new Uint8Array(0));

    for (let n = 1; n <= 200; n += 1) {
      expectDecodeParity("1".repeat(n));
      expectEncodeParity(new Uint8Array(n));
    }
    expectDecodeParity("1".repeat(1793));
    expectDecodeParity("1".repeat(2450));
    expectEncodeParity(new Uint8Array(1793));

    const rng = mulberry32(0x10b58001);
    for (let zeros = 1; zeros <= 64; zeros += 1) {
      const sample = randomBytes(rng, zeros + 32, zeros);
      expectEncodeParity(sample);
      expectDecodeParity(bs58.encode(sample));
    }

    // Exercise exact 9-char chunk and right-aligned power-of-2 boundaries.
    for (const len of [1, 8, 9, 10, 17, 18, 19, 27, 35, 36, 37, 71, 72, 73, 144, 288, 576, 1152]) {
      const s = randomBase58String(rng, len);
      expectDecodeParity(s);
      expectEncodeParity(bs58.decode(s));
    }

    // Trailing zero digits in chunk remainder ("...111111111").
    for (const tail of ["1".repeat(9), "1".repeat(18), "1".repeat(36), "1".repeat(100)]) {
      const s = `z${tail}`;
      expectDecodeParity(s);
      expectEncodeParity(bs58.decode(s));
    }
  });

  it("matches bs58 across 1,000+ random 1..100B payloads and 32B addresses", () => {
    const rng = mulberry32(0x10b58002);
    let cases = 0;
    for (let len = 1; len <= 100; len += 1) {
      for (let sample = 0; sample < 10; sample += 1) {
        const leadingZeros = sample === 0 ? Math.min(len, 3) : 0;
        const bytes = randomBytes(rng, len, leadingZeros);
        expectEncodeParity(bytes);
        expectDecodeParity(bs58.encode(bytes));
        cases += 1;
      }
    }
    for (let i = 0; i < 200; i += 1) {
      const addr = randomBytes(rng, 32, i < 10 ? i : 0);
      expectEncodeParity(addr);
      expectDecodeParity(bs58.encode(addr));
      cases += 1;
    }
    expect(cases).toBe(1200);
  });

  it("matches bs58 on Falcon-1024, all PQC key sizes, and walletHash address sizes", () => {
    const rng = mulberry32(0x10b58003);
    const single = vector.deterministic.singleKey.descriptor;
    const multi = vector.deterministic.multiKey.descriptor;
    expect(parsePqcWalletDescriptor(single)).toEqual(single);
    expect(parsePqcWalletDescriptor(multi)).toEqual(multi);

    for (const descriptor of [single, multi, vector.randomRoot.descriptor]) {
      const addrBytes = bs58.decode(descriptor.address);
      expectDecodeParity(descriptor.address);
      expectEncodeParity(addrBytes);
      expect(decodePqcAddress(descriptor.address, descriptor.walletHash as 1)).toEqual(addrBytes);
      for (const key of descriptor.keys) {
        const keyBytes = bs58.decode(key.publicKey);
        expectDecodeParity(key.publicKey);
        expectEncodeParity(keyBytes);
        expect(decodePqcPublicKey(key.algorithm as 2, key.publicKey)).toEqual(keyBytes);
      }
    }

    const sizes = [64, 128, 256, 512, 897, 1126, 1312, 1793, 1952, 2592];
    for (const size of sizes) {
      const iterations = size === 1793 ? 40 : 12;
      for (let i = 0; i < iterations; i += 1) {
        const leadingZeros = i === 0 ? 4 : i === 1 ? 1 : 0;
        const payload = randomBytes(rng, size, leadingZeros);
        const encoded = bs58.encode(payload);
        expectEncodeParity(payload);
        expectDecodeParity(encoded);
      }
    }
  });

  it("matches bs58 errors on invalid characters, whitespace, Unicode, surrogates, and 2,450-char fuzz offsets", () => {
    const rng = mulberry32(0x10b58004);
    const invalidChars = [
      "0", "O", "I", "l",
      " ", "\t", "\n", "\r", "\v", "\f", "\u00a0", "\u2003",
      "_", "-", "+", "/", "=", ".", ",", ":", ";",
      "é", "ñ", "中", "Ω", "🚀", "ﬁ",
      "\ud800", "\udc00", "\udc00\ud800",
      "\u0000", "\u007f", "\u0080", "\u00ff", "\u0100",
    ];

    for (const ch of invalidChars) {
      expectDecodeParity(ch);
      expectDecodeParity(`${ch}23456789`);
      expectDecodeParity(`23456789${ch}`);
      expectDecodeParity(`11111${ch}`);
      expectDecodeParity(`2345${ch}6789`);
      expectDecodeParity(`23456789ABCDEFGHJKLMNPQRSTUVWXYZ${ch}`);
    }

    // Check every single ASCII code point 0..127 and representative high code units.
    for (let code = 0; code < 256; code += 1) {
      expectDecodeParity(`11${String.fromCharCode(code)}22`);
    }

    // 500 fuzz cases with an invalid char at a random offset inside a 2,450-char Base58 string.
    const base = randomBase58String(rng, 2450);
    for (let i = 0; i < 500; i += 1) {
      const offset = Math.floor(rng() * 2450);
      const bad = invalidChars[Math.floor(rng() * invalidChars.length)]!;
      const corrupted = `${base.slice(0, offset)}${bad}${base.slice(offset + 1)}`;
      expectDecodeParity(corrupted);
    }

    // Invalid Base58 inside decodePqcPublicKey / decodePqcAddress keeps the exact wrapper error.
    const validKey = vector.deterministic.singleKey.descriptor.keys[0]!.publicKey;
    const mid = Math.floor(validKey.length / 2);
    for (const bad of ["0", "O", "I", "l", " ", "é", "\ud800"]) {
      const corrupted = `${validKey.slice(0, mid)}${bad}${validKey.slice(mid + 1)}`;
      expect(() => decodePqcPublicKey(2, corrupted)).toThrow("Invalid Multi-PQC wallet format.");
    }
    const validAddr = vector.deterministic.singleKey.descriptor.address;
    expect(() => decodePqcAddress(`0${validAddr.slice(1)}`, 1)).toThrow("Invalid Multi-PQC wallet format.");
  });

  it("matches bs58 on non-string and alternate typed-array inputs", () => {
    expect(() => decodeBase58Fast(123 as unknown as string)).toThrow(TypeError);
    expect(() => bs58.decode(123 as unknown as string)).toThrow(TypeError);
    expect(() => decodeBase58Fast(null as unknown as string)).toThrow(TypeError);
    expect(() => decodeBase58Fast(undefined as unknown as string)).toThrow(TypeError);

    const view = new Uint16Array([0x1234, 0x5678]);
    expect(encodeBase58Fast(view as unknown as Uint8Array)).toBe(bs58.encode(new Uint8Array(view.buffer)));
    expect(encodeBase58Fast([0, 1, 2, 255] as unknown as Uint8Array)).toBe(bs58.encode(Uint8Array.from([0, 1, 2, 255])));
    expect(() => encodeBase58Fast("abc" as unknown as Uint8Array)).toThrow(TypeError);
  });
});
