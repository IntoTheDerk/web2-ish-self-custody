const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_DECODE_TABLE = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  BASE58_DECODE_TABLE[BASE58_ALPHABET.charCodeAt(i)] = i;
}

const CHUNK_CHARS = 9;
const CHUNK_RADIX = 58n ** 9n; // 7,427,658,739,644,928 < Number.MAX_SAFE_INTEGER
const MAX_CACHED_POWER_INDEX = 16; // Covers up to 9 * 2^16 = 589,824 Base58 chars
const POWER_CACHE: bigint[] = [CHUNK_RADIX];

const BYTE_TO_HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

function power58(powerIndex: number): bigint {
  if (powerIndex <= MAX_CACHED_POWER_INDEX) {
    while (POWER_CACHE.length <= powerIndex) {
      const prev = POWER_CACHE[POWER_CACHE.length - 1]!;
      POWER_CACHE.push(prev * prev);
    }
    return POWER_CACHE[powerIndex]!;
  }
  let acc = power58(MAX_CACHED_POWER_INDEX);
  for (let i = MAX_CACHED_POWER_INDEX; i < powerIndex; i += 1) {
    acc *= acc;
  }
  return acc;
}

function combine(lo: bigint, hi: bigint, powerIndex: number): bigint {
  return hi * power58(powerIndex) + lo;
}

function decodeRange(source: string, start: number, end: number): bigint {
  const span = end - start;
  if (span <= CHUNK_CHARS) {
    let acc = 0;
    for (let i = start; i < end; i += 1) {
      const code = source.charCodeAt(i);
      if (code >= 128) throw new Error("Non-base58 character");
      const digit = BASE58_DECODE_TABLE[code]!;
      if (digit < 0) throw new Error("Non-base58 character");
      acc = acc * 58 + digit;
    }
    return BigInt(acc);
  }
  let loLen = CHUNK_CHARS;
  let powerIndex = 0;
  while (loLen * 2 < span) {
    loLen *= 2;
    powerIndex += 1;
  }
  const mid = end - loLen;
  const hi = decodeRange(source, start, mid);
  const lo = decodeRange(source, mid, end);
  return combine(lo, hi, powerIndex);
}

/**
 * Decode a Bitcoin-alphabet Base58 string into raw bytes using divide-and-conquer
 * BigInt conversion over 9-character safe-integer chunks.
 */
export function decodeBase58Fast(source: string): Uint8Array {
  if (typeof source !== "string") throw new TypeError("Expected String");
  const len = source.length;
  if (len === 0) return new Uint8Array(0);

  let zeroes = 0;
  while (zeroes < len && source.charCodeAt(zeroes) === 0x31) {
    zeroes += 1;
  }
  if (zeroes === len) {
    return new Uint8Array(zeroes);
  }

  const value = decodeRange(source, zeroes, len);
  const hex = value.toString(16);
  const hexLen = hex.length;
  const byteLen = (hexLen + 1) >> 1;
  const out = new Uint8Array(zeroes + byteLen);
  let srcIdx = 0;
  let dstIdx = zeroes;
  if ((hexLen & 1) === 1) {
    const c0 = hex.charCodeAt(0);
    out[dstIdx++] = c0 <= 57 ? c0 - 48 : c0 - 87;
    srcIdx = 1;
  }
  while (srcIdx < hexLen) {
    const c0 = hex.charCodeAt(srcIdx);
    const c1 = hex.charCodeAt(srcIdx + 1);
    out[dstIdx++] = ((c0 <= 57 ? c0 - 48 : c0 - 87) << 4) | (c1 <= 57 ? c1 - 48 : c1 - 87);
    srcIdx += 2;
  }
  return out;
}

function encodeChunk9(value: number, padDigits: number): string {
  let n = value;
  let out = "";
  while (n > 0) {
    const rem = n % 58;
    out = BASE58_ALPHABET[rem]! + out;
    n = (n - rem) / 58;
  }
  return padDigits > out.length ? "1".repeat(padDigits - out.length) + out : out;
}

function encodeSmall(value: bigint, padDigits: number): string {
  return encodeChunk9(Number(value), padDigits);
}

function encodeFlat(value: bigint): string {
  let v = value;
  let out = "";
  while (v >= CHUNK_RADIX) {
    const q = v / CHUNK_RADIX;
    const rem = Number(v - q * CHUNK_RADIX);
    v = q;
    out = encodeChunk9(rem, CHUNK_CHARS) + out;
  }
  return encodeChunk9(Number(v), 0) + out;
}

function encodeBalanced(value: bigint, powerIndex: number, padDigits: number): string {
  if (value < CHUNK_RADIX) {
    return encodeSmall(value, padDigits);
  }
  let idx = powerIndex;
  while (idx > 0 && power58(idx) > value) {
    idx -= 1;
  }
  const divisor = power58(idx);
  const loLen = CHUNK_CHARS * 2 ** idx;
  const hi = value / divisor;
  const lo = value - hi * divisor;
  const nextIdx = idx > 0 ? idx - 1 : 0;
  const rendered = encodeBalanced(hi, nextIdx, 0) + encodeBalanced(lo, nextIdx, loLen);
  return padDigits > rendered.length ? "1".repeat(padDigits - rendered.length) + rendered : rendered;
}

/**
 * Encode raw bytes into a Bitcoin-alphabet Base58 string using divide-and-conquer
 * BigInt conversion over cached powers of 58^9.
 */
export function encodeBase58Fast(source: Uint8Array): string {
  const input: unknown = source;
  let bytes: Uint8Array;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (ArrayBuffer.isView(input)) {
    bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  } else if (Array.isArray(input)) {
    bytes = Uint8Array.from(input);
  } else {
    throw new TypeError("Expected Uint8Array");
  }
  const len = bytes.length;
  if (len === 0) return "";

  let zeroes = 0;
  while (zeroes < len && bytes[zeroes] === 0) {
    zeroes += 1;
  }
  if (zeroes === len) {
    return "1".repeat(zeroes);
  }

  let hex = "0x";
  for (let i = zeroes; i < len; i += 1) {
    hex += BYTE_TO_HEX[bytes[i]!]!;
  }
  const value = BigInt(hex);
  const leading = zeroes > 0 ? "1".repeat(zeroes) : "";
  if (len - zeroes <= 128) {
    return leading + encodeFlat(value);
  }
  let topPowerIndex = 0;
  while (power58(topPowerIndex + 1) <= value) {
    topPowerIndex += 1;
  }
  return leading + encodeBalanced(value, topPowerIndex, 0);
}
