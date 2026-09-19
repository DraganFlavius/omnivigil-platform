import { checksumAddress, isEvmAddress } from "@omnivigil/core";

/** Residual: contract wallets / Gnosis Safe are not supported this prompt. EOA recover only. */

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n, 0x000000000000808bn,
  0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an, 0x0000000000000088n,
  0x0000000080008009n, 0x000000008000000an, 0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_RHO = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const KECCAK_PI = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const MASK64 = 0xffffffffffffffffn;

function rotl64(x: bigint, n: number): bigint {
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

export function keccak256(data: Uint8Array): Uint8Array {
  const state = new Array<bigint>(25).fill(0n);
  const rate = 136;
  const block = new Uint8Array(rate);
  let offset = 0;
  const absorb = () => {
    for (let i = 0; i < rate; i += 8) {
      const lane = i / 8;
      let word = 0n;
      for (let j = 0; j < 8; j++) word |= BigInt(block[i + j]!) << BigInt(8 * j);
      state[lane] = (state[lane]! ^ word) & MASK64;
    }
    keccakF(state);
  };
  for (const byte of data) {
    block[offset++] = byte;
    if (offset === rate) {
      absorb();
      offset = 0;
      block.fill(0);
    }
  }
  block[offset] = (block[offset] ?? 0) ^ 0x01;
  block[rate - 1] = (block[rate - 1] ?? 0) ^ 0x80;
  absorb();
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number((state[Math.floor(i / 8)]! >> BigInt(8 * (i % 8))) & 0xffn);
  }
  return out;
}

function keccakF(state: bigint[]): void {
  for (let round = 0; round < 24; round++) {
    const c = new Array<bigint>(5);
    for (let x = 0; x < 5; x++) {
      c[x] = state[x]! ^ state[x + 5]! ^ state[x + 10]! ^ state[x + 15]! ^ state[x + 20]!;
    }
    const d = new Array<bigint>(5);
    for (let x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5]! ^ rotl64(c[(x + 1) % 5]!, 1);
    }
    for (let i = 0; i < 25; i++) state[i] = (state[i]! ^ d[i % 5]!) & MASK64;
    let last = state[1]!;
    for (let i = 0; i < 24; i++) {
      const pos = KECCAK_PI[i]!;
      const next = state[pos]!;
      state[pos] = rotl64(last, KECCAK_RHO[i]!);
      last = next;
    }
    for (let y = 0; y < 25; y += 5) {
      const t = state.slice(y, y + 5);
      for (let x = 0; x < 5; x++) {
        state[y + x] = (t[x]! ^ (~t[(x + 1) % 5]! & t[(x + 2) % 5]!)) & MASK64;
      }
    }
    state[0] = (state[0]! ^ KECCAK_RC[round]!) & MASK64;
  }
}

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

type Point = { x: bigint; y: bigint } | null;

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a: bigint, m: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error("not invertible");
  return mod(t, m);
}

function pointAdd(a: Point, b: Point): Point {
  if (!a) return b;
  if (!b) return a;
  if (a.x === b.x) {
    if (mod(a.y + b.y, P) === 0n) return null;
    return pointDouble(a);
  }
  const m = mod((b.y - a.y) * modInv(b.x - a.x, P), P);
  const x = mod(m * m - a.x - b.x, P);
  const y = mod(m * (a.x - x) - a.y, P);
  return { x, y };
}

function pointDouble(a: Point): Point {
  if (!a) return null;
  if (a.y === 0n) return null;
  const m = mod((3n * a.x * a.x) * modInv(2n * a.y, P), P);
  const x = mod(m * m - 2n * a.x, P);
  const y = mod(m * (a.x - x) - a.y, P);
  return { x, y };
}

function pointMul(k: bigint, point: Point): Point {
  let result: Point = null;
  let addend = point;
  let scalar = mod(k, N);
  while (scalar > 0n) {
    if (scalar & 1n) result = pointAdd(result, addend);
    addend = pointDouble(addend);
    scalar >>= 1n;
  }
  return result;
}

function decompress(x: bigint, yOdd: boolean): Point {
  const y2 = mod(x * x * x + 7n, P);
  let y = modPow(y2, (P + 1n) / 4n, P);
  if ((y & 1n) === 1n !== yOdd) y = mod(-y, P);
  if (mod(y * y, P) !== y2) throw new Error("invalid curve point");
  return { x, y };
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b, m);
    b = mod(b * b, m);
    e >>= 1n;
  }
  return result;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("invalid hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  return BigInt(`0x${bytesToHex(bytes)}`);
}

function bigIntToBytes(value: bigint, size: number): Uint8Array {
  const hex = value.toString(16).padStart(size * 2, "0");
  return hexToBytes(hex);
}

function personalMessageHash(message: string): Uint8Array {
  const encoded = Buffer.from(message, "utf8");
  const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${encoded.length}`, "utf8");
  return keccak256(Buffer.concat([prefix, encoded]));
}

function addressFromPoint(point: Point): string {
  if (!point) throw new Error("invalid public key");
  const pub = new Uint8Array(64);
  pub.set(bigIntToBytes(point.x, 32), 0);
  pub.set(bigIntToBytes(point.y, 32), 32);
  return checksumAddress(`0x${bytesToHex(keccak256(pub).subarray(-20))}`);
}

function recoverPoint(hash: Uint8Array, r: bigint, s: bigint, recovery: number): Point {
  if (r <= 0n || r >= N || s <= 0n || s >= N) throw new Error("invalid signature");
  const x = r + BigInt(recovery >> 1) * N;
  if (x >= P) throw new Error("invalid signature");
  const R = decompress(x, (recovery & 1) === 1);
  const e = bytesToBigInt(hash);
  const rInv = modInv(r, N);
  const minusE = mod(-e, N);
  return pointAdd(pointMul(mod(s * rInv, N), R), pointMul(mod(minusE * rInv, N), { x: GX, y: GY }));
}

export function recoverEoaAddress(message: string, signature: string): string {
  const raw = signature.trim();
  if (!/^0x[a-fA-F0-9]{130}$/.test(raw)) throw new Error("invalid signature");
  const bytes = hexToBytes(raw);
  const r = bytesToBigInt(bytes.subarray(0, 32));
  const s = bytesToBigInt(bytes.subarray(32, 64));
  let v = bytes[64]!;
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error("invalid signature recovery id");
  return addressFromPoint(recoverPoint(personalMessageHash(message), r, s, v));
}

export function addressesMatch(recovered: string, expected: string): boolean {
  if (!isEvmAddress(recovered) || !isEvmAddress(expected)) return false;
  return checksumAddress(recovered) === checksumAddress(expected);
}

export function eoaAddressFromPrivateKey(privateKeyHex: string): string {
  const key = bytesToBigInt(hexToBytes(privateKeyHex));
  return addressFromPoint(pointMul(key, { x: GX, y: GY }));
}

export function signPersonalMessage(message: string, privateKeyHex: string): string {
  const d = bytesToBigInt(hexToBytes(privateKeyHex));
  const hash = personalMessageHash(message);
  const z = bytesToBigInt(hash);
  let r = 0n;
  let s = 0n;
  let k = 1n;
  while (r === 0n || s === 0n) {
    k += 1n;
    const R = pointMul(k, { x: GX, y: GY });
    if (!R) continue;
    r = mod(R.x, N);
    s = mod(modInv(k, N) * (z + r * d), N);
  }
  if (s > N / 2n) s = N - s;
  const compact = new Uint8Array(65);
  compact.set(bigIntToBytes(r, 32), 0);
  compact.set(bigIntToBytes(s, 32), 32);
  for (const rec of [0, 1, 2, 3]) {
    try {
      const point = recoverPoint(hash, r, s, rec);
      if (addressFromPoint(point) === eoaAddressFromPrivateKey(privateKeyHex)) {
        compact[64] = rec + 27;
        return `0x${bytesToHex(compact)}`;
      }
    } catch {
      /* try next recovery id */
    }
  }
  throw new Error("unable to compute signature recovery id");
}
