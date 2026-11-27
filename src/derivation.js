'use strict';
/**
 * derivation.js — key derivation for the dapp connection layer.
 *
 * Pure Node.js, zero dependencies. Only Node built-ins (node:crypto).
 *
 * Curves:
 *   - secp256k1 (EVM, TRON): BIP32 / SLIP-0010 with HMAC-SHA512.
 *     Public keys via crypto.createECDH('secp256k1').
 *   - ed25519 (Solana, Sui, TON, NEAR): SLIP-0010 with HMAC-SHA512.
 *     Public keys via crypto.generateKeyPairSync / createPrivateKey('ed25519').
 *
 * SECURITY: this module never asks for, stores, or logs a seed phrase or
 * private key. Seeds are passed in per call as Buffers, held in memory only.
 * Callers should wipe seed buffers with wipe() after use. No BIP39 wordlist
 * is used anywhere here; test seeds are raw random bytes (see
 * generateTestSeed) or published test-vector hex.
 *
 * keccak-256 is implemented in pure JS (BigInt lanes) because Node has no
 * built-in keccak. It is verified in tests against the known vectors
 * keccak256("") and keccak256("abc"), and against the EVM address of
 * private key 0x01.
 */

const crypto = require('node:crypto');

// ---------------------------------------------------------------------------
// keccak-256 (pure JS, FIPS-202 Keccak with suffix 0x01, rate 1088 bits)
// ---------------------------------------------------------------------------

const _MASK64 = (1n << 64n) - 1n;
const _RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// ROT[x][y] rotation offsets for lane (x, y).
const _ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

function _rotl64(x, n) {
  const b = BigInt(n % 64);
  if (b === 0n) return x & _MASK64;
  return ((x << b) | (x >> (64n - b))) & _MASK64;
}

function _keccakF1600(s) {
  for (let round = 0; round < 24; round++) {
    const C = new Array(5);
    const D = new Array(5);
    for (let x = 0; x < 5; x++) {
      C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ _rotl64(C[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) s[x + 5 * y] ^= D[x];
    }
    const B = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        B[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(s[x + 5 * y], _ROT[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        s[x + 5 * y] = B[x + 5 * y] ^ (~B[(x + 1) % 5 + 5 * y] & B[(x + 2) % 5 + 5 * y]);
      }
    }
    s[0] ^= _RC[round];
  }
}

/** keccak-256 of a Buffer / string / Uint8Array. Returns a 32-byte Buffer. */
function keccak256(data) {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const state = new Array(25).fill(0n);
  const rate = 136; // 1088 bits
  let off = 0;
  const xorBlock = (block, base) => {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 0; j < 8; j++) {
        lane |= BigInt(block[base + i * 8 + j]) << (8n * BigInt(j));
      }
      state[i] ^= lane;
    }
  };
  while (off + rate <= bytes.length) {
    xorBlock(bytes, off);
    _keccakF1600(state);
    off += rate;
  }
  const last = Buffer.alloc(rate);
  bytes.copy(last, 0, off);
  last[bytes.length - off] = 0x01;
  last[rate - 1] |= 0x80;
  xorBlock(last, 0);
  _keccakF1600(state);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    const lane = state[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number((lane >> (8n * BigInt(j))) & 0xffn);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Chains, paths
// ---------------------------------------------------------------------------

const CHAINS = {
  evm:    { chain: 'evm',    coinType: 60,  curve: 'secp256k1', path: "m/44'/60'/0'/0/0" },
  solana: { chain: 'solana', coinType: 501, curve: 'ed25519',   path: "m/44'/501'/0'/0'" },
  sui:    { chain: 'sui',    coinType: 784, curve: 'ed25519',   path: "m/44'/784'/0'/0'/0'" },
  tron:   { chain: 'tron',   coinType: 195, curve: 'secp256k1', path: "m/44'/195'/0'/0/0" },
  ton:    { chain: 'ton',    coinType: 607, curve: 'ed25519',   path: "m/44'/607'/0'" },
  near:   { chain: 'near',   coinType: 397, curve: 'ed25519',   path: "m/44'/397'/0'" },
};

const HARDENED_OFFSET = 0x80000000;
const SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

function _hmacSha512(key, data) {
  return crypto.createHmac('sha512', key).update(data).digest();
}

function _ser32(i) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(i >>> 0, 0);
  return b;
}

/** Parse "m/44'/60'/0'/0/0" into segments. Throws on any malformed path. */
function parsePath(pathStr) {
  if (typeof pathStr !== 'string' || !pathStr.startsWith('m')) {
    throw new Error(`invalid-path: path must start with "m": ${String(pathStr)}`);
  }
  if (pathStr === 'm') return { segments: [] };
  if (!pathStr.startsWith('m/')) {
    throw new Error(`invalid-path: expected "m/..." : ${pathStr}`);
  }
  const parts = pathStr.slice(2).split('/');
  const segments = parts.map((part) => {
    if (part.length === 0) throw new Error(`invalid-path: empty segment in ${pathStr}`);
    let hardened = false;
    let num = part;
    const last = part[part.length - 1];
    if (last === "'" || last === 'h' || last === 'H') {
      hardened = true;
      num = part.slice(0, -1);
    }
    if (!/^\d+$/.test(num)) throw new Error(`invalid-path: bad segment "${part}" in ${pathStr}`);
    const index = Number(num);
    if (!Number.isSafeInteger(index) || index >= HARDENED_OFFSET) {
      throw new Error(`invalid-path: index out of range in segment "${part}"`);
    }
    return { index, hardened, raw: part, value: hardened ? index + HARDENED_OFFSET : index };
  });
  return { segments };
}

/**
 * Validate a derivation path for a chain.
 * Checks: parseable, purpose 44', coin type matches the chain, hardened
 * pattern matches the chain's curve (ed25519: all hardened; secp256k1:
 * first three hardened, last two normal, per BIP44), segment count matches
 * the chain's default path.
 * Returns { valid, errors, chain, path, expectedPath }.
 */
function validatePath(chainName, pathStr) {
  const errors = [];
  const chain = CHAINS[chainName];
  if (!chain) {
    return { valid: false, errors: [`unknown-chain: ${chainName}`], chain: chainName, path: pathStr, expectedPath: null };
  }
  let parsed;
  try {
    parsed = parsePath(pathStr);
  } catch (e) {
    return { valid: false, errors: [e.message], chain: chainName, path: pathStr, expectedPath: chain.path };
  }
  const segs = parsed.segments;
  if (segs.length !== chain.path.split('/').length - 1) {
    errors.push(`wrong-length: expected ${chain.path.split('/').length - 1} segments for ${chainName}, got ${segs.length}`);
  }
  if (segs.length >= 1) {
    if (segs[0].index !== 44 || !segs[0].hardened) errors.push(`bad-purpose: first segment must be 44', got ${segs[0].raw}`);
  }
  if (segs.length >= 2) {
    if (segs[1].index !== chain.coinType || !segs[1].hardened) {
      errors.push(`bad-coin-type: segment 2 must be ${chain.coinType}' for ${chainName}, got ${segs[1].raw}`);
    }
  }
  const expectedHardened = chain.curve === 'ed25519'
    ? segs.map(() => true)
    : [true, true, true, false, false];
  segs.forEach((s, i) => {
    if (expectedHardened[i] !== undefined && s.hardened !== expectedHardened[i]) {
      errors.push(`bad-hardened: segment ${i + 1} (${s.raw}) should be ${expectedHardened[i] ? 'hardened' : 'non-hardened'} for ${chainName}`);
    }
  });
  return { valid: errors.length === 0, errors, chain: chainName, path: pathStr, expectedPath: chain.path };
}

// ---------------------------------------------------------------------------
// secp256k1 (BIP32 / SLIP-0010)
// ---------------------------------------------------------------------------

function _secp256k1PublicKey(privateKey) {
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(privateKey);
  return {
    compressed: ecdh.getPublicKey(null, 'compressed'),
    uncompressed: ecdh.getPublicKey(null, 'uncompressed'),
  };
}

function _bip32MasterSecp256k1(seed) {
  let s = seed;
  for (;;) {
    const I = _hmacSha512(Buffer.from('Bitcoin seed', 'utf8'), s);
    const il = I.subarray(0, 32);
    const ir = I.subarray(32);
    const ilNum = BigInt('0x' + il.toString('hex'));
    if (ilNum !== 0n && ilNum < SECP256K1_ORDER) {
      return { privateKey: Buffer.from(il), chainCode: Buffer.from(ir) };
    }
    s = I; // SLIP-0010 retry rule for an invalid master key.
  }
}

function _bip32ChildSecp256k1(parent, indexValue) {
  const hardened = indexValue >= HARDENED_OFFSET;
  let data;
  if (hardened) {
    data = Buffer.concat([Buffer.from([0x00]), parent.privateKey, _ser32(indexValue)]);
  } else {
    const pub = _secp256k1PublicKey(parent.privateKey).compressed;
    data = Buffer.concat([pub, _ser32(indexValue)]);
  }
  for (;;) {
    const I = _hmacSha512(parent.chainCode, data);
    const il = I.subarray(0, 32);
    const ir = I.subarray(32);
    const ilNum = BigInt('0x' + il.toString('hex'));
    const parentNum = BigInt('0x' + parent.privateKey.toString('hex'));
    const childNum = (ilNum + parentNum) % SECP256K1_ORDER;
    if (ilNum < SECP256K1_ORDER && childNum !== 0n) {
      return { privateKey: Buffer.from(childNum.toString(16).padStart(64, '0'), 'hex'), chainCode: Buffer.from(ir) };
    }
    // SLIP-0010 retry rule.
    data = Buffer.concat([Buffer.from([0x01]), ir, _ser32(indexValue)]);
  }
}

/** Derive a secp256k1 key at any path from a seed. Returns Buffers. */
function deriveBIP32(seed, pathStr) {
  const seedBuf = _seedBuffer(seed);
  const { segments } = parsePath(pathStr);
  let node = _bip32MasterSecp256k1(seedBuf);
  for (const seg of segments) node = _bip32ChildSecp256k1(node, seg.value);
  const pub = _secp256k1PublicKey(node.privateKey);
  return {
    privateKey: node.privateKey,
    chainCode: node.chainCode,
    publicKeyCompressed: pub.compressed,
    publicKeyUncompressed: pub.uncompressed,
  };
}

// ---------------------------------------------------------------------------
// ed25519 (SLIP-0010, hardened only)
// ---------------------------------------------------------------------------

function _slip10MasterEd25519(seed) {
  const I = _hmacSha512(Buffer.from('ed25519 seed', 'utf8'), seed);
  return { privateKey: Buffer.from(I.subarray(0, 32)), chainCode: Buffer.from(I.subarray(32)) };
}

function _slip10ChildEd25519(parent, indexValue) {
  if (indexValue < HARDENED_OFFSET) {
    throw new Error('slip10-ed25519: only hardened derivation is supported');
  }
  const data = Buffer.concat([Buffer.from([0x00]), parent.privateKey, _ser32(indexValue)]);
  const I = _hmacSha512(parent.chainCode, data);
  return { privateKey: Buffer.from(I.subarray(0, 32)), chainCode: Buffer.from(I.subarray(32)) };
}

function _ed25519PublicKey(seed32) {
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(seed32),
  ]);
  const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(priv);
  const spki = pub.export({ type: 'spki', format: 'der' });
  return spki.subarray(spki.length - 32); // raw 32-byte public key
}

/** Derive an ed25519 key at any (all-hardened) path from a seed. */
function deriveSLIP10Ed25519(seed, pathStr) {
  const seedBuf = _seedBuffer(seed);
  const { segments } = parsePath(pathStr);
  let node = _slip10MasterEd25519(seedBuf);
  for (const seg of segments) node = _slip10ChildEd25519(node, seg.value);
  return {
    privateKey: node.privateKey,
    chainCode: node.chainCode,
    publicKey: _ed25519PublicKey(node.privateKey),
  };
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

const _BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58Encode(buf) {
  let n = BigInt('0x' + (buf.length ? buf.toString('hex') : '00'));
  let out = '';
  while (n > 0n) {
    const rem = n % 58n;
    n /= 58n;
    out = _BASE58_ALPHABET[Number(rem)] + out;
  }
  for (let i = 0; i < buf.length && buf[i] === 0; i++) out = '1' + out;
  return out || '1';
}

/** EIP-55 checksummed address from a 20-byte address hex (no 0x). */
function toChecksumAddress(addressHex20) {
  const lower = addressHex20.toLowerCase().replace(/^0x/, '');
  const hash = keccak256(Buffer.from(lower, 'ascii')).toString('hex');
  let out = '0x';
  for (let i = 0; i < lower.length; i++) {
    out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

/** EVM address from an uncompressed (65-byte, 0x04-prefixed) secp256k1 pubkey. */
function evmAddressFromPublicKey(uncompressedPubkey) {
  const hash = keccak256(uncompressedPubkey.subarray(1));
  return toChecksumAddress(hash.subarray(12).toString('hex'));
}

/** TRON address (base58check, 0x41 prefix) from an uncompressed secp256k1 pubkey. */
function tronAddressFromPublicKey(uncompressedPubkey) {
  const hash = keccak256(uncompressedPubkey.subarray(1));
  const payload = Buffer.concat([Buffer.from([0x41]), hash.subarray(12)]);
  const checksum = crypto.createHash('sha256').update(
    crypto.createHash('sha256').update(payload).digest(),
  ).digest().subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

/** Sui address: 0x + blake2b-256(0x00 flag || ed25519 pubkey). */
function suiAddressFromPublicKey(publicKey32) {
  const hash = crypto.createHash('blake2b512')
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(publicKey32)]))
    .digest().subarray(0, 32);
  return '0x' + hash.toString('hex');
}

// ---------------------------------------------------------------------------
// secp256k1 ECDSA signing / recovery (BigInt EC math, for personal_sign)
// ---------------------------------------------------------------------------

function _mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }
function _modInv(a, m) {
  let [oldR, r] = [_mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error('ecdsa: no modular inverse');
  return _mod(oldS, m);
}
function _pointAdd(P, Q) {
  if (!P) return Q;
  if (!Q) return P;
  const [x1, y1] = P;
  const [x2, y2] = Q;
  let lambda;
  if (x1 === x2 && y1 !== y2) return null; // point at infinity
  if (x1 === x2 && y1 === y2) {
    lambda = _mod((3n * x1 * x1) * _modInv(2n * y1, SECP256K1_P), SECP256K1_P);
  } else {
    lambda = _mod((y2 - y1) * _modInv(x2 - x1, SECP256K1_P), SECP256K1_P);
  }
  const x3 = _mod(lambda * lambda - x1 - x2, SECP256K1_P);
  const y3 = _mod(lambda * (x1 - x3) - y1, SECP256K1_P);
  return [x3, y3];
}
function _scalarMult(k, P) {
  let R = null;
  let add = P;
  let n = k;
  while (n > 0n) {
    if (n & 1n) R = _pointAdd(R, add);
    add = _pointAdd(add, add);
    n >>= 1n;
  }
  return R;
}
function _pointFromX(x, yOdd) {
  const y2 = _mod(x * x * x + 7n, SECP256K1_P);
  // p % 4 == 3, so sqrt = y2^((p+1)/4) mod p.
  let y = _modPow(y2, (SECP256K1_P + 1n) / 4n, SECP256K1_P);
  if ((y & 1n) === (yOdd ? 1n : 0n)) return [x, y];
  return [x, SECP256K1_P - y];
}
function _modPow(base, exp, mod) {
  let r = 1n;
  let b = _mod(base, mod);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = _mod(r * b, mod);
    b = _mod(b * b, mod);
    e >>= 1n;
  }
  return r;
}

/**
 * Recover the uncompressed secp256k1 public key from a digest and (r, s, v).
 * v is 27 or 28 (personal_sign style). Returns a 65-byte Buffer.
 */
function recoverSecp256k1PublicKey(digest32, r, s, v) {
  const recid = v - 27;
  if (recid !== 0 && recid !== 1) throw new Error('ecdsa-recover: v must be 27 or 28');
  const rBig = BigInt(r);
  const sBig = BigInt(s);
  const z = BigInt('0x' + Buffer.from(digest32).toString('hex'));
  const R = _pointFromX(rBig, recid === 1);
  const rInv = _modInv(rBig, SECP256K1_ORDER);
  const u1 = _mod(-z * rInv, SECP256K1_ORDER);
  const u2 = _mod(sBig * rInv, SECP256K1_ORDER);
  const Q = _pointAdd(_scalarMult(u1, [SECP256K1_GX, SECP256K1_GY]), _scalarMult(u2, R));
  if (!Q) throw new Error('ecdsa-recover: point at infinity');
  const out = Buffer.alloc(65);
  out[0] = 0x04;
  Buffer.from(Q[0].toString(16).padStart(64, '0'), 'hex').copy(out, 1);
  Buffer.from(Q[1].toString(16).padStart(64, '0'), 'hex').copy(out, 33);
  return out;
}

/**
 * RFC6979 deterministic nonce for secp256k1 (HMAC-SHA256).
 * Returns a BigInt k with 1 <= k < n for the given private key + digest.
 */
function _rfc6979K(privateKey32, digest32) {
  const bx = Buffer.from(privateKey32);
  const bh = (() => {
    const z1 = BigInt('0x' + Buffer.from(digest32).toString('hex')) % SECP256K1_ORDER;
    return Buffer.from(z1.toString(16).padStart(64, '0'), 'hex');
  })();
  let V = Buffer.alloc(32, 0x01);
  let K = Buffer.alloc(32, 0x00);
  const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
  K = hmac(K, Buffer.concat([V, Buffer.from([0x00]), bx, bh]));
  V = hmac(K, V);
  K = hmac(K, Buffer.concat([V, Buffer.from([0x01]), bx, bh]));
  V = hmac(K, V);
  for (;;) {
    V = hmac(K, V);
    const k = BigInt('0x' + V.toString('hex'));
    if (k >= 1n && k < SECP256K1_ORDER) return k;
    K = hmac(K, Buffer.concat([V, Buffer.from([0x00])]));
    V = hmac(K, V);
  }
}

/**
 * Sign a 32-byte digest with a secp256k1 private key.
 * Pure BigInt ECDSA with an RFC6979 deterministic nonce and low-S
 * normalization — the signature is over the digest exactly as given
 * (Node's crypto.sign would SHA-256 it again, which is wrong for
 * Ethereum personal_sign digests). Returns { r, s, v, signature } where
 * signature is the 65-byte 0x-prefixed r||s||v Ethereum-style signature.
 * v (27/28) is found by recovering the public key for each candidate and
 * matching the signer's public key.
 */
function signSecp256k1Digest(privateKey32, digest32) {
  const d = BigInt('0x' + Buffer.from(privateKey32).toString('hex'));
  const z = BigInt('0x' + Buffer.from(digest32).toString('hex'));
  if (d <= 0n || d >= SECP256K1_ORDER) throw new Error('ecdsa: invalid private key');
  let r;
  let s;
  let k = _rfc6979K(privateKey32, digest32);
  for (;;) {
    const R = _scalarMult(k, [SECP256K1_GX, SECP256K1_GY]);
    if (!R) throw new Error('ecdsa: point at infinity');
    r = R[0] % SECP256K1_ORDER;
    if (r === 0n) { k = (k + 1n) % SECP256K1_ORDER; continue; }
    const kInv = _modInv(k, SECP256K1_ORDER);
    s = _mod(kInv * (z + r * d), SECP256K1_ORDER);
    if (s === 0n) { k = (k + 1n) % SECP256K1_ORDER; continue; }
    break;
  }
  // Low-S normalization.
  if (s > SECP256K1_ORDER / 2n) s = SECP256K1_ORDER - s;
  const rHex = r.toString(16).padStart(64, '0');
  const sHex = s.toString(16).padStart(64, '0');
  const expectedPub = _secp256k1PublicKey(Buffer.from(privateKey32)).uncompressed;
  for (const recid of [0, 1]) {
    const recovered = recoverSecp256k1PublicKey(digest32, r, s, 27 + recid);
    if (recovered.equals(expectedPub)) {
      const v = 27 + recid;
      return {
        r: '0x' + rHex,
        s: '0x' + sHex,
        v,
        signature: '0x' + rHex + sHex + v.toString(16).padStart(2, '0'),
      };
    }
  }
  throw new Error('ecdsa: could not determine recovery id');
}

/** Ethereum personal_sign digest: keccak("\x19Ethereum Signed Message:\n" + len + msg). */
function personalSignDigest(message) {
  const msg = Buffer.isBuffer(message) ? message : Buffer.from(message);
  const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${msg.length}`, 'utf8');
  return keccak256(Buffer.concat([prefix, msg]));
}

// ---------------------------------------------------------------------------
// Helpers / public API
// ---------------------------------------------------------------------------

function _seedBuffer(seed) {
  const buf = typeof seed === 'string'
    ? Buffer.from(seed.replace(/^0x/, ''), 'hex')
    : Buffer.from(seed);
  if (buf.length < 16 || buf.length > 64) {
    throw new Error(`invalid-seed: seed must be 16-64 bytes, got ${buf.length}`);
  }
  return buf;
}

/** Zero out a Buffer in place (key wiping). */
function wipe(buf) {
  if (Buffer.isBuffer(buf)) buf.fill(0);
  return buf;
}

/**
 * Fresh random 32-byte test seed. TESTS ONLY. Never derived from a wordlist,
 * never written to any file by this module. The caller owns the returned
 * Buffer and should wipe() it when done.
 */
function generateTestSeed() {
  return crypto.randomBytes(32);
}

/**
 * Derive the default-path key for a chain from a seed (Buffer 16-64 bytes
 * or hex string). Returns hex strings plus chain-specific addresses where
 * they are well-defined (EVM, TRON, Solana base58, Sui, NEAR implicit).
 * Private key material is returned as a hex string — callers must not log
 * or persist it; the connector wipes its working Buffers after use.
 */
function deriveKey(chainName, seed) {
  const chain = CHAINS[chainName];
  if (!chain) throw new Error(`unknown-chain: ${chainName}`);
  const seedBuf = _seedBuffer(seed);
  const out = { chain: chainName, path: chain.path, curve: chain.curve };
  if (chain.curve === 'secp256k1') {
    const d = deriveBIP32(seedBuf, chain.path);
    out.privateKey = d.privateKey.toString('hex');
    out.publicKeyCompressed = d.publicKeyCompressed.toString('hex');
    out.publicKeyUncompressed = d.publicKeyUncompressed.toString('hex');
    out.publicKey = out.publicKeyCompressed;
    out.chainCode = d.chainCode.toString('hex');
    out.address = evmAddressFromPublicKey(d.publicKeyUncompressed);
    if (chainName === 'tron') out.tronAddress = tronAddressFromPublicKey(d.publicKeyUncompressed);
  } else {
    const d = deriveSLIP10Ed25519(seedBuf, chain.path);
    out.privateKey = d.privateKey.toString('hex');
    out.publicKey = d.publicKey.toString('hex');
    out.chainCode = d.chainCode.toString('hex');
    if (chainName === 'solana') out.address = base58Encode(d.publicKey);
    if (chainName === 'sui') out.address = suiAddressFromPublicKey(d.publicKey);
    if (chainName === 'near') out.implicitAccount = d.publicKey.toString('hex');
  }
  return out;
}

/** Sign a message with an ed25519 seed (SLIP-0010 derived). Returns hex signature. */
function signEd25519Message(privateKeySeed32, message) {
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(privateKeySeed32),
  ]);
  const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const msg = Buffer.isBuffer(message) ? message : Buffer.from(message);
  return crypto.sign(null, msg, priv);
}

function verifyEd25519Message(publicKey32, message, signature) {
  const pubDerPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const pub = crypto.createPublicKey({
    key: Buffer.concat([pubDerPrefix, Buffer.from(publicKey32)]),
    format: 'der', type: 'spki',
  });
  const msg = Buffer.isBuffer(message) ? message : Buffer.from(message);
  return crypto.verify(null, msg, pub, Buffer.from(signature));
}

module.exports = {
  CHAINS,
  keccak256,
  base58Encode,
  toChecksumAddress,
  evmAddressFromPublicKey,
  tronAddressFromPublicKey,
  suiAddressFromPublicKey,
  parsePath,
  validatePath,
  deriveBIP32,
  deriveSLIP10Ed25519,
  deriveKey,
  signSecp256k1Digest,
  recoverSecp256k1PublicKey,
  personalSignDigest,
  signEd25519Message,
  verifyEd25519Message,
  generateTestSeed,
  wipe,
};
