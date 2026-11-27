'use strict';
/**
 * derivation.test.js — vector-verified derivation tests (offline).
 *
 * Vectors checked (published):
 *   - keccak-256("") and keccak-256("abc") — well-known keccak vectors.
 *   - EVM address of secp256k1 private key 0x01:
 *     0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf.
 *   - BIP32 / SLIP-0010 test vector 1, seed 000102030405060708090a0b0c0d0e0f,
 *     secp256k1 ("Bitcoin seed"): master, m/0', m/0'/1
 *     (private key, chain code, compressed public key).
 *   - SLIP-0010 test vector 1, same seed, ed25519 ("ed25519 seed"):
 *     master, m/0', m/0'/1' (private key, chain code, public key).
 *   - SLIP-0010 test vector 2, ed25519 master only (seed
 *     fffcf9f6...), as a second-seed cross-check.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  keccak256,
  deriveBIP32,
  deriveSLIP10Ed25519,
  deriveKey,
  parsePath,
  validatePath,
  signSecp256k1Digest,
  recoverSecp256k1PublicKey,
  personalSignDigest,
  evmAddressFromPublicKey,
  generateTestSeed,
  CHAINS,
} = require('../src/derivation');

const SEED1 = '000102030405060708090a0b0c0d0e0f';
const SEED2 = 'fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542';

test('keccak-256 matches published vectors', () => {
  assert.equal(
    keccak256(Buffer.alloc(0)).toString('hex'),
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  );
  assert.equal(
    keccak256(Buffer.from('abc')).toString('hex'),
    '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
  );
});

test('EVM address of private key 0x01 is the known address', () => {
  const ecdhPriv = Buffer.concat([Buffer.alloc(31), Buffer.from([1])]);
  const { createECDH } = require('node:crypto');
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(ecdhPriv);
  const addr = evmAddressFromPublicKey(ecdh.getPublicKey(null, 'uncompressed'));
  assert.equal(addr.toLowerCase(), '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
  assert.equal(addr, '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf'); // EIP-55 checksum
});

test('BIP32/SLIP-0010 secp256k1 vector 1: master', () => {
  const d = deriveBIP32(SEED1, 'm');
  assert.equal(d.privateKey.toString('hex'), 'e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35');
  assert.equal(d.chainCode.toString('hex'), '873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508');
  assert.equal(d.publicKeyCompressed.toString('hex'), '0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2');
});

test('BIP32/SLIP-0010 secp256k1 vector 1: m/0\'', () => {
  const d = deriveBIP32(SEED1, "m/0'");
  assert.equal(d.privateKey.toString('hex'), 'edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea');
  assert.equal(d.chainCode.toString('hex'), '47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141');
  assert.equal(d.publicKeyCompressed.toString('hex'), '035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56');
});

test('BIP32/SLIP-0010 secp256k1 vector 1: m/0\'/1', () => {
  const d = deriveBIP32(SEED1, "m/0'/1");
  assert.equal(d.privateKey.toString('hex'), '3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368');
  assert.equal(d.chainCode.toString('hex'), '2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19');
  assert.equal(d.publicKeyCompressed.toString('hex'), '03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c');
});

test('SLIP-0010 ed25519 vector 1: master', () => {
  const d = deriveSLIP10Ed25519(SEED1, 'm');
  assert.equal(d.privateKey.toString('hex'), '2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7');
  assert.equal(d.chainCode.toString('hex'), '90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb');
  assert.equal(d.publicKey.toString('hex'), 'a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed');
});

test('SLIP-0010 ed25519 vector 1: m/0\'', () => {
  const d = deriveSLIP10Ed25519(SEED1, "m/0'");
  assert.equal(d.privateKey.toString('hex'), '68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3');
  assert.equal(d.chainCode.toString('hex'), '8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69');
  assert.equal(d.publicKey.toString('hex'), '8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c');
});

test('SLIP-0010 ed25519 vector 1: m/0\'/1\'', () => {
  const d = deriveSLIP10Ed25519(SEED1, "m/0'/1'");
  assert.equal(d.privateKey.toString('hex'), 'b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2');
  assert.equal(d.chainCode.toString('hex'), 'a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14');
  assert.equal(d.publicKey.toString('hex'), '1932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187');
});

test('SLIP-0010 ed25519 vector 2: master (second seed cross-check)', () => {
  const d = deriveSLIP10Ed25519(SEED2, 'm');
  assert.equal(d.privateKey.toString('hex'), '171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012');
  assert.equal(d.chainCode.toString('hex'), 'ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b');
});

test('ed25519 rejects non-hardened derivation', () => {
  assert.throws(() => deriveSLIP10Ed25519(SEED1, "m/0'/1"), /only hardened/);
});

test('derivation paths are exactly as specified per chain', () => {
  assert.equal(CHAINS.evm.path, "m/44'/60'/0'/0/0");
  assert.equal(CHAINS.solana.path, "m/44'/501'/0'/0'");
  assert.equal(CHAINS.sui.path, "m/44'/784'/0'/0'/0'");
  assert.equal(CHAINS.tron.path, "m/44'/195'/0'/0/0");
  assert.equal(CHAINS.ton.path, "m/44'/607'/0'");
  assert.equal(CHAINS.near.path, "m/44'/397'/0'");
  for (const [name, chain] of Object.entries(CHAINS)) {
    assert.equal(validatePath(name, chain.path).valid, true, `${name} default path should validate`);
  }
});

test('validatePath rejects wrong coin type, wrong hardened pattern, malformed paths', () => {
  assert.equal(validatePath('evm', "m/44'/501'/0'/0/0").valid, false); // solana coin on evm
  assert.equal(validatePath('solana', "m/44'/501'/0'/0").valid, false); // non-hardened last segment on ed25519
  assert.equal(validatePath('evm', "m/44'/60'/0'").valid, false); // wrong length
  assert.equal(validatePath('evm', "m/44/60'/0'/0/0").valid, false); // purpose not hardened
  assert.equal(validatePath('nope', "m/44'/60'/0'/0/0").valid, false); // unknown chain
  assert.throws(() => parsePath("m/44'/x'/0'/0/0"), /invalid-path/);
  assert.throws(() => parsePath('44\'/60\'/0\'/0/0'), /invalid-path/);
  assert.throws(() => parsePath("m/44'/2147483648'/0'/0/0"), /invalid-path/);
});

test('deriveKey is deterministic and returns per-chain address formats', () => {
  const a = deriveKey('evm', SEED1);
  const b = deriveKey('evm', SEED1);
  assert.equal(a.privateKey, b.privateKey);
  assert.equal(a.address, b.address);
  assert.match(a.address, /^0x[0-9a-fA-F]{40}$/);
  assert.equal(a.path, "m/44'/60'/0'/0/0");

  const sol = deriveKey('solana', SEED1);
  assert.match(sol.address, /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
  const sui = deriveKey('sui', SEED1);
  assert.match(sui.address, /^0x[0-9a-f]{64}$/);
  const tron = deriveKey('tron', SEED1);
  assert.equal(tron.tronAddress[0], 'T');
  assert.equal(tron.tronAddress.length, 34);
  const near = deriveKey('near', SEED1);
  assert.equal(near.implicitAccount, near.publicKey);
});

test('ECDSA personal_sign signature recovers to the signer address', () => {
  const priv = Buffer.concat([Buffer.alloc(31), Buffer.from([1])]);
  const digest = personalSignDigest('hello');
  const sig = signSecp256k1Digest(priv, digest);
  assert.ok(sig.v === 27 || sig.v === 28);
  const recovered = recoverSecp256k1PublicKey(digest, BigInt(sig.r), BigInt(sig.s), sig.v);
  assert.equal(
    evmAddressFromPublicKey(recovered).toLowerCase(),
    '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf',
  );
  assert.equal(sig.signature.length, 132); // 0x + 130 hex chars
});

test('generateTestSeed returns fresh 32-byte random seeds', () => {
  const s1 = generateTestSeed();
  const s2 = generateTestSeed();
  assert.equal(s1.length, 32);
  assert.notDeepEqual(s1, s2);
});
