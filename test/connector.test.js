'use strict';
/**
 * connector.test.js — end-to-end Connector flow (offline).
 * Nothing here touches a network, signs a real transaction, or persists keys.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { Connector } = require('../src/connector');
const { clearPendingApprovals } = require('../src/guard');
const {
  deriveKey,
  personalSignDigest,
  recoverSecp256k1PublicKey,
  evmAddressFromPublicKey,
  verifyEd25519Message,
} = require('../src/derivation');

const SEED1 = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');

test.beforeEach(() => clearPendingApprovals());

test('connect: allowlisted domain + testnet creates a testnet session', () => {
  const c = new Connector();
  const s = c.connect('https://app.uniswap.org/', 11155111);
  assert.equal(s.mode, 'testnet');
  assert.equal(s.origin, 'app.uniswap.org');
  assert.equal(s.chainId, 11155111);
  assert.equal(c.getSession(s.id).id, s.id);
});

test('connect: look-alike domain is blocked and can never be approved', () => {
  const c = new Connector();
  assert.throws(
    () => c.connect('https://app.doppler.finance.evil.com/', 11155111, { userApprovedDomain: true }),
    /domain-blocked/,
  );
});

test('connect: unknown domain needs explicit user approval', () => {
  const c = new Connector();
  assert.throws(() => c.connect('https://example.com/', 11155111), /domain-not-allowlisted/);
  const s = c.connect('https://example.com/', 11155111, { userApprovedDomain: true });
  assert.equal(s.domainApprovedByUser, true);
  assert.equal(s.mode, 'testnet');
});

test('connect: mainnet is refused without a per-origin mainnetOk flag', () => {
  const c = new Connector();
  assert.throws(() => c.connect('https://app.uniswap.org/', 1), /mainnet-refused/);
  const withFlag = new Connector({ networkConfig: { mainnetOk: { 'app.uniswap.org': true } } });
  const s = withFlag.connect('https://app.uniswap.org/', 1);
  assert.equal(s.mode, 'mainnet');
});

test('personal_sign: approval-required first, real signature after approval, seed wiped', () => {
  const c = new Connector();
  const s = c.connect('https://app.uniswap.org/', 11155111);
  const payload = { type: 'personal_sign', message: 'hello tron' };

  const first = c.requestSign(s, payload, { chain: 'evm', seed: Buffer.from(SEED1) });
  assert.equal(first.status, 'approval-required');
  assert.equal(first.signature, undefined); // nothing signed before approval

  const approved = c.approve(first.approval);
  assert.equal(approved.approved, true);

  const seed = Buffer.from(SEED1);
  const signed = c.requestSign(s, payload, { chain: 'evm', seed });
  assert.equal(signed.status, 'signed');
  assert.equal(signed.method, 'personal_sign');
  assert.equal(signed.signature.length, 132);
  // The passed seed Buffer is zeroed after the call.
  assert.ok(seed.every((b) => b === 0), 'seed buffer must be wiped after use');
  // The signature recovers to the derived EVM address of the seed.
  const expected = deriveKey('evm', SEED1);
  assert.equal(signed.address, expected.address);
  const digest = personalSignDigest('hello tron');
  const recovered = recoverSecp256k1PublicKey(digest, BigInt(signed.r), BigInt(signed.s), signed.v);
  assert.equal(evmAddressFromPublicKey(recovered), expected.address);
});

test('requestSign without approval never signs a token approval', () => {
  const c = new Connector();
  const s = c.connect('https://app.uniswap.org/', 11155111);
  const to = '0x1111111111111111111111111111111111111111';
  const data = '0x095ea7b3' + '0'.repeat(24) + to.slice(2) + (1000n).toString(16).padStart(64, '0');
  const r = c.requestSign(s, { to, data }, { chain: 'evm', seed: Buffer.from(SEED1) });
  assert.equal(r.status, 'approval-required');
  assert.equal(r.signature, undefined);
});

test('requestSign: setApprovalForAll throws guard-blocked', () => {
  const c = new Connector();
  const s = c.connect('https://app.uniswap.org/', 11155111);
  const to = '0x1111111111111111111111111111111111111111';
  const data = '0xa22cb465' + '0'.repeat(24) + to.slice(2) + '01'.padStart(64, '0');
  assert.throws(() => c.requestSign(s, { to, data }, { chain: 'evm', seed: Buffer.from(SEED1) }), /guard-blocked/);
});

test('requestSign: plain ETH transfer is allowed but not signed (no fake signature)', () => {
  const c = new Connector();
  const s = c.connect('https://app.uniswap.org/', 11155111);
  const r = c.requestSign(
    s,
    { to: '0x1111111111111111111111111111111111111111', value: '0x0', data: '0x' },
    { chain: 'evm', seed: Buffer.from(SEED1) },
  );
  assert.equal(r.status, 'approved-not-signed');
  assert.equal(r.signature, undefined);
});

test('ed25519 message-sign: approval first, then a real verifiable signature', () => {
  const c = new Connector();
  const s = c.connect('https://faucet.solana.com/', 'solana-devnet');
  const payload = { type: 'message-sign', chain: 'solana', message: 'hello solana' };
  const first = c.requestSign(s, payload, { chain: 'solana', seed: Buffer.from(SEED1) });
  assert.equal(first.status, 'approval-required');
  assert.equal(c.approve(first.approval).approved, true);
  const signed = c.requestSign(s, payload, { chain: 'solana', seed: Buffer.from(SEED1) });
  assert.equal(signed.status, 'signed');
  assert.equal(signed.chain, 'solana');
  const expected = deriveKey('solana', SEED1);
  assert.equal(signed.publicKey, expected.publicKey);
  assert.equal(
    verifyEd25519Message(Buffer.from(expected.publicKey, 'hex'), 'hello solana', Buffer.from(signed.signature.slice(2), 'hex')),
    true,
  );
});

test('disconnect removes the session', () => {
  const c = new Connector();
  const s = c.connect('https://app.uniswap.org/', 11155111);
  assert.equal(c.disconnect(s.id), true);
  assert.equal(c.getSession(s.id), null);
  assert.throws(
    () => c.requestSign(s, { type: 'personal_sign', message: 'x' }, { chain: 'evm', seed: Buffer.from(SEED1) }),
    /unknown-session/,
  );
});
