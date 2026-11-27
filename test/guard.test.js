'use strict';
/**
 * guard.test.js — transaction guard behaviour (offline).
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { guard, decodeCalldata, approveTransaction, clearPendingApprovals } = require('../src/guard');

const TO = '0x1111111111111111111111111111111111111111';
const MAX = 'f'.repeat(64);
const BOUNDED = (1000n).toString(16).padStart(64, '0');

function word(hex64) { return hex64.padStart(64, '0'); }
function addrWord(addr) { return '0'.repeat(24) + addr.slice(2).toLowerCase(); }
function approveCalldata(amountHex) { return '0x095ea7b3' + addrWord(TO) + word(amountHex); }
function setApprovalForAllCalldata() { return '0xa22cb465' + addrWord(TO) + word('01'); }
function transferCalldata() { return '0xa9059cbb' + addrWord(TO) + word(BOUNDED); }

test.beforeEach(() => clearPendingApprovals());

test('setApprovalForAll is blocked', () => {
  const r = guard({ to: TO, data: setApprovalForAllCalldata() }, 'https://app.uniswap.org/');
  assert.equal(r.decision, 'block');
  assert.match(r.reason, /setApprovalForAll-blocked/);
  assert.equal(r.decoded.name, 'setApprovalForAll');
});

test('unlimited approve (uint256 max) is blocked', () => {
  const r = guard({ to: TO, data: approveCalldata(MAX) }, 'https://app.uniswap.org/');
  assert.equal(r.decision, 'block');
  assert.match(r.reason, /unlimited-approval-blocked/);
});

test('bounded approve requires approval (not a block) and shows url + payload', () => {
  const payload = { to: TO, data: approveCalldata(BOUNDED) };
  const r = guard(payload, 'https://app.uniswap.org/');
  assert.equal(r.decision, 'require-approval');
  assert.equal(r.url, 'https://app.uniswap.org/');
  assert.deepEqual(r.payload, payload);
  assert.equal(r.decoded.name, 'approve');
  assert.equal(r.approval.url, 'https://app.uniswap.org/');
  assert.ok(r.approval.approvalId);
});

test('plain ETH transfer is allowed', () => {
  const r1 = guard({ to: TO, value: '0x0', data: '0x' }, 'https://app.uniswap.org/');
  assert.equal(r1.decision, 'allow');
  assert.equal(r1.reason, 'plain-eth-transfer');
  const r2 = guard({ to: TO, value: '0x100' }, 'https://app.uniswap.org/');
  assert.equal(r2.decision, 'allow');
});

test('eth_sign is blocked; personal_sign requires approval', () => {
  const blocked = guard({ type: 'eth_sign', message: 'hello' }, 'https://app.uniswap.org/');
  assert.equal(blocked.decision, 'block');
  assert.match(blocked.reason, /eth-sign-blocked/);
  const needsApproval = guard({ type: 'personal_sign', message: 'hello' }, 'https://app.uniswap.org/');
  assert.equal(needsApproval.decision, 'require-approval');
});

test('undecodable calldata is blocked', () => {
  const r = guard({ to: TO, data: '0xdeadbeef' + '00'.repeat(32) }, 'https://app.uniswap.org/');
  assert.equal(r.decision, 'block');
  assert.match(r.reason, /undecodable-calldata/);
});

test('malformed calldata is blocked', () => {
  const r = guard({ to: TO, data: '0x123' }, 'https://app.uniswap.org/');
  assert.equal(r.decision, 'block');
  assert.match(r.reason, /undecodable-calldata|malformed-calldata/);
});

test('token transfer requires approval', () => {
  const r = guard({ to: TO, data: transferCalldata() }, 'https://app.uniswap.org/');
  assert.equal(r.decision, 'require-approval');
  assert.equal(r.decoded.name, 'transfer');
});

test('approveTransaction: exact payload approves, replay fails, tampered payload fails', () => {
  const payload = { to: TO, data: approveCalldata(BOUNDED) };
  const url = 'https://app.uniswap.org/';
  const first = guard(payload, url);
  assert.equal(first.decision, 'require-approval');
  const ok = approveTransaction({ approvalId: first.approval.approvalId, url, payload });
  assert.equal(ok.approved, true);
  assert.equal(ok.record.decision, 'approved');
  assert.equal(ok.record.url, url);
  // Replay of the same approval: one-time use, already consumed.
  const replay = approveTransaction({ approvalId: first.approval.approvalId, url, payload });
  assert.equal(replay.approved, false);

  // Tampered payload against a fresh pending approval.
  const second = guard(payload, url);
  assert.equal(second.decision, 'require-approval');
  const tampered = { to: TO, data: approveCalldata((2000n).toString(16).padStart(64, '0')) };
  const bad = approveTransaction({ approvalId: second.approval.approvalId, url, payload: tampered });
  assert.equal(bad.approved, false);
  assert.match(bad.reason, /payload-mismatch/);
});

test('non-EVM recognizable payload requires approval; empty one is blocked', () => {
  const r = guard({ chain: 'solana', method: 'transfer', to: 'SomeAddress', lamports: 1000 }, 'https://faucet.solana.com/');
  assert.equal(r.decision, 'require-approval');
  const bad = guard({ chain: 'solana' }, 'https://faucet.solana.com/');
  assert.equal(bad.decision, 'block');
});

test('decodeCalldata decodes approve args', () => {
  const d = decodeCalldata(approveCalldata(BOUNDED));
  assert.equal(d.name, 'approve');
  assert.equal(d.selector, '0x095ea7b3');
  assert.equal(d.args.to, TO.toLowerCase());
  assert.equal(d.args.amount, 1000n);
});
