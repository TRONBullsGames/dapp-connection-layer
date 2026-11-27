'use strict';
/**
 * network.test.js — testnet enforcement (offline).
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { enforceTestnet, isTestnetChain, isMainnetChain } = require('../src/network');

test('testnet chain IDs are allowed', () => {
  for (const id of [11155111, 84532, 421614, 11155420]) {
    const r = enforceTestnet(id, 'app.uniswap.org');
    assert.equal(r.ok, true);
    assert.equal(r.mode, 'testnet');
    assert.equal(isTestnetChain(id), true);
  }
});

test('named testnets are allowed', () => {
  for (const name of ['solana-devnet', 'sui-testnet', 'tron-nile', 'tron-shasta', 'ton-testnet', 'near-testnet']) {
    const r = enforceTestnet(name, 'faucet.solana.com');
    assert.equal(r.ok, true);
    assert.equal(r.mode, 'testnet');
  }
});

test('mainnet chains are refused by default', () => {
  for (const id of [1, 10, 56, 137, 8453, 42161]) {
    assert.throws(() => enforceTestnet(id, 'app.uniswap.org'), (e) => e.code === 'mainnet-refused');
    assert.equal(isMainnetChain(id), true);
  }
  assert.throws(() => enforceTestnet('ethereum', 'app.uniswap.org'), (e) => e.code === 'mainnet-refused');
  assert.throws(() => enforceTestnet('solana', 'faucet.solana.com'), (e) => e.code === 'mainnet-refused');
});

test('mainnet OK flag is per-origin: allows that origin only', () => {
  const config = { mainnetOk: { 'app.uniswap.org': true } };
  const ok = enforceTestnet(1, 'app.uniswap.org', config);
  assert.equal(ok.ok, true);
  assert.equal(ok.mode, 'mainnet');
  assert.equal(ok.mainnetOk, true);
  assert.throws(() => enforceTestnet(1, 'app.doppler.finance', config), (e) => e.code === 'mainnet-refused');
  assert.throws(() => enforceTestnet(1, 'evil.com', config), (e) => e.code === 'mainnet-refused');
});

test('unknown chains are refused', () => {
  assert.throws(() => enforceTestnet(99999999, 'app.uniswap.org'), (e) => e.code === 'unknown-chain');
  assert.throws(() => enforceTestnet('mystery-net', 'app.uniswap.org'), (e) => e.code === 'unknown-chain');
});
