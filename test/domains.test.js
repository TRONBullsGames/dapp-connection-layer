'use strict';
/**
 * domains.test.js — allowlist / look-alike detection (offline).
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { domainToASCII } = require('node:url');
const { checkDomain } = require('../src/domains');

test('exact allowlist hits are allowed', () => {
  for (const host of [
    'https://app.doppler.finance/airdrop',
    'https://app.uniswap.org/',
    'https://sepolia-faucet.pk910.de/',
    'https://faucet.sui.io/',
    'https://faucet.solana.com/',
    'https://testnet.toncenter.com/',
  ]) {
    const r = checkDomain(host);
    assert.equal(r.allowed, true, host);
    assert.equal(r.decision, 'allowed', host);
    assert.equal(r.reason, 'allowlisted', host);
  }
});

test('unknown domains are NOT allowed by default', () => {
  const r = checkDomain('https://example.com/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'unknown');
  assert.equal(r.reason, 'not-on-allowlist');
});

test('punycode look-alike is blocked', () => {
  // Cyrillic 'о' (U+043E) in place of Latin 'o' in doppler.
  const puny = domainToASCII('app.dоppler.finance');
  assert.ok(puny.includes('xn--'), `expected punycode, got ${puny}`);
  const r = checkDomain(`https://${puny}/`);
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
});

test('unicode homoglyph look-alike is blocked', () => {
  const r = checkDomain('https://app.dоppler.finance/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
  assert.equal(r.reason, 'homoglyph-lookalike');
});

test('subdomain trick (allowlisted host inside an evil host) is blocked', () => {
  const r = checkDomain('https://app.doppler.finance.evil.com/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
  assert.equal(r.reason, 'subdomain-trick');
});

test('TLD swap is blocked', () => {
  const r = checkDomain('https://app.uniswap.com/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
  assert.equal(r.reason, 'tld-swap');
});

test('hyphen variant (doppler-finance.com) is blocked', () => {
  const r = checkDomain('https://doppler-finance.com/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
});

test('Levenshtein typo-squat is blocked', () => {
  const r = checkDomain('https://app.uniswop.org/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
  assert.equal(r.reason, 'lookalike-levenshtein');
});

test('subdomain of an allowlisted host is NOT automatically allowed', () => {
  const r = checkDomain('https://sub.app.uniswap.org/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'unknown');
  assert.equal(r.reason, 'subdomain-not-explicitly-allowlisted');
});

test('invalid URLs are blocked', () => {
  const r = checkDomain('not a url :::');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'blocked');
  assert.equal(r.reason, 'invalid-url');
});

test('IP / localhost hosts are not allowed by default', () => {
  const r = checkDomain('http://127.0.0.1:8080/');
  assert.equal(r.allowed, false);
  assert.equal(r.decision, 'unknown');
});
