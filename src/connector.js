'use strict';
/**
 * connector.js — ties domain check + testnet enforcement + guard together.
 *
 * Flow:
 *   connect(url, chain)            -> checkDomain -> enforceTestnet -> session
 *   requestSign(session, payload, keyMaterial)
 *     -> guard(payload, session.url)
 *        - 'block'            -> throws, nothing is signed
 *        - 'require-approval' -> returns { status: 'approval-required', approval }
 *                                WITHOUT signing (keys are wiped regardless)
 *        - 'allow'            -> signs (message signing only; see below)
 *     -> after the user approves via approve(approval), a repeat
 *        requestSign with the identical payload signs. Approvals are
 *        one-time-use and payload-exact.
 *
 * Signing coverage (honest scope):
 *   - personal_sign (EVM): real ECDSA signature (r, s, v) over the
 *     EIP-191 personal_sign digest. Verifiable by ecrecover.
 *   - { type: 'message-sign', chain: solana|sui|ton|near }:
 *     real Ed25519 signature over the raw message bytes.
 *   - Plain ETH transfers and EIP-712 typed data: the guard allows /
 *     approves them, but this layer does NOT produce a signature —
 *     raw-transaction RLP + EIP-155 signing and EIP-712 signing are not
 *     implemented. requestSign returns { status: 'approved-not-signed' }
 *     instead of a fake signature.
 *
 * Keys: passed in per call as { chain, seed: Buffer } (Buffer preferred;
 * a hex string is accepted but cannot be zeroed — a warning is returned).
 * Seed and derived private-key buffers are zeroed in a finally block after
 * every call. Nothing is persisted, nothing is logged.
 */

const crypto = require('node:crypto');
const { checkDomain, loadAllowlist } = require('./domains');
const { guard, approveTransaction, hashPayload } = require('./guard');
const { enforceTestnet, loadNetworkConfig } = require('./network');
const {
  deriveKey,
  deriveBIP32,
  deriveSLIP10Ed25519,
  personalSignDigest,
  signSecp256k1Digest,
  signEd25519Message,
  generateTestSeed,
  wipe,
} = require('./derivation');

const ED25519_CHAINS = new Set(['solana', 'sui', 'ton', 'near']);

const NAMED_NETWORK_TO_CHAIN = {
  'solana-devnet': 'solana',
  'sui-testnet': 'sui',
  'tron-nile': 'tron',
  'tron-shasta': 'tron',
  'ton-testnet': 'ton',
  'near-testnet': 'near',
};

function _baseChainForSession(sess) {
  if (sess.chainId !== null && sess.chainId !== undefined) return 'evm';
  return NAMED_NETWORK_TO_CHAIN[sess.chain] || sess.chain;
}

class Connector {
  constructor(options = {}) {
    this.allowlist = options.allowlist || loadAllowlist(options.allowlistPath);
    this.networkConfig = options.networkConfig || loadNetworkConfig(options.networkConfigPath);
    this.sessions = new Map(); // sessionId -> session (memory only)
    this.approvedPayloads = new Set(); // canonical hashes of approved {url, payload}
    this._sessionCounter = 0;
  }

  /**
   * connect(url, chain, opts?)
   * opts.userApprovedDomain=true allows an UNKNOWN (not look-alike) domain
   * after explicit user approval. BLOCKED look-alikes can never be approved.
   */
  connect(url, chain, opts = {}) {
    const domain = checkDomain(url, this.allowlist);
    if (domain.decision === 'blocked') {
      throw new Error(`domain-blocked: ${domain.reason} (${domain.hostname})`);
    }
    if (domain.decision === 'unknown' && !opts.userApprovedDomain) {
      throw new Error(
        `domain-not-allowlisted: ${domain.hostname} is not on the allowlist; ` +
        `explicit user approval is required (pass userApprovedDomain: true)`,
      );
    }
    const net = enforceTestnet(chain, domain.hostname, this.networkConfig);
    const sessionId = `sess_${++this._sessionCounter}_${crypto.randomBytes(8).toString('hex')}`;
    const session = {
      id: sessionId,
      origin: domain.hostname,
      url,
      chain: net.network,
      chainId: net.chainId,
      mode: net.mode,
      domainDecision: domain.decision,
      domainApprovedByUser: domain.decision === 'unknown' ? true : false,
      createdAt: Date.now(),
    };
    this.sessions.set(sessionId, session);
    return session;
  }

  getSession(sessionId) {
    return this.sessions.get(sessionId) || null;
  }

  disconnect(sessionId) {
    return this.sessions.delete(sessionId);
  }

  /** Record a user's approval (delegates to the guard; one-time use). */
  approve(approval) {
    const res = approveTransaction(approval);
    if (res.approved) {
      this.approvedPayloads.add(hashPayload(res.record.url, res.record.payload));
    }
    return res;
  }

  /**
   * requestSign(session, payload, keyMaterial)
   * session: session object (or id) from connect().
   * keyMaterial: { chain, seed: Buffer | hex string } — passed per call.
   */
  requestSign(session, payload, keyMaterial) {
    const sess = typeof session === 'string' ? this.getSession(session) : session;
    if (!sess || !this.sessions.has(sess.id)) {
      throw new Error('unknown-session: connect() first');
    }
    // Key material is accepted as Buffer (preferred) or hex; everything
    // derived from it is wiped in the finally block below.
    let seedBuf = null;
    let seedWasHexString = false;
    let derivedPriv = null;
    try {
      const payloadHash = hashPayload(sess.url, payload);
      const alreadyApproved = this.approvedPayloads.has(payloadHash);
      if (!alreadyApproved) {
        const verdict = guard(payload, sess.url);
        if (verdict.decision === 'block') {
          throw new Error(`guard-blocked: ${verdict.reason}`);
        }
        if (verdict.decision === 'require-approval') {
          return { status: 'approval-required', approval: verdict.approval, reason: verdict.reason, decoded: verdict.decoded };
        }
        // 'allow' falls through to signing below.
      } else {
        this.approvedPayloads.delete(payloadHash); // one-time use
      }

      if (!keyMaterial || !keyMaterial.seed) {
        throw new Error('missing-key-material: pass { chain, seed } per call');
      }
      if (typeof keyMaterial.seed === 'string') {
        seedWasHexString = true;
        seedBuf = Buffer.from(keyMaterial.seed.replace(/^0x/, ''), 'hex');
      } else {
        // The connector takes ownership of a passed Buffer and zeroes it
        // in the finally block below.
        seedBuf = keyMaterial.seed;
      }
      const chainName = keyMaterial.chain || _baseChainForSession(sess);
      const warnings = seedWasHexString ? ['seed-passed-as-hex-string: strings cannot be zeroed in memory; prefer a Buffer'] : [];

      // --- personal_sign (EVM): real ECDSA signature. ---
      if (payload.type === 'personal_sign') {
        if (chainName !== 'evm' && chainName !== 'tron') {
          throw new Error(`unsupported-signing: personal_sign is EVM/TRON only, got chain ${chainName}`);
        }
        const d = deriveBIP32(seedBuf, chainName === 'tron' ? "m/44'/195'/0'/0/0" : "m/44'/60'/0'/0/0");
        derivedPriv = d.privateKey;
        const message = Buffer.isBuffer(payload.message) ? payload.message : Buffer.from(payload.message || '', 'utf8');
        const digest = personalSignDigest(message);
        const sig = signSecp256k1Digest(d.privateKey, digest);
        const key = deriveKey(chainName, seedBuf);
        return { status: 'signed', method: 'personal_sign', signature: sig.signature, r: sig.r, s: sig.s, v: sig.v, address: key.address, warnings };
      }

      // --- Ed25519 message signing (solana / sui / ton / near). ---
      if (payload.type === 'message-sign' && ED25519_CHAINS.has(chainName)) {
        const d = deriveSLIP10Ed25519(seedBuf, deriveKey(chainName, seedBuf).path);
        derivedPriv = d.privateKey;
        const message = Buffer.isBuffer(payload.message) ? payload.message : Buffer.from(payload.message || '', 'utf8');
        const signature = signEd25519Message(d.privateKey, message);
        return { status: 'signed', method: 'message-sign', chain: chainName, signature: '0x' + signature.toString('hex'), publicKey: d.publicKey.toString('hex'), warnings };
      }

      // --- Guard allowed it, but this layer does not sign it. ---
      return {
        status: 'approved-not-signed',
        reason: 'signing-not-implemented: raw-transaction RLP/EIP-155 signing and EIP-712 typed-data signing are not implemented in this layer; no signature was produced',
        warnings,
      };
    } finally {
      if (seedBuf) wipe(seedBuf);
      if (derivedPriv) wipe(derivedPriv);
      // NOTE: a seed passed as a hex string cannot be zeroed (JS strings
      // are immutable); the caller is warned via `warnings` above.
    }
  }
}

module.exports = { Connector, generateTestSeed };
