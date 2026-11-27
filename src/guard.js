'use strict';
/**
 * guard.js — transaction / signing guard.
 *
 * Stop-and-ask design:
 *   - BLOCKS: setApprovalForAll, unlimited approve() (amount == 2**256-1),
 *     eth_sign / raw-message signing, undecodable calldata, malformed input.
 *   - REQUIRE-APPROVAL: bounded approve(), token transfers, personal_sign,
 *     EIP-712 typed data, and any recognizable non-EVM payload. The approval
 *     request carries the full URL + exact payload for the user to review.
 *   - ALLOWS: plain ETH transfers (no calldata) only.
 *
 * Approvals live in memory only (never persisted, never logged with key
 * material). approveTransaction() only succeeds when the payload matches
 * exactly what was shown in the approval request, and each approval is
 * one-time-use: it is consumed on success, so a replay fails.
 */

const crypto = require('node:crypto');

const UINT256_MAX = (1n << 256n) - 1n;

// Known 4-byte selectors.
const SELECTORS = {
  '0x095ea7b3': { name: 'approve', args: ['address', 'uint256'] },
  '0xa22cb465': { name: 'setApprovalForAll', args: ['address', 'bool'] },
  '0xa9059cbb': { name: 'transfer', args: ['address', 'uint256'] },
  '0x23b872dd': { name: 'transferFrom', args: ['address', 'address', 'uint256'] },
  '0x42842e0e': { name: 'safeTransferFrom', args: ['address', 'address', 'uint256'] },
  '0xb88d4fde': { name: 'safeTransferFrom', args: ['address', 'address', 'uint256', 'bytes'] },
};

const APPROVAL_TTL_MS = 10 * 60 * 1000; // pending approvals expire after 10 minutes
const _pending = new Map(); // approvalId -> { url, payload, payloadHash, decoded, timestamp, expiresAt }
const _approvedRecords = []; // in-memory only, capped

/** Canonical JSON: stable key order, so payload equality is exact. */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function hashPayload(url, payload) {
  return crypto.createHash('sha256').update(canonicalJson({ url, payload })).digest('hex');
}

function _isHex(str) {
  return typeof str === 'string' && /^0x[0-9a-fA-F]*$/.test(str);
}

function _readAddress(wordHex) {
  return '0x' + wordHex.slice(24);
}

function _readUint(wordHex) {
  return BigInt('0x' + (wordHex || '0'));
}

/**
 * Decode EVM calldata. Returns { selector, name, args }.
 * Throws Error('undecodable-calldata') for unknown selectors and
 * Error('malformed-calldata') for structurally invalid input.
 */
function decodeCalldata(data) {
  if (!_isHex(data)) throw new Error('malformed-calldata: data must be 0x-prefixed hex');
  const hex = data.slice(2);
  if (hex.length < 8) throw new Error('malformed-calldata: too short for a 4-byte selector');
  if (hex.length % 2 !== 0) throw new Error('malformed-calldata: odd-length hex');
  const selector = '0x' + hex.slice(0, 8).toLowerCase();
  const spec = SELECTORS[selector];
  if (!spec) throw new Error(`undecodable-calldata: unknown selector ${selector} (no ABI entry)`);
  const body = hex.slice(8);
  const words = [];
  for (let i = 0; i < body.length; i += 64) words.push(body.slice(i, i + 64));
  if (words.length < spec.args.length || words.some((w) => w.length !== 64)) {
    throw new Error(`malformed-calldata: ${spec.name} expects ${spec.args.length} 32-byte args`);
  }
  const args = {};
  if (spec.name === 'approve' || spec.name === 'transfer') {
    args.to = _readAddress(words[0]);
    args.amount = _readUint(words[1]);
    args.amountHex = '0x' + words[1];
  } else if (spec.name === 'setApprovalForAll') {
    args.operator = _readAddress(words[0]);
    args.approved = _readUint(words[1]) !== 0n;
  } else if (spec.name === 'transferFrom') {
    args.from = _readAddress(words[0]);
    args.to = _readAddress(words[1]);
    args.amount = _readUint(words[2]);
    args.amountHex = '0x' + words[2];
  } else if (spec.name === 'safeTransferFrom') {
    args.from = _readAddress(words[0]);
    args.to = _readAddress(words[1]);
    args.tokenId = _readUint(words[2]);
    args.tokenIdHex = '0x' + words[2];
  }
  return { selector, name: spec.name, args };
}

function _storePendingApproval(url, payload, decoded) {
  const approvalId = crypto.randomBytes(16).toString('hex');
  const now = Date.now();
  _pending.set(approvalId, {
    approvalId,
    url,
    payload,
    payloadHash: hashPayload(url, payload),
    decoded,
    timestamp: now,
    expiresAt: now + APPROVAL_TTL_MS,
  });
  return _pending.get(approvalId);
}

function _requireApproval(url, payload, reason, decoded) {
  const pending = _storePendingApproval(url, payload, decoded);
  return {
    decision: 'require-approval',
    reason,
    decoded,
    url,
    payload,
    approval: {
      approvalId: pending.approvalId,
      url,
      payload,
      timestamp: pending.timestamp,
      expiresAt: pending.expiresAt,
    },
  };
}

/**
 * guard(payload, url) -> { decision, reason, decoded, url, payload, approval? }
 * decision: 'allow' | 'block' | 'require-approval'
 *
 * Payload shapes:
 *   EVM tx: { to, value?, data? } or { type: 'transaction'|'evm-tx', ... }
 *   Signing: { type: 'eth_sign' } (blocked),
 *            { type: 'personal_sign', message } (require-approval),
 *            { type: 'eth_signTypedData'|'eth_signTypedData_v4', data } (require-approval)
 *   Non-EVM: { chain: 'solana'|'sui'|'tron'|'ton'|'near', method, ... }
 */
function guard(payload, url) {
  const u = url || '';
  if (!payload || typeof payload !== 'object') {
    return { decision: 'block', reason: 'undecodable-payload: empty or non-object payload', decoded: null, url: u, payload };
  }

  // --- Raw / legacy signing: always blocked. ---
  if (payload.type === 'eth_sign' || payload.type === 'signRaw' || payload.type === 'signRawMessage') {
    return { decision: 'block', reason: 'eth-sign-blocked: raw message signing (eth_sign) is never allowed; use personal_sign', decoded: { type: payload.type }, url: u, payload };
  }

  // --- personal_sign / EIP-712: only after explicit approval. ---
  if (payload.type === 'personal_sign' || payload.type === 'eth_signTypedData' || payload.type === 'eth_signTypedData_v4') {
    return _requireApproval(u, payload, `${payload.type}-requires-explicit-approval`, { type: payload.type });
  }

  // --- Non-EVM message signing: only after explicit approval. ---
  if (payload.type === 'message-sign') {
    return _requireApproval(u, payload, 'message-sign-requires-explicit-approval', { type: 'message-sign', chain: payload.chain || 'non-evm' });
  }

  // --- Non-EVM payloads: generic guard. ---
  if (payload.chain && payload.chain !== 'evm') {
    const method = payload.method || '';
    if (typeof method !== 'string' || method.length === 0) {
      return { decision: 'block', reason: 'undecodable-payload: non-EVM payload without a method', decoded: null, url: u, payload };
    }
    if (/approve/i.test(method) && /unlimited|all|max/i.test(method)) {
      return { decision: 'block', reason: 'unlimited-approval-blocked', decoded: { chain: payload.chain, method }, url: u, payload };
    }
    if (payload.to || payload.recipient || payload.amount !== undefined || payload.lamports !== undefined) {
      return _requireApproval(u, payload, `non-evm-${payload.chain}-requires-explicit-approval`, { chain: payload.chain, method });
    }
    return { decision: 'block', reason: 'undecodable-payload: non-EVM payload has no recognizable transfer fields', decoded: { chain: payload.chain, method }, url: u, payload };
  }

  // --- EVM transaction path. ---
  const data = payload.data;
  if (data === undefined || data === null || data === '0x' || data === '') {
    if (!payload.to) {
      return { decision: 'block', reason: 'malformed-payload: transaction without a recipient', decoded: null, url: u, payload };
    }
    return { decision: 'allow', reason: 'plain-eth-transfer', decoded: { type: 'plain-transfer', to: payload.to, value: payload.value || '0' }, url: u, payload };
  }

  let decoded;
  try {
    decoded = decodeCalldata(data);
  } catch (e) {
    const reason = e.message.startsWith('undecodable') ? e.message : `undecodable-calldata: ${e.message}`;
    return { decision: 'block', reason, decoded: null, url: u, payload };
  }

  if (decoded.name === 'setApprovalForAll') {
    return { decision: 'block', reason: 'setApprovalForAll-blocked: blanket operator approval is never allowed', decoded, url: u, payload };
  }
  if (decoded.name === 'approve') {
    if (decoded.args.amount === UINT256_MAX) {
      return { decision: 'block', reason: 'unlimited-approval-blocked: approve() amount is type(uint256).max', decoded, url: u, payload };
    }
    return _requireApproval(u, payload, 'approve-requires-explicit-approval', decoded);
  }
  // Any other known token movement needs explicit approval.
  return _requireApproval(u, payload, `${decoded.name}-requires-explicit-approval`, decoded);
}

/**
 * approveTransaction(approval) -> { approved, reason?, record? }
 * approval: { approvalId?, url, payload } — the payload must match EXACTLY
 * what was shown in the approval request. One-time use; consumed on success.
 * Records { url, payload, timestamp, decision } in memory only.
 */
function approveTransaction(approval) {
  if (!approval || typeof approval !== 'object' || !approval.url || approval.payload === undefined) {
    return { approved: false, reason: 'invalid-approval: approval needs url and payload' };
  }
  const now = Date.now();
  let entry = null;
  if (approval.approvalId && _pending.has(approval.approvalId)) {
    entry = _pending.get(approval.approvalId);
  } else {
    const wanted = hashPayload(approval.url, approval.payload);
    for (const e of _pending.values()) {
      if (e.url === approval.url && e.payloadHash === wanted) { entry = e; break; }
    }
  }
  if (!entry) return { approved: false, reason: 'approval-not-found: no pending approval matches this url/payload' };
  if (now > entry.expiresAt) {
    _pending.delete(entry.approvalId);
    return { approved: false, reason: 'approval-expired' };
  }
  if (hashPayload(approval.url, approval.payload) !== entry.payloadHash) {
    return { approved: false, reason: 'payload-mismatch: payload differs from what was shown for approval' };
  }
  _pending.delete(entry.approvalId); // one-time use
  const record = { url: entry.url, payload: entry.payload, timestamp: now, decision: 'approved' };
  _approvedRecords.push(record);
  if (_approvedRecords.length > 100) _approvedRecords.shift();
  return { approved: true, record };
}

/** Test/support helpers: pending count and a reset for tests only. */
function pendingCount() { return _pending.size; }
function clearPendingApprovals() { _pending.clear(); _approvedRecords.length = 0; }

module.exports = {
  guard,
  decodeCalldata,
  approveTransaction,
  canonicalJson,
  hashPayload,
  pendingCount,
  clearPendingApprovals,
  SELECTORS,
  UINT256_MAX,
};
