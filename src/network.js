'use strict';
/**
 * network.js — testnet enforcement.
 *
 * TESTNET FIRST, enforced in code:
 *   - Testnet chain IDs / named testnets are allowed by default.
 *   - Mainnet chain IDs / named mainnets are REFUSED unless the config file
 *     (config/network.json, `mainnetOk`) explicitly sets that exact dapp
 *     origin to true: config.mainnetOk[origin] === true. Default: {} (empty,
 *     nothing is mainnet-OK). The flag is per-origin, never global.
 *   - Unknown chains are refused.
 *
 * enforceTestnet(chain, origin, configOverride?) throws on refusal so a
 * caller cannot silently continue on mainnet.
 */

const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_NETWORK_CONFIG_PATH = path.join(__dirname, '..', 'config', 'network.json');

const TESTNET_CHAIN_IDS = {
  11155111: 'sepolia',
  84532: 'base-sepolia',
  421614: 'arbitrum-sepolia',
  11155420: 'optimism-sepolia',
};

const MAINNET_CHAIN_IDS = {
  1: 'ethereum',
  10: 'optimism',
  56: 'bnb-smart-chain',
  137: 'polygon',
  8453: 'base',
  42161: 'arbitrum-one',
  43114: 'avalanche',
  250: 'fantom',
  100: 'gnosis',
  324: 'zksync-era',
  59144: 'linea',
};

// Named non-EVM networks.
const TESTNET_NAMES = new Set([
  'solana-devnet', 'sui-testnet', 'tron-nile', 'tron-shasta',
  'ton-testnet', 'near-testnet',
]);

const MAINNET_NAMES = new Set([
  'ethereum', 'mainnet', 'solana', 'solana-mainnet', 'sui', 'sui-mainnet',
  'tron', 'tron-mainnet', 'ton', 'ton-mainnet', 'near', 'near-mainnet',
]);

function loadNetworkConfig(filePath = DEFAULT_NETWORK_CONFIG_PATH) {
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return { mainnetOk: raw.mainnetOk || {}, path: filePath };
  } catch {
    return { mainnetOk: {}, path: filePath };
  }
}

let _cached = null;
function getNetworkConfig() {
  if (!_cached) _cached = loadNetworkConfig();
  return _cached;
}

function isTestnetChain(chain) {
  if (typeof chain === 'number') return Object.prototype.hasOwnProperty.call(TESTNET_CHAIN_IDS, chain);
  if (typeof chain === 'string' && /^\d+$/.test(chain)) return isTestnetChain(Number(chain));
  return TESTNET_NAMES.has(String(chain));
}

function isMainnetChain(chain) {
  if (typeof chain === 'number') return Object.prototype.hasOwnProperty.call(MAINNET_CHAIN_IDS, chain);
  if (typeof chain === 'string' && /^\d+$/.test(chain)) return isMainnetChain(Number(chain));
  return MAINNET_NAMES.has(String(chain));
}

function _describe(chain) {
  if (typeof chain === 'number' || (typeof chain === 'string' && /^\d+$/.test(chain))) {
    const id = Number(chain);
    return { chainId: id, name: TESTNET_CHAIN_IDS[id] || MAINNET_CHAIN_IDS[id] || `chain-${id}` };
  }
  return { chainId: null, name: String(chain) };
}

/**
 * enforceTestnet(chain, origin, configOverride?)
 *   chain: EVM chain id (number/string) or a named network.
 *   origin: dapp origin hostname (e.g. 'app.uniswap.org').
 * Returns { ok: true, mode: 'testnet'|'mainnet', chainId, network, mainnetOk }.
 * Throws Error with .code 'mainnet-refused' | 'unknown-chain' | 'missing-origin'.
 */
function enforceTestnet(chain, origin, configOverride) {
  const config = configOverride || getNetworkConfig();
  const { chainId, name } = _describe(chain);

  if (isTestnetChain(chain)) {
    return { ok: true, mode: 'testnet', chainId, network: name, mainnetOk: false };
  }
  if (isMainnetChain(chain)) {
    if (!origin || typeof origin !== 'string') {
      const err = new Error('mainnet-refused: mainnet requires an origin to check mainnetOk against');
      err.code = 'missing-origin';
      throw err;
    }
    const ok = config.mainnetOk && config.mainnetOk[origin] === true;
    if (!ok) {
      const err = new Error(
        `mainnet-refused: ${name} (chain ${chainId ?? chain}) is mainnet; ` +
        `config.mainnetOk['${origin}'] is not true. Testnet only by default.`,
      );
      err.code = 'mainnet-refused';
      throw err;
    }
    return { ok: true, mode: 'mainnet', chainId, network: name, mainnetOk: true };
  }
  const err = new Error(`unknown-chain: ${chain} is not a known testnet or mainnet chain`);
  err.code = 'unknown-chain';
  throw err;
}

module.exports = {
  enforceTestnet,
  isTestnetChain,
  isMainnetChain,
  loadNetworkConfig,
  getNetworkConfig,
  TESTNET_CHAIN_IDS,
  MAINNET_CHAIN_IDS,
  TESTNET_NAMES: [...TESTNET_NAMES],
  MAINNET_NAMES: [...MAINNET_NAMES],
  DEFAULT_NETWORK_CONFIG_PATH,
};
