'use strict';
/**
 * cli.js — demo CLI for the dapp connection layer. No persistence, no
 * network calls, no signing of real transactions.
 *
 *   node src/cli.js check-domain <url>
 *   node src/cli.js guard <hex-calldata> [--to 0x...] [--value 0x...] [--url https://...]
 *   node src/cli.js guard-sign <personal_sign|eth_sign> [--url https://...]
 *   node src/cli.js derive <chain> <hex-seed>
 *
 * derive takes a TEST SEED ONLY, passed as an argument, never stored.
 * It prints derived key material to stdout — do not use with a real seed.
 */

const { checkDomain } = require('./domains');
const { guard, decodeCalldata } = require('./guard');
const { deriveKey, validatePath, CHAINS } = require('./derivation');

function print(obj) {
  console.log(JSON.stringify(obj, null, 2));
}

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(1);
}

function parseFlags(args) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      flags[key] = args[i + 1];
      i++;
    } else {
      rest.push(args[i]);
    }
  }
  return { flags, rest };
}

function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log([
      'dapp-connection-layer CLI (testnet-first, code only, nothing signed)',
      '',
      '  node src/cli.js check-domain <url>',
      '  node src/cli.js guard <hex-calldata> [--to 0x...] [--value 0x...] [--url https://...]',
      '  node src/cli.js guard-sign <personal_sign|eth_sign> [--url https://...]',
      '  node src/cli.js derive <chain> <hex-seed>   (TEST SEED ONLY)',
      '',
      `chains: ${Object.keys(CHAINS).join(', ')}`,
    ].join('\n'));
    return;
  }

  if (cmd === 'check-domain') {
    const url = args[0];
    if (!url) fail('usage: check-domain <url>');
    print(checkDomain(url));
    return;
  }

  if (cmd === 'guard') {
    const { flags, rest } = parseFlags(args);
    const data = rest[0];
    if (!data) fail('usage: guard <hex-calldata> [--to 0x...] [--value 0x...] [--url https://...]');
    const payload = { to: flags.to, value: flags.value || '0', data };
    const result = guard(payload, flags.url || '');
    // BigInt amounts are not JSON-serializable; stringify them.
    print(JSON.parse(JSON.stringify(result, (_k, v) => typeof v === 'bigint' ? v.toString() : v)));
    return;
  }

  if (cmd === 'guard-sign') {
    const { flags, rest } = parseFlags(args);
    const type = rest[0];
    if (!type) fail('usage: guard-sign <personal_sign|eth_sign> [--url https://...]');
    print(JSON.parse(JSON.stringify(
      guard({ type, message: 'hello' }, flags.url || ''),
      (_k, v) => typeof v === 'bigint' ? v.toString() : v,
    )));
    return;
  }

  if (cmd === 'derive') {
    const [chain, seedHex] = args;
    if (!chain || !seedHex) fail('usage: derive <chain> <hex-seed>   (TEST SEED ONLY)');
    if (!CHAINS[chain]) fail(`unknown chain "${chain}"; chains: ${Object.keys(CHAINS).join(', ')}`);
    console.error('WARNING: TEST SEED ONLY. Never pass a seed that controls real funds.');
    const pathCheck = validatePath(chain, CHAINS[chain].path);
    if (!pathCheck.valid) fail(`path invalid: ${pathCheck.errors.join('; ')}`);
    const derived = deriveKey(chain, seedHex);
    print(derived);
    return;
  }

  if (cmd === 'decode') {
    const data = args[0];
    if (!data) fail('usage: decode <hex-calldata>');
    try {
      print(JSON.parse(JSON.stringify(decodeCalldata(data), (_k, v) => typeof v === 'bigint' ? v.toString() : v)));
    } catch (e) {
      fail(e.message);
    }
    return;
  }

  fail(`unknown command "${cmd}"; try: node src/cli.js help`);
}

main();
