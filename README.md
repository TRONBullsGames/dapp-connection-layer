# Dapp Connection Layer

A testnet-first connection layer for dapps: domain verification, a
transaction guard, testnet enforcement, and key derivation — in pure
Node.js with **zero npm dependencies** (Node built-ins only).

**Code only. Nothing is deployed, nothing is signed on mainnet, no funds
are moved, nothing is published.** There is no network access anywhere in
this package: no RPC calls, no fetching, no persistence.

## Layout

```
src/
  derivation.js   BIP32 (secp256k1) + SLIP-0010 (ed25519) derivation, keccak-256,
                  EVM/TRON/Solana/Sui/NEAR addresses, ECDSA personal_sign
  domains.js      allowlist + look-alike detection
  guard.js        EVM calldata guard + generic non-EVM payload guard + approvals
  network.js      testnet enforcement + per-origin mainnetOk
  connector.js    Connector class tying it together; in-memory sessions only
  cli.js          demo CLI
config/
  allowlist.json  user-editable allowlist (exact hosts only)
  network.json    user-editable mainnetOk flags (default: empty = nothing OK)
test/
  *.test.js       node:test + node:assert, all offline
```

## Testnet-first rules

- Testnet is the default everywhere. Allowed testnet EVM chain IDs:
  `11155111` (Sepolia), `84532` (Base Sepolia), `421614` (Arbitrum
  Sepolia), `11155420` (Optimism Sepolia); named testnets: `solana-devnet`,
  `sui-testnet`, `tron-nile`, `tron-shasta`, `ton-testnet`, `near-testnet`.
- Mainnet chain IDs (`1, 10, 56, 137, 8453, 42161, ...`) are **refused**
  with `mainnet-refused` unless `config/network.json` sets that exact
  dapp origin to `true`: `mainnetOk: { "app.uniswap.org": true }`.
  The flag is per-origin, never global; default is `{}` (nothing is
  mainnet-OK). `enforceTestnet()` throws on refusal so a caller cannot
  silently continue on mainnet.
- Unknown chains are refused (`unknown-chain`).

## Domain verification (`src/domains.js`)

`checkDomain(url)` returns `{ allowed, decision, reason, hostname, warnings }`
with `decision` one of `allowed | blocked | unknown`.

- Exact allowlist match only. Starter list in `config/allowlist.json`:
  `app.doppler.finance`, `app.uniswap.org`, `sepolia-faucet.pk910.de`,
  `faucet.sui.io`, `faucet.solana.com`, `testnet.toncenter.com`.
- **Edit the allowlist yourself** in `config/allowlist.json`. Add a host
  only after verifying it from an official source. Subdomains are NOT
  covered — list each host exactly (`sub.app.uniswap.org` is `unknown`,
  not allowed).
- Blocked look-alikes: punycode / `xn--`, homoglyph/confusable
  characters (e.g. Cyrillic `о` for Latin `o`), Levenshtein distance
  ≤ 2 from an allowlisted domain, subdomain tricks
  (`app.doppler.finance.evil.com`), TLD swaps (`app.uniswap.com`),
  hyphen/dot variants (`doppler-finance.com`).
- Unknown domains are **not allowed by default** (`decision: 'unknown'`);
  the user must explicitly approve them per connection
  (`connect(url, chain, { userApprovedDomain: true })`). Blocked
  look-alikes can never be approved this way.

## Transaction guard (`src/guard.js`)

`guard(payload, url)` returns
`{ decision: 'allow' | 'block' | 'require-approval', reason, decoded, url, payload, approval? }`.

| Input | Decision |
|---|---|
| Plain ETH transfer (no calldata) | `allow` |
| `setApprovalForAll` (`0xa22cb465`) | `block` |
| `approve()` with amount `== type(uint256).max` | `block` |
| Bounded `approve()`, `transfer`, `transferFrom`, `safeTransferFrom` | `require-approval` |
| `eth_sign` / raw-message signing | `block` |
| `personal_sign`, EIP-712 typed data, non-EVM message signing | `require-approval` |
| Unknown selector / malformed calldata / undecodable payload | `block` |

Known selectors are decoded from a small built-in table (`approve`,
`transfer`, `transferFrom`, `safeTransferFrom`, `setApprovalForAll`).
Anything else is undecodable and blocked — there is no "allow unknown".

**Approvals are stop-and-ask.** A `require-approval` result carries the
full URL + exact payload for the user to review. `approveTransaction({ approvalId, url, payload })`
only succeeds when the payload matches **exactly** what was shown
(canonical-JSON comparison), is one-time-use (consumed on success, so
replays fail), and expires after 10 minutes. Approvals and approval
records live in memory only — never persisted, never logged.

## Connector (`src/connector.js`)

```js
const { Connector } = require('./src/connector');
const c = new Connector();
const session = c.connect('https://app.uniswap.org/', 11155111); // throws on bad domain / mainnet
const first = c.requestSign(session, { type: 'personal_sign', message: 'hello' }, { chain: 'evm', seed });
// first.status === 'approval-required', first.approval holds url + payload
c.approve(first.approval); // user reviews url + payload, then approves
const signed = c.requestSign(session, { type: 'personal_sign', message: 'hello' }, { chain: 'evm', seed });
// signed.status === 'signed', signed.signature is a real (r, s, v) signature
```

- Sessions are in-memory only (`{ origin, chain, mode: 'testnet' }`).
- Keys are passed in per call as `{ chain, seed }`, held in memory only,
  and zeroed after the call. A `Buffer` seed is taken over and wiped;
  a hex-string seed is accepted but cannot be zeroed (JS strings are
  immutable) — a warning is returned, prefer a `Buffer`.
- **This layer never asks for, accepts, stores, persists, or logs a seed
  phrase or private key.** `generateTestSeed()` makes a fresh random
  32-byte test seed (`crypto.randomBytes`) for tests only — no BIP39
  wordlist is used or embedded anywhere, and no seed is ever written to
  a file.

### What signing actually does (honest scope)

- `personal_sign` (EVM/TRON): a real ECDSA signature (RFC6979
  deterministic nonce, low-S) over the EIP-191 digest, with `v` found by
  public-key recovery. Verifiable by `ecrecover`.
- `{ type: 'message-sign' }` on Solana/Sui/TON/NEAR: a real Ed25519
  signature over the raw message bytes.
- Plain ETH transfers and EIP-712 typed data: the guard allows/approves
  them, but this layer does **not** produce a signature — raw-transaction
  RLP + EIP-155 signing and EIP-712 signing are not implemented.
  `requestSign` returns `{ status: 'approved-not-signed' }` instead of a
  fake signature. See "Known gaps".

## Derivation (`src/derivation.js`)

Default paths (exact):

| Chain | Path | Curve |
|---|---|---|
| evm | `m/44'/60'/0'/0/0` | secp256k1 |
| solana | `m/44'/501'/0'/0'` | ed25519 |
| sui | `m/44'/784'/0'/0'/0'` | ed25519 |
| tron | `m/44'/195'/0'/0/0` | secp256k1 |
| ton | `m/44'/607'/0'` | ed25519 |
| near | `m/44'/397'/0'` | ed25519 |

- `parsePath` / `validatePath` check hardened markers, index ranges,
  purpose `44'`, and the correct coin type per chain; ed25519 paths must
  be all-hardened.
- secp256k1: BIP32/SLIP-0010 via HMAC-SHA512 + `crypto.createECDH`.
- ed25519: SLIP-0010 via HMAC-SHA512 + `crypto.createPrivateKey('ed25519')`
  from the derived seed.
- `keccak-256` is implemented in pure JS (BigInt lanes) because Node has
  no built-in keccak.

### What is vector-verified (tests, all offline)

- `keccak256("")` and `keccak256("abc")` against the well-known vectors.
- EVM address of secp256k1 private key `0x01`:
  `0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf` (including EIP-55 checksum).
- BIP32 / SLIP-0010 **test vector 1**, seed
  `000102030405060708090a0b0c0d0e0f`, secp256k1 ("Bitcoin seed"): master,
  `m/0'`, `m/0'/1` — private key, chain code, compressed public key.
- SLIP-0010 **test vector 1**, same seed, ed25519 ("ed25519 seed"):
  master, `m/0'`, `m/0'/1'` — private key, chain code, public key.
- SLIP-0010 **test vector 2**, ed25519 master (second seed cross-check).
- ECDSA `personal_sign` signature recovers to the signer's address
  (private key `0x01` test).

### Not verified against a published vector

- The full default-path keys (e.g. EVM `m/44'/60'/0'/0/0` from the test
  seed) are checked for determinism and address format only — there is no
  published vector for that exact seed+path combination.
- TRON base58check, Solana base58, Sui (blake2b-256) and NEAR implicit
  addresses are computed per each chain's documented encoding and checked
  for format only, not against a published address vector.
- The pure-JS keccak-256 is verified only via the vectors above; it has
  not been fuzz-compared against a reference implementation.

## CLI

```sh
node src/cli.js check-domain <url>
node src/cli.js guard <hex-calldata> [--to 0x...] [--value 0x...] [--url https://...]
node src/cli.js guard-sign <personal_sign|eth_sign> [--url https://...]
node src/cli.js derive <chain> <hex-seed>   # TEST SEED ONLY — prints key material
node src/cli.js decode <hex-calldata>
```

`derive` prints derived key material to stdout (that is its purpose for
test seeds). Never pass a seed that controls real funds.

## Tests

```sh
node --test
```

52 tests, all offline, no network in tests. Covers: keccak + BIP32/SLIP-0010
vectors, path validation, domain allowlist/look-alikes, guard blocks and
approval flow (exact-match, one-time-use, tamper rejection), testnet
enforcement incl. per-origin `mainnetOk`, and the full Connector
approve-then-sign flow with seed wiping.

## Known gaps

- No raw-transaction signing (no RLP / EIP-155) and no EIP-712 typed-data
  signing — `requestSign` honestly returns `approved-not-signed` for
  those instead of a fake signature.
- Non-EVM guard is generic: it requires a recognizable method + transfer
  fields and otherwise blocks; it does not decode Solana/Sui/Tron/TON/
  NEAR transactions the way the EVM guard decodes calldata.
- The guard's known-selector table is small (`approve`, `transfer`,
  `transferFrom`, `safeTransferFrom`, `setApprovalForAll`); every other
  selector is treated as undecodable and blocked, including legitimate
  contract calls (e.g. swaps) — by design, until an ABI entry is added.
- Domain checks are string-based (no DNS, no certificate, no on-chain
  registry checks). A look-alike that is not within Levenshtein ≤ 2 and
  does not share a brand label could pass as merely `unknown` rather
  than `blocked` — still not allowed without explicit user approval.
- `deriveKey` returns private-key hex to the caller; callers must not
  log or persist it. The Connector wipes its own working buffers, but a
  hex-string seed passed in cannot be zeroed.
