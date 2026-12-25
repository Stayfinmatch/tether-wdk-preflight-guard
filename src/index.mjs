import { createHash } from 'node:crypto';

/**
 * Canonical Tether USDt / USDT0 contracts across WDK-supported chains.
 * EVM addresses are stored lowercase for deterministic O(1) comparison.
 */
export const CANONICAL_USDT_CONTRACTS = Object.freeze({
  ethereum: Object.freeze(['0xdac17f958d2ee523a2206206994597c13d831ec7']),
  arbitrum: Object.freeze(['0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9']),
  polygon: Object.freeze(['0xc2132d05d31c914a87c6611c10748aeb04b58e8f']),
  optimism: Object.freeze([
    '0x01bff41798a0bcf287b996046ca68b395dbc1071', // USDT0
    '0x94b008aa00579c1307b0ef2c499ad98a8ce58e58'  // Bridged USDT
  ]),
  celo: Object.freeze(['0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e']),
  avalanche: Object.freeze(['0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7']),
  tron: Object.freeze(['TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t']),
  solana: Object.freeze(['Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB'])
});

export const EVM_CHAINS = new Set([
  'ethereum',
  'arbitrum',
  'polygon',
  'optimism',
  'celo',
  'avalanche',
  'evm',
  'base',
  'plasma'
]);

const EVM_BLACKLIST_SELECTORS = Object.freeze([
  '0xe47d6060', // isBlackListed(address) - Tether USDt (Ethereum)
  '0x59bf1abe', // getBlackListStatus(address) - Tether USDt getter
  '0xfe575a87'  // isBlacklisted(address) - USDT0 / upgradeable contracts
]);

const MAX_UINT128 = (1n << 128n) - 1n;
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, idx]));

const SPL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SPL_TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

// SPL Token-2022 ExtensionType discriminants (uint16 LE)
const EXT_TRANSFER_FEE_CONFIG = 1;
const EXT_DEFAULT_ACCOUNT_STATE = 6;
const EXT_PERMANENT_DELEGATE = 12;
const EXT_TRANSFER_HOOK = 14;

/**
 * Thrown whenever a WDK write operation violates preflight safety checks.
 */
export class WdkPreflightViolationError extends Error {
  /**
   * @param {string} message
   * @param {object} details
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'WdkPreflightViolationError';
    this.code = details.code || 'WDK_PREFLIGHT_BLOCKED';
    this.decision = details.decision || 'BLOCK';
    this.blockchain = details.blockchain || 'unknown';
    this.method = details.method || 'unknown';
    this.reasons = details.reasons || [];
    this.report = details.report || null;
  }
}

/**
 * Rolling time-window spend tracker using exact BigInt base units.
 * Never persists private keys or makes external network calls.
 */
export class RollingSpendLedger {
  /**
   * @param {{ windowMs?: number }} [opts]
   */
  constructor(opts = {}) {
    this.windowMs = Number(opts.windowMs ?? 24 * 60 * 60 * 1000);
    /** @type {Map<string, Array<{ id: string, timestamp: number, amount: bigint }>>} */
    this._entries = new Map();
    this._seq = 0;
  }

  _prune(bucketKey, now) {
    const list = this._entries.get(bucketKey);
    if (!list) return [];
    const cutoff = now - this.windowMs;
    const kept = list.filter((item) => item.timestamp > cutoff);
    if (kept.length === 0) {
      this._entries.delete(bucketKey);
    } else {
      this._entries.set(bucketKey, kept);
    }
    return kept;
  }

  /**
   * Current cumulative spend in base units within the active rolling window.
   * @param {string} blockchain
   * @param {string} tokenKey
   * @param {number} [now]
   * @returns {bigint}
   */
  getWindowSpend(blockchain, tokenKey, now = Date.now()) {
    const key = `${String(blockchain).toLowerCase()}:${String(tokenKey).toLowerCase()}`;
    const list = this._prune(key, now);
    let sum = 0n;
    for (const item of list) sum += item.amount;
    return sum;
  }

  /**
   * Reserves an amount in the rolling window and returns a reservation id
   * that can be rolled back if the downstream wallet broadcast throws.
   */
  reserve(blockchain, tokenKey, amount, now = Date.now()) {
    const amt = BigInt(amount);
    if (amt <= 0n) return null;
    const key = `${String(blockchain).toLowerCase()}:${String(tokenKey).toLowerCase()}`;
    const list = this._prune(key, now);
    const id = `r_${++this._seq}_${now}`;
    list.push({ id, timestamp: now, amount: amt });
    this._entries.set(key, list);
    return { key, id };
  }

  /**
   * Rolls back a reservation when downstream signing/broadcast fails.
   */
  rollback(reservation) {
    if (!reservation || !reservation.key || !reservation.id) return;
    const list = this._entries.get(reservation.key);
    if (!list) return;
    const filtered = list.filter((item) => item.id !== reservation.id);
    if (filtered.length === 0) {
      this._entries.delete(reservation.key);
    } else {
      this._entries.set(reservation.key, filtered);
    }
  }
}

/**
 * Decodes a Base58 string into a Uint8Array without external dependencies.
 * @param {string} input
 * @returns {Uint8Array}
 */
export function decodeBase58(input) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Invalid empty Base58 string');
  }
  const bytes = [0];
  for (let i = 0; i < input.length; i++) {
    const val = BASE58_MAP.get(input[i]);
    if (val === undefined) {
      throw new Error(`Invalid Base58 character "${input[i]}" at index ${i}`);
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  while (leadingZeros < input.length && input[leadingZeros] === '1') {
    leadingZeros++;
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[out.length - 1 - i] = bytes[i];
  }
  return out;
}

/**
 * Validates a TRON Base58Check address (T...) via double-SHA256 checksum
 * and returns its 20-byte EVM hex body and 21-byte 41-prefixed TRON hex.
 * @param {string} address
 */
export function decodeTronAddress(address) {
  if (typeof address !== 'string') {
    return { valid: false, reason: 'TRON address must be a string' };
  }
  const trimmed = address.trim();
  if (/^41[0-9a-fA-F]{40}$/.test(trimmed)) {
    return {
      valid: true,
      tronHex: trimmed.toLowerCase(),
      evmHex: '0x' + trimmed.slice(2).toLowerCase()
    };
  }
  if (!trimmed.startsWith('T') || trimmed.length < 33 || trimmed.length > 35) {
    return { valid: false, reason: 'TRON Base58Check address must start with T (34 chars)' };
  }
  let raw;
  try {
    raw = decodeBase58(trimmed);
  } catch (err) {
    return { valid: false, reason: err.message };
  }
  if (raw.length !== 25 || raw[0] !== 0x41) {
    return { valid: false, reason: 'Invalid TRON payload length or 0x41 version byte' };
  }
  const payload = raw.subarray(0, 21);
  const checksum = raw.subarray(21, 25);
  const h1 = createHash('sha256').update(payload).digest();
  const h2 = createHash('sha256').update(h1).digest();
  if (
    checksum[0] !== h2[0] ||
    checksum[1] !== h2[1] ||
    checksum[2] !== h2[2] ||
    checksum[3] !== h2[3]
  ) {
    return { valid: false, reason: 'TRON Base58Check SHA-256 checksum mismatch' };
  }
  const hex21 = Buffer.from(payload).toString('hex').toLowerCase();
  return {
    valid: true,
    tronHex: hex21,
    evmHex: '0x' + hex21.slice(2)
  };
}

/**
 * Validates an EVM 0x address format.
 * @param {string} address
 */
export function isValidEvmAddress(address) {
  return typeof address === 'string' && /^0x[0-9a-fA-F]{40}$/.test(address.trim());
}

/**
 * Validates a Solana 32-byte Base58 public key.
 * @param {string} address
 */
export function isValidSolanaAddress(address) {
  if (typeof address !== 'string' || address.length < 32 || address.length > 44) {
    return false;
  }
  try {
    return decodeBase58(address.trim()).length === 32;
  } catch {
    return false;
  }
}

/**
 * Detects prefix/suffix lookalike vanity address-poisoning clones against
 * a list/set of known legitimate counterparties.
 *
 * @param {string} recipient
 * @param {Iterable<string>} knownAddresses
 * @param {{ blockchain?: string, prefixLen?: number, suffixLen?: number }} [opts]
 */
export function detectAddressPoisoning(recipient, knownAddresses, opts = {}) {
  if (!recipient || !knownAddresses) return { poisoned: false };
  const chain = String(opts.blockchain || 'ethereum').toLowerCase();
  const isEvm = EVM_CHAINS.has(chain) || recipient.startsWith('0x');

  const stripPrefix = (addr) => {
    const s = String(addr).trim();
    if (isEvm && s.toLowerCase().startsWith('0x')) return s.slice(2).toLowerCase();
    if (chain === 'tron' && s.startsWith('T')) return s.slice(1);
    return s;
  };

  const normCandidate = isEvm ? recipient.trim().toLowerCase() : recipient.trim();
  const bodyCandidate = stripPrefix(recipient);
  const pLen = Number(opts.prefixLen ?? 4);
  const sLen = Number(opts.suffixLen ?? 4);

  if (bodyCandidate.length < pLen + sLen + 4) return { poisoned: false };

  const candPrefix = bodyCandidate.slice(0, pLen);
  const candSuffix = bodyCandidate.slice(-sLen);

  for (const rawKnown of knownAddresses) {
    if (!rawKnown) continue;
    const normKnown = isEvm ? String(rawKnown).trim().toLowerCase() : String(rawKnown).trim();
    if (normKnown === normCandidate) {
      return { poisoned: false, exactMatch: rawKnown };
    }
    const bodyKnown = stripPrefix(rawKnown);
    if (bodyKnown.length !== bodyCandidate.length) continue;
    if (bodyKnown.slice(0, pLen) === candPrefix && bodyKnown.slice(-sLen) === candSuffix) {
      return {
        poisoned: true,
        matchedKnownAddress: rawKnown,
        matchedPrefix: candPrefix,
        matchedSuffix: candSuffix
      };
    }
  }
  return { poisoned: false };
}

/**
 * Decodes raw EVM transaction calldata (`account.sendTransaction({ to, data })`
 * and ERC-4337 batch arrays) so autonomous callers cannot bypass `account.transfer()`
 * or sneak unlimited ERC-20 approvals / `setApprovalForAll` drainers.
 *
 * @param {string} data
 */
export function decodeEvmCalldata(data) {
  if (!data || data === '0x' || data === '0X') {
    return { kind: 'native_transfer', selector: '0x' };
  }
  const clean = String(data).trim().toLowerCase();
  if (!clean.startsWith('0x') || clean.length < 10) {
    return { kind: 'malformed_calldata', selector: clean.slice(0, 10) };
  }
  const selector = clean.slice(0, 10);
  const argsHex = clean.slice(10);

  const readAddressWord = (wordIndex) => {
    const start = wordIndex * 64;
    if (argsHex.length < start + 64) return null;
    return '0x' + argsHex.slice(start + 24, start + 64);
  };
  const readUint256Word = (wordIndex) => {
    const start = wordIndex * 64;
    if (argsHex.length < start + 64) return null;
    return BigInt('0x' + argsHex.slice(start, start + 64));
  };

  // transfer(address to, uint256 amount)
  if (selector === '0xa9059cbb') {
    const recipient = readAddressWord(0);
    const amount = readUint256Word(1);
    if (!recipient || amount === null) return { kind: 'malformed_calldata', selector };
    return { kind: 'erc20_transfer', selector, recipient, amount };
  }

  // transferFrom(address from, address to, uint256 amount)
  if (selector === '0x23b872dd') {
    const from = readAddressWord(0);
    const recipient = readAddressWord(1);
    const amount = readUint256Word(2);
    if (!from || !recipient || amount === null) return { kind: 'malformed_calldata', selector };
    return { kind: 'erc20_transfer_from', selector, from, recipient, amount };
  }

  // approve(address spender, uint256 amount) or increaseAllowance(address spender, uint256 addedValue)
  if (selector === '0x095ea7b3' || selector === '0x39509351') {
    const spender = readAddressWord(0);
    const amount = readUint256Word(1);
    if (!spender || amount === null) return { kind: 'malformed_calldata', selector };
    return {
      kind: 'erc20_approve',
      selector,
      spender,
      amount,
      isUnlimited: amount >= MAX_UINT128
    };
  }

  // setApprovalForAll(address operator, bool approved)
  if (selector === '0xa22cb465') {
    const operator = readAddressWord(0);
    const approvedWord = readUint256Word(1);
    if (!operator || approvedWord === null) return { kind: 'malformed_calldata', selector };
    return {
      kind: 'nft_set_approval_for_all',
      selector,
      operator,
      approved: approvedWord !== 0n
    };
  }

  return { kind: 'unknown_contract_call', selector };
}

async function fetchJsonWithTimeout(url, init, fetchImpl, timeoutMs = 4000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { ...init, signal: controller.signal });
    if (!res.ok) {
      throw new Error(`RPC HTTP ${res.status}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Direct EVM JSON-RPC `eth_call` check against Tether USDt / USDT0 blacklist selectors.
 */
export async function checkEvmBlacklistRpc({
  rpcUrl,
  tokenAddress,
  targetAddress,
  fetchImpl = globalThis.fetch,
  timeoutMs = 4000
}) {
  if (!rpcUrl || typeof fetchImpl !== 'function') {
    return { checked: false, blacklisted: false, reason: 'No EVM rpcUrl configured' };
  }
  const paddedAddr = targetAddress.trim().toLowerCase().replace(/^0x/, '').padStart(64, '0');
  let anySucceeded = false;
  let lastError = null;

  for (const selector of EVM_BLACKLIST_SELECTORS) {
    try {
      const payload = {
        jsonrpc: '2.0',
        id: 1,
        method: 'eth_call',
        params: [
          {
            to: tokenAddress,
            data: `${selector}${paddedAddr}`
          },
          'latest'
        ]
      };
      const json = await fetchJsonWithTimeout(
        rpcUrl,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload)
        },
        fetchImpl,
        timeoutMs
      );
      if (json && typeof json.result === 'string' && json.result.startsWith('0x') && json.result.length >= 66) {
        anySucceeded = true;
        const word = BigInt(json.result);
        if (word === 1n) {
          return { checked: true, blacklisted: true, selector };
        }
      } else if (json && json.error) {
        // Contract likely uses one of the other selectors; continue probing
        lastError = json.error.message || 'eth_call execution reverted';
      }
    } catch (err) {
      lastError = err.message;
      break;
    }
  }

  if (anySucceeded) {
    return { checked: true, blacklisted: false };
  }
  return { checked: false, blacklisted: false, rpcError: lastError || 'No matching blacklist selector responded' };
}

/**
 * Direct TRON HTTP RPC check (`/wallet/triggerconstantcontract`) on TRC-20 USDt `isBlackListed(address)`.
 */
export async function checkTronBlacklistRpc({
  rpcUrl,
  tokenAddress = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  targetAddress,
  fetchImpl = globalThis.fetch,
  timeoutMs = 4000
}) {
  const decodedTarget = decodeTronAddress(targetAddress);
  if (!decodedTarget.valid) {
    return { checked: false, blacklisted: false, invalidAddress: true, reason: decodedTarget.reason };
  }
  const decodedToken = decodeTronAddress(tokenAddress);
  if (!decodedToken.valid) {
    return { checked: false, blacklisted: false, invalidAddress: true, reason: decodedToken.reason };
  }
  if (!rpcUrl || typeof fetchImpl !== 'function') {
    return { checked: false, blacklisted: false, reason: 'No TRON rpcUrl configured' };
  }

  const endpoint = `${rpcUrl.replace(/\/+$/, '')}/wallet/triggerconstantcontract`;
  const parameter = decodedTarget.evmHex.slice(2).padStart(64, '0');

  try {
    const json = await fetchJsonWithTimeout(
      endpoint,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          owner_address: decodedTarget.tronHex,
          contract_address: decodedToken.tronHex,
          function_selector: 'isBlackListed(address)',
          parameter,
          visible: false
        })
      },
      fetchImpl,
      timeoutMs
    );
    const hexWord = json?.constant_result?.[0];
    if (typeof hexWord === 'string' && hexWord.length >= 64) {
      const val = BigInt('0x' + hexWord);
      return { checked: true, blacklisted: val === 1n };
    }
    return {
      checked: false,
      blacklisted: false,
      rpcError: json?.result?.message || 'Unexpected triggerconstantcontract response'
    };
  } catch (err) {
    return { checked: false, blacklisted: false, rpcError: err.message };
  }
}

/**
 * Direct Solana JSON-RPC `getAccountInfo` inspector for SPL Token account freeze state
 * and Token-2022 dangerous mint extensions (`PermanentDelegate`, `TransferHook`,
 * non-zero `TransferFeeConfig`, `DefaultAccountState === Frozen`).
 */
export async function checkSolanaRpcSafety({
  rpcUrl,
  mintAddress,
  recipientOrTokenAccount,
  fetchImpl = globalThis.fetch,
  timeoutMs = 4000
}) {
  if (!rpcUrl || typeof fetchImpl !== 'function') {
    return { checked: false, blocked: false, warnings: [], reasons: [] };
  }

  const fetchAccount = async (pubkey) => {
    const json = await fetchJsonWithTimeout(
      rpcUrl,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'getAccountInfo',
          params: [pubkey, { encoding: 'base64' }]
        })
      },
      fetchImpl,
      timeoutMs
    );
    if (json?.error) {
      throw new Error(json.error.message || 'Solana RPC error');
    }
    return json?.result?.value || null;
  };

  const reasons = [];
  const warnings = [];

  try {
    if (recipientOrTokenAccount) {
      const acc = await fetchAccount(recipientOrTokenAccount);
      if (acc && (acc.owner === SPL_TOKEN_PROGRAM || acc.owner === SPL_TOKEN_2022_PROGRAM)) {
        const b64 = Array.isArray(acc.data) ? acc.data[0] : null;
        if (b64) {
          const buf = Buffer.from(b64, 'base64');
          // Classic SPL / Token-2022 Account layout: byte 108 is AccountState (0=Uninitialized, 1=Initialized, 2=Frozen)
          if (buf.length >= 165 && buf[108] === 2) {
            reasons.push('SOLANA_TOKEN_ACCOUNT_FROZEN: Recipient SPL token account is frozen on-chain');
          }
        }
      }
    }

    if (mintAddress) {
      const mintAcc = await fetchAccount(mintAddress);
      if (mintAcc && mintAcc.owner === SPL_TOKEN_2022_PROGRAM) {
        const b64 = Array.isArray(mintAcc.data) ? mintAcc.data[0] : null;
        if (b64) {
          const buf = Buffer.from(b64, 'base64');
          // Token-2022 extensions start at byte 166 (after 82-byte Mint + padding + AccountType=1 at byte 165)
          let offset = 166;
          while (offset + 4 <= buf.length) {
            const extType = buf.readUInt16LE(offset);
            const extLen = buf.readUInt16LE(offset + 2);
            offset += 4;
            if (extType === 0 && extLen === 0) break;
            if (offset + extLen > buf.length) break;
            const extSlice = buf.subarray(offset, offset + extLen);

            if (extType === EXT_PERMANENT_DELEGATE && extLen >= 36) {
              const hasDelegate = extSlice.readUInt32LE(0) !== 0;
              if (hasDelegate) {
                reasons.push('TOKEN2022_PERMANENT_DELEGATE: Mint allows unilateral token seizure via PermanentDelegate');
              }
            } else if (extType === EXT_TRANSFER_HOOK && extLen >= 64) {
              const programIdBytes = extSlice.subarray(32, 64);
              const nonZero = programIdBytes.some((b) => b !== 0);
              if (nonZero) {
                warnings.push('TOKEN2022_TRANSFER_HOOK: Mint executes custom TransferHook program on every transfer');
              }
            } else if (extType === EXT_DEFAULT_ACCOUNT_STATE && extLen >= 1) {
              if (extSlice[0] === 2) {
                reasons.push('TOKEN2022_DEFAULT_FROZEN: Mint initializes all new token accounts in Frozen state');
              }
            } else if (extType === EXT_TRANSFER_FEE_CONFIG && extLen >= 108) {
              // Newer TransferFee starts at byte 72: epoch(u64) + maxFee(u64) + transferFeeBasisPoints(u16)
              const bps = extSlice.readUInt16LE(72 + 16);
              if (bps > 0) {
                warnings.push(`TOKEN2022_TRANSFER_FEE: Mint deducts ${bps} bps transfer fee`);
              }
            }
            offset += extLen;
          }
        }
      }
    }

    return {
      checked: true,
      blocked: reasons.length > 0,
      reasons,
      warnings
    };
  } catch (err) {
    return {
      checked: false,
      blocked: false,
      reasons: [],
      warnings: [],
      rpcError: err.message
    };
  }
}

function isCanonicalUsdt(blockchain, tokenAddress, customTokens = {}) {
  const chain = String(blockchain || '').toLowerCase();
  const merged = [
    ...(CANONICAL_USDT_CONTRACTS[chain] || []),
    ...(customTokens[chain] || [])
  ];
  if (merged.length === 0) return { knownChain: false, matches: true };
  if (EVM_CHAINS.has(chain)) {
    const norm = String(tokenAddress || '').trim().toLowerCase();
    return {
      knownChain: true,
      matches: merged.some((addr) => addr.toLowerCase() === norm),
      expected: merged
    };
  }
  const norm = String(tokenAddress || '').trim();
  return {
    knownChain: true,
    matches: merged.includes(norm),
    expected: merged
  };
}

/**
 * Core pure-local preflight evaluator for WDK transfers, raw transactions, approvals, and EIP-712 signatures.
 *
 * @param {object} input
 * @param {object} [policy]
 */
export async function preflightWdkOperation(input, policy = {}) {
  const blockchain = String(input.blockchain || policy.blockchain || 'ethereum').toLowerCase();
  const method = String(input.method || 'transfer');
  const reasons = [];
  const warnings = [];
  const checks = {};

  const rpcUrl =
    input.rpcUrl ||
    policy.rpcUrls?.[blockchain] ||
    policy.rpcUrl ||
    null;

  const fetchImpl = policy.fetchImpl ?? globalThis.fetch;
  const failClosedOnRpcError = Boolean(policy.failClosedOnRpcError ?? false);
  const enforceCanonicalUsdt = Boolean(policy.enforceCanonicalUsdt ?? false);
  const knownAddresses = policy.knownAddresses || [];
  const ledger = policy.ledger || null;

  const checkRecipientAndAmount = async ({ token, recipient, amount, sender }) => {
    // 1. Address syntax validation
    if (EVM_CHAINS.has(blockchain)) {
      if (!isValidEvmAddress(recipient)) {
        reasons.push(`INVALID_RECIPIENT_ADDRESS: "${recipient}" is not a valid 20-byte EVM hex address`);
        return;
      }
      if (token && !isValidEvmAddress(token)) {
        reasons.push(`INVALID_TOKEN_ADDRESS: "${token}" is not a valid EVM token contract address`);
        return;
      }
    } else if (blockchain === 'tron') {
      const tr = decodeTronAddress(recipient);
      if (!tr.valid) {
        reasons.push(`INVALID_TRON_RECIPIENT: ${tr.reason}`);
        return;
      }
      if (token) {
        const tk = decodeTronAddress(token);
        if (!tk.valid) {
          reasons.push(`INVALID_TRON_TOKEN: ${tk.reason}`);
          return;
        }
      }
    } else if (blockchain === 'solana') {
      if (!isValidSolanaAddress(recipient)) {
        reasons.push(`INVALID_SOLANA_RECIPIENT: "${recipient}" is not a valid 32-byte Base58 public key`);
        return;
      }
      if (token && !isValidSolanaAddress(token)) {
        reasons.push(`INVALID_SOLANA_MINT: "${token}" is not a valid 32-byte Base58 mint address`);
        return;
      }
    }

    // 2. Explicit blocklist / allowlist
    if (Array.isArray(policy.blockedRecipients)) {
      const hit = policy.blockedRecipients.some((b) =>
        EVM_CHAINS.has(blockchain)
          ? String(b).toLowerCase() === String(recipient).toLowerCase()
          : String(b) === String(recipient)
      );
      if (hit) {
        reasons.push(`BLOCKED_RECIPIENT: Recipient ${recipient} is on local blocklist`);
      }
    }
    if (Array.isArray(policy.allowedRecipients) && policy.allowedRecipients.length > 0) {
      const allowed = policy.allowedRecipients.some((a) =>
        EVM_CHAINS.has(blockchain)
          ? String(a).toLowerCase() === String(recipient).toLowerCase()
          : String(a) === String(recipient)
      );
      if (!allowed) {
        reasons.push(`UNLISTED_RECIPIENT: Recipient ${recipient} is not in allowedRecipients`);
      }
    }

    // 3. Canonical Tether USDt / USDT0 contract verification ("Anti-Flash-USDT")
    if (token) {
      const canon = isCanonicalUsdt(blockchain, token, policy.customTokens);
      checks.canonicalToken = canon;
      if (canon.knownChain && !canon.matches) {
        const msg = `NON_CANONICAL_USDT_TOKEN: Token ${token} does not match official ${blockchain} USDt/USDT0 (${canon.expected.join(', ')})`;
        if (enforceCanonicalUsdt) {
          reasons.push(msg);
        } else {
          warnings.push(msg);
        }
      }
    }

    // 4. Vanity prefix/suffix address-poisoning detection
    const poison = detectAddressPoisoning(recipient, knownAddresses, {
      blockchain,
      prefixLen: policy.poisonPrefixLen ?? 4,
      suffixLen: policy.poisonSuffixLen ?? 4
    });
    checks.addressPoisoning = poison;
    if (poison.poisoned) {
      reasons.push(
        `ADDRESS_POISONING_CLONE: Recipient ${recipient} mimics known counterparty ${poison.matchedKnownAddress} (matching prefix "${poison.matchedPrefix}" & suffix "${poison.matchedSuffix}")`
      );
    }

    // 5. Per-transfer and rolling-window cumulative spend caps
    if (amount !== undefined && amount !== null) {
      const bigAmount = BigInt(amount);
      if (bigAmount < 0n) {
        reasons.push('NEGATIVE_TRANSFER_AMOUNT: Transfer amount cannot be negative');
      }
      if (policy.maxPerTransfer !== undefined && bigAmount > BigInt(policy.maxPerTransfer)) {
        reasons.push(
          `MAX_PER_TRANSFER_EXCEEDED: Amount ${bigAmount} exceeds maxPerTransfer ${BigInt(policy.maxPerTransfer)}`
        );
      }
      if (ledger && policy.maxWindowSpend !== undefined) {
        const tokenKey = token || 'native';
        const currentSpend = ledger.getWindowSpend(blockchain, tokenKey);
        if (currentSpend + bigAmount > BigInt(policy.maxWindowSpend)) {
          reasons.push(
            `ROLLING_WINDOW_CAP_EXCEEDED: Current window spend ${currentSpend} + ${bigAmount} exceeds maxWindowSpend ${BigInt(policy.maxWindowSpend)}`
          );
        }
        checks.windowSpend = {
          current: currentSpend.toString(),
          requested: bigAmount.toString(),
          cap: BigInt(policy.maxWindowSpend).toString()
        };
      }
    }

    // 6. Direct on-chain RPC Blacklist / Freeze checks
    if (token && EVM_CHAINS.has(blockchain)) {
      const recCheck = await checkEvmBlacklistRpc({
        rpcUrl,
        tokenAddress: token,
        targetAddress: recipient,
        fetchImpl,
        timeoutMs: policy.rpcTimeoutMs ?? 4000
      });
      checks.recipientBlacklist = recCheck;
      if (recCheck.blacklisted) {
        reasons.push(`USDT_BLACKLISTED_RECIPIENT: Recipient ${recipient} is blacklisted on ${token} (${recCheck.selector})`);
      } else if (!recCheck.checked && recCheck.rpcError && failClosedOnRpcError) {
        reasons.push(`RPC_UNAVAILABLE_FAIL_CLOSED: ${recCheck.rpcError}`);
      }

      if (sender && isValidEvmAddress(sender)) {
        const sndCheck = await checkEvmBlacklistRpc({
          rpcUrl,
          tokenAddress: token,
          targetAddress: sender,
          fetchImpl,
          timeoutMs: policy.rpcTimeoutMs ?? 4000
        });
        checks.senderBlacklist = sndCheck;
        if (sndCheck.blacklisted) {
          reasons.push(`USDT_BLACKLISTED_SENDER: Sender ${sender} is blacklisted on ${token}`);
        }
      }
    } else if (token && blockchain === 'tron') {
      const trCheck = await checkTronBlacklistRpc({
        rpcUrl,
        tokenAddress: token,
        targetAddress: recipient,
        fetchImpl,
        timeoutMs: policy.rpcTimeoutMs ?? 4000
      });
      checks.recipientBlacklist = trCheck;
      if (trCheck.blacklisted) {
        reasons.push(`TRON_USDT_BLACKLISTED_RECIPIENT: Recipient ${recipient} is blacklisted on TRC-20 ${token}`);
      } else if (!trCheck.checked && trCheck.rpcError && failClosedOnRpcError) {
        reasons.push(`RPC_UNAVAILABLE_FAIL_CLOSED: ${trCheck.rpcError}`);
      }
    } else if (blockchain === 'solana') {
      const solCheck = await checkSolanaRpcSafety({
        rpcUrl,
        mintAddress: token || null,
        recipientOrTokenAccount: recipient,
        fetchImpl,
        timeoutMs: policy.rpcTimeoutMs ?? 4000
      });
      checks.solanaSafety = solCheck;
      if (solCheck.blocked) {
        reasons.push(...solCheck.reasons);
      }
      if (solCheck.warnings?.length) {
        warnings.push(...solCheck.warnings);
      }
      if (!solCheck.checked && solCheck.rpcError && failClosedOnRpcError) {
        reasons.push(`RPC_UNAVAILABLE_FAIL_CLOSED: ${solCheck.rpcError}`);
      }
    }
  };

  if (method === 'transfer') {
    const { token, recipient, amount } = input.params || {};
    await checkRecipientAndAmount({
      token,
      recipient,
      amount,
      sender: input.sender
    });
  } else if (method === 'approve') {
    const { token, spender, amount } = input.params || {};
    const bigAmt = BigInt(amount ?? 0n);
    const blockUnlimited = Boolean(policy.blockUnlimitedApprovals ?? true);
    if (blockUnlimited && bigAmt >= MAX_UINT128) {
      reasons.push(`UNLIMITED_ERC20_APPROVAL: Refusing unbounded approve(${spender}, ${bigAmt})`);
    }
    if (policy.maxApprovalAmount !== undefined && bigAmt > BigInt(policy.maxApprovalAmount)) {
      reasons.push(
        `MAX_APPROVAL_EXCEEDED: Approval ${bigAmt} exceeds maxApprovalAmount ${BigInt(policy.maxApprovalAmount)}`
      );
    }
    if (Array.isArray(policy.allowedSpenders) && policy.allowedSpenders.length > 0) {
      const ok = policy.allowedSpenders.some(
        (s) => String(s).toLowerCase() === String(spender).toLowerCase()
      );
      if (!ok) {
        reasons.push(`UNLISTED_APPROVAL_SPENDER: Spender ${spender} is not in allowedSpenders`);
      }
    }
    if (token) {
      const canon = isCanonicalUsdt(blockchain, token, policy.customTokens);
      if (canon.knownChain && !canon.matches && enforceCanonicalUsdt) {
        reasons.push(`NON_CANONICAL_USDT_TOKEN: Approval target ${token} is not official ${blockchain} USDt/USDT0`);
      }
    }
  } else if (method === 'sendTransaction') {
    // Supports single tx object AND ERC-4337 / EIP-7702 batch tx arrays!
    const txList = Array.isArray(input.params) ? input.params : [input.params || {}];
    checks.decodedBatch = [];

    for (let idx = 0; idx < txList.length; idx++) {
      const tx = txList[idx] || {};
      const to = tx.to || tx.recipient;
      const value = tx.value ?? 0n;

      if (EVM_CHAINS.has(blockchain) && tx.data && tx.data !== '0x') {
        const decoded = decodeEvmCalldata(tx.data);
        checks.decodedBatch.push({ index: idx, to, ...decoded });

        if (decoded.kind === 'malformed_calldata') {
          reasons.push(`MALFORMED_CALLDATA[tx#${idx}]: Truncated or invalid EVM calldata (${decoded.selector})`);
        } else if (decoded.kind === 'erc20_transfer' || decoded.kind === 'erc20_transfer_from') {
          // Catch raw calldata ERC-20 transfer bypasses!
          await checkRecipientAndAmount({
            token: to,
            recipient: decoded.recipient,
            amount: decoded.amount,
            sender: decoded.from || input.sender
          });
        } else if (decoded.kind === 'erc20_approve') {
          const blockUnlimited = Boolean(policy.blockUnlimitedApprovals ?? true);
          if (blockUnlimited && decoded.isUnlimited) {
            reasons.push(
              `CALLDATA_UNLIMITED_APPROVAL[tx#${idx}]: Raw calldata encodes unlimited approve() to ${decoded.spender}`
            );
          }
          if (policy.maxApprovalAmount !== undefined && decoded.amount > BigInt(policy.maxApprovalAmount)) {
            reasons.push(
              `CALLDATA_MAX_APPROVAL_EXCEEDED[tx#${idx}]: Raw calldata approve(${decoded.amount}) exceeds maxApprovalAmount`
            );
          }
          if (Array.isArray(policy.allowedSpenders) && policy.allowedSpenders.length > 0) {
            const ok = policy.allowedSpenders.some(
              (s) => String(s).toLowerCase() === String(decoded.spender).toLowerCase()
            );
            if (!ok) {
              reasons.push(
                `CALLDATA_UNLISTED_SPENDER[tx#${idx}]: Spender ${decoded.spender} is not in allowedSpenders`
              );
            }
          }
        } else if (decoded.kind === 'nft_set_approval_for_all') {
          if (decoded.approved && !policy.allowSetApprovalForAll) {
            reasons.push(
              `CALLDATA_SET_APPROVAL_FOR_ALL[tx#${idx}]: Blocked setApprovalForAll(${decoded.operator}, true) drainer payload`
            );
          }
        } else if (decoded.kind === 'unknown_contract_call') {
          if (policy.blockUnknownCalldata) {
            reasons.push(
              `UNKNOWN_CALLDATA_BLOCKED[tx#${idx}]: Arbitrary contract selector ${decoded.selector} to ${to} blocked by policy`
            );
          } else {
            warnings.push(
              `ARBITRARY_CALLDATA[tx#${idx}]: Unrecognized selector ${decoded.selector} on ${to}`
            );
          }
        }
      } else if (to) {
        await checkRecipientAndAmount({
          token: null,
          recipient: to,
          amount: value,
          sender: input.sender
        });
      }
    }
  } else if (method === 'signTypedData') {
    const td = input.params || {};
    const primaryType = String(td.primaryType || '');
    const allowPermits = Boolean(policy.allowPermitSignatures ?? false);

    if (/permit/i.test(primaryType) && !allowPermits) {
      reasons.push(
        `EIP712_PERMIT_BLOCKED: Off-chain "${primaryType}" signature blocked by default to prevent gasless allowance draining`
      );
    } else if (
      primaryType === 'TransferWithAuthorization' ||
      primaryType === 'ReceiveWithAuthorization'
    ) {
      const token = td.domain?.verifyingContract;
      const recipient = td.message?.to;
      const value = td.message?.value;
      if (recipient) {
        await checkRecipientAndAmount({
          token,
          recipient,
          amount: value,
          sender: td.message?.from || input.sender
        });
      }
    }
  }

  const decision =
    reasons.length > 0
      ? 'BLOCK'
      : warnings.length > 0
        ? 'WARN'
        : 'ALLOW';

  return {
    decision,
    blockchain,
    method,
    reasons,
    warnings,
    checks,
    checkedAt: new Date().toISOString()
  };
}

function extractReservationTargets(method, params) {
  if (method === 'transfer' && params?.amount !== undefined) {
    return [{ tokenKey: params.token || 'native', amount: BigInt(params.amount), recipient: params.recipient }];
  }
  if (method === 'sendTransaction') {
    const list = Array.isArray(params) ? params : [params || {}];
    const out = [];
    for (const tx of list) {
      if (tx?.data && tx.data !== '0x') {
        const d = decodeEvmCalldata(tx.data);
        if (d.kind === 'erc20_transfer' || d.kind === 'erc20_transfer_from') {
          out.push({ tokenKey: tx.to || 'erc20', amount: d.amount, recipient: d.recipient });
        }
      } else if (tx?.value && BigInt(tx.value) > 0n) {
        out.push({ tokenKey: 'native', amount: BigInt(tx.value), recipient: tx.to || tx.recipient });
      }
    }
    return out;
  }
  if (
    method === 'signTypedData' &&
    (params?.primaryType === 'TransferWithAuthorization' ||
      params?.primaryType === 'ReceiveWithAuthorization') &&
    params?.message?.value !== undefined
  ) {
    return [
      {
        tokenKey: params.domain?.verifyingContract || 'eip3009',
        amount: BigInt(params.message.value),
        recipient: params.message.to
      }
    ];
  }
  return [];
}

/**
 * Wraps any Tether WDK account (`WalletAccountEvm`, `WalletAccountEvmErc4337`,
 * `WalletAccountTron`, `WalletAccountSolana`, etc.) with local preflight safety checks.
 *
 * Security invariants:
 * - Never accesses `keyPair`, `seed`, or raw private key buffers.
 * - Preserves `dispose()`, `toReadOnlyAccount()`, and attached WDK protocol getters.
 * - Rolls back rolling-window spend reservations if downstream signing/broadcast fails.
 *
 * @template T
 * @param {T} account
 * @param {object} [options]
 * @returns {T}
 */
export function guardWdkAccount(account, options = {}) {
  if (!account || typeof account !== 'object') {
    throw new TypeError('guardWdkAccount requires a WDK account object');
  }
  if (account.__isWdkPreflightGuarded) {
    return account;
  }

  const blockchain = String(options.blockchain || 'ethereum').toLowerCase();
  const ledger = options.ledger || new RollingSpendLedger({ windowMs: options.windowMs });
  const knownAddresses =
    options.knownAddresses instanceof Set
      ? options.knownAddresses
      : new Set(options.knownAddresses || []);
  const learnRecipients = Boolean(options.learnApprovedRecipients ?? true);
  const strictWarn = Boolean(options.strictWarn ?? false);

  const policy = {
    ...options,
    blockchain,
    ledger,
    knownAddresses
  };

  const INTERCEPTED_METHODS = new Set([
    'transfer',
    'sendTransaction',
    'approve',
    'signTypedData'
  ]);

  return new Proxy(account, {
    get(target, prop, receiver) {
      if (prop === '__isWdkPreflightGuarded') return true;
      if (prop === '__wdkPreflightLedger') return ledger;
      if (prop === '__wdkKnownAddresses') return knownAddresses;
      // Never expose or touch internal keyPair through guard helpers
      const orig = Reflect.get(target, prop, target);

      if (typeof prop === 'string' && INTERCEPTED_METHODS.has(prop) && typeof orig === 'function') {
        return async function guardedWdkWrite(firstArg, ...restArgs) {
          let sender = null;
          if (typeof target.getAddress === 'function') {
            try {
              sender = await target.getAddress();
            } catch {
              sender = null;
            }
          }

          const report = await preflightWdkOperation(
            {
              blockchain,
              method: prop,
              params: firstArg,
              sender
            },
            policy
          );

          if (typeof options.onPreflightReport === 'function') {
            await options.onPreflightReport(report);
          }

          if (report.decision === 'BLOCK' || (strictWarn && report.decision === 'WARN')) {
            const summary = [...report.reasons, ...(strictWarn ? report.warnings : [])].join('; ');
            throw new WdkPreflightViolationError(
              `[WDK Preflight ${report.decision}] ${blockchain}.${prop} blocked: ${summary}`,
              {
                code: report.reasons[0]?.split(':')[0] || 'WDK_PREFLIGHT_WARN_STRICT',
                decision: report.decision,
                blockchain,
                method: prop,
                reasons: report.reasons,
                report
              }
            );
          }

          if (typeof options.confirmBeforeWrite === 'function') {
            const approved = await options.confirmBeforeWrite({
              blockchain,
              method: prop,
              params: firstArg,
              report
            });
            if (!approved) {
              throw new WdkPreflightViolationError(
                `[WDK Preflight BLOCK] User rejected confirmation for ${blockchain}.${prop}`,
                {
                  code: 'USER_CONFIRMATION_REJECTED',
                  decision: 'BLOCK',
                  blockchain,
                  method: prop,
                  reasons: ['USER_CONFIRMATION_REJECTED'],
                  report
                }
              );
            }
          }

          const targets = extractReservationTargets(prop, firstArg);
          const reservations = targets
            .map((t) => ledger.reserve(blockchain, t.tokenKey, t.amount))
            .filter(Boolean);

          try {
            const txResult = await orig.apply(target, [firstArg, ...restArgs]);
            if (learnRecipients) {
              for (const t of targets) {
                if (t.recipient) knownAddresses.add(t.recipient);
              }
            }
            return txResult;
          } catch (err) {
            for (const r of reservations) ledger.rollback(r);
            throw err;
          }
        };
      }

      if (typeof orig === 'function') {
        return orig.bind(target);
      }
      return orig;
    }
  });
}

/**
 * Creates a middleware compatible with `@tetherto/wdk`'s
 * `wdk.registerMiddleware(blockchain, middleware)` hook.
 *
 * @param {object} [options]
 */
export function createWdkPreflightMiddleware(options = {}) {
  const sharedLedger = options.ledger || new RollingSpendLedger({ windowMs: options.windowMs });
  const sharedKnown =
    options.knownAddresses instanceof Set
      ? options.knownAddresses
      : new Set(options.knownAddresses || []);

  const middleware = async (account, context = {}) => {
    const blockchain = context?.blockchain || options.blockchain || 'ethereum';
    return guardWdkAccount(account, {
      ...options,
      blockchain,
      ledger: sharedLedger,
      knownAddresses: sharedKnown
    });
  };

  middleware.ledger = sharedLedger;
  middleware.knownAddresses = sharedKnown;
  return middleware;
}

/**
 * Convenience installer that attaches preflight middleware across multiple
 * chains on a `WDK` instance in a single call.
 *
 * @param {{ registerMiddleware: (blockchain: string, fn: Function) => any }} wdk
 * @param {{ chains?: string[] } & Record<string, any>} [options]
 */
export function installWdkPreflightGuard(wdk, options = {}) {
  if (!wdk || typeof wdk.registerMiddleware !== 'function') {
    throw new TypeError('installWdkPreflightGuard expects a WDK instance with registerMiddleware()');
  }
  const chains = options.chains || [
    'ethereum',
    'arbitrum',
    'polygon',
    'optimism',
    'celo',
    'avalanche',
    'tron',
    'solana'
  ];
  const middleware = createWdkPreflightMiddleware(options);
  for (const chain of chains) {
    wdk.registerMiddleware(chain, middleware);
  }
  return {
    wdk,
    middleware,
    ledger: middleware.ledger,
    knownAddresses: middleware.knownAddresses
  };
}

export default installWdkPreflightGuard;
