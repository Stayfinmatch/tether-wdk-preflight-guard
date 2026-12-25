/**
 * Runnable demo showing how `tether-wdk-preflight-guard` plugs into
 * `@tetherto/wdk` via `wdk.registerMiddleware(blockchain, middleware)`.
 *
 * Run locally: `node examples/wdk-middleware-demo.mjs`
 */
import {
  installWdkPreflightGuard,
  CANONICAL_USDT_CONTRACTS,
  WdkPreflightViolationError
} from '../src/index.mjs';

// Minimal stand-in mimicking @tetherto/wdk's registerMiddleware + getAccount lifecycle
class DemoWdkCore {
  constructor() {
    this.middlewares = new Map();
  }
  registerMiddleware(blockchain, fn) {
    const list = this.middlewares.get(blockchain) || [];
    list.push(fn);
    this.middlewares.set(blockchain, list);
    return this;
  }
  async getAccount(blockchain, index = 0) {
    let account = {
      async getAddress() {
        return '0x1111111111111111111111111111111111111111';
      },
      async transfer({ token, recipient, amount }) {
        return { hash: '0xdemo_tx_hash', fee: 21000n, token, recipient, amount };
      },
      async sendTransaction(tx) {
        return { hash: '0xdemo_raw_hash', tx };
      }
    };
    for (const mw of this.middlewares.get(blockchain) || []) {
      account = (await mw(account, { blockchain, index, path: null })) || account;
    }
    return account;
  }
}

async function main() {
  const wdk = new DemoWdkCore();

  installWdkPreflightGuard(wdk, {
    chains: ['ethereum'],
    enforceCanonicalUsdt: true,
    maxPerTransfer: 500_000_000n, // 500 USDt (6 decimals)
    maxWindowSpend: 1_000_000_000n, // 1,000 USDt rolling 24h cap
    knownAddresses: ['0x999988887777666655554444333322221111aaaa']
  });

  const ethAccount = await wdk.getAccount('ethereum', 0);

  // 1. Clean 100 USDt transfer passes
  const ok = await ethAccount.transfer({
    token: CANONICAL_USDT_CONTRACTS.ethereum[0],
    recipient: '0x999988887777666655554444333322221111aaaa',
    amount: 100_000_000n
  });
  console.log('[ALLOW] Clean 100 USDt transfer:', ok.hash);

  // 2. Lookalike vanity dust-poisoned recipient is blocked before signing
  try {
    await ethAccount.transfer({
      token: CANONICAL_USDT_CONTRACTS.ethereum[0],
      recipient: '0x999900000000000000000000000000000000aaaa',
      amount: 100_000_000n
    });
  } catch (err) {
    if (err instanceof WdkPreflightViolationError) {
      console.log('[BLOCK] Caught vanity address-poisoning clone:', err.code);
    }
  }
}

main();
