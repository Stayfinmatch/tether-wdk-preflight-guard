import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  CANONICAL_USDT_CONTRACTS,
  WdkPreflightViolationError,
  RollingSpendLedger,
  decodeTronAddress,
  detectAddressPoisoning,
  decodeEvmCalldata,
  guardWdkAccount,
  createWdkPreflightMiddleware,
  installWdkPreflightGuard
} from '../src/index.mjs';

const ETH_USDT = CANONICAL_USDT_CONTRACTS.ethereum[0];
const ARB_USDT0 = CANONICAL_USDT_CONTRACTS.arbitrum[0];
const TRON_USDT = CANONICAL_USDT_CONTRACTS.tron[0];
const SOL_USDT = CANONICAL_USDT_CONTRACTS.solana[0];

const CLEAN_EVM_RECIPIENT = '0x742C4265F5Ba4F8E0842e2b9EfE66302F7a13B6F';
const BLACKLISTED_EVM_RECIPIENT = '0xdead00000000000000000000000000000000beef';

function makeMockEvmAccount({ failSend = false } = {}) {
  let keyPairAccessed = false;
  const account = {
    get keyPair() {
      keyPairAccessed = true;
      throw new Error('SECURITY_BREACH: guard must never read keyPair');
    },
    async getAddress() {
      return '0x1111111111111111111111111111111111111111';
    },
    async getBalance() {
      return 1_000_000_000_000_000_000n;
    },
    async transfer(params) {
      if (failSend) throw new Error('bundler rejected UserOperation');
      return { hash: '0xtx_transfer_ok', fee: 21000n, params };
    },
    async sendTransaction(tx) {
      if (failSend) throw new Error('rpc broadcast failed');
      return { hash: '0xtx_raw_ok', fee: 42000n, tx };
    },
    async approve(params) {
      return { hash: '0xtx_approve_ok', params };
    },
    async signTypedData(td) {
      return '0xsigned_eip712_ok';
    },
    dispose() {
      return 'disposed';
    },
    wasKeyPairAccessed() {
      return keyPairAccessed;
    }
  };
  return account;
}

test('1. WDK Core registerMiddleware hook wraps accounts automatically and never touches keyPair', async () => {
  const middlewares = [];
  const fakeWdk = {
    registerMiddleware(chain, fn) {
      middlewares.push({ chain, fn });
      return this;
    }
  };

  installWdkPreflightGuard(fakeWdk, {
    chains: ['ethereum', 'tron', 'solana'],
    maxPerTransfer: 250_000_000n
  });
  assert.equal(middlewares.length, 3);

  const rawAcc = makeMockEvmAccount();
  const wrapped = await middlewares[0].fn(rawAcc, { blockchain: 'ethereum', index: 0, path: null });

  assert.equal(await wrapped.getBalance(), 1_000_000_000_000_000_000n);
  const res = await wrapped.transfer({
    token: ETH_USDT,
    recipient: CLEAN_EVM_RECIPIENT,
    amount: 100_000_000n
  });
  assert.equal(res.hash, '0xtx_transfer_ok');
  assert.equal(rawAcc.wasKeyPairAccessed(), false);
  assert.equal(wrapped.dispose(), 'disposed');
});

test('2. Blocks EVM USDt transfer when direct eth_call isBlackListed(address) returns true', async () => {
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const data = body.params[0].data.toLowerCase();
    const isFrozenTarget = data.endsWith(BLACKLISTED_EVM_RECIPIENT.slice(2).toLowerCase());
    return {
      ok: true,
      async json() {
        return {
          jsonrpc: '2.0',
          id: 1,
          result: isFrozenTarget ? '0x' + '0'.repeat(63) + '1' : '0x' + '0'.repeat(64)
        };
      }
    };
  };

  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum',
    rpcUrl: 'https://eth.drpc.org',
    fetchImpl: mockFetch
  });

  await assert.rejects(
    () =>
      acc.transfer({
        token: ETH_USDT,
        recipient: BLACKLISTED_EVM_RECIPIENT,
        amount: 50_000_000n
      }),
    (err) => {
      assert.ok(err instanceof WdkPreflightViolationError);
      assert.equal(err.code, 'USDT_BLACKLISTED_RECIPIENT');
      return true;
    }
  );
});

test('3. Probes fallback USDT0 isBlacklisted(address) (0xfe575a87) on Arbitrum when 0xe47d6060 reverts', async () => {
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const calldata = body.params[0].data.toLowerCase();
    if (calldata.startsWith('0xe47d6060') || calldata.startsWith('0x59bf1abe')) {
      return {
        ok: true,
        async json() {
          return { jsonrpc: '2.0', id: 1, error: { code: 3, message: 'execution reverted' } };
        }
      };
    }
    const hit = calldata.endsWith(BLACKLISTED_EVM_RECIPIENT.slice(2).toLowerCase());
    return {
      ok: true,
      async json() {
        return {
          jsonrpc: '2.0',
          id: 1,
          result: hit ? '0x' + '0'.repeat(63) + '1' : '0x' + '0'.repeat(64)
        };
      }
    };
  };

  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'arbitrum',
    rpcUrl: 'https://arb1.arbitrum.io/rpc',
    fetchImpl: mockFetch
  });

  await assert.rejects(
    () =>
      acc.transfer({
        token: ARB_USDT0,
        recipient: BLACKLISTED_EVM_RECIPIENT,
        amount: 10_000_000n
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'USDT_BLACKLISTED_RECIPIENT'
  );
});

test('4. Validates TRON Base58Check SHA-256 checksum and blocks TRC-20 blacklisted recipient via triggerconstantcontract', async () => {
  const validTron = decodeTronAddress(TRON_USDT);
  assert.equal(validTron.valid, true);
  assert.equal(validTron.tronHex.startsWith('41'), true);

  // Tamper last char checksum -> must fail Base58Check validation
  const badTron = decodeTronAddress('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6s');
  assert.equal(badTron.valid, false);

  const mockTronFetch = async (url, init) => {
    assert.ok(url.endsWith('/wallet/triggerconstantcontract'));
    const body = JSON.parse(init.body);
    assert.equal(body.function_selector, 'isBlackListed(address)');
    return {
      ok: true,
      async json() {
        return { constant_result: ['0'.repeat(63) + '1'] };
      }
    };
  };

  const tronAcc = guardWdkAccount(
    {
      async getAddress() {
        return TRON_USDT;
      },
      async transfer() {
        return { hash: 'tron_ok' };
      }
    },
    {
      blockchain: 'tron',
      rpcUrl: 'https://api.trongrid.io',
      fetchImpl: mockTronFetch
    }
  );

  await assert.rejects(
    () =>
      tronAcc.transfer({
        token: TRON_USDT,
        recipient: TRON_USDT,
        amount: 25_000_000n
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'TRON_USDT_BLACKLISTED_RECIPIENT'
  );
});

test('5. Blocks Solana frozen SPL token account (byte[108] === 2) and Token-2022 PermanentDelegate mint', async () => {
  // Build synthetic 165-byte SPL token account with state byte [108] = 2 (Frozen)
  const frozenSplBuf = Buffer.alloc(165, 0);
  frozenSplBuf[108] = 2;

  // Build synthetic Token-2022 Mint with PermanentDelegate TLV extension (type=12, len=36, option=1)
  const mint2022Buf = Buffer.alloc(166 + 4 + 36, 0);
  mint2022Buf[165] = 1; // AccountType::Mint
  mint2022Buf.writeUInt16LE(12, 166); // EXT_PERMANENT_DELEGATE
  mint2022Buf.writeUInt16LE(36, 168);
  mint2022Buf.writeUInt32LE(1, 170); // COption::Some
  mint2022Buf.fill(0xaa, 174, 206);

  const mockSolFetch = async (_url, init) => {
    const pubkey = JSON.parse(init.body).params[0];
    if (pubkey === SOL_USDT) {
      return {
        ok: true,
        async json() {
          return {
            result: {
              value: {
                owner: 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb',
                data: [mint2022Buf.toString('base64'), 'base64']
              }
            }
          };
        }
      };
    }
    return {
      ok: true,
      async json() {
        return {
          result: {
            value: {
              owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
              data: [frozenSplBuf.toString('base64'), 'base64']
            }
          }
        };
      }
    };
  };

  const solAcc = guardWdkAccount(
    {
      async transfer() {
        return { hash: 'sol_ok' };
      }
    },
    {
      blockchain: 'solana',
      rpcUrl: 'https://api.mainnet-beta.solana.com',
      fetchImpl: mockSolFetch
    }
  );

  await assert.rejects(
    () =>
      solAcc.transfer({
        token: SOL_USDT,
        recipient: '4GhPjVaGdArELrHXrVRFNAHSJUiNc4ATM7bhb2gA1Z1p',
        amount: 5_000_000n
      }),
    (err) => {
      assert.ok(err instanceof WdkPreflightViolationError);
      assert.ok(err.reasons.some((r) => r.startsWith('SOLANA_TOKEN_ACCOUNT_FROZEN')));
      assert.ok(err.reasons.some((r) => r.startsWith('TOKEN2022_PERMANENT_DELEGATE')));
      return true;
    }
  );
});

test('6. Blocks counterfeit "Flash USDT" contracts when enforceCanonicalUsdt is enabled', async () => {
  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum',
    enforceCanonicalUsdt: true
  });

  const fakeFlashUsdt = '0x2222222222222222222222222222222222222222';
  await assert.rejects(
    () =>
      acc.transfer({
        token: fakeFlashUsdt,
        recipient: CLEAN_EVM_RECIPIENT,
        amount: 1_000_000n
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'NON_CANONICAL_USDT_TOKEN'
  );
});

test('7. Catches raw sendTransaction calldata ERC-20 transfer(address,uint256) trying to bypass transfer() spend caps', async () => {
  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum',
    maxPerTransfer: 100_000_000n // 100 USDt cap
  });

  // Encode raw ERC-20 transfer(CLEAN_EVM_RECIPIENT, 900_000_000n) calldata
  const selector = '0xa9059cbb';
  const paddedTo = CLEAN_EVM_RECIPIENT.slice(2).toLowerCase().padStart(64, '0');
  const paddedAmt = 900_000_000n.toString(16).padStart(64, '0');
  const calldata = `${selector}${paddedTo}${paddedAmt}`;

  await assert.rejects(
    () =>
      acc.sendTransaction({
        to: ETH_USDT,
        value: 0n,
        data: calldata
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'MAX_PER_TRANSFER_EXCEEDED'
  );
});

test('8. Blocks ERC-4337 batch sendTransaction([...]) containing unlimited approve(MAX_UINT256) or setApprovalForAll drainer', async () => {
  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum'
  });

  const drainer = '0xbad000000000000000000000000000000000bad0';
  const unlimitedApproveData =
    '0x095ea7b3' + drainer.slice(2).padStart(64, '0') + 'f'.repeat(64);
  const setApprovalForAllData =
    '0xa22cb465' + drainer.slice(2).padStart(64, '0') + '0'.repeat(63) + '1';

  await assert.rejects(
    () =>
      acc.sendTransaction([
        { to: CLEAN_EVM_RECIPIENT, value: 0n, data: '0x' },
        { to: ETH_USDT, value: 0n, data: unlimitedApproveData },
        { to: ETH_USDT, value: 0n, data: setApprovalForAllData }
      ]),
    (err) => {
      assert.ok(err instanceof WdkPreflightViolationError);
      assert.ok(err.reasons.some((r) => r.startsWith('CALLDATA_UNLIMITED_APPROVAL[tx#1]')));
      assert.ok(err.reasons.some((r) => r.startsWith('CALLDATA_SET_APPROVAL_FOR_ALL[tx#2]')));
      return true;
    }
  );
});

test('9. Blocks EIP-712 Permit drainer signatures while enforcing spend limits on EIP-3009 TransferWithAuthorization', async () => {
  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum',
    maxPerTransfer: 50_000_000n
  });

  await assert.rejects(
    () =>
      acc.signTypedData({
        primaryType: 'Permit',
        domain: { verifyingContract: ETH_USDT },
        message: { spender: CLEAN_EVM_RECIPIENT, value: '999999999999' }
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'EIP712_PERMIT_BLOCKED'
  );

  // Valid EIP-3009 under cap succeeds
  const sig = await acc.signTypedData({
    primaryType: 'TransferWithAuthorization',
    domain: { verifyingContract: ETH_USDT },
    message: { to: CLEAN_EVM_RECIPIENT, value: 25_000_000n }
  });
  assert.equal(sig, '0xsigned_eip712_ok');

  // EIP-3009 above cap is blocked
  await assert.rejects(
    () =>
      acc.signTypedData({
        primaryType: 'TransferWithAuthorization',
        domain: { verifyingContract: ETH_USDT },
        message: { to: CLEAN_EVM_RECIPIENT, value: 75_000_000n }
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'MAX_PER_TRANSFER_EXCEEDED'
  );
});

test('10. Auto-learns legitimate session recipients and blocks vanity prefix/suffix dust-poisoning clones', async () => {
  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum'
  });

  // Legitimate first payment to supplier
  await acc.transfer({
    token: ETH_USDT,
    recipient: '0xAbCd11112222333344445555666677778888Ef12',
    amount: 10_000_000n
  });

  // Exact repeat to same supplier is allowed
  await acc.transfer({
    token: ETH_USDT,
    recipient: '0xAbCd11112222333344445555666677778888Ef12',
    amount: 10_000_000n
  });

  // Attacker drops zero-value dust from 0xAbCd...9999...Ef12 -> BLOCKED!
  await assert.rejects(
    () =>
      acc.transfer({
        token: ETH_USDT,
        recipient: '0xAbCd99999999999999999999999999999999Ef12',
        amount: 10_000_000n
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'ADDRESS_POISONING_CLONE'
  );
});

test('11. Enforces rolling 24h cumulative spend cap and rolls back reservation if downstream broadcast throws', async () => {
  const ledger = new RollingSpendLedger();
  const okAcc = guardWdkAccount(makeMockEvmAccount({ failSend: false }), {
    blockchain: 'ethereum',
    ledger,
    maxWindowSpend: 100_000_000n // 100 USDt total window
  });

  await okAcc.transfer({
    token: ETH_USDT,
    recipient: CLEAN_EVM_RECIPIENT,
    amount: 60_000_000n
  });
  assert.equal(ledger.getWindowSpend('ethereum', ETH_USDT), 60_000_000n);

  // Downstream send failure must roll back the 30 USDt reservation!
  const failingAcc = guardWdkAccount(makeMockEvmAccount({ failSend: true }), {
    blockchain: 'ethereum',
    ledger,
    maxWindowSpend: 100_000_000n
  });
  await assert.rejects(() =>
    failingAcc.transfer({
      token: ETH_USDT,
      recipient: CLEAN_EVM_RECIPIENT,
      amount: 30_000_000n
    })
  );
  assert.equal(ledger.getWindowSpend('ethereum', ETH_USDT), 60_000_000n);

  // Attempt 50 USDt (60 + 50 = 110 > 100) -> BLOCKED by rolling cap!
  await assert.rejects(
    () =>
      okAcc.transfer({
        token: ETH_USDT,
        recipient: CLEAN_EVM_RECIPIENT,
        amount: 50_000_000n
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'ROLLING_WINDOW_CAP_EXCEEDED'
  );

  // Remaining 40 USDt fits exactly (60 + 40 = 100) -> ALLOWED!
  await okAcc.transfer({
    token: ETH_USDT,
    recipient: CLEAN_EVM_RECIPIENT,
    amount: 40_000_000n
  });
  assert.equal(ledger.getWindowSpend('ethereum', ETH_USDT), 100_000_000n);
});

test('12. Supports human-in-the-loop confirmBeforeWrite callback recommended by WDK agent guidelines', async () => {
  const acc = guardWdkAccount(makeMockEvmAccount(), {
    blockchain: 'ethereum',
    confirmBeforeWrite: async ({ method, report }) => {
      assert.equal(method, 'transfer');
      assert.equal(report.decision, 'ALLOW');
      return false; // Simulate user clicking Reject
    }
  });

  await assert.rejects(
    () =>
      acc.transfer({
        token: ETH_USDT,
        recipient: CLEAN_EVM_RECIPIENT,
        amount: 1_000_000n
      }),
    (err) => err instanceof WdkPreflightViolationError && err.code === 'USER_CONFIRMATION_REJECTED'
  );
});
