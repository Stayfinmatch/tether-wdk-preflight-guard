# tether-wdk-preflight-guard

Local-first, zero-dependency pre-execution security middleware for **Tether WDK (`@tetherto/wdk`)** accounts across **EVM (EOA, ERC-4337, EIP-7702), TRON, and Solana**.

Plugs directly into `@tetherto/wdk`'s `wdk.registerMiddleware(blockchain, middleware)` hook (or wraps standalone `@tetherto/wdk-wallet-*` accounts) to inspect transfers, raw calldata, batch UserOperations, approvals, and EIP-712 signatures **locally via chain RPC before signing** — with zero external SaaS/API calls, zero runtime npm dependencies, and zero access to `keyPair` or seed buffers.

## Why This Exists

Autonomous AI agents (QVAC, MCP toolkits, treasury scripts) and non-custodial wallets built on Tether WDK control irreversible stablecoin transfers. While `@tetherto/wdk-policies` enforces declarative method rules, agents still face five on-chain failure modes right before broadcast:

1. **On-chain `USD₮` / `USD₮0` issuer blacklists & frozen SPL accounts**: Sending to a blacklisted `USD₮` address on Ethereum/TRON/Arbitrum/Celo or a frozen SPL token account reverts batch payouts or traps funds.
2. **Counterfeit "Flash USDT" contracts**: Fake ERC-20/TRC-20/SPL tokens mimicking the `USDT` symbol with non-canonical contract addresses.
3. **Raw calldata & ERC-4337 batch bypasses (`sendTransaction`)**: As noted in the official WDK security guide, `account.sendTransaction({ to, data })` (and ERC-4337 batch arrays `sendTransaction([tx1, tx2])`) can execute arbitrary `transfer()`, `approve(MAX_UINT256)`, or `setApprovalForAll(operator, true)` drainers that naive `account.transfer()` wrappers miss.
4. **Vanity prefix/suffix address-poisoning clones**: Zero-value dust transfers injecting lookalike addresses matching the first 4 and last 4 characters of a trusted supplier in wallet history.
5. **Gasless EIP-712 `Permit` drainers & runaway agent loops**: Blind off-chain `Permit` signatures or unthrottled cumulative spend across repeated tool calls.

## Installation

```bash
npm install tether-wdk-preflight-guard
```

## Quick Start with `@tetherto/wdk`

```js
import WDK from '@tetherto/wdk'
import WalletManagerEvm from '@tetherto/wdk-wallet-evm'
import WalletManagerTron from '@tetherto/wdk-wallet-tron'
import WalletManagerSolana from '@tetherto/wdk-wallet-solana'
import {
  installWdkPreflightGuard,
  CANONICAL_USDT_CONTRACTS,
  WdkPreflightViolationError
} from 'tether-wdk-preflight-guard'

const wdk = new WDK(process.env.WDK_SEED_PHRASE)
  .registerWallet('ethereum', WalletManagerEvm, { provider: 'https://eth.drpc.org' })
  .registerWallet('tron', WalletManagerTron, { provider: 'https://api.trongrid.io' })
  .registerWallet('solana', WalletManagerSolana, { rpcUrl: 'https://api.mainnet-beta.solana.com' })

// Attach preflight checks across all registered chains via wdk.registerMiddleware()
installWdkPreflightGuard(wdk, {
  chains: ['ethereum', 'tron', 'solana'],
  rpcUrls: {
    ethereum: 'https://eth.drpc.org',
    tron: 'https://api.trongrid.io',
    solana: 'https://api.mainnet-beta.solana.com'
  },
  enforceCanonicalUsdt: true,        // Reject counterfeit "Flash USDT" token addresses
  maxPerTransfer: 500_000_000n,      // 500 USDt per transfer (6 decimals)
  maxWindowSpend: 2_000_000_000n,    // 2,000 USDt rolling 24h cap (auto-rollbacks on tx failure)
  blockUnlimitedApprovals: true      // Block MAX_UINT256 approve() in approve() & sendTransaction()
})

const ethAccount = await wdk.getAccount('ethereum', 0)

try {
  const tx = await ethAccount.transfer({
    token: CANONICAL_USDT_CONTRACTS.ethereum[0],
    recipient: '0x742C4265F5Ba4F8E0842e2b9EfE66302F7a13B6F',
    amount: 25_000_000n // 25 USDt
  })
  console.log('Broadcast hash:', tx.hash)
} catch (err) {
  if (err instanceof WdkPreflightViolationError) {
    console.error('Blocked before signing:', err.code, err.reasons)
  }
} finally {
  wdk.dispose()
}
```

## Standalone Account Wrapping (Without `WDK` Core)

You can wrap any single-chain WDK account (`WalletAccountEvm`, `WalletAccountEvmErc4337`, `WalletAccountEvm7702Gasless`, `WalletAccountTron`, `WalletAccountSolana`) directly:

```js
import WalletManagerEvm from '@tetherto/wdk-wallet-evm'
import { guardWdkAccount } from 'tether-wdk-preflight-guard'

const manager = new WalletManagerEvm(process.env.WDK_SEED_PHRASE, {
  provider: 'https://arb1.arbitrum.io/rpc'
})
const rawAccount = await manager.getAccount(0)

const account = guardWdkAccount(rawAccount, {
  blockchain: 'arbitrum',
  rpcUrl: 'https://arb1.arbitrum.io/rpc',
  enforceCanonicalUsdt: true,
  maxPerTransfer: 100_000_000n,
  confirmBeforeWrite: async ({ blockchain, method, report }) => {
    // Optional human-in-the-loop gate for QVAC / MCP agents
    console.log('Preflight passed:', blockchain, method, report.decision)
    return true
  }
})
```

## What Is Checked Locally Before Signing

| Check | Chains | Mechanism |
| :--- | :--- | :--- |
| **Canonical `USD₮` / `USD₮0` Pinning** | Ethereum, Arbitrum, Polygon, Optimism, Celo, Avalanche, TRON, Solana | Compares `token` against pinned official Tether deployments (`CANONICAL_USDT_CONTRACTS`) to block counterfeit "Flash USDT" tokens |
| **On-Chain Blacklist / Freeze Inspection** | EVM, TRON, Solana | Direct `eth_call` (`0xe47d6060`, `0x59bf1abe`, `0xfe575a87`), TronGrid `/wallet/triggerconstantcontract` (`isBlackListed(address)` with local SHA-256 Base58Check decode), and Solana `getAccountInfo` (`state === 2` Frozen) |
| **Solana Token-2022 Extension Audit** | Solana | Parses TLV mint extensions at byte offset `166` for `PermanentDelegate`, `DefaultAccountState === Frozen`, `TransferHook`, and non-zero `TransferFeeConfig` |
| **Raw Calldata & ERC-4337 Batch Decoding** | EVM, ERC-4337, EIP-7702 | Decodes `0xa9059cbb` (`transfer`), `0x23b872dd` (`transferFrom`), `0x095ea7b3` (`approve`), `0x39509351` (`increaseAllowance`), and `0xa22cb465` (`setApprovalForAll`) across single and batched `sendTransaction([...])` calls |
| **EIP-712 Signature Guard** | EVM | Blocks off-chain `Permit` drainer signatures by default while enforcing recipient & spend limits on EIP-3009 `TransferWithAuthorization` |
| **Vanity Address-Poisoning Detection** | EVM, TRON, Solana | Auto-learns legitimate session recipients and blocks lookalike clones matching first 4 + last 4 chars with mutated middle bytes |
| **Rolling-Window `BigInt` Spend Caps** | All chains | Enforces `maxPerTransfer` and `maxWindowSpend` in exact base units, rolling back reservations if downstream broadcast throws |

## Security & Privacy Guarantees

- **Zero External Telemetry or SaaS Dependency**: Only talks to the blockchain RPC URLs you configure.
- **Zero Key Material Exposure**: Uses a non-invasive `Proxy` over WDK account methods; never reads `keyPair`, `seed`, or signer buffers, and preserves `dispose()` memory wiping.
- **Zero Runtime Dependencies**: Pure Node.js 18+ ES module using only `node:crypto` for TRON Base58Check SHA-256 checksum validation.

## Running Tests

```bash
npm test
```

## License

MIT
