export type PreflightDecision = 'ALLOW' | 'WARN' | 'BLOCK';

export interface PreflightReport {
  decision: PreflightDecision;
  blockchain: string;
  method: string;
  reasons: string[];
  warnings: string[];
  checks: Record<string, unknown>;
  checkedAt: string;
}

export interface WdkPreflightOptions {
  blockchain?: string;
  chains?: string[];
  rpcUrl?: string;
  rpcUrls?: Record<string, string>;
  rpcTimeoutMs?: number;
  failClosedOnRpcError?: boolean;
  enforceCanonicalUsdt?: boolean;
  customTokens?: Record<string, string[]>;
  maxPerTransfer?: bigint | number | string;
  maxWindowSpend?: bigint | number | string;
  windowMs?: number;
  blockUnlimitedApprovals?: boolean;
  maxApprovalAmount?: bigint | number | string;
  allowedSpenders?: string[];
  allowSetApprovalForAll?: boolean;
  blockUnknownCalldata?: boolean;
  allowPermitSignatures?: boolean;
  allowedRecipients?: string[];
  blockedRecipients?: string[];
  knownAddresses?: Iterable<string>;
  learnApprovedRecipients?: boolean;
  poisonPrefixLen?: number;
  poisonSuffixLen?: number;
  strictWarn?: boolean;
  ledger?: RollingSpendLedger;
  fetchImpl?: typeof fetch;
  onPreflightReport?: (report: PreflightReport) => void | Promise<void>;
  confirmBeforeWrite?: (ctx: {
    blockchain: string;
    method: string;
    params: unknown;
    report: PreflightReport;
  }) => boolean | Promise<boolean>;
}

export declare const CANONICAL_USDT_CONTRACTS: Readonly<Record<string, readonly string[]>>;
export declare const EVM_CHAINS: Set<string>;

export declare class WdkPreflightViolationError extends Error {
  code: string;
  decision: PreflightDecision;
  blockchain: string;
  method: string;
  reasons: string[];
  report: PreflightReport | null;
  constructor(message: string, details?: Record<string, unknown>);
}

export declare class RollingSpendLedger {
  windowMs: number;
  constructor(opts?: { windowMs?: number });
  getWindowSpend(blockchain: string, tokenKey: string, now?: number): bigint;
  reserve(blockchain: string, tokenKey: string, amount: bigint | number, now?: number): { key: string; id: string } | null;
  rollback(reservation: { key: string; id: string } | null): void;
}

export declare function decodeBase58(input: string): Uint8Array;
export declare function decodeTronAddress(address: string): {
  valid: boolean;
  tronHex?: string;
  evmHex?: string;
  reason?: string;
};
export declare function isValidEvmAddress(address: string): boolean;
export declare function isValidSolanaAddress(address: string): boolean;
export declare function detectAddressPoisoning(
  recipient: string,
  knownAddresses: Iterable<string>,
  opts?: { blockchain?: string; prefixLen?: number; suffixLen?: number }
): {
  poisoned: boolean;
  exactMatch?: string;
  matchedKnownAddress?: string;
  matchedPrefix?: string;
  matchedSuffix?: string;
};
export declare function decodeEvmCalldata(data: string): {
  kind:
    | 'native_transfer'
    | 'malformed_calldata'
    | 'erc20_transfer'
    | 'erc20_transfer_from'
    | 'erc20_approve'
    | 'nft_set_approval_for_all'
    | 'unknown_contract_call';
  selector: string;
  recipient?: string;
  from?: string;
  spender?: string;
  operator?: string;
  amount?: bigint;
  isUnlimited?: boolean;
  approved?: boolean;
};

export declare function preflightWdkOperation(
  input: {
    blockchain?: string;
    method: string;
    params: unknown;
    sender?: string | null;
    rpcUrl?: string;
  },
  policy?: WdkPreflightOptions
): Promise<PreflightReport>;

export declare function guardWdkAccount<T extends object>(
  account: T,
  options?: WdkPreflightOptions
): T;

export declare function createWdkPreflightMiddleware(
  options?: WdkPreflightOptions
): ((account: any, context?: { blockchain?: string; index?: number; path?: string | null }) => Promise<any>) & {
  ledger: RollingSpendLedger;
  knownAddresses: Set<string>;
};

export declare function installWdkPreflightGuard<TWdk extends { registerMiddleware: (blockchain: string, fn: any) => any }>(
  wdk: TWdk,
  options?: WdkPreflightOptions
): {
  wdk: TWdk;
  middleware: ReturnType<typeof createWdkPreflightMiddleware>;
  ledger: RollingSpendLedger;
  knownAddresses: Set<string>;
};

export default installWdkPreflightGuard;
