import type {
  AllowedMethod,
  RiskLevel,
  SiteConfig,
  TransactionState,
} from '../shared/types.ts';

export interface TransactionRecord {
  id: string;
  siteId: string;
  action: string;
  sessionRef: string;
  operationId: string;
  targetRef: string;
  embedOrigin: string;
  txTokenDigest: string;
  state: TransactionState;
  allowedMethods: AllowedMethod[];
  policyVersion: string;
  riskLevel: RiskLevel;
  completeAttempts: number;
  expiredReason?: string;
  createdAtMs: number;
  updatedAtMs: number;
  expiresAtMs: number;
}

export interface IssuedCredentialRecord {
  id: string;
  transactionId: string;
  siteId: string;
  action: string;
  sessionRef: string;
  operationId: string;
  targetRef: string;
  tokenDigest: string;
  issuedAtMs: number;
  expiresAtMs: number;
  revoked: boolean;
  revokedReason?: string;
  redeemedAtMs?: number;
}

export interface CreateTxParams {
  id: string;
  siteId: string;
  action: string;
  sessionRef: string;
  operationId: string;
  targetRef: string;
  embedOrigin: string;
  txTokenDigest: string;
  state: TransactionState;
  allowedMethods: AllowedMethod[];
  policyVersion: string;
  riskLevel: RiskLevel;
  nowMs: number;
  expiresAtMs: number;
}

export type CreateTxResult =
  | { ok: true; record: TransactionRecord }
  | { ok: false; code: 'OPERATION_CONFLICT'; reason: string };

export type IssueCredentialResult =
  | { ok: true; expiresAtMs: number }
  | { ok: false; code: 'EXPIRED' | 'STATE_CONFLICT' | 'RESTART_REQUIRED' | 'VERIFICATION_REJECTED'; reason: string };

export type AttestResult =
  | { ok: true; state: TransactionState; idempotent: boolean }
  | { ok: false; code: 'EXPIRED' | 'STATE_CONFLICT' | 'VERIFICATION_REJECTED'; reason: string };

export type BeginEmailResult =
  | { ok: true; state: TransactionState; expiresAtMs: number; idempotent: boolean }
  | { ok: false; code: 'EXPIRED' | 'STATE_CONFLICT' | 'VERIFICATION_REJECTED'; reason: string };

export type RedeemResult =
  | { ok: true; verifiedAtMs: number; idempotent: boolean }
  | { ok: false; code: 'OPERATION_CONFLICT' | 'EXPIRED' | 'VERIFICATION_REJECTED'; reason: string };

export interface StateStore {
  createTransaction(params: CreateTxParams): Promise<CreateTxResult>;
  getTransactionByDigest(txTokenDigest: string): Promise<TransactionRecord | undefined>;
  markTransactionExpired(txId: string, reason: string, nowMs: number): Promise<void>;
  incrementCompleteAttempt(txId: string, maxAttempts: number, nowMs: number): Promise<{ allowed: boolean; attempts: number }>;
  transitionConfirmation(
    txId: string,
    next:
      | { kind: 'issue'; credentialId: string; tokenDigest: string; tokenExpiresAtMs: number }
      | { kind: 'step_up'; allowedMethods: AllowedMethod[]; nextExpiresAtMs: number },
    nowMs: number,
  ): Promise<IssueCredentialResult>;
  issueCredentialFromReady(
    txId: string,
    credentialId: string,
    tokenDigest: string,
    nowMs: number,
    tokenExpiresAtMs: number,
  ): Promise<IssueCredentialResult>;
  reserveProviderToken(
    providerDigest: string,
    siteId: string,
    txId: string,
    nowMs: number,
    expiresAtMs: number,
  ): Promise<boolean>;
  releaseProviderToken(providerDigest: string, txId: string): Promise<void>;
  issueCredentialFromProvider(
    txId: string,
    credentialId: string,
    tokenDigest: string,
    providerDigest: string,
    evidenceId: string,
    nowMs: number,
    tokenExpiresAtMs: number,
  ): Promise<IssueCredentialResult>;
  beginPendingEmail(
    txTokenDigest: string,
    siteId: string,
    evidenceId: string,
    nowMs: number,
    pendingExpiresAtMs: number,
  ): Promise<BeginEmailResult>;
  attestEmail(
    txTokenDigest: string,
    siteId: string,
    evidenceId: string,
    nowMs: number,
    claimExpiresAtMs: number,
  ): Promise<AttestResult>;
  redeemCredential(params: {
    tokenDigest: string;
    siteId: string;
    action: string;
    sessionRef: string;
    operationId: string;
    targetRef: string;
    nowMs: number;
    retryWindowMs: number;
    requireProviderAttestation?: boolean;
  }): Promise<RedeemResult>;
  countActiveTransactions(siteId: string, scope: 'site' | 'session' | 'target', refValue: string, nowMs: number): Promise<number>;
  close(): Promise<void>;
}

export interface RateCheckResult {
  allowed: boolean;
  count: number;
  retryAfterSec: number;
}

export interface RateLimiter {
  check(bucketKey: string, limit: number, windowMs: number, cost?: number): Promise<RateCheckResult>;
  peek(bucketKey: string, limit: number, windowMs: number): Promise<RateCheckResult>;
  close(): Promise<void>;
}

export interface TurnstileVerifyInput {
  secretKey: string;
  verifyUrl: string;
  providerToken: string;
  idempotencyKey: string;
  expectedHostname: string;
  expectedAction: string;
  expectedCdata: string;
  requireCdata?: boolean;
  timeoutMs: number;
}

export type TurnstileVerifyResult =
  | { ok: true }
  | { ok: false; code: 'VERIFICATION_REJECTED' | 'TEMPORARILY_UNAVAILABLE'; reason: string };

export interface TurnstileAdapter {
  verify(input: TurnstileVerifyInput): Promise<TurnstileVerifyResult>;
}

export interface PolicyEvaluation {
  riskLevel: RiskLevel;
  state: 'ready' | 'confirmation_required' | 'step_up_required';
  allowedMethods: AllowedMethod[];
  policyVersion: string;
  reason: string;
}

export interface RateRule {
  scope: string;
  limit: number;
  windowMs: number;
}

export interface PolicyContext {
  site: SiteConfig;
  action: string;
  sessionRef: string;
  targetRef: string;
  networkGroup?: string;
}
