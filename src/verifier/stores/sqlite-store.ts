import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { generateId, safeEqualHex, safeEqualString } from '../../shared/crypto.ts';
import type { AllowedMethod, RiskLevel, TransactionState } from '../../shared/types.ts';
import type {
  AttestResult,
  BeginEmailResult,
  CreateTxParams,
  CreateTxResult,
  IssueCredentialResult,
  RedeemResult,
  StateStore,
  TransactionRecord,
} from './types.ts';

const MIGRATION_PATH = path.resolve(import.meta.dirname, '../../../migrations/sqlite/001_init.sql');

interface RawTxRow {
  id: string;
  site_id: string;
  action: string;
  session_ref: string;
  operation_id: string;
  target_ref: string;
  embed_origin: string;
  tx_token_digest: string;
  state: TransactionState;
  allowed_methods: string;
  policy_version: string;
  risk_level: RiskLevel;
  complete_attempts: number;
  expired_reason: string | null;
  created_at_ms: number;
  updated_at_ms: number;
  expires_at_ms: number;
}

function mapTx(row: RawTxRow): TransactionRecord {
  return {
    id: row.id,
    siteId: row.site_id,
    action: row.action,
    sessionRef: row.session_ref,
    operationId: row.operation_id,
    targetRef: row.target_ref,
    embedOrigin: row.embed_origin,
    txTokenDigest: row.tx_token_digest,
    state: row.state,
    allowedMethods: JSON.parse(row.allowed_methods) as AllowedMethod[],
    policyVersion: row.policy_version,
    riskLevel: row.risk_level,
    completeAttempts: row.complete_attempts,
    expiredReason: row.expired_reason ?? undefined,
    createdAtMs: row.created_at_ms,
    updatedAtMs: row.updated_at_ms,
    expiresAtMs: row.expires_at_ms,
  };
}

export class SqliteStateStore implements StateStore {
  private readonly db: DatabaseSync;

  constructor(sqlitePath: string) {
    if (sqlitePath !== ':memory:') {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this.db = new DatabaseSync(sqlitePath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    const schema = fs.readFileSync(MIGRATION_PATH, 'utf8');
    this.db.exec(schema);
  }

  private withImmediateTx<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback errors if connection already rolled back.
      }
      throw err;
    }
  }

  async createTransaction(params: CreateTxParams): Promise<CreateTxResult> {
    return this.withImmediateTx(() => {
      const ledger = this.db
        .prepare('SELECT operation_id FROM hc_verification_ledger WHERE site_id = ? AND operation_id = ?')
        .get(params.siteId, params.operationId) as { operation_id: string } | undefined;
      if (ledger) {
        return { ok: false, code: 'OPERATION_CONFLICT', reason: 'operation_already_redeemed' };
      }

      const existingRows = this.db
        .prepare(
          `SELECT * FROM hc_transactions
           WHERE site_id = ? AND operation_id = ? AND state != 'expired'`,
        )
        .all(params.siteId, params.operationId) as unknown as RawTxRow[];

      for (const row of existingRows) {
        const bindingMatches =
          row.action === params.action &&
          row.session_ref === params.sessionRef &&
          row.target_ref === params.targetRef &&
          row.embed_origin === params.embedOrigin;
        if (!bindingMatches) {
          return { ok: false, code: 'OPERATION_CONFLICT', reason: 'operation_binding_mismatch' };
        }
      }

      // Atomically supersede prior unredeemed transactions and revoke their issued credentials.
      this.db
        .prepare(
          `UPDATE hc_transactions
           SET state = 'expired', expired_reason = 'superseded', updated_at_ms = ?
           WHERE site_id = ? AND operation_id = ? AND state != 'expired'`,
        )
        .run(params.nowMs, params.siteId, params.operationId);

      this.db
        .prepare(
          `UPDATE hc_issued_credentials
           SET revoked = 1, revoked_reason = 'superseded'
           WHERE site_id = ? AND operation_id = ? AND redeemed_at_ms IS NULL AND revoked = 0`,
        )
        .run(params.siteId, params.operationId);

      this.db
        .prepare(
          `INSERT INTO hc_transactions (
            id, site_id, action, session_ref, operation_id, target_ref, embed_origin,
            tx_token_digest, state, allowed_methods, policy_version, risk_level,
            complete_attempts, created_at_ms, updated_at_ms, expires_at_ms
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
        )
        .run(
          params.id,
          params.siteId,
          params.action,
          params.sessionRef,
          params.operationId,
          params.targetRef,
          params.embedOrigin,
          params.txTokenDigest,
          params.state,
          JSON.stringify(params.allowedMethods),
          params.policyVersion,
          params.riskLevel,
          params.nowMs,
          params.nowMs,
          params.expiresAtMs,
        );

      const inserted = this.db
        .prepare('SELECT * FROM hc_transactions WHERE id = ?')
        .get(params.id) as unknown as RawTxRow;
      return { ok: true, record: mapTx(inserted) };
    });
  }

  async getTransactionByDigest(txTokenDigest: string): Promise<TransactionRecord | undefined> {
    const row = this.db
      .prepare('SELECT * FROM hc_transactions WHERE tx_token_digest = ?')
      .get(txTokenDigest) as unknown as RawTxRow | undefined;
    return row ? mapTx(row) : undefined;
  }

  async markTransactionExpired(txId: string, reason: string, nowMs: number): Promise<void> {
    this.withImmediateTx(() => {
      this.db
        .prepare(
          `UPDATE hc_transactions
           SET state = 'expired', expired_reason = ?, updated_at_ms = ?
           WHERE id = ? AND state != 'expired'`,
        )
        .run(reason, nowMs, txId);
    });
  }

  async incrementCompleteAttempt(
    txId: string,
    maxAttempts: number,
    nowMs: number,
  ): Promise<{ allowed: boolean; attempts: number }> {
    return this.withImmediateTx(() => {
      const row = this.db
        .prepare('SELECT complete_attempts FROM hc_transactions WHERE id = ?')
        .get(txId) as { complete_attempts: number } | undefined;
      if (!row) {
        return { allowed: false, attempts: 0 };
      }
      const next = row.complete_attempts + 1;
      if (next > maxAttempts) {
        return { allowed: false, attempts: row.complete_attempts };
      }
      this.db
        .prepare('UPDATE hc_transactions SET complete_attempts = ?, updated_at_ms = ? WHERE id = ?')
        .run(next, nowMs, txId);
      return { allowed: true, attempts: next };
    });
  }

  private insertCredentialLocked(
    tx: RawTxRow,
    credentialId: string,
    tokenDigest: string,
    nowMs: number,
    tokenExpiresAtMs: number,
  ): void {
    this.db
      .prepare(
        `UPDATE hc_transactions
         SET state = 'issued', allowed_methods = '[]', updated_at_ms = ?
         WHERE id = ?`,
      )
      .run(nowMs, tx.id);

    this.db
      .prepare(
        `INSERT INTO hc_issued_credentials (
          id, transaction_id, site_id, action, session_ref, operation_id, target_ref,
          token_digest, issued_at_ms, expires_at_ms, revoked
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
      )
      .run(
        credentialId,
        tx.id,
        tx.site_id,
        tx.action,
        tx.session_ref,
        tx.operation_id,
        tx.target_ref,
        tokenDigest,
        nowMs,
        tokenExpiresAtMs,
      );
  }

  async transitionConfirmation(
    txId: string,
    next:
      | { kind: 'issue'; credentialId: string; tokenDigest: string; tokenExpiresAtMs: number }
      | { kind: 'step_up'; allowedMethods: AllowedMethod[]; nextExpiresAtMs: number },
    nowMs: number,
  ): Promise<IssueCredentialResult> {
    return this.withImmediateTx(() => {
      const tx = this.db
        .prepare('SELECT * FROM hc_transactions WHERE id = ?')
        .get(txId) as unknown as RawTxRow | undefined;
      if (!tx) return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_missing' };
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expires_at_ms)) {
        this.db
          .prepare(`UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = ? WHERE id = ?`)
          .run(nowMs, tx.id);
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'issued') {
        return { ok: false, code: 'RESTART_REQUIRED', reason: 'already_issued' };
      }
      if (tx.state !== 'confirmation_required') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'not_confirmation_required' };
      }
      if (next.kind === 'step_up') {
        this.db
          .prepare(
            `UPDATE hc_transactions
             SET state = 'step_up_required', risk_level = 'high', allowed_methods = ?, expires_at_ms = ?, updated_at_ms = ?
             WHERE id = ?`,
          )
          .run(JSON.stringify(next.allowedMethods), next.nextExpiresAtMs, nowMs, tx.id);
        return { ok: true, expiresAtMs: next.nextExpiresAtMs };
      }
      this.insertCredentialLocked(tx, next.credentialId, next.tokenDigest, nowMs, next.tokenExpiresAtMs);
      return { ok: true, expiresAtMs: next.tokenExpiresAtMs };
    });
  }

  async issueCredentialFromReady(
    txId: string,
    credentialId: string,
    tokenDigest: string,
    nowMs: number,
    tokenExpiresAtMs: number,
  ): Promise<IssueCredentialResult> {
    return this.withImmediateTx(() => {
      const tx = this.db
        .prepare('SELECT * FROM hc_transactions WHERE id = ?')
        .get(txId) as unknown as RawTxRow | undefined;
      if (!tx) return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_missing' };
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expires_at_ms)) {
        this.db
          .prepare(`UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = ? WHERE id = ?`)
          .run(nowMs, tx.id);
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'issued') {
        return { ok: false, code: 'RESTART_REQUIRED', reason: 'already_issued' };
      }
      if (tx.state !== 'ready') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'not_ready' };
      }
      this.insertCredentialLocked(tx, credentialId, tokenDigest, nowMs, tokenExpiresAtMs);
      return { ok: true, expiresAtMs: tokenExpiresAtMs };
    });
  }

  async reserveProviderToken(
    providerDigest: string,
    siteId: string,
    txId: string,
    nowMs: number,
    expiresAtMs: number,
  ): Promise<boolean> {
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare('SELECT transaction_id FROM hc_provider_token_uses WHERE provider_digest = ?')
        .get(providerDigest) as { transaction_id: string } | undefined;
      if (existing) {
        return false;
      }
      this.db
        .prepare(
          `INSERT INTO hc_provider_token_uses (provider_digest, site_id, transaction_id, used_at_ms, expires_at_ms)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(providerDigest, siteId, txId, nowMs, expiresAtMs);
      return true;
    });
  }

  async releaseProviderToken(providerDigest: string, txId: string): Promise<void> {
    this.withImmediateTx(() => {
      this.db
        .prepare('DELETE FROM hc_provider_token_uses WHERE provider_digest = ? AND transaction_id = ?')
        .run(providerDigest, txId);
    });
  }

  async issueCredentialFromProvider(
    txId: string,
    credentialId: string,
    tokenDigest: string,
    _providerDigest: string,
    evidenceId: string,
    nowMs: number,
    tokenExpiresAtMs: number,
  ): Promise<IssueCredentialResult> {
    return this.withImmediateTx(() => {
      const tx = this.db
        .prepare('SELECT * FROM hc_transactions WHERE id = ?')
        .get(txId) as unknown as RawTxRow | undefined;
      if (!tx) return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_missing' };
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expires_at_ms)) {
        this.db
          .prepare(`UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = ? WHERE id = ?`)
          .run(nowMs, tx.id);
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'issued') {
        return { ok: false, code: 'RESTART_REQUIRED', reason: 'already_issued' };
      }
      if (tx.state !== 'step_up_required' && tx.state !== 'pending_email') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'provider_not_expected' };
      }
      const allowed = JSON.parse(tx.allowed_methods) as AllowedMethod[];
      if (!allowed.includes('provider')) {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'provider_not_allowed' };
      }
      this.db
        .prepare(
          `INSERT INTO hc_attestations (id, transaction_id, site_id, method, evidence_id, attested_at_ms)
           VALUES (?, ?, ?, 'provider', ?, ?)`,
        )
        .run(generateId('att'), tx.id, tx.site_id, evidenceId, nowMs);
      this.insertCredentialLocked(tx, credentialId, tokenDigest, nowMs, tokenExpiresAtMs);
      return { ok: true, expiresAtMs: tokenExpiresAtMs };
    });
  }

  async beginPendingEmail(
    txTokenDigest: string,
    siteId: string,
    evidenceId: string,
    nowMs: number,
    pendingExpiresAtMs: number,
  ): Promise<BeginEmailResult> {
    return this.withImmediateTx(() => {
      const tx = this.db
        .prepare('SELECT * FROM hc_transactions WHERE tx_token_digest = ?')
        .get(txTokenDigest) as unknown as RawTxRow | undefined;
      if (!tx || tx.site_id !== siteId) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_not_found' };
      }
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expires_at_ms)) {
        this.db
          .prepare(`UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = ? WHERE id = ?`)
          .run(nowMs, tx.id);
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'pending_email') {
        return { ok: true, state: 'pending_email', expiresAtMs: tx.expires_at_ms, idempotent: true };
      }
      if (tx.state !== 'step_up_required') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'not_step_up_required' };
      }
      const allowed = JSON.parse(tx.allowed_methods) as AllowedMethod[];
      if (!allowed.includes('email')) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'email_not_allowed' };
      }
      this.db
        .prepare(
          `UPDATE hc_transactions
           SET state = 'pending_email', expires_at_ms = ?, updated_at_ms = ?
           WHERE id = ?`,
        )
        .run(pendingExpiresAtMs, nowMs, tx.id);
      void evidenceId;
      return { ok: true, state: 'pending_email', expiresAtMs: pendingExpiresAtMs, idempotent: false };
    });
  }

  async attestEmail(
    txTokenDigest: string,
    siteId: string,
    evidenceId: string,
    nowMs: number,
    claimExpiresAtMs: number,
  ): Promise<AttestResult> {
    return this.withImmediateTx(() => {
      const tx = this.db
        .prepare('SELECT * FROM hc_transactions WHERE tx_token_digest = ?')
        .get(txTokenDigest) as unknown as RawTxRow | undefined;
      if (!tx || tx.site_id !== siteId) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_not_found' };
      }

      const existingAtt = this.db
        .prepare('SELECT transaction_id, evidence_id FROM hc_attestations WHERE transaction_id = ? AND method = ?')
        .get(tx.id, 'email') as { transaction_id: string; evidence_id: string } | undefined;
      if (existingAtt) {
        if (existingAtt.evidence_id === evidenceId) {
          return { ok: true, state: tx.state, idempotent: true };
        }
        return { ok: false, code: 'STATE_CONFLICT', reason: 'already_attested' };
      }

      const reusedEvidence = this.db
        .prepare('SELECT transaction_id FROM hc_attestations WHERE site_id = ? AND method = ? AND evidence_id = ?')
        .get(siteId, 'email', evidenceId) as { transaction_id: string } | undefined;
      if (reusedEvidence) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'evidence_reused' };
      }

      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expires_at_ms)) {
        this.db
          .prepare(`UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = ? WHERE id = ?`)
          .run(nowMs, tx.id);
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state !== 'step_up_required' && tx.state !== 'pending_email') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'attest_state_conflict' };
      }
      const allowed = JSON.parse(tx.allowed_methods) as AllowedMethod[];
      if (!allowed.includes('email')) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'email_not_allowed' };
      }

      this.db
        .prepare(
          `INSERT INTO hc_attestations (id, transaction_id, site_id, method, evidence_id, attested_at_ms)
           VALUES (?, ?, ?, 'email', ?, ?)`,
        )
        .run(generateId('att'), tx.id, siteId, evidenceId, nowMs);

      this.db
        .prepare(
          `UPDATE hc_transactions
           SET state = 'ready', allowed_methods = '["claim"]', expires_at_ms = ?, updated_at_ms = ?
           WHERE id = ?`,
        )
        .run(claimExpiresAtMs, nowMs, tx.id);

      return { ok: true, state: 'ready', idempotent: false };
    });
  }

  async redeemCredential(params: {
    tokenDigest: string;
    siteId: string;
    action: string;
    sessionRef: string;
    operationId: string;
    targetRef: string;
    nowMs: number;
    retryWindowMs: number;
    requireProviderAttestation?: boolean;
  }): Promise<RedeemResult> {
    return this.withImmediateTx(() => {
      // 1. Check durable ledger by (site_id, operation_id) FIRST.
      // Matching retries within retryWindowMs succeed even after credential TTL expires.
      const existingOp = this.db
        .prepare('SELECT * FROM hc_verification_ledger WHERE site_id = ? AND operation_id = ?')
        .get(params.siteId, params.operationId) as
        | {
            action: string;
            session_ref: string;
            target_ref: string;
            token_digest: string;
            transaction_id: string;
            verified_at_ms: number;
            retry_expires_at_ms: number;
          }
        | undefined;

      if (existingOp) {
        const allMatch =
          existingOp.action === params.action &&
          safeEqualString(existingOp.session_ref, params.sessionRef) &&
          safeEqualString(existingOp.target_ref, params.targetRef) &&
          safeEqualHex(existingOp.token_digest, params.tokenDigest);
        if (!allMatch) {
          return { ok: false, code: 'OPERATION_CONFLICT', reason: 'ledger_binding_mismatch' };
        }
        if (params.requireProviderAttestation) {
          const provAtt = this.db
            .prepare(`SELECT id FROM hc_attestations WHERE transaction_id = ? AND method = 'provider'`)
            .get(existingOp.transaction_id) as { id: string } | undefined;
          if (!provAtt) {
            return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_attestation_required' };
          }
        }
        if (params.nowMs < existingOp.retry_expires_at_ms) {
          return { ok: true, verifiedAtMs: existingOp.verified_at_ms, idempotent: true };
        }
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'retry_window_elapsed' };
      }

      // 2. Look up issued credential by token digest.
      const cred = this.db
        .prepare('SELECT * FROM hc_issued_credentials WHERE token_digest = ?')
        .get(params.tokenDigest) as
        | {
            id: string;
            transaction_id: string;
            site_id: string;
            action: string;
            session_ref: string;
            operation_id: string;
            target_ref: string;
            expires_at_ms: number;
            revoked: number;
            redeemed_at_ms: number | null;
          }
        | undefined;

      if (!cred) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'credential_not_found' };
      }

      // Check bindings BEFORE expiry so foreign/mismatched callers cannot probe TTL.
      const bindingMatches =
        cred.site_id === params.siteId &&
        cred.action === params.action &&
        safeEqualString(cred.session_ref, params.sessionRef) &&
        cred.operation_id === params.operationId &&
        safeEqualString(cred.target_ref, params.targetRef);
      if (!bindingMatches) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'binding_mismatch' };
      }

      if (cred.revoked === 1) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'credential_revoked' };
      }
      if (cred.redeemed_at_ms !== null) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'credential_already_redeemed' };
      }
      if (params.requireProviderAttestation) {
        const provAtt = this.db
          .prepare(`SELECT id FROM hc_attestations WHERE transaction_id = ? AND method = 'provider'`)
          .get(cred.transaction_id) as { id: string } | undefined;
        if (!provAtt) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_attestation_required' };
        }
      }
      if (params.nowMs >= cred.expires_at_ms) {
        return { ok: false, code: 'EXPIRED', reason: 'credential_expired' };
      }

      const retryExpiresAtMs = params.nowMs + params.retryWindowMs;
      const updateRes = this.db
        .prepare('UPDATE hc_issued_credentials SET redeemed_at_ms = ? WHERE id = ? AND redeemed_at_ms IS NULL AND revoked = 0')
        .run(params.nowMs, cred.id);
      if (updateRes.changes !== 1) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'concurrent_redeem_conflict' };
      }

      this.db
        .prepare(
          `INSERT INTO hc_verification_ledger (
            site_id, operation_id, action, session_ref, target_ref,
            token_digest, transaction_id, verified_at_ms, retry_expires_at_ms
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          params.siteId,
          params.operationId,
          params.action,
          params.sessionRef,
          params.targetRef,
          params.tokenDigest,
          cred.transaction_id,
          params.nowMs,
          retryExpiresAtMs,
        );

      return { ok: true, verifiedAtMs: params.nowMs, idempotent: false };
    });
  }

  async countActiveTransactions(
    siteId: string,
    scope: 'site' | 'session' | 'target',
    refValue: string,
    nowMs: number,
  ): Promise<number> {
    if (scope === 'site') {
      const row = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM hc_transactions
           WHERE site_id = ? AND state NOT IN ('expired', 'issued') AND expires_at_ms > ?`,
        )
        .get(siteId, nowMs) as { cnt: number };
      return row.cnt;
    }
    const column = scope === 'session' ? 'session_ref' : 'target_ref';
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM hc_transactions
         WHERE site_id = ? AND ${column} = ? AND state NOT IN ('expired', 'issued') AND expires_at_ms > ?`,
      )
      .get(siteId, refValue, nowMs) as { cnt: number };
    return row.cnt;
  }

  async close(): Promise<void> {
    this.db.close();
  }
}
