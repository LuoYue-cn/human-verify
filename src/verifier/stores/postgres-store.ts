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
} from '../types.ts';

/**
 * Minimal structural interface matching node-postgres (pg) Pool / Client.
 * Lets production wire PostgreSQL directly without adding local driver dependencies.
 */
export interface PgQueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number | null;
}

export interface PgClient {
  query<T = Record<string, unknown>>(text: string, values?: readonly unknown[]): Promise<PgQueryResult<T>>;
  release(): void;
}

export interface PgPool {
  query<T = Record<string, unknown>>(text: string, values?: readonly unknown[]): Promise<PgQueryResult<T>>;
  connect(): Promise<PgClient>;
  end(): Promise<void>;
}

interface RawPgTx {
  id: string;
  site_id: string;
  action: string;
  session_ref: string;
  operation_id: string;
  target_ref: string;
  embed_origin: string;
  tx_token_digest: string;
  state: TransactionState;
  allowed_methods: AllowedMethod[];
  policy_version: string;
  risk_level: RiskLevel;
  complete_attempts: number;
  expired_reason: string | null;
  created_at_ms: string | number;
  updated_at_ms: string | number;
  expires_at_ms: string | number;
}

function mapPgTx(row: RawPgTx): TransactionRecord {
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
    allowedMethods: row.allowed_methods,
    policyVersion: row.policy_version,
    riskLevel: row.risk_level,
    completeAttempts: Number(row.complete_attempts),
    expiredReason: row.expired_reason ?? undefined,
    createdAtMs: Number(row.created_at_ms),
    updatedAtMs: Number(row.updated_at_ms),
    expiresAtMs: Number(row.expires_at_ms),
  };
}

function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505';
}

export class PostgresStateStore implements StateStore {
  private readonly pool: PgPool;

  constructor(pool: PgPool) {
    this.pool = pool;
  }

  private async withTx<T>(fn: (client: PgClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Ignore rollback failure.
      }
      throw err;
    } finally {
      client.release();
    }
  }

  private async acquireOperationLock(client: PgClient, siteId: string, operationId: string): Promise<void> {
    // Shared advisory lock seed (0) across createTransaction and redeemCredential so restarts serialize with redemption.
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [
      `${siteId}:${operationId}`,
    ]);
  }

  async createTransaction(params: CreateTxParams): Promise<CreateTxResult> {
    return this.withTx(async (client) => {
      await this.acquireOperationLock(client, params.siteId, params.operationId);

      const ledger = await client.query<{ operation_id: string }>(
        'SELECT operation_id FROM hc_verification_ledger WHERE site_id = $1 AND operation_id = $2 FOR UPDATE',
        [params.siteId, params.operationId],
      );
      if (ledger.rows.length > 0) {
        return { ok: false, code: 'OPERATION_CONFLICT', reason: 'operation_already_redeemed' };
      }

      const existing = await client.query<RawPgTx>(
        `SELECT * FROM hc_transactions
         WHERE site_id = $1 AND operation_id = $2 AND state <> 'expired' FOR UPDATE`,
        [params.siteId, params.operationId],
      );
      for (const row of existing.rows) {
        if (
          row.action !== params.action ||
          row.session_ref !== params.sessionRef ||
          row.target_ref !== params.targetRef ||
          row.embed_origin !== params.embedOrigin
        ) {
          return { ok: false, code: 'OPERATION_CONFLICT', reason: 'operation_binding_mismatch' };
        }
      }

      await client.query(
        `UPDATE hc_transactions
         SET state = 'expired', expired_reason = 'superseded', updated_at_ms = $1
         WHERE site_id = $2 AND operation_id = $3 AND state <> 'expired'`,
        [params.nowMs, params.siteId, params.operationId],
      );

      await client.query(
        `UPDATE hc_issued_credentials
         SET revoked = TRUE, revoked_reason = 'superseded'
         WHERE site_id = $1 AND operation_id = $2 AND redeemed_at_ms IS NULL AND revoked = FALSE`,
        [params.siteId, params.operationId],
      );

      const inserted = await client.query<RawPgTx>(
        `INSERT INTO hc_transactions (
          id, site_id, action, session_ref, operation_id, target_ref, embed_origin,
          tx_token_digest, state, allowed_methods, policy_version, risk_level,
          complete_attempts, created_at_ms, updated_at_ms, expires_at_ms
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,0,$13,$13,$14)
        RETURNING *`,
        [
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
          params.expiresAtMs,
        ],
      );
      return { ok: true, record: mapPgTx(inserted.rows[0]) };
    });
  }

  async getTransactionByDigest(txTokenDigest: string): Promise<TransactionRecord | undefined> {
    const res = await this.pool.query<RawPgTx>(
      'SELECT * FROM hc_transactions WHERE tx_token_digest = $1',
      [txTokenDigest],
    );
    return res.rows[0] ? mapPgTx(res.rows[0]) : undefined;
  }

  async markTransactionExpired(txId: string, reason: string, nowMs: number): Promise<void> {
    await this.pool.query(
      `UPDATE hc_transactions
       SET state = 'expired', expired_reason = $1, updated_at_ms = $2
       WHERE id = $3 AND state <> 'expired'`,
      [reason, nowMs, txId],
    );
  }

  async incrementCompleteAttempt(
    txId: string,
    maxAttempts: number,
    nowMs: number,
  ): Promise<{ allowed: boolean; attempts: number }> {
    return this.withTx(async (client) => {
      const res = await client.query<{ complete_attempts: number }>(
        'SELECT complete_attempts FROM hc_transactions WHERE id = $1 FOR UPDATE',
        [txId],
      );
      if (res.rows.length === 0) return { allowed: false, attempts: 0 };
      const current = Number(res.rows[0].complete_attempts);
      if (current + 1 > maxAttempts) return { allowed: false, attempts: current };
      await client.query(
        'UPDATE hc_transactions SET complete_attempts = $1, updated_at_ms = $2 WHERE id = $3',
        [current + 1, nowMs, txId],
      );
      return { allowed: true, attempts: current + 1 };
    });
  }

  private async insertCredential(
    client: PgClient,
    tx: RawPgTx,
    credentialId: string,
    tokenDigest: string,
    nowMs: number,
    tokenExpiresAtMs: number,
  ): Promise<void> {
    await client.query(
      `UPDATE hc_transactions
       SET state = 'issued', allowed_methods = '[]'::jsonb, updated_at_ms = $1
       WHERE id = $2`,
      [nowMs, tx.id],
    );
    await client.query(
      `INSERT INTO hc_issued_credentials (
        id, transaction_id, site_id, action, session_ref, operation_id, target_ref,
        token_digest, issued_at_ms, expires_at_ms, revoked
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,FALSE)`,
      [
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
      ],
    );
  }

  async transitionConfirmation(
    txId: string,
    next:
      | { kind: 'issue'; credentialId: string; tokenDigest: string; tokenExpiresAtMs: number }
      | { kind: 'step_up'; allowedMethods: AllowedMethod[]; nextExpiresAtMs: number },
    nowMs: number,
  ): Promise<IssueCredentialResult> {
    return this.withTx(async (client) => {
      const res = await client.query<RawPgTx>('SELECT * FROM hc_transactions WHERE id = $1 FOR UPDATE', [txId]);
      const tx = res.rows[0];
      if (!tx) return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_missing' };
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= Number(tx.expires_at_ms))) {
        await client.query(
          `UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = $1 WHERE id = $2`,
          [nowMs, tx.id],
        );
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'issued') return { ok: false, code: 'RESTART_REQUIRED', reason: 'already_issued' };
      if (tx.state !== 'confirmation_required') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'not_confirmation_required' };
      }
      if (next.kind === 'step_up') {
        await client.query(
          `UPDATE hc_transactions
           SET state = 'step_up_required', risk_level = 'high', allowed_methods = $1::jsonb, expires_at_ms = $2, updated_at_ms = $3
           WHERE id = $4`,
          [JSON.stringify(next.allowedMethods), next.nextExpiresAtMs, nowMs, tx.id],
        );
        return { ok: true, expiresAtMs: next.nextExpiresAtMs };
      }
      await this.insertCredential(client, tx, next.credentialId, next.tokenDigest, nowMs, next.tokenExpiresAtMs);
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
    return this.withTx(async (client) => {
      const res = await client.query<RawPgTx>('SELECT * FROM hc_transactions WHERE id = $1 FOR UPDATE', [txId]);
      const tx = res.rows[0];
      if (!tx) return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_missing' };
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= Number(tx.expires_at_ms))) {
        await client.query(
          `UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = $1 WHERE id = $2`,
          [nowMs, tx.id],
        );
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'issued') return { ok: false, code: 'RESTART_REQUIRED', reason: 'already_issued' };
      if (tx.state !== 'ready') return { ok: false, code: 'STATE_CONFLICT', reason: 'not_ready' };
      await this.insertCredential(client, tx, credentialId, tokenDigest, nowMs, tokenExpiresAtMs);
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
    try {
      const res = await this.pool.query(
        `INSERT INTO hc_provider_token_uses (provider_digest, site_id, transaction_id, used_at_ms, expires_at_ms)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (provider_digest) DO NOTHING`,
        [providerDigest, siteId, txId, nowMs, expiresAtMs],
      );
      return (res.rowCount ?? 0) === 1;
    } catch (err) {
      if (isUniqueViolation(err)) return false;
      throw err;
    }
  }

  async releaseProviderToken(providerDigest: string, txId: string): Promise<void> {
    await this.pool.query(
      'DELETE FROM hc_provider_token_uses WHERE provider_digest = $1 AND transaction_id = $2',
      [providerDigest, txId],
    );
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
    return this.withTx(async (client) => {
      const res = await client.query<RawPgTx>('SELECT * FROM hc_transactions WHERE id = $1 FOR UPDATE', [txId]);
      const tx = res.rows[0];
      if (!tx) return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_missing' };
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= Number(tx.expires_at_ms))) {
        await client.query(
          `UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = $1 WHERE id = $2`,
          [nowMs, tx.id],
        );
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'issued') return { ok: false, code: 'RESTART_REQUIRED', reason: 'already_issued' };
      if (tx.state !== 'step_up_required' && tx.state !== 'pending_email') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'provider_not_expected' };
      }
      if (!tx.allowed_methods.includes('provider')) {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'provider_not_allowed' };
      }
      await client.query(
        `INSERT INTO hc_attestations (id, transaction_id, site_id, method, evidence_id, attested_at_ms)
         VALUES ($1,$2,$3,'provider',$4,$5)`,
        [generateId('att'), tx.id, tx.site_id, evidenceId, nowMs],
      );
      await this.insertCredential(client, tx, credentialId, tokenDigest, nowMs, tokenExpiresAtMs);
      return { ok: true, expiresAtMs: tokenExpiresAtMs };
    });
  }

  async beginPendingEmail(
    txTokenDigest: string,
    siteId: string,
    _evidenceId: string,
    nowMs: number,
    pendingExpiresAtMs: number,
  ): Promise<BeginEmailResult> {
    return this.withTx(async (client) => {
      const res = await client.query<RawPgTx>(
        'SELECT * FROM hc_transactions WHERE tx_token_digest = $1 FOR UPDATE',
        [txTokenDigest],
      );
      const tx = res.rows[0];
      if (!tx || tx.site_id !== siteId) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_not_found' };
      }
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= Number(tx.expires_at_ms))) {
        await client.query(
          `UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = $1 WHERE id = $2`,
          [nowMs, tx.id],
        );
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state === 'pending_email') {
        return { ok: true, state: 'pending_email', expiresAtMs: Number(tx.expires_at_ms), idempotent: true };
      }
      if (tx.state !== 'step_up_required') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'not_step_up_required' };
      }
      if (!tx.allowed_methods.includes('email')) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'email_not_allowed' };
      }
      await client.query(
        `UPDATE hc_transactions SET state = 'pending_email', expires_at_ms = $1, updated_at_ms = $2 WHERE id = $3`,
        [pendingExpiresAtMs, nowMs, tx.id],
      );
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
    return this.withTx(async (client) => {
      const res = await client.query<RawPgTx>(
        'SELECT * FROM hc_transactions WHERE tx_token_digest = $1 FOR UPDATE',
        [txTokenDigest],
      );
      const tx = res.rows[0];
      if (!tx || tx.site_id !== siteId) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'tx_not_found' };
      }
      const existingAtt = await client.query<{ evidence_id: string }>(
        `SELECT evidence_id FROM hc_attestations WHERE transaction_id = $1 AND method = 'email'`,
        [tx.id],
      );
      if (existingAtt.rows.length > 0) {
        if (existingAtt.rows[0].evidence_id === evidenceId) {
          return { ok: true, state: tx.state, idempotent: true };
        }
        return { ok: false, code: 'STATE_CONFLICT', reason: 'already_attested' };
      }
      const reused = await client.query(
        `SELECT transaction_id FROM hc_attestations WHERE site_id = $1 AND method = 'email' AND evidence_id = $2`,
        [siteId, evidenceId],
      );
      if (reused.rows.length > 0) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'evidence_reused' };
      }
      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= Number(tx.expires_at_ms))) {
        await client.query(
          `UPDATE hc_transactions SET state = 'expired', expired_reason = 'ttl', updated_at_ms = $1 WHERE id = $2`,
          [nowMs, tx.id],
        );
        return { ok: false, code: 'EXPIRED', reason: 'tx_expired' };
      }
      if (tx.state !== 'step_up_required' && tx.state !== 'pending_email') {
        return { ok: false, code: 'STATE_CONFLICT', reason: 'attest_state_conflict' };
      }
      if (!tx.allowed_methods.includes('email')) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'email_not_allowed' };
      }
      await client.query(
        `INSERT INTO hc_attestations (id, transaction_id, site_id, method, evidence_id, attested_at_ms)
         VALUES ($1,$2,$3,'email',$4,$5)`,
        [generateId('att'), tx.id, siteId, evidenceId, nowMs],
      );
      await client.query(
        `UPDATE hc_transactions
         SET state = 'ready', allowed_methods = '["claim"]'::jsonb, expires_at_ms = $1, updated_at_ms = $2
         WHERE id = $3`,
        [claimExpiresAtMs, nowMs, tx.id],
      );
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
    try {
      return await this.withTx(async (client) => {
        await this.acquireOperationLock(client, params.siteId, params.operationId);

        const opRes = await client.query<{
          action: string;
          session_ref: string;
          target_ref: string;
          token_digest: string;
          transaction_id: string;
          verified_at_ms: string | number;
          retry_expires_at_ms: string | number;
        }>(
          'SELECT * FROM hc_verification_ledger WHERE site_id = $1 AND operation_id = $2 FOR UPDATE',
          [params.siteId, params.operationId],
        );
        const existingOp = opRes.rows[0];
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
            const provRes = await client.query<{ id: string }>(
              `SELECT id FROM hc_attestations WHERE transaction_id = $1 AND method = 'provider'`,
              [existingOp.transaction_id],
            );
            if (provRes.rows.length === 0) {
              return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_attestation_required' };
            }
          }
          if (params.nowMs < Number(existingOp.retry_expires_at_ms)) {
            return { ok: true, verifiedAtMs: Number(existingOp.verified_at_ms), idempotent: true };
          }
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'retry_window_elapsed' };
        }

        const credRes = await client.query<{
          id: string;
          transaction_id: string;
          site_id: string;
          action: string;
          session_ref: string;
          operation_id: string;
          target_ref: string;
          expires_at_ms: string | number;
          revoked: boolean;
          redeemed_at_ms: string | number | null;
        }>(
          'SELECT * FROM hc_issued_credentials WHERE token_digest = $1 FOR UPDATE',
          [params.tokenDigest],
        );
        const cred = credRes.rows[0];
        if (!cred) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'credential_not_found' };
        }
        const bindingMatches =
          cred.site_id === params.siteId &&
          cred.action === params.action &&
          safeEqualString(cred.session_ref, params.sessionRef) &&
          cred.operation_id === params.operationId &&
          safeEqualString(cred.target_ref, params.targetRef);
        if (!bindingMatches) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'binding_mismatch' };
        }
        if (cred.revoked) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'credential_revoked' };
        }
        if (cred.redeemed_at_ms !== null) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'credential_already_redeemed' };
        }
        if (params.requireProviderAttestation) {
          const provRes = await client.query<{ id: string }>(
            `SELECT id FROM hc_attestations WHERE transaction_id = $1 AND method = 'provider'`,
            [cred.transaction_id],
          );
          if (provRes.rows.length === 0) {
            return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_attestation_required' };
          }
        }
        if (params.nowMs >= Number(cred.expires_at_ms)) {
          return { ok: false, code: 'EXPIRED', reason: 'credential_expired' };
        }

        const retryExpiresAtMs = params.nowMs + params.retryWindowMs;
        await client.query(
          'UPDATE hc_issued_credentials SET redeemed_at_ms = $1 WHERE id = $2 AND redeemed_at_ms IS NULL AND revoked = FALSE',
          [params.nowMs, cred.id],
        );
        await client.query(
          `INSERT INTO hc_verification_ledger (
            site_id, operation_id, action, session_ref, target_ref,
            token_digest, transaction_id, verified_at_ms, retry_expires_at_ms
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
          [
            params.siteId,
            params.operationId,
            params.action,
            params.sessionRef,
            params.targetRef,
            params.tokenDigest,
            cred.transaction_id,
            params.nowMs,
            retryExpiresAtMs,
          ],
        );
        return { ok: true, verifiedAtMs: params.nowMs, idempotent: false };
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'concurrent_unique_conflict' };
      }
      throw err;
    }
  }

  async countActiveTransactions(
    siteId: string,
    scope: 'site' | 'session' | 'target',
    refValue: string,
    nowMs: number,
  ): Promise<number> {
    if (scope === 'site') {
      const res = await this.pool.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt FROM hc_transactions
         WHERE site_id = $1 AND state NOT IN ('expired', 'issued') AND expires_at_ms > $2`,
        [siteId, nowMs],
      );
      return Number(res.rows[0].cnt);
    }
    const column = scope === 'session' ? 'session_ref' : 'target_ref';
    const res = await this.pool.query<{ cnt: string }>(
      `SELECT COUNT(*)::text AS cnt FROM hc_transactions
       WHERE site_id = $1 AND ${column} = $2 AND state NOT IN ('expired', 'issued') AND expires_at_ms > $3`,
      [siteId, refValue, nowMs],
    );
    return Number(res.rows[0].cnt);
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
