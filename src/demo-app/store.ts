import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { generateId } from '../shared/crypto.ts';

const MIGRATION_PATH = path.resolve(import.meta.dirname, '../../migrations/sqlite/001_init.sql');

export interface DemoSessionRow {
  session_id_digest: string;
  csrf_token: string;
  created_at_ms: number;
  expires_at_ms: number;
}

export interface DemoOperationRow {
  site_id: string;
  operation_id: string;
  session_id_digest: string;
  normalized_email: string;
  display_name: string;
  action: string;
  status: 'open' | 'pending_email' | 'verified' | 'completed';
  last_tx_state: string | null;
  last_tx_expires_ms: number | null;
  verified_at_ms: number | null;
  completed_at_ms: number | null;
  internal_outcome: 'created' | 'duplicate_email' | null;
  public_message: string | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface DemoEmailChallengeRow {
  id: string;
  site_id: string;
  operation_id: string;
  session_id_digest: string;
  normalized_email: string;
  token_digest: string;
  evidence_id: string;
  sent_at_ms: number | null;
  confirmed_at_ms: number | null;
  attested_at_ms: number | null;
  expires_at_ms: number;
  created_at_ms: number;
}

export interface MailboxItem {
  id: string;
  recipient_email: string;
  subject: string;
  text_body: string;
  confirm_url: string;
  created_at_ms: number;
}

export class DemoSqliteStore {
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

  private withTx<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure.
      }
      throw err;
    }
  }

  createSession(sessionIdDigest: string, csrfToken: string, nowMs: number, expiresAtMs: number): void {
    this.db
      .prepare(
        `INSERT INTO demo_sessions (session_id_digest, csrf_token, created_at_ms, expires_at_ms)
         VALUES (?, ?, ?, ?)`,
      )
      .run(sessionIdDigest, csrfToken, nowMs, expiresAtMs);
  }

  getSession(sessionIdDigest: string, nowMs: number): DemoSessionRow | undefined {
    const row = this.db
      .prepare('SELECT * FROM demo_sessions WHERE session_id_digest = ? AND expires_at_ms > ?')
      .get(sessionIdDigest, nowMs) as unknown as DemoSessionRow | undefined;
    return row;
  }

  createOrGetOperation(params: {
    siteId: string;
    operationId: string;
    sessionIdDigest: string;
    normalizedEmail: string;
    displayName: string;
    action: string;
    nowMs: number;
  }): DemoOperationRow {
    return this.withTx(() => {
      const existing = this.db
        .prepare('SELECT * FROM demo_operations WHERE site_id = ? AND operation_id = ?')
        .get(params.siteId, params.operationId) as unknown as DemoOperationRow | undefined;
      if (existing) {
        return existing;
      }
      this.db
        .prepare(
          `INSERT INTO demo_operations (
            site_id, operation_id, session_id_digest, normalized_email, display_name,
            action, status, created_at_ms, updated_at_ms
          ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)`,
        )
        .run(
          params.siteId,
          params.operationId,
          params.sessionIdDigest,
          params.normalizedEmail,
          params.displayName,
          params.action,
          params.nowMs,
          params.nowMs,
        );
      return this.db
        .prepare('SELECT * FROM demo_operations WHERE site_id = ? AND operation_id = ?')
        .get(params.siteId, params.operationId) as unknown as DemoOperationRow;
    });
  }

  getOperation(siteId: string, operationId: string): DemoOperationRow | undefined {
    return this.db
      .prepare('SELECT * FROM demo_operations WHERE site_id = ? AND operation_id = ?')
      .get(siteId, operationId) as unknown as DemoOperationRow | undefined;
  }

  updateOperationTxState(
    siteId: string,
    operationId: string,
    txState: string,
    expiresAtMs: number,
    status: DemoOperationRow['status'] | undefined,
    nowMs: number,
  ): void {
    if (status) {
      this.db
        .prepare(
          `UPDATE demo_operations
           SET last_tx_state = ?, last_tx_expires_ms = ?, status = ?, updated_at_ms = ?
           WHERE site_id = ? AND operation_id = ? AND status != 'completed'`,
        )
        .run(txState, expiresAtMs, status, nowMs, siteId, operationId);
    } else {
      this.db
        .prepare(
          `UPDATE demo_operations
           SET last_tx_state = ?, last_tx_expires_ms = ?, updated_at_ms = ?
           WHERE site_id = ? AND operation_id = ?`,
        )
        .run(txState, expiresAtMs, nowMs, siteId, operationId);
    }
  }

  markOperationVerified(siteId: string, operationId: string, verifiedAtMs: number): void {
    this.db
      .prepare(
        `UPDATE demo_operations
         SET status = CASE WHEN status = 'completed' THEN status ELSE 'verified' END,
             verified_at_ms = COALESCE(verified_at_ms, ?),
             updated_at_ms = ?
         WHERE site_id = ? AND operation_id = ?`,
      )
      .run(verifiedAtMs, verifiedAtMs, siteId, operationId);
  }

  completeAnonymousOperation(siteId: string, operationId: string, publicMessage: string, verifiedAtMs: number): DemoOperationRow {
    return this.withTx(() => {
      this.db
        .prepare(
          `UPDATE demo_operations
           SET status = 'completed',
               verified_at_ms = COALESCE(verified_at_ms, ?),
               completed_at_ms = COALESCE(completed_at_ms, ?),
               public_message = COALESCE(public_message, ?),
               updated_at_ms = ?
           WHERE site_id = ? AND operation_id = ?`,
        )
        .run(verifiedAtMs, verifiedAtMs, publicMessage, verifiedAtMs, siteId, operationId);
      return this.db
        .prepare('SELECT * FROM demo_operations WHERE site_id = ? AND operation_id = ?')
        .get(siteId, operationId) as unknown as DemoOperationRow;
    });
  }

  completeRegistrationIdempotent(params: {
    siteId: string;
    operationId: string;
    normalizedEmail: string;
    displayName: string;
    publicMessage: string;
    nowMs: number;
  }): DemoOperationRow {
    return this.withTx(() => {
      const op = this.db
        .prepare('SELECT * FROM demo_operations WHERE site_id = ? AND operation_id = ?')
        .get(params.siteId, params.operationId) as unknown as DemoOperationRow | undefined;
      if (!op) {
        throw new Error('Operation not found during completion.');
      }
      if (op.status === 'completed') {
        return op;
      }

      const existingReg = this.db
        .prepare('SELECT id FROM demo_registrations WHERE site_id = ? AND normalized_email = ?')
        .get(params.siteId, params.normalizedEmail) as { id: string } | undefined;

      let outcome: 'created' | 'duplicate_email';
      if (existingReg) {
        outcome = 'duplicate_email';
      } else {
        this.db
          .prepare(
            `INSERT INTO demo_registrations (id, site_id, operation_id, normalized_email, display_name, created_at_ms)
             VALUES (?, ?, ?, ?, ?, ?)`,
          )
          .run(generateId('reg'), params.siteId, params.operationId, params.normalizedEmail, params.displayName, params.nowMs);
        outcome = 'created';
      }

      this.db
        .prepare(
          `UPDATE demo_operations
           SET status = 'completed',
               completed_at_ms = ?,
               internal_outcome = ?,
               public_message = ?,
               updated_at_ms = ?
           WHERE site_id = ? AND operation_id = ?`,
        )
        .run(params.nowMs, outcome, params.publicMessage, params.nowMs, params.siteId, params.operationId);

      return this.db
        .prepare('SELECT * FROM demo_operations WHERE site_id = ? AND operation_id = ?')
        .get(params.siteId, params.operationId) as unknown as DemoOperationRow;
    });
  }

  countRegistrations(siteId: string): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM demo_registrations WHERE site_id = ?')
      .get(siteId) as { cnt: number };
    return row.cnt;
  }

  createEmailChallenge(params: {
    siteId: string;
    operationId: string;
    sessionIdDigest: string;
    normalizedEmail: string;
    tokenDigest: string;
    evidenceId: string;
    expiresAtMs: number;
    nowMs: number;
  }): DemoEmailChallengeRow {
    const id = generateId('emc');
    this.db
      .prepare(
        `INSERT INTO demo_email_challenges (
          id, site_id, operation_id, session_id_digest, normalized_email,
          token_digest, evidence_id, expires_at_ms, created_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.siteId,
        params.operationId,
        params.sessionIdDigest,
        params.normalizedEmail,
        params.tokenDigest,
        params.evidenceId,
        params.expiresAtMs,
        params.nowMs,
      );
    return this.db
      .prepare('SELECT * FROM demo_email_challenges WHERE id = ?')
      .get(id) as unknown as DemoEmailChallengeRow;
  }

  markEmailSent(challengeId: string, nowMs: number): void {
    this.db
      .prepare('UPDATE demo_email_challenges SET sent_at_ms = ? WHERE id = ?')
      .run(nowMs, challengeId);
  }

  getEmailChallengeByTokenDigest(tokenDigest: string): DemoEmailChallengeRow | undefined {
    return this.db
      .prepare('SELECT * FROM demo_email_challenges WHERE token_digest = ?')
      .get(tokenDigest) as unknown as DemoEmailChallengeRow | undefined;
  }

  markEmailConfirmed(challengeId: string, nowMs: number): DemoEmailChallengeRow {
    return this.withTx(() => {
      this.db
        .prepare(
          'UPDATE demo_email_challenges SET confirmed_at_ms = COALESCE(confirmed_at_ms, ?) WHERE id = ?',
        )
        .run(nowMs, challengeId);
      return this.db
        .prepare('SELECT * FROM demo_email_challenges WHERE id = ?')
        .get(challengeId) as unknown as DemoEmailChallengeRow;
    });
  }

  markEmailAttested(challengeId: string, nowMs: number): void {
    this.db
      .prepare('UPDATE demo_email_challenges SET attested_at_ms = COALESCE(attested_at_ms, ?) WHERE id = ?')
      .run(nowMs, challengeId);
  }

  saveMailboxMessage(recipientEmail: string, subject: string, textBody: string, confirmUrl: string, nowMs: number): MailboxItem {
    const id = generateId('mail');
    this.db
      .prepare(
        `INSERT INTO demo_dev_mailbox (id, recipient_email, subject, text_body, confirm_url, created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, recipientEmail, subject, textBody, confirmUrl, nowMs);
    return this.db
      .prepare('SELECT * FROM demo_dev_mailbox WHERE id = ?')
      .get(id) as unknown as MailboxItem;
  }

  listMailboxMessages(limit = 30): MailboxItem[] {
    return this.db
      .prepare('SELECT * FROM demo_dev_mailbox ORDER BY created_at_ms DESC LIMIT ?')
      .all(limit) as unknown as MailboxItem[];
  }

  close(): void {
    this.db.close();
  }
}
