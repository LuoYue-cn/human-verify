import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import type { DemoConfig } from '../shared/config.ts';
import {
  computeSessionRef,
  computeTargetRef,
  generateId,
  generateOpaqueToken,
  safeEqualString,
  sha256Hex,
} from '../shared/crypto.ts';
import {
  AppError,
  expiredError,
  forbidden,
  invalidRequest,
  operationConflict,
  rateLimited,
  temporarilyUnavailable,
  unauthorized,
  verificationRejected,
} from '../shared/errors.ts';
import {
  normalizeDisplayName,
  normalizeEmail,
  validateOpaqueToken,
  validateOperationId,
} from '../shared/validation.ts';
import type { RateLimiter } from '../verifier/types.ts';
import type { Mailer } from './mailer.ts';
import type { DemoOperationRow, DemoSessionRow, DemoSqliteStore } from './store.ts';

const UNIFORM_ACCEPTED_MESSAGE = '注册请求已受理。若该邮箱符合条件，您将收到后续指引。';
const ONE_MIN_MS = 60_000;
const TEN_MIN_MS = 10 * 60_000;

export interface VerifierResponse {
  status: number;
  data: Record<string, unknown>;
  retryAfterSec?: number;
}

export interface VerifierClient {
  createTransaction(body: Record<string, unknown>, bearerKey: string): Promise<VerifierResponse>;
  beginPendingEmail(body: Record<string, unknown>, bearerKey: string): Promise<VerifierResponse>;
  attest(body: Record<string, unknown>, bearerKey: string): Promise<VerifierResponse>;
  verify(body: Record<string, unknown>, bearerKey: string): Promise<VerifierResponse>;
}

export class HttpVerifierClient implements VerifierClient {
  private readonly verifierOrigin: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(verifierOrigin: string, fetchImpl: typeof fetch = fetch, timeoutMs = 4000) {
    this.verifierOrigin = verifierOrigin;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  private async postJson(
    path: string,
    body: Record<string, unknown>,
    bearerKey: string,
  ): Promise<VerifierResponse> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(`${this.verifierOrigin}${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerKey}`,
        },
        signal: controller.signal,
        body: JSON.stringify(body),
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      const rawRetry = res.headers.get('retry-after');
      const parsedRetry = rawRetry ? Number(rawRetry) : NaN;
      const retryAfterSec = Number.isFinite(parsedRetry) && parsedRetry > 0 ? Math.ceil(parsedRetry) : undefined;
      return { status: res.status, data, retryAfterSec };
    } catch {
      throw temporarilyUnavailable('verifier_unreachable', 2);
    } finally {
      clearTimeout(timer);
    }
  }

  createTransaction(body: Record<string, unknown>, bearerKey: string) {
    return this.postJson('/v1/transactions', body, bearerKey);
  }

  beginPendingEmail(body: Record<string, unknown>, bearerKey: string) {
    return this.postJson('/v1/transactions/pending-email', body, bearerKey);
  }

  attest(body: Record<string, unknown>, bearerKey: string) {
    return this.postJson('/v1/transactions/attest', body, bearerKey);
  }

  verify(body: Record<string, unknown>, bearerKey: string) {
    return this.postJson('/v1/verify', body, bearerKey);
  }
}

export interface SessionContext {
  sessionId: string;
  session: DemoSessionRow;
  setCookieHeader?: string;
}

export class DemoAppService {
  readonly config: DemoConfig;
  readonly store: DemoSqliteStore;
  readonly mailer: Mailer;
  private readonly limiter: RateLimiter;
  private readonly verifierClient: VerifierClient;
  private readonly txCipherKey: Buffer;
  // Keeps AES-GCM encrypted transactionToken bound to operationId so cross-device email confirmation can attest without storing plaintext tokens.
  private readonly encryptedTxByOp = new Map<string, string>();
  private readonly encryptedTxByChallenge = new Map<string, string>();

  constructor(deps: {
    config: DemoConfig;
    store: DemoSqliteStore;
    limiter: RateLimiter;
    mailer: Mailer;
    verifierClient?: VerifierClient;
  }) {
    this.config = deps.config;
    this.store = deps.store;
    this.limiter = deps.limiter;
    this.mailer = deps.mailer;
    this.verifierClient = deps.verifierClient ?? new HttpVerifierClient(deps.config.verifierOrigin);
    this.txCipherKey = Buffer.from(sha256Hex(`tx-box:${deps.config.sessionHmacKey}`), 'hex');
  }

  private encryptToken(plaintext: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.txCipherKey, iv);
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
  }

  private decryptToken(sealed: string): string {
    const [ivB64, tagB64, dataB64] = sealed.split('.');
    if (!ivB64 || !tagB64 || !dataB64) {
      throw temporarilyUnavailable('missing_tx_box');
    }
    const decipher = createDecipheriv('aes-256-gcm', this.txCipherKey, Buffer.from(ivB64, 'base64url'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64url')), decipher.final()]).toString('utf8');
  }

  buildSessionCookie(sessionId: string): string {
    const maxAgeSec = Math.floor(this.config.sessionTtlMs / 1000);
    const parts = [
      `ht_session=${encodeURIComponent(sessionId)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${maxAgeSec}`,
    ];
    if (this.config.env === 'production' || this.config.origin.startsWith('https://')) {
      parts.push('Secure');
    }
    return parts.join('; ');
  }

  ensureSession(cookieSessionId: string | undefined): SessionContext {
    const nowMs = Date.now();
    if (cookieSessionId && cookieSessionId.length >= 24) {
      const existing = this.store.getSession(sha256Hex(cookieSessionId), nowMs);
      if (existing) {
        return { sessionId: cookieSessionId, session: existing };
      }
    }
    const newId = generateOpaqueToken(32);
    const digest = sha256Hex(newId);
    const csrfToken = generateOpaqueToken(24);
    this.store.createSession(digest, csrfToken, nowMs, nowMs + this.config.sessionTtlMs);
    const created = this.store.getSession(digest, nowMs - 1)!;
    return {
      sessionId: newId,
      session: created,
      setCookieHeader: this.buildSessionCookie(newId),
    };
  }

  requireSession(cookieSessionId: string | undefined): { sessionId: string; session: DemoSessionRow } {
    if (!cookieSessionId) {
      throw unauthorized('Missing session cookie.', 'missing_session');
    }
    const session = this.store.getSession(sha256Hex(cookieSessionId), Date.now());
    if (!session) {
      throw unauthorized('Session expired or invalid.', 'invalid_session');
    }
    return { sessionId: cookieSessionId, session };
  }

  assertCsrf(session: DemoSessionRow, presented: string | undefined): void {
    if (!presented || !safeEqualString(session.csrf_token, presented)) {
      throw forbidden('Invalid CSRF token.', 'csrf_mismatch');
    }
  }

  private getSessionRef(sessionId: string): string {
    return computeSessionRef(this.config.sessionHmacKey, sessionId);
  }

  private getTargetRef(normalizedEmail: string): string {
    return computeTargetRef(this.config.targetHmacKey, 'email', normalizedEmail);
  }

  private mapVerifierFailure(status: number, data: Record<string, unknown>, retryAfterSec?: number): AppError {
    const code = typeof data.code === 'string' ? data.code : 'TEMPORARILY_UNAVAILABLE';
    const message = typeof data.message === 'string' ? data.message : 'Verification failed.';
    if (status === 400) return invalidRequest(message);
    if (status === 401) return unauthorized(message);
    if (status === 403) return forbidden(message);
    if (status === 409) return operationConflict(message, code.toLowerCase());
    if (status === 410) return expiredError(message);
    if (status === 422) return verificationRejected(message);
    if (status === 429) return rateLimited(retryAfterSec ?? 5);
    return temporarilyUnavailable('verifier_error', retryAfterSec ?? 2);
  }

  async prepareRegistration(params: {
    sessionId: string;
    session: DemoSessionRow;
    email: string;
    displayName: string;
    operationId?: string;
    restart?: boolean;
  }): Promise<Record<string, unknown>> {
    const normalizedEmail = normalizeEmail(params.email);
    const displayName = normalizeDisplayName(params.displayName);
    const nowMs = Date.now();
    const sessionRef = this.getSessionRef(params.sessionId);
    const targetRef = this.getTargetRef(normalizedEmail);

    const bizLimit = await this.limiter.check(`demo:prepare:session:${sessionRef}`, 30, ONE_MIN_MS);
    if (!bizLimit.allowed) {
      throw rateLimited(bizLimit.retryAfterSec, 'demo_prepare_limit');
    }

    let op: DemoOperationRow;
    if (params.operationId) {
      const validOpId = validateOperationId(params.operationId);
      const existing = this.store.getOperation(this.config.siteId, validOpId);
      if (existing) {
        if (existing.session_id_digest !== params.session.session_id_digest) {
          throw forbidden('Operation does not belong to current session.', 'op_owner_mismatch');
        }
        if (existing.normalized_email !== normalizedEmail) {
          // Email changed: spec mandates creating a new operation and transaction.
          op = this.store.createOrGetOperation({
            siteId: this.config.siteId,
            operationId: generateId('op'),
            sessionIdDigest: params.session.session_id_digest,
            normalizedEmail,
            displayName,
            action: this.config.action,
            nowMs,
          });
        } else if (existing.status === 'completed') {
          return {
            status: 'completed',
            operationId: existing.operation_id,
            message: existing.public_message ?? UNIFORM_ACCEPTED_MESSAGE,
          };
        } else {
          op = existing;
        }
      } else {
        op = this.store.createOrGetOperation({
          siteId: this.config.siteId,
          operationId: validOpId,
          sessionIdDigest: params.session.session_id_digest,
          normalizedEmail,
          displayName,
          action: this.config.action,
          nowMs,
        });
      }
    } else {
      op = this.store.createOrGetOperation({
        siteId: this.config.siteId,
        operationId: generateId('op'),
        sessionIdDigest: params.session.session_id_digest,
        normalizedEmail,
        displayName,
        action: this.config.action,
        nowMs,
      });
    }

    const txRes = await this.verifierClient.createTransaction(
      {
        siteId: this.config.siteId,
        action: this.config.action,
        sessionRef,
        operationId: op.operation_id,
        targetRef,
        embedOrigin: this.config.origin,
      },
      this.config.txCreateKey,
    );

    if (txRes.status !== 200) {
      throw this.mapVerifierFailure(txRes.status, txRes.data, txRes.retryAfterSec);
    }

    const transactionToken = String(txRes.data.transactionToken);
    const state = String(txRes.data.state);
    const expiresAt = String(txRes.data.expiresAt);
    const allowedMethods = Array.isArray(txRes.data.allowedMethods) ? txRes.data.allowedMethods : [];

    this.encryptedTxByOp.set(op.operation_id, this.encryptToken(transactionToken));
    this.store.updateOperationTxState(
      this.config.siteId,
      op.operation_id,
      state,
      Date.parse(expiresAt),
      'open',
      nowMs,
    );

    return {
      status: 'verification_ready',
      operationId: op.operation_id,
      transactionToken,
      state,
      expiresAt,
      allowedMethods,
      verifierOrigin: this.config.verifierOrigin,
      restarted: Boolean(params.restart),
    };
  }

  async startEmailChallenge(params: {
    sessionId: string;
    session: DemoSessionRow;
    operationId: string;
    transactionToken?: string;
  }): Promise<{ status: 'pending_email'; expiresAt: string; message: string }> {
    const opId = validateOperationId(params.operationId);
    const op = this.store.getOperation(this.config.siteId, opId);
    if (!op) {
      throw invalidRequest('Unknown operationId.', 'unknown_operation');
    }
    if (op.session_id_digest !== params.session.session_id_digest) {
      throw forbidden('Operation does not belong to current session.', 'op_owner_mismatch');
    }
    if (op.status === 'completed') {
      throw operationConflict('Operation is already completed.', 'op_completed');
    }

    const targetRef = this.getTargetRef(op.normalized_email);
    const siteMailLimit = await this.limiter.check(`demo:mail:site:${this.config.siteId}`, 60, ONE_MIN_MS);
    if (!siteMailLimit.allowed) {
      throw rateLimited(siteMailLimit.retryAfterSec, 'email_site_limit');
    }
    // Target cooldown prevents inbox bombing.
    const targetCooldown = await this.limiter.check(`demo:mail:target:${targetRef}`, 3, TEN_MIN_MS);
    if (!targetCooldown.allowed) {
      throw rateLimited(targetCooldown.retryAfterSec, 'email_target_cooldown');
    }

    const txToken =
      params.transactionToken !== undefined
        ? validateOpaqueToken(params.transactionToken, 'transactionToken')
        : this.encryptedTxByOp.has(opId)
          ? this.decryptToken(this.encryptedTxByOp.get(opId)!)
          : undefined;
    if (!txToken) {
      throw invalidRequest('Missing transaction credential for email confirmation.', 'missing_tx');
    }

    const nowMs = Date.now();
    const evidenceId = generateId('emev');
    const pendingRes = await this.verifierClient.beginPendingEmail(
      { transactionToken: txToken, evidenceId },
      this.config.txAttestKey,
    );
    if (pendingRes.status !== 200) {
      throw this.mapVerifierFailure(pendingRes.status, pendingRes.data, pendingRes.retryAfterSec);
    }

    const emailToken = generateOpaqueToken(32);
    const expiresAtMs = nowMs + this.config.emailChallengeTtlMs;
    const challenge = this.store.createEmailChallenge({
      siteId: this.config.siteId,
      operationId: opId,
      sessionIdDigest: op.session_id_digest,
      normalizedEmail: op.normalized_email,
      tokenDigest: sha256Hex(emailToken),
      evidenceId,
      expiresAtMs,
      nowMs,
    });
    const sealedTx = this.encryptToken(txToken);
    this.encryptedTxByOp.set(opId, sealedTx);
    this.encryptedTxByChallenge.set(challenge.id, sealedTx);

    this.store.updateOperationTxState(
      this.config.siteId,
      opId,
      'pending_email',
      Date.parse(String(pendingRes.data.expiresAt)),
      'pending_email',
      nowMs,
    );

    const confirmUrl = `${this.config.origin}/confirm-email?token=${encodeURIComponent(emailToken)}`;
    this.mailer.enqueue({
      challengeId: challenge.id,
      recipientEmail: op.normalized_email,
      subject: '请确认您的注册验证请求',
      textBody: `请访问以下确认页面并点击确认按钮（20 分钟内有效）：\n${confirmUrl}`,
      confirmUrl,
    });

    return {
      status: 'pending_email',
      expiresAt: String(pendingRes.data.expiresAt),
      message: '验证邮件已加入发送队列，请在开发收件箱打开确认页并点击确认按钮。',
    };
  }

  inspectEmailToken(rawToken: string): { valid: boolean; reason?: string; emailMasked?: string } {
    let token: string;
    try {
      token = validateOpaqueToken(rawToken, 'token');
    } catch {
      return { valid: false, reason: '确认链接格式无效。' };
    }
    const ch = this.store.getEmailChallengeByTokenDigest(sha256Hex(token));
    if (!ch) {
      return { valid: false, reason: '确认链接无效或不存在。' };
    }
    if (Date.now() >= ch.expires_at_ms && !ch.attested_at_ms) {
      return { valid: false, reason: '确认链接已过期，请回到注册页重新发起。' };
    }
    const [local, domain] = ch.normalized_email.split('@');
    const masked = `${local.slice(0, 1)}***@${domain}`;
    return { valid: true, emailMasked: masked };
  }

  async confirmEmailToken(rawToken: string): Promise<{ ok: boolean; state?: string; message: string }> {
    const token = validateOpaqueToken(rawToken, 'token');
    const ch = this.store.getEmailChallengeByTokenDigest(sha256Hex(token));
    if (!ch) {
      throw verificationRejected('Invalid email confirmation token.', 'email_token_not_found');
    }
    const nowMs = Date.now();
    if (ch.attested_at_ms) {
      return { ok: true, state: 'ready', message: '该验证邮件已完成确认，请回到原注册页面继续提交。' };
    }
    if (nowMs >= ch.expires_at_ms) {
      throw expiredError('Email confirmation token expired.', 'email_token_expired');
    }

    const confirmed = this.store.markEmailConfirmed(ch.id, nowMs);
    const sealed = this.encryptedTxByChallenge.get(confirmed.id) ?? this.encryptedTxByOp.get(confirmed.operation_id);
    if (!sealed) {
      throw expiredError('Verification session context is no longer available. Please restart.', 'tx_box_missing');
    }
    const txToken = this.decryptToken(sealed);
    const attestRes = await this.verifierClient.attest(
      { transactionToken: txToken, method: 'email', evidenceId: confirmed.evidence_id },
      this.config.txAttestKey,
    );
    if (attestRes.status !== 200) {
      throw this.mapVerifierFailure(attestRes.status, attestRes.data, attestRes.retryAfterSec);
    }

    this.store.markEmailAttested(confirmed.id, Date.now());
    this.store.updateOperationTxState(
      this.config.siteId,
      confirmed.operation_id,
      String(attestRes.data.state),
      Date.now() + 5 * 60_000,
      undefined,
      Date.now(),
    );
    this.encryptedTxByChallenge.delete(confirmed.id);
    this.encryptedTxByOp.delete(confirmed.operation_id);

    return {
      ok: true,
      state: String(attestRes.data.state),
      message: '邮箱验证已完成！请返回原注册页面，系统会自动领取凭证并允许提交。',
    };
  }

  async submitRegistration(params: {
    sessionId: string;
    session: DemoSessionRow;
    operationId: string;
    email: string;
    displayName: string;
    verificationToken?: string;
  }): Promise<{ status: 'accepted'; operationId: string; message: string }> {
    const opId = validateOperationId(params.operationId);
    const normalizedEmail = normalizeEmail(params.email);
    const displayName = normalizeDisplayName(params.displayName);
    const sessionRef = this.getSessionRef(params.sessionId);
    const targetRef = this.getTargetRef(normalizedEmail);

    const op = this.store.getOperation(this.config.siteId, opId);
    if (!op) {
      throw invalidRequest('Unknown registration operation.', 'unknown_operation');
    }
    if (op.session_id_digest !== params.session.session_id_digest) {
      throw forbidden('Operation does not belong to current session.', 'op_owner_mismatch');
    }
    if (op.normalized_email !== normalizedEmail) {
      throw operationConflict('Email changed after verification started. Please restart verification.', 'email_changed');
    }

    // Fast idempotent return for already-completed operations.
    if (op.status === 'completed') {
      return {
        status: 'accepted',
        operationId: op.operation_id,
        message: op.public_message ?? UNIFORM_ACCEPTED_MESSAGE,
      };
    }

    // Business rate limit before redemption.
    const submitLimit = await this.limiter.check(`demo:submit:session:${sessionRef}`, 20, ONE_MIN_MS);
    if (!submitLimit.allowed) {
      throw rateLimited(submitLimit.retryAfterSec, 'demo_submit_limit');
    }

    // If previously verified in our own DB (e.g., transient DB outage after verify), proceed idempotently without re-verifying.
    if (op.status !== 'verified') {
      if (!params.verificationToken) {
        throw verificationRejected('Verification credential is required.', 'missing_verification_token');
      }
      const verificationToken = validateOpaqueToken(params.verificationToken, 'verificationToken');
      const verifyRes = await this.verifierClient.verify(
        {
          verificationToken,
          siteId: this.config.siteId,
          action: this.config.action,
          sessionRef,
          operationId: opId,
          targetRef,
        },
        this.config.txVerifyKey,
      );
      if (verifyRes.status !== 200) {
        throw this.mapVerifierFailure(verifyRes.status, verifyRes.data, verifyRes.retryAfterSec);
      }
      const verifiedAtMs = Date.parse(String(verifyRes.data.verifiedAt ?? new Date().toISOString()));
      this.store.markOperationVerified(this.config.siteId, opId, Number.isFinite(verifiedAtMs) ? verifiedAtMs : Date.now());
    }

    const completed = this.store.completeRegistrationIdempotent({
      siteId: this.config.siteId,
      operationId: opId,
      normalizedEmail,
      displayName,
      publicMessage: UNIFORM_ACCEPTED_MESSAGE,
      nowMs: Date.now(),
    });
    this.encryptedTxByOp.delete(opId);

    // Uniform public response for both new and duplicate emails (no account enumeration).
    return {
      status: 'accepted',
      operationId: completed.operation_id,
      message: completed.public_message ?? UNIFORM_ACCEPTED_MESSAGE,
    };
  }

  getOperationStatus(params: { session: DemoSessionRow; operationId: string }): Record<string, unknown> {
    const opId = validateOperationId(params.operationId);
    const op = this.store.getOperation(this.config.siteId, opId);
    if (!op) {
      throw invalidRequest('Unknown operationId.', 'unknown_operation');
    }
    if (op.session_id_digest !== params.session.session_id_digest) {
      throw forbidden('Operation does not belong to current session.', 'op_owner_mismatch');
    }
    return {
      operationId: op.operation_id,
      status: op.status,
      email: op.normalized_email,
      displayName: op.display_name,
      lastTxState: op.last_tx_state,
      message: op.status === 'completed' ? op.public_message ?? UNIFORM_ACCEPTED_MESSAGE : undefined,
    };
  }
}
