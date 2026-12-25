import type { WidgetDemoConfig } from '../shared/config.ts';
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
import { validateOpaqueToken, validateOperationId } from '../shared/validation.ts';
import { HttpVerifierClient, type VerifierClient } from '../demo-app/service.ts';
import type { DemoSessionRow, DemoSqliteStore } from '../demo-app/store.ts';
import type { RateLimiter } from '../verifier/types.ts';

const VERIFIED_MESSAGE = '验证已通过，一次性凭证已由服务端原子核销。';
const ONE_MIN_MS = 60_000;

export class WidgetDemoService {
  readonly config: WidgetDemoConfig;
  readonly store: DemoSqliteStore;
  private readonly limiter: RateLimiter;
  private readonly verifierClient: VerifierClient;

  constructor(deps: {
    config: WidgetDemoConfig;
    store: DemoSqliteStore;
    limiter: RateLimiter;
    verifierClient?: VerifierClient;
  }) {
    this.config = deps.config;
    this.store = deps.store;
    this.limiter = deps.limiter;
    this.verifierClient = deps.verifierClient ?? new HttpVerifierClient(deps.config.verifierOrigin);
  }

  buildSessionCookie(sessionId: string): string {
    const maxAgeSec = Math.floor(this.config.sessionTtlMs / 1000);
    const parts = [
      `hc_demo_session=${encodeURIComponent(sessionId)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${maxAgeSec}`,
    ];
    if (this.config.origin.startsWith('https://')) {
      parts.push('Secure');
    }
    return parts.join('; ');
  }

  ensureSession(cookieSessionId: string | undefined): {
    sessionId: string;
    session: DemoSessionRow;
    setCookieHeader?: string;
  } {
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
    return {
      sessionId: newId,
      session: this.store.getSession(digest, nowMs - 1)!,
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

  private getTargetRef(sessionRef: string): string {
    return computeTargetRef(this.config.targetHmacKey, `action:${this.config.action}`, sessionRef);
  }

  private mapVerifierError(status: number, data: Record<string, unknown>, retryAfterHeader?: number): AppError {
    const code = typeof data.code === 'string' ? data.code : 'TEMPORARILY_UNAVAILABLE';
    const message = typeof data.message === 'string' ? data.message : 'Verification failed.';
    if (status === 400) return invalidRequest(message);
    if (status === 401) return unauthorized(message);
    if (status === 403) return forbidden(message);
    if (status === 409) return operationConflict(message, code.toLowerCase());
    if (status === 410) return expiredError(message);
    if (status === 422) return verificationRejected(message);
    if (status === 429) {
      return new AppError(429, 'RATE_LIMITED', '请求过于频繁，请稍后再试。', {
        retryAfterSec: retryAfterHeader ?? 30,
        reason: 'rate_limited',
      });
    }
    if (status === 503) {
      return temporarilyUnavailable('verifier_unavailable', retryAfterHeader ?? 30);
    }
    return temporarilyUnavailable('verifier_error', 2);
  }

  async getVerifierWidgetConfig(): Promise<{
    verificationMode: 'strict' | 'dev-flow-demo';
    providerConfigured: boolean;
  }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2000);
    try {
      const url = `${this.config.verifierOrigin}/v1/widget-config?siteId=${encodeURIComponent(this.config.siteId)}`;
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) {
        return { verificationMode: 'strict', providerConfigured: false };
      }
      const data = (await res.json()) as {
        verificationMode?: string;
        providerConfigured?: boolean;
      };
      return {
        verificationMode: data.verificationMode === 'dev-flow-demo' ? 'dev-flow-demo' : 'strict',
        providerConfigured: data.providerConfigured === true,
      };
    } catch {
      return { verificationMode: 'strict', providerConfigured: false };
    } finally {
      clearTimeout(timer);
    }
  }

  async prepareCheck(params: {
    sessionId: string;
    session: DemoSessionRow;
    operationId?: string;
  }): Promise<Record<string, unknown>> {
    const nowMs = Date.now();
    const sessionRef = this.getSessionRef(params.sessionId);
    const targetRef = this.getTargetRef(sessionRef);

    const bizLimit = await this.limiter.check(`wdemo:prepare:${sessionRef}`, 30, ONE_MIN_MS);
    if (!bizLimit.allowed) {
      throw rateLimited(bizLimit.retryAfterSec, 'demo_prepare_limit');
    }

    let operationId: string;
    if (params.operationId) {
      const validOpId = validateOperationId(params.operationId);
      const existing = this.store.getOperation(this.config.siteId, validOpId);
      if (existing) {
        if (existing.session_id_digest !== params.session.session_id_digest) {
          throw forbidden('Operation does not belong to current session.', 'op_owner_mismatch');
        }
        operationId = existing.status === 'completed' ? generateId('op') : validOpId;
      } else {
        operationId = validOpId;
      }
    } else {
      operationId = generateId('op');
    }

    const op = this.store.createOrGetOperation({
      siteId: this.config.siteId,
      operationId,
      sessionIdDigest: params.session.session_id_digest,
      normalizedEmail: 'anonymous',
      displayName: 'anonymous',
      action: this.config.action,
      nowMs,
    });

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
      throw this.mapVerifierError(txRes.status, txRes.data, txRes.retryAfterSec);
    }

    const transactionToken = String(txRes.data.transactionToken);
    const state = String(txRes.data.state);
    const expiresAt = String(txRes.data.expiresAt);
    const allowedMethods = Array.isArray(txRes.data.allowedMethods) ? txRes.data.allowedMethods : [];
    const cdata = typeof txRes.data.cdata === 'string' ? txRes.data.cdata : undefined;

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
      ...(cdata ? { cdata } : {}),
      verifierOrigin: this.config.verifierOrigin,
    };
  }

  async redeemCheck(params: {
    sessionId: string;
    session: DemoSessionRow;
    operationId: string;
    verificationToken: string;
  }): Promise<{ status: 'verified'; operationId: string; verifiedAt: string; message: string }> {
    const operationId = validateOperationId(params.operationId);
    const verificationToken = validateOpaqueToken(params.verificationToken, 'verificationToken');
    const sessionRef = this.getSessionRef(params.sessionId);
    const targetRef = this.getTargetRef(sessionRef);

    const op = this.store.getOperation(this.config.siteId, operationId);
    if (!op) {
      throw invalidRequest('Unknown operationId.', 'unknown_operation');
    }
    if (op.session_id_digest !== params.session.session_id_digest) {
      throw forbidden('Operation does not belong to current session.', 'op_owner_mismatch');
    }

    if (op.status === 'completed' && op.verified_at_ms !== null) {
      return {
        status: 'verified',
        operationId: op.operation_id,
        verifiedAt: new Date(op.verified_at_ms).toISOString(),
        message: op.public_message ?? VERIFIED_MESSAGE,
      };
    }

    const verifyRes = await this.verifierClient.verify(
      {
        verificationToken,
        siteId: this.config.siteId,
        action: this.config.action,
        sessionRef,
        operationId,
        targetRef,
      },
      this.config.txVerifyKey,
    );
    if (verifyRes.status !== 200) {
      throw this.mapVerifierError(verifyRes.status, verifyRes.data, verifyRes.retryAfterSec);
    }

    const parsedAt = Date.parse(String(verifyRes.data.verifiedAt ?? new Date().toISOString()));
    const verifiedAtMs = Number.isFinite(parsedAt) ? parsedAt : Date.now();
    const completed = this.store.completeAnonymousOperation(
      this.config.siteId,
      operationId,
      VERIFIED_MESSAGE,
      verifiedAtMs,
    );

    return {
      status: 'verified',
      operationId: completed.operation_id,
      verifiedAt: new Date(completed.verified_at_ms ?? verifiedAtMs).toISOString(),
      message: completed.public_message ?? VERIFIED_MESSAGE,
    };
  }
}
