import { randomUUID } from 'node:crypto';
import type { VerifierConfig } from '../shared/config.ts';
import {
  generateId,
  generateOpaqueToken,
  safeEqualHex,
  sha256Hex,
} from '../shared/crypto.ts';
import {
  AppError,
  expiredError,
  forbidden,
  invalidRequest,
  operationConflict,
  rateLimited,
  restartRequired,
  stateConflict,
  temporarilyUnavailable,
  unauthorized,
  verificationRejected,
} from '../shared/errors.ts';
import type {
  ApiKeyEntry,
  ApiScope,
  CompleteIntent,
  CompleteOutput,
  CreateTransactionInput,
  CreateTransactionOutput,
  RequestMeta,
  SiteConfig,
  StatusOutput,
  VerifyInput,
  VerifyOutput,
} from '../shared/types.ts';
import {
  checkPostActionHardLimits,
  consumeCreateHardLimits,
  evaluatePolicy,
  getPolicyThresholds,
  readCurrentSignals,
  recordFailureSignal,
  stepUpMethods,
} from './policy.ts';
import { HttpTurnstileAdapter } from './turnstile.ts';
import type { RateLimiter, StateStore, TurnstileAdapter } from './types.ts';

const ONE_MIN_MS = 60_000;
const PROVIDER_TOKEN_REPLAY_TTL_MS = 10 * 60_000;

export class VerifierService {
  readonly config: VerifierConfig;
  private readonly store: StateStore;
  private readonly limiter: RateLimiter;
  private readonly turnstile: TurnstileAdapter;
  private readonly nowFn: () => number;

  constructor(deps: {
    config: VerifierConfig;
    store: StateStore;
    limiter: RateLimiter;
    turnstile?: TurnstileAdapter;
    nowFn?: () => number;
  }) {
    this.config = deps.config;
    this.store = deps.store;
    this.limiter = deps.limiter;
    this.turnstile = deps.turnstile ?? new HttpTurnstileAdapter();
    this.nowFn = deps.nowFn ?? (() => Date.now());
  }

  authenticateService(authHeader: string | undefined, requiredScope: ApiScope): ApiKeyEntry {
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw unauthorized('Missing bearer service credential.', 'missing_bearer');
    }
    const secret = authHeader.slice('Bearer '.length).trim();
    if (secret.length < 8) {
      throw unauthorized('Invalid service credential.', 'short_bearer');
    }
    const presentedDigest = sha256Hex(secret);
    let matched: ApiKeyEntry | undefined;
    for (const entry of this.config.apiKeys) {
      if (safeEqualHex(entry.secretDigest, presentedDigest)) {
        matched = entry;
      }
    }
    if (!matched || !matched.active) {
      throw unauthorized('Invalid or inactive service credential.', 'invalid_api_key');
    }
    if (!matched.scopes.includes(requiredScope)) {
      throw forbidden('Credential lacks required scope.', 'missing_scope');
    }
    return matched;
  }

  getSiteOrThrow(siteId: string): SiteConfig {
    const site = this.config.sites.get(siteId);
    if (!site || !site.enabled) {
      throw invalidRequest('Unknown or disabled siteId.', 'unknown_site');
    }
    return site;
  }

  assertWidgetOrigin(meta: RequestMeta): void {
    if (!meta.origin || meta.origin !== this.config.origin) {
      throw forbidden('Component endpoint requires verifier same-origin request.', 'widget_origin_mismatch');
    }
    if (meta.secFetchSite && meta.secFetchSite !== 'same-origin') {
      throw forbidden('Cross-site component call rejected.', 'sec_fetch_site_mismatch');
    }
  }

  private wrapDependencyError(err: unknown): never {
    if (err instanceof AppError) {
      throw err;
    }
    throw temporarilyUnavailable('storage_unavailable', 2);
  }

  async createTransaction(
    input: CreateTransactionInput,
    auth: ApiKeyEntry,
    meta: RequestMeta,
  ): Promise<CreateTransactionOutput> {
    if (auth.siteId !== input.siteId) {
      throw forbidden('Credential is not authorized for this site.', 'site_scope_mismatch');
    }
    const site = this.getSiteOrThrow(input.siteId);
    if (!site.allowedActions.includes(input.action)) {
      throw invalidRequest('Action is not configured for this site.', 'action_not_allowed');
    }
    if (!site.allowedOrigins.includes(input.embedOrigin)) {
      throw invalidRequest('embedOrigin is not configured for this site.', 'embed_origin_not_allowed');
    }

    const nowMs = this.nowFn();
    try {
      const ctx = {
        site,
        action: input.action,
        sessionRef: input.sessionRef,
        targetRef: input.targetRef,
        networkGroup: meta.networkGroup,
      };
      if (site.verificationMode === 'strict' && (!site.turnstileEnabled || !site.turnstileSiteKey || !site.turnstileSecretKey)) {
        throw temporarilyUnavailable('provider_not_configured', 30);
      }
      const signals = await consumeCreateHardLimits(ctx, this.store, this.limiter, nowMs);
      const evaluation = evaluatePolicy(site, signals);

      const txId = generateId('tx');
      const transactionToken = generateOpaqueToken(32);
      const txTokenDigest = sha256Hex(transactionToken);
      const expiresAtMs = nowMs + this.config.interactionTtlMs;

      const created = await this.store.createTransaction({
        id: txId,
        siteId: input.siteId,
        action: input.action,
        sessionRef: input.sessionRef,
        operationId: input.operationId,
        targetRef: input.targetRef,
        embedOrigin: input.embedOrigin,
        txTokenDigest,
        state: evaluation.state,
        allowedMethods: evaluation.allowedMethods,
        policyVersion: evaluation.policyVersion,
        riskLevel: evaluation.riskLevel,
        nowMs,
        expiresAtMs,
      });

      if (!created.ok) {
        throw operationConflict(
          'This operation already exists with incompatible binding or has been redeemed.',
          created.reason,
        );
      }

      return {
        transactionToken,
        state: created.record.state,
        expiresAt: new Date(created.record.expiresAtMs).toISOString(),
        allowedMethods: created.record.allowedMethods,
        ...(created.record.allowedMethods.includes('provider') ? { cdata: created.record.id } : {}),
      };
    } catch (err) {
      this.wrapDependencyError(err);
    }
  }

  async getStatus(transactionToken: string, meta: RequestMeta): Promise<StatusOutput> {
    this.assertWidgetOrigin(meta);
    const nowMs = this.nowFn();
    try {
      const digest = sha256Hex(transactionToken);
      const tx = await this.store.getTransactionByDigest(digest);
      if (!tx) {
        throw verificationRejected('Invalid transaction credential.', 'tx_not_found');
      }
      const site = this.getSiteOrThrow(tx.siteId);
      const thresholds = getPolicyThresholds(site);
      const pollCheck = await this.limiter.check(
        `{${tx.siteId}}:poll:${tx.id}`,
        thresholds.budgets.statusPollPerTxPerMin,
        ONE_MIN_MS,
      );
      if (!pollCheck.allowed) {
        throw rateLimited(pollCheck.retryAfterSec, 'poll_budget_exceeded');
      }

      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expiresAtMs)) {
        if (tx.state !== 'expired') {
          await this.store.markTransactionExpired(tx.id, 'ttl', nowMs);
        }
        throw expiredError('Verification transaction has expired.', 'tx_expired');
      }

      return {
        state: tx.state,
        expiresAt: new Date(tx.expiresAtMs).toISOString(),
        allowedMethods: tx.allowedMethods,
        ...(tx.allowedMethods.includes('provider') ? { cdata: tx.id } : {}),
      };
    } catch (err) {
      this.wrapDependencyError(err);
    }
  }

  async completeTransaction(
    input: { transactionToken: string; intent: CompleteIntent; providerToken?: string },
    meta: RequestMeta,
  ): Promise<CompleteOutput> {
    this.assertWidgetOrigin(meta);
    const nowMs = this.nowFn();
    try {
      const txTokenDigest = sha256Hex(input.transactionToken);
      const tx = await this.store.getTransactionByDigest(txTokenDigest);
      if (!tx) {
        throw verificationRejected('Invalid transaction credential.', 'tx_not_found');
      }
      const site = this.getSiteOrThrow(tx.siteId);
      const thresholds = getPolicyThresholds(site);

      const rateCheck = await this.limiter.check(
        `{${tx.siteId}}:complete:${tx.id}`,
        thresholds.budgets.completePerTxPerMin,
        ONE_MIN_MS,
      );
      if (!rateCheck.allowed) {
        throw rateLimited(rateCheck.retryAfterSec, 'complete_rate_limited');
      }

      if (tx.state === 'expired' || (tx.state !== 'issued' && nowMs >= tx.expiresAtMs)) {
        if (tx.state !== 'expired') {
          await this.store.markTransactionExpired(tx.id, 'ttl', nowMs);
        }
        throw expiredError('Verification transaction has expired.', 'tx_expired');
      }
      if (tx.state === 'issued') {
        throw restartRequired('A credential has already been issued for this transaction.', 'already_issued');
      }

      if (site.verificationMode === 'strict' && input.intent !== 'provider') {
        throw stateConflict('Strict verification mode requires provider verification.', 'strict_requires_provider');
      }

      const attempt = await this.store.incrementCompleteAttempt(tx.id, this.config.maxCompleteAttempts, nowMs);
      if (!attempt.allowed) {
        throw rateLimited(30, 'max_complete_attempts');
      }

      const ctx = {
        site,
        action: tx.action,
        sessionRef: tx.sessionRef,
        targetRef: tx.targetRef,
        networkGroup: meta.networkGroup,
      };

      if (input.intent === 'claim') {
        if (tx.state !== 'ready') {
          throw stateConflict('Transaction is not ready to claim a credential.', 'claim_wrong_state');
        }
        await checkPostActionHardLimits(ctx, this.limiter);
        const verificationToken = generateOpaqueToken(32);
        const tokenDigest = sha256Hex(verificationToken);
        const tokenExpiresAtMs = nowMs + this.config.tokenTtlMs;
        const issued = await this.store.issueCredentialFromReady(
          tx.id,
          generateId('cred'),
          tokenDigest,
          nowMs,
          tokenExpiresAtMs,
        );
        this.throwIfIssueFailed(issued);
        return {
          state: 'issued',
          verificationToken,
          expiresAt: new Date(issued.expiresAtMs).toISOString(),
        };
      }

      if (input.intent === 'continue') {
        if (tx.state !== 'confirmation_required') {
          throw stateConflict('Transaction does not await confirmation.', 'continue_wrong_state');
        }
        await checkPostActionHardLimits(ctx, this.limiter);
        const signals = await readCurrentSignals(ctx, this.limiter);
        // Confirmation expresses user intent only; it never lowers risk on its own.
        // Re-evaluate signals: escalate to step_up if signals reached high, otherwise issue.
        const reEval = evaluatePolicy(
          { ...site, policyProfile: site.policyProfile === 'demo-confirm' ? 'balanced' : site.policyProfile },
          signals,
        );
        if (reEval.riskLevel === 'high' && reEval.allowedMethods.length > 0) {
          const methods = stepUpMethods(site);
          if (methods.length > 0) {
            const escalated = await this.store.transitionConfirmation(
              tx.id,
              {
                kind: 'step_up',
                allowedMethods: methods,
                nextExpiresAtMs: nowMs + this.config.interactionTtlMs,
              },
              nowMs,
            );
            this.throwIfIssueFailed(escalated);
            return {
              state: 'step_up_required',
              expiresAt: new Date(escalated.expiresAtMs).toISOString(),
              allowedMethods: methods,
            };
          }
        }

        const verificationToken = generateOpaqueToken(32);
        const tokenDigest = sha256Hex(verificationToken);
        const tokenExpiresAtMs = nowMs + this.config.tokenTtlMs;
        const issued = await this.store.transitionConfirmation(
          tx.id,
          {
            kind: 'issue',
            credentialId: generateId('cred'),
            tokenDigest,
            tokenExpiresAtMs,
          },
          nowMs,
        );
        this.throwIfIssueFailed(issued);
        return {
          state: 'issued',
          verificationToken,
          expiresAt: new Date(issued.expiresAtMs).toISOString(),
        };
      }

      // intent === 'provider'
      if (!site.turnstileEnabled || !site.turnstileSecretKey || !site.turnstileVerifyUrl || !site.turnstileSiteKey) {
        throw temporarilyUnavailable('provider_not_configured', 30);
      }
      if (tx.state !== 'step_up_required' && tx.state !== 'pending_email') {
        throw stateConflict('Transaction does not accept provider verification.', 'provider_wrong_state');
      }
      if (!tx.allowedMethods.includes('provider')) {
        throw stateConflict('Provider verification is not allowed for this transaction.', 'provider_not_allowed');
      }
      if (!input.providerToken) {
        throw invalidRequest('providerToken is required.', 'missing_provider_token');
      }

      const siteProvBudget = await this.limiter.check(
        `{${tx.siteId}}:prov:site`,
        thresholds.budgets.providerPerSitePerMin,
        ONE_MIN_MS,
      );
      if (!siteProvBudget.allowed) {
        throw rateLimited(siteProvBudget.retryAfterSec, 'provider_budget_site');
      }
      const sessProvBudget = await this.limiter.check(
        `{${tx.siteId}}:prov:session:${tx.sessionRef}`,
        thresholds.budgets.providerPerSessionPerMin,
        ONE_MIN_MS,
      );
      if (!sessProvBudget.allowed) {
        throw rateLimited(sessProvBudget.retryAfterSec, 'provider_budget_session');
      }

      const providerDigest = sha256Hex(input.providerToken);
      const reserved = await this.store.reserveProviderToken(
        providerDigest,
        tx.siteId,
        tx.id,
        nowMs,
        nowMs + PROVIDER_TOKEN_REPLAY_TTL_MS,
      );
      if (!reserved) {
        await recordFailureSignal(tx.siteId, tx.sessionRef, tx.targetRef, this.limiter);
        throw verificationRejected('Provider token has already been used.', 'provider_replay');
      }

      // Turnstile reports the hostname of the document rendering the challenge (the verifier iframe origin).
      const expectedHostname = new URL(this.config.origin).hostname;
      // Turnstile requires a UUID idempotency_key; reuse the same UUID across the adapter's transient retry.
      const idempotencyKey = randomUUID();
      const verifyResult = await this.turnstile.verify({
        secretKey: site.turnstileSecretKey,
        verifyUrl: site.turnstileVerifyUrl,
        providerToken: input.providerToken,
        idempotencyKey,
        expectedHostname,
        expectedAction: tx.action,
        expectedCdata: tx.id,
        requireCdata: site.verificationMode === 'strict',
        timeoutMs: site.turnstileTimeoutMs ?? 4000,
      });

      if (!verifyResult.ok) {
        if (verifyResult.code === 'TEMPORARILY_UNAVAILABLE') {
          await this.store.releaseProviderToken(providerDigest, tx.id);
          throw temporarilyUnavailable(verifyResult.reason, 2);
        }
        await recordFailureSignal(tx.siteId, tx.sessionRef, tx.targetRef, this.limiter);
        throw verificationRejected('Provider verification failed.', verifyResult.reason);
      }

      // Always re-check hard limits after step-up succeeds.
      await checkPostActionHardLimits(ctx, this.limiter);

      const verificationToken = generateOpaqueToken(32);
      const tokenDigest = sha256Hex(verificationToken);
      const tokenExpiresAtMs = nowMs + this.config.tokenTtlMs;
      const issued = await this.store.issueCredentialFromProvider(
        tx.id,
        generateId('cred'),
        tokenDigest,
        providerDigest,
        `prov_${providerDigest.slice(0, 32)}`,
        nowMs,
        tokenExpiresAtMs,
      );
      this.throwIfIssueFailed(issued);
      return {
        state: 'issued',
        verificationToken,
        expiresAt: new Date(issued.expiresAtMs).toISOString(),
      };
    } catch (err) {
      this.wrapDependencyError(err);
    }
  }

  private throwIfIssueFailed(
    res:
      | { ok: true; expiresAtMs: number }
      | { ok: false; code: 'EXPIRED' | 'STATE_CONFLICT' | 'RESTART_REQUIRED' | 'VERIFICATION_REJECTED'; reason: string },
  ): asserts res is { ok: true; expiresAtMs: number } {
    if (res.ok) return;
    if (res.code === 'EXPIRED') throw expiredError('Verification transaction has expired.', res.reason);
    if (res.code === 'RESTART_REQUIRED') throw restartRequired('Verification must be restarted.', res.reason);
    if (res.code === 'STATE_CONFLICT') throw stateConflict('Invalid transaction state transition.', res.reason);
    throw verificationRejected('Verification could not be accepted.', res.reason);
  }

  async beginPendingEmail(
    input: { transactionToken: string; evidenceId: string },
    auth: ApiKeyEntry,
  ): Promise<{ state: 'pending_email'; expiresAt: string }> {
    const nowMs = this.nowFn();
    try {
      const txTokenDigest = sha256Hex(input.transactionToken);
      const tx = await this.store.getTransactionByDigest(txTokenDigest);
      if (!tx || tx.siteId !== auth.siteId) {
        throw verificationRejected('Invalid transaction for email step-up.', 'tx_not_found');
      }
      const site = this.getSiteOrThrow(tx.siteId);
      if (site.verificationMode === 'strict' || !site.allowEmailStepUp) {
        throw forbidden('Email attestation is disabled for this site.', 'email_disabled');
      }
      const result = await this.store.beginPendingEmail(
        txTokenDigest,
        auth.siteId,
        input.evidenceId,
        nowMs,
        nowMs + this.config.emailPendingTtlMs,
      );
      if (!result.ok) {
        if (result.code === 'EXPIRED') throw expiredError('Transaction expired.', result.reason);
        if (result.code === 'STATE_CONFLICT') throw stateConflict('Transaction cannot enter pending_email.', result.reason);
        throw verificationRejected('Invalid transaction for email step-up.', result.reason);
      }
      return {
        state: 'pending_email',
        expiresAt: new Date(result.expiresAtMs).toISOString(),
      };
    } catch (err) {
      this.wrapDependencyError(err);
    }
  }

  async attest(
    input: { transactionToken: string; method: 'email'; evidenceId: string },
    auth: ApiKeyEntry,
  ): Promise<{ state: string }> {
    const nowMs = this.nowFn();
    try {
      const txTokenDigest = sha256Hex(input.transactionToken);
      const tx = await this.store.getTransactionByDigest(txTokenDigest);
      if (!tx || tx.siteId !== auth.siteId) {
        throw verificationRejected('Invalid transaction for attestation.', 'tx_not_found');
      }
      const site = this.getSiteOrThrow(tx.siteId);
      if (site.verificationMode === 'strict' || !site.allowEmailStepUp) {
        throw forbidden('Email attestation is disabled for this site.', 'email_disabled');
      }
      await checkPostActionHardLimits(
        { site, action: tx.action, sessionRef: tx.sessionRef, targetRef: tx.targetRef },
        this.limiter,
      );

      const result = await this.store.attestEmail(
        txTokenDigest,
        auth.siteId,
        input.evidenceId,
        nowMs,
        nowMs + this.config.interactionTtlMs,
      );
      if (!result.ok) {
        if (result.code === 'EXPIRED') throw expiredError('Transaction expired.', result.reason);
        if (result.code === 'STATE_CONFLICT') throw stateConflict('Attestation conflicts with transaction state.', result.reason);
        throw verificationRejected('Attestation rejected.', result.reason);
      }
      return { state: result.state };
    } catch (err) {
      this.wrapDependencyError(err);
    }
  }

  getPublicWidgetConfig(siteId: string): {
    siteId: string;
    verificationMode: string;
    providerConfigured: boolean;
    allowEmailStepUp: boolean;
  } {
    const site = this.getSiteOrThrow(siteId);
    const providerConfigured = Boolean(
      site.turnstileEnabled && site.turnstileSiteKey && site.turnstileSecretKey,
    );
    return {
      siteId: site.siteId,
      verificationMode: site.verificationMode,
      providerConfigured,
      allowEmailStepUp: site.verificationMode !== 'strict' && site.allowEmailStepUp,
    };
  }

  async verify(input: VerifyInput, auth: ApiKeyEntry): Promise<VerifyOutput> {
    if (auth.siteId !== input.siteId) {
      throw forbidden('Credential is not authorized for this site.', 'site_scope_mismatch');
    }
    const site = this.getSiteOrThrow(input.siteId);
    const nowMs = this.nowFn();
    try {
      const tokenDigest = sha256Hex(input.verificationToken);
      const result = await this.store.redeemCredential({
        tokenDigest,
        siteId: input.siteId,
        action: input.action,
        sessionRef: input.sessionRef,
        operationId: input.operationId,
        targetRef: input.targetRef,
        nowMs,
        retryWindowMs: this.config.verifyRetryWindowMs,
        requireProviderAttestation: site.verificationMode === 'strict',
      });

      if (!result.ok) {
        if (result.code === 'OPERATION_CONFLICT') {
          throw operationConflict('Operation ID is already bound to different verification data.', result.reason);
        }
        if (result.code === 'EXPIRED') {
          throw expiredError('Verification credential has expired. Please restart verification.', result.reason);
        }
        await recordFailureSignal(input.siteId, input.sessionRef, input.targetRef, this.limiter);
        throw verificationRejected('Verification credential could not be accepted.', result.reason);
      }

      return {
        verified: true,
        verifiedAt: new Date(result.verifiedAtMs).toISOString(),
      };
    } catch (err) {
      this.wrapDependencyError(err);
    }
  }
}
