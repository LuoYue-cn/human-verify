import type { TurnstileAdapter, TurnstileVerifyInput, TurnstileVerifyResult } from './types.ts';

interface TurnstileApiResponse {
  success?: boolean;
  hostname?: string;
  action?: string;
  cdata?: string;
  'error-codes'?: string[];
}

export class HttpTurnstileAdapter implements TurnstileAdapter {
  private readonly fetchImpl: typeof fetch;

  constructor(fetchImpl: typeof fetch = fetch) {
    this.fetchImpl = fetchImpl;
  }

  async verify(input: TurnstileVerifyInput): Promise<TurnstileVerifyResult> {
    // Turnstile supports idempotency_key for safe transient-fault retries.
    // Perform at most one retry on network/timeout/5xx errors using the exact same idempotency_key.
    for (let attempt = 0; attempt < 2; attempt++) {
      const controller = new AbortController();
      const safeTimeoutMs = Number.isFinite(input.timeoutMs) ? Math.max(500, input.timeoutMs) : 4000;
      const timer = setTimeout(() => controller.abort(), safeTimeoutMs);
      try {
        const res = await this.fetchImpl(input.verifyUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          redirect: 'error',
          signal: controller.signal,
          body: JSON.stringify({
            secret: input.secretKey,
            response: input.providerToken,
            idempotency_key: input.idempotencyKey,
          }),
        });
        if (res.status >= 500 || res.status === 429) {
          if (attempt === 0) {
            continue;
          }
          return { ok: false, code: 'TEMPORARILY_UNAVAILABLE', reason: 'provider_upstream_error' };
        }
        if (!res.ok) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_http_rejected' };
        }
        const payload = (await res.json()) as TurnstileApiResponse;
        if (payload.success !== true) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_success_false' };
        }
        if (!payload.hostname || payload.hostname.toLowerCase() !== input.expectedHostname.toLowerCase()) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_hostname_mismatch' };
        }
        if (!payload.action || payload.action !== input.expectedAction) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_action_mismatch' };
        }
        if (input.requireCdata && !payload.cdata) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_cdata_missing' };
        }
        if (payload.cdata !== undefined && payload.cdata !== input.expectedCdata) {
          return { ok: false, code: 'VERIFICATION_REJECTED', reason: 'provider_cdata_mismatch' };
        }
        return { ok: true };
      } catch (err) {
        if (attempt === 0) {
          continue;
        }
        const isAbort = err instanceof Error && err.name === 'AbortError';
        return {
          ok: false,
          code: 'TEMPORARILY_UNAVAILABLE',
          reason: isAbort ? 'provider_timeout' : 'provider_network_error',
        };
      } finally {
        clearTimeout(timer);
      }
    }
    return { ok: false, code: 'TEMPORARILY_UNAVAILABLE', reason: 'provider_unavailable' };
  }
}
