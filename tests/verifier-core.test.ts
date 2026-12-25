import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { loadVerifierConfig } from '../src/shared/config.ts';
import { computeSessionRef, computeTargetRef } from '../src/shared/crypto.ts';
import { AppError } from '../src/shared/errors.ts';
import { HttpTurnstileAdapter } from '../src/verifier/turnstile.ts';
import { VerifierService } from '../src/verifier/service.ts';
import { PostgresStateStore, type PgClient, type PgPool } from '../src/verifier/stores/postgres-store.ts';
import { RedisRateLimiter } from '../src/verifier/stores/redis-rate-limiter.ts';
import { SqliteRateLimiter } from '../src/verifier/stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from '../src/verifier/stores/sqlite-store.ts';

const VERIFIER_ORIGIN = 'http://127.0.0.1:4200';
const DEMO_ORIGIN = 'http://localhost:4100';

function makeHarness(opts?: {
  profile?: 'balanced' | 'demo-low' | 'demo-confirm' | 'demo-stepup';
  turnstileEnabled?: boolean;
  turnstileImpl?: { verify: typeof HttpTurnstileAdapter.prototype.verify };
}) {
  let now = Date.parse('2026-12-25T08:00:00.000Z');
  const config = loadVerifierConfig({
    APP_ENV: 'test',
    DEMO_SITE_ID: 'demo-signup',
    DEMO_ACTION: 'signup_email',
    VERIFIER_MODE: 'dev-flow-demo',
    VERIFIER_ORIGIN,
    DEMO_ORIGIN,
    POLICY_PROFILE: opts?.profile ?? 'demo-low',
    TURNSTILE_ENABLED: opts?.turnstileEnabled ? 'true' : 'false',
    ALLOW_EMAIL_STEPUP: 'true',
    TURNSTILE_SITE_KEY: opts?.turnstileEnabled ? 'ts-site-key' : undefined,
    TURNSTILE_SECRET_KEY: opts?.turnstileEnabled ? 'ts-secret-key' : undefined,
  });
  const store = new SqliteStateStore(':memory:');
  const limiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows', () => now);
  const service = new VerifierService({
    config,
    store,
    limiter,
    turnstile: opts?.turnstileImpl,
    nowFn: () => now,
  });
  const createAuth = service.authenticateService('Bearer dev-create-key-change-me', 'tx:create');
  const attestAuth = service.authenticateService('Bearer dev-attest-key-change-me', 'tx:attest');
  const verifyAuth = service.authenticateService('Bearer dev-verify-key-change-me', 'tx:verify');
  const widgetMeta = { requestId: 'req-12345678', origin: VERIFIER_ORIGIN, secFetchSite: 'same-origin' };
  return {
    config,
    store,
    limiter,
    service,
    createAuth,
    attestAuth,
    verifyAuth,
    widgetMeta,
    getNow: () => now,
    advance: (ms: number) => {
      now += ms;
    },
    close: async () => {
      await limiter.close();
      await store.close();
    },
  };
}

describe('VerifierService core semantics', () => {
  it('supports credential TTL independent of tx expiry and 15-min idempotent retry window', async () => {
    const h = makeHarness({ profile: 'demo-low' });
    try {
      const sessionRef = computeSessionRef('s', 'sess-1');
      const targetRef = computeTargetRef('t', 'email', 'alice@example.com');
      const tx = await h.service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_ttl_retry_00001',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        h.createAuth,
        { requestId: 'r1' },
      );
      assert.equal(tx.state, 'ready');

      // Advance to 4m55s of tx life, then claim -> token must still get a full 2-minute TTL.
      h.advance(4 * 60_000 + 55_000);
      const claimed = await h.service.completeTransaction(
        { transactionToken: tx.transactionToken, intent: 'claim' },
        h.widgetMeta,
      );
      assert.equal(claimed.state, 'issued');
      assert.ok(claimed.verificationToken);
      assert.equal(Date.parse(claimed.expiresAt!) - h.getNow(), 2 * 60_000);

      // Verify after tx would have expired (at +1m of token life)
      h.advance(60_000);
      const firstVerify = await h.service.verify(
        {
          verificationToken: claimed.verificationToken!,
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_ttl_retry_00001',
          targetRef,
        },
        h.verifyAuth,
      );
      assert.equal(firstVerify.verified, true);

      // Advance 5 minutes so original token TTL (2m) is long expired, but 15m ledger window is active.
      h.advance(5 * 60_000);
      const retryVerify = await h.service.verify(
        {
          verificationToken: claimed.verificationToken!,
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_ttl_retry_00001',
          targetRef,
        },
        h.verifyAuth,
      );
      assert.deepEqual(retryVerify, firstVerify);

      // Same operationId with modified targetRef returns OPERATION_CONFLICT.
      await assert.rejects(
        () =>
          h.service.verify(
            {
              verificationToken: claimed.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_ttl_retry_00001',
              targetRef: computeTargetRef('t', 'email', 'bob@example.com'),
            },
            h.verifyAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 409 && err.code === 'OPERATION_CONFLICT',
      );

      // Past 15m ledger window, even matching retry is rejected.
      h.advance(11 * 60_000);
      await assert.rejects(
        () =>
          h.service.verify(
            {
              verificationToken: claimed.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_ttl_retry_00001',
              targetRef,
            },
            h.verifyAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 422 && err.code === 'VERIFICATION_REJECTED',
      );
    } finally {
      await h.close();
    }
  });

  it('re-evaluates risk on confirmation and escalates when failures crossed threshold', async () => {
    const h = makeHarness({ profile: 'demo-confirm' });
    try {
      const sessionRef = computeSessionRef('s', 'sess-confirm');
      const targetRef = computeTargetRef('t', 'email', 'confirm@example.com');
      const tx = await h.service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_confirm_escalate_1',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        h.createAuth,
        { requestId: 'r1' },
      );
      assert.equal(tx.state, 'confirmation_required');

      // Inject failure signals so continue re-evaluation escalates to step_up_required rather than blindly issuing.
      await h.limiter.check(`{demo-signup}:fail:session:${sessionRef}`, 100, 600_000, 3);
      const res = await h.service.completeTransaction(
        { transactionToken: tx.transactionToken, intent: 'continue' },
        h.widgetMeta,
      );
      assert.equal(res.state, 'step_up_required');
      assert.equal(res.verificationToken, undefined);
      assert.deepEqual(res.allowedMethods, ['email']);
    } finally {
      await h.close();
    }
  });

  it('supersedes old unredeemed credentials atomically when restarting same operation', async () => {
    const h = makeHarness({ profile: 'demo-low' });
    try {
      const sessionRef = computeSessionRef('s', 'sess-restart');
      const targetRef = computeTargetRef('t', 'email', 'restart@example.com');
      const tx1 = await h.service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_restart_same_001',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        h.createAuth,
        { requestId: 'r1' },
      );
      const oldClaim = await h.service.completeTransaction(
        { transactionToken: tx1.transactionToken, intent: 'claim' },
        h.widgetMeta,
      );

      // Response lost before submit -> restart same operation -> old credential revoked!
      const tx2 = await h.service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_restart_same_001',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        h.createAuth,
        { requestId: 'r2' },
      );
      const newClaim = await h.service.completeTransaction(
        { transactionToken: tx2.transactionToken, intent: 'claim' },
        h.widgetMeta,
      );

      await assert.rejects(
        () =>
          h.service.verify(
            {
              verificationToken: oldClaim.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_restart_same_001',
              targetRef,
            },
            h.verifyAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 422,
      );

      const ok = await h.service.verify(
        {
          verificationToken: newClaim.verificationToken!,
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_restart_same_001',
          targetRef,
        },
        h.verifyAuth,
      );
      assert.equal(ok.verified, true);
    } finally {
      await h.close();
    }
  });

  it('validates Turnstile response hostname, action, cdata, replay, and transient retry', async () => {
    let calls = 0;
    const seenKeys: string[] = [];
    const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const mockAdapter = new HttpTurnstileAdapter(async (_url, init) => {
      calls++;
      assert.equal(init?.redirect, 'error');
      const payload = JSON.parse(String(init?.body));
      assert.match(payload.idempotency_key, UUID_V4_RE);
      seenKeys.push(payload.idempotency_key);
      if (calls === 1) {
        return new Response('err', { status: 502 });
      }
      if (payload.response === 'good-token') {
        return new Response(
          JSON.stringify({
            success: true,
            hostname: '127.0.0.1',
            action: 'signup_email',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (payload.response === 'bad-host') {
        return new Response(
          JSON.stringify({
            success: true,
            hostname: 'evil.example',
            action: 'signup_email',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          success: true,
          hostname: '127.0.0.1',
          action: 'wrong_action',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const h = makeHarness({ profile: 'demo-stepup', turnstileEnabled: true, turnstileImpl: mockAdapter });
    try {
      const sessionRef = computeSessionRef('s', 'sess-ts');
      const targetRef = computeTargetRef('t', 'email', 'ts@example.com');
      const tx = await h.service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_turnstile_check_1',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        h.createAuth,
        { requestId: 'r1' },
      );
      assert.deepEqual(tx.allowedMethods, ['email', 'provider']);

      // First call hits 502 then retries with same idempotency_key and succeeds.
      const ok = await h.service.completeTransaction(
        { transactionToken: tx.transactionToken, intent: 'provider', providerToken: 'good-token' },
        h.widgetMeta,
      );
      assert.equal(ok.state, 'issued');
      assert.equal(calls, 2);
      assert.equal(seenKeys[0], seenKeys[1]);

      // Reusing same providerToken on a new transaction is rejected as replay.
      const tx2 = await h.service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_turnstile_check_2',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        h.createAuth,
        { requestId: 'r2' },
      );
      await assert.rejects(
        () =>
          h.service.completeTransaction(
            { transactionToken: tx2.transactionToken, intent: 'provider', providerToken: 'good-token' },
            h.widgetMeta,
          ),
        (err: unknown) => err instanceof AppError && err.code === 'VERIFICATION_REJECTED',
      );

      // Hostname mismatch rejected.
      await assert.rejects(
        () =>
          h.service.completeTransaction(
            { transactionToken: tx2.transactionToken, intent: 'provider', providerToken: 'bad-host' },
            h.widgetMeta,
          ),
        (err: unknown) => err instanceof AppError && err.code === 'VERIFICATION_REJECTED',
      );
      // Action mismatch rejected.
      await assert.rejects(
        () =>
          h.service.completeTransaction(
            { transactionToken: tx2.transactionToken, intent: 'provider', providerToken: 'bad-action' },
            h.widgetMeta,
          ),
        (err: unknown) => err instanceof AppError && err.code === 'VERIFICATION_REJECTED',
      );
    } finally {
      await h.close();
    }
  });

  it('wires RedisRateLimiter to lua script and PostgresStateStore to SQL contract', async () => {
    const evalCalls: Array<unknown[]> = [];
    const redisLimiter = new RedisRateLimiter({
      async eval(script, numKeys, ...args) {
        evalCalls.push([script, numKeys, ...args]);
        return [1, 1, 60_000];
      },
      async quit() {
        return 'OK';
      },
    });
    const res = await redisLimiter.check('{site}:k', 5, 60_000);
    assert.equal(res.allowed, true);
    assert.equal(res.retryAfterSec, 60);
    assert.equal(evalCalls.length, 1);
    assert.ok(String(evalCalls[0][0]).includes('PEXPIRE'));
    await redisLimiter.close();

    // Validate PostgreSQL migration file exists and PostgresStateStore executes transactional SQL.
    const pgMigration = fs.readFileSync(
      new URL('../migrations/postgres/001_init.sql', import.meta.url),
      'utf8',
    );
    assert.ok(pgMigration.includes('hc_verification_ledger'));
    const queries: string[] = [];
    const fakeClient: PgClient = {
      async query(text) {
        queries.push(text);
        if (text.includes('SELECT * FROM hc_transactions') && text.includes('WHERE tx_token_digest')) {
          return { rows: [], rowCount: 0 };
        }
        return { rows: [], rowCount: 0 };
      },
      release() {},
    };
    const fakePool: PgPool = {
      async query(text) {
        queries.push(text);
        return { rows: [], rowCount: 0 };
      },
      async connect() {
        return fakeClient;
      },
      async end() {},
    };
    const pgStore = new PostgresStateStore(fakePool);
    const missing = await pgStore.getTransactionByDigest('abc');
    assert.equal(missing, undefined);
    assert.ok(queries[0].includes('hc_transactions'));
    await pgStore.close();
  });

  it('uses the exact same PostgreSQL advisory lock SQL and key in createTransaction and redeemCredential', async () => {
    const calls: Array<{ text: string; values: readonly unknown[] | undefined }> = [];
    const fakeClient: PgClient = {
      async query(text, values) {
        calls.push({ text, values });
        if (text.includes('SELECT operation_id FROM hc_verification_ledger')) {
          return { rows: [{ operation_id: 'op_lock_0001' }] as never[], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
      release() {},
    };
    const fakePool: PgPool = {
      async query(text, values) {
        calls.push({ text, values });
        return { rows: [], rowCount: 0 };
      },
      async connect() {
        return fakeClient;
      },
      async end() {},
    };
    const pgStore = new PostgresStateStore(fakePool);
    try {
      const createRes = await pgStore.createTransaction({
        id: 'tx_lock_1',
        siteId: 'site-lock',
        action: 'verify_action',
        sessionRef: 'sref',
        operationId: 'op_lock_0001',
        targetRef: 'tref',
        embedOrigin: DEMO_ORIGIN,
        txTokenDigest: 'a'.repeat(64),
        state: 'ready',
        allowedMethods: ['provider'],
        policyVersion: 'v1',
        riskLevel: 'low',
        nowMs: 1_000,
        expiresAtMs: 61_000,
      });
      assert.equal(createRes.ok, false);
      const createLocks = calls.filter((c) => c.text.includes('pg_advisory_xact_lock'));
      const createBeginIdx = calls.findIndex((c) => c.text === 'BEGIN');
      const createLockIdx = calls.findIndex((c) => c.text.includes('pg_advisory_xact_lock'));
      const createLedgerIdx = calls.findIndex((c) => c.text.includes('hc_verification_ledger'));
      assert.equal(createLocks.length, 1);
      assert.ok(createBeginIdx >= 0 && createBeginIdx < createLockIdx && createLockIdx < createLedgerIdx);

      calls.length = 0;
      const redeemRes = await pgStore.redeemCredential({
        tokenDigest: 'b'.repeat(64),
        siteId: 'site-lock',
        action: 'verify_action',
        sessionRef: 'sref',
        operationId: 'op_lock_0001',
        targetRef: 'tref',
        nowMs: 2_000,
        retryWindowMs: 900_000,
        requireProviderAttestation: true,
      });
      assert.equal(redeemRes.ok, false);
      const redeemLocks = calls.filter((c) => c.text.includes('pg_advisory_xact_lock'));
      const redeemBeginIdx = calls.findIndex((c) => c.text === 'BEGIN');
      const redeemLockIdx = calls.findIndex((c) => c.text.includes('pg_advisory_xact_lock'));
      const redeemLedgerIdx = calls.findIndex((c) => c.text.includes('hc_verification_ledger'));
      assert.equal(redeemLocks.length, 1);
      assert.ok(redeemBeginIdx >= 0 && redeemBeginIdx < redeemLockIdx && redeemLockIdx < redeemLedgerIdx);

      assert.equal(createLocks[0].text, redeemLocks[0].text);
      assert.equal(createLocks[0].text, 'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))');
      assert.deepEqual(createLocks[0].values, redeemLocks[0].values);
      assert.deepEqual(createLocks[0].values, ['site-lock:op_lock_0001']);
    } finally {
      await pgStore.close();
    }
  });
});
