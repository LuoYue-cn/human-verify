import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DevMailboxMailer } from '../src/demo-app/mailer.ts';
import { createDemoServer } from '../src/demo-app/server.ts';
import { DemoAppService } from '../src/demo-app/service.ts';
import { DemoSqliteStore } from '../src/demo-app/store.ts';
import { loadDemoConfig, loadVerifierConfig } from '../src/shared/config.ts';
import { computeSessionRef, computeTargetRef } from '../src/shared/crypto.ts';
import { AppError } from '../src/shared/errors.ts';
import { HttpTurnstileAdapter } from '../src/verifier/turnstile.ts';
import { createVerifierServer } from '../src/verifier/server.ts';
import { VerifierService } from '../src/verifier/service.ts';
import { SqliteRateLimiter } from '../src/verifier/stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from '../src/verifier/stores/sqlite-store.ts';

const VERIFIER_ORIGIN = 'http://127.0.0.1:4200';
const DEMO_ORIGIN = 'http://localhost:4100';

describe('Security, TTL, privacy, and recovery edge cases', () => {
  it('returns 410 EXPIRED for unredeemed expired token while keeping 422 on mismatched binding', async () => {
    let now = Date.parse('2026-12-25T10:00:00.000Z');
    const config = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'dev-flow-demo',
      VERIFIER_ORIGIN,
      DEMO_ORIGIN,
      POLICY_PROFILE: 'demo-low',
    });
    const store = new SqliteStateStore(':memory:');
    const limiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows', () => now);
    const service = new VerifierService({ config, store, limiter, nowFn: () => now });
    const createAuth = service.authenticateService('Bearer dev-create-key-change-me', 'tx:create');
    const verifyAuth = service.authenticateService('Bearer dev-verify-key-change-me', 'tx:verify');
    const widgetMeta = { requestId: 'req-exp-1', origin: VERIFIER_ORIGIN };

    try {
      const sessionRef = computeSessionRef('s', 'sess-exp');
      const targetRef = computeTargetRef('t', 'email', 'exp@example.com');
      const tx = await service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_unredeemed_exp_1',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        createAuth,
        { requestId: 'r1' },
      );
      const claim = await service.completeTransaction(
        { transactionToken: tx.transactionToken, intent: 'claim' },
        widgetMeta,
      );

      // Advance past 2-minute credential TTL without redeeming.
      now += 2 * 60_000 + 1000;

      // Mismatched target must return 422 (must not leak expiry of foreign token).
      await assert.rejects(
        () =>
          service.verify(
            {
              verificationToken: claim.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_unredeemed_exp_1',
              targetRef: computeTargetRef('t', 'email', 'other@example.com'),
            },
            verifyAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 422 && err.code === 'VERIFICATION_REJECTED',
      );

      // Exact matching binding returns 410 EXPIRED.
      await assert.rejects(
        () =>
          service.verify(
            {
              verificationToken: claim.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_unredeemed_exp_1',
              targetRef,
            },
            verifyAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 410 && err.code === 'EXPIRED',
      );
    } finally {
      await limiter.close();
      await store.close();
    }
  });

  it('keeps pending_email alive for 20 min, resets 5-min claim window after attest, and guards evidence reuse', async () => {
    let now = Date.parse('2026-12-25T10:00:00.000Z');
    const config = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'dev-flow-demo',
      VERIFIER_ORIGIN,
      DEMO_ORIGIN,
      ALLOW_EMAIL_STEPUP: 'true',
      POLICY_PROFILE: 'demo-stepup',
    });
    const store = new SqliteStateStore(':memory:');
    const limiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows', () => now);
    const service = new VerifierService({ config, store, limiter, nowFn: () => now });
    const createAuth = service.authenticateService('Bearer dev-create-key-change-me', 'tx:create');
    const attestAuth = service.authenticateService('Bearer dev-attest-key-change-me', 'tx:attest');
    const widgetMeta = { requestId: 'req-em-1', origin: VERIFIER_ORIGIN };

    try {
      const sessionRef = computeSessionRef('s', 'sess-mail-ttl');
      const targetRef = computeTargetRef('t', 'email', 'mailttl@example.com');
      const tx1 = await service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_mail_window_0001',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        createAuth,
        { requestId: 'r1' },
      );
      const pending = await service.beginPendingEmail(
        { transactionToken: tx1.transactionToken, evidenceId: 'emev_unique_0001' },
        attestAuth,
      );
      assert.equal(pending.state, 'pending_email');

      // Advance 10 minutes: past normal 5-min interaction TTL, still inside 20-min email window.
      now += 10 * 60_000;
      const st = await service.getStatus(tx1.transactionToken, widgetMeta);
      assert.equal(st.state, 'pending_email');

      const att1 = await service.attest(
        { transactionToken: tx1.transactionToken, method: 'email', evidenceId: 'emev_unique_0001' },
        attestAuth,
      );
      assert.equal(att1.state, 'ready');

      // Idempotent retry with same evidenceId succeeds.
      const attRetry = await service.attest(
        { transactionToken: tx1.transactionToken, method: 'email', evidenceId: 'emev_unique_0001' },
        attestAuth,
      );
      assert.equal(attRetry.state, 'ready');

      // Different evidenceId on same tx conflicts.
      await assert.rejects(
        () =>
          service.attest(
            { transactionToken: tx1.transactionToken, method: 'email', evidenceId: 'emev_other_00002' },
            attestAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 409 && err.code === 'STATE_CONFLICT',
      );

      // Fresh 5-minute claim window lets user claim at +4 minutes after attest.
      now += 4 * 60_000;
      const claim = await service.completeTransaction(
        { transactionToken: tx1.transactionToken, intent: 'claim' },
        widgetMeta,
      );
      assert.equal(claim.state, 'issued');

      // Reusing emev_unique_0001 on a second transaction must fail.
      const tx2 = await service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_mail_window_0002',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        createAuth,
        { requestId: 'r2' },
      );
      await assert.rejects(
        () =>
          service.attest(
            { transactionToken: tx2.transactionToken, method: 'email', evidenceId: 'emev_unique_0001' },
            attestAuth,
          ),
        (err: unknown) => err instanceof AppError && err.status === 422 && err.code === 'VERIFICATION_REJECTED',
      );
    } finally {
      await limiter.close();
      await store.close();
    }
  });

  it('rejects concurrent cross-operation token theft and verifies Turnstile cdata/timeout handling', async () => {
    let mode: 'cdata-bad' | 'timeout' | 'ok' = 'cdata-bad';
    const adapter = new HttpTurnstileAdapter(async (_url, init) => {
      if (mode === 'timeout') {
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      }
      const body = JSON.parse(String(init?.body));
      assert.ok(body.response);
      return new Response(
        JSON.stringify({
          success: true,
          hostname: '127.0.0.1',
          action: 'signup_email',
          cdata: mode === 'cdata-bad' ? 'wrong-tx-id' : undefined,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const config = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'dev-flow-demo',
      VERIFIER_ORIGIN,
      DEMO_ORIGIN,
      ALLOW_EMAIL_STEPUP: 'true',
      POLICY_PROFILE: 'demo-stepup',
      TURNSTILE_ENABLED: 'true',
      TURNSTILE_SITE_KEY: 'sk',
      TURNSTILE_SECRET_KEY: 'sec',
    });
    const store = new SqliteStateStore(':memory:');
    const limiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows');
    const service = new VerifierService({ config, store, limiter, turnstile: adapter });
    const createAuth = service.authenticateService('Bearer dev-create-key-change-me', 'tx:create');
    const verifyAuth = service.authenticateService('Bearer dev-verify-key-change-me', 'tx:verify');
    const widgetMeta = { requestId: 'req-ts-edge', origin: VERIFIER_ORIGIN };

    try {
      const sessionRef = computeSessionRef('s', 'sess-ts-edge');
      const targetRef = computeTargetRef('t', 'email', 'tsedge@example.com');
      const tx = await service.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_ts_edge_00000001',
          targetRef,
          embedOrigin: DEMO_ORIGIN,
        },
        createAuth,
        { requestId: 'r1' },
      );

      // cdata mismatch rejected
      await assert.rejects(
        () =>
          service.completeTransaction(
            { transactionToken: tx.transactionToken, intent: 'provider', providerToken: 'tok-cdata' },
            widgetMeta,
          ),
        (err: unknown) => err instanceof AppError && err.code === 'VERIFICATION_REJECTED',
      );

      // Timeout returns 503 and releases provider token reservation so a later valid check can proceed.
      mode = 'timeout';
      await assert.rejects(
        () =>
          service.completeTransaction(
            { transactionToken: tx.transactionToken, intent: 'provider', providerToken: 'tok-retry' },
            widgetMeta,
          ),
        (err: unknown) => err instanceof AppError && err.status === 503 && err.code === 'TEMPORARILY_UNAVAILABLE',
      );

      mode = 'ok';
      const issued = await service.completeTransaction(
        { transactionToken: tx.transactionToken, intent: 'provider', providerToken: 'tok-retry' },
        widgetMeta,
      );
      assert.equal(issued.state, 'issued');

      // Concurrent verify: real op vs attacker op with identical token -> only real op wins.
      const results = await Promise.allSettled([
        service.verify(
          {
            verificationToken: issued.verificationToken!,
            siteId: 'demo-signup',
            action: 'signup_email',
            sessionRef,
            operationId: 'op_ts_edge_00000001',
            targetRef,
          },
          verifyAuth,
        ),
        service.verify(
          {
            verificationToken: issued.verificationToken!,
            siteId: 'demo-signup',
            action: 'signup_email',
            sessionRef,
            operationId: 'op_attacker_op_0002',
            targetRef,
          },
          verifyAuth,
        ),
      ]);
      assert.equal(results[0].status, 'fulfilled');
      assert.equal(results[1].status, 'rejected');
    } finally {
      await limiter.close();
      await store.close();
    }
  });

  it('stores no plaintext tokens or raw emails in verifier DB or logs, and recovers from DB write failures', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-edge-'));
    const verifierDbPath = path.join(tmpDir, 'verifier.sqlite');
    const logs: string[] = [];
    const logger = (line: string) => logs.push(line);

    const vStore = new SqliteStateStore(verifierDbPath);
    const vLimiter = new SqliteRateLimiter(verifierDbPath, 'hc_rate_windows');
    const dStore = new DemoSqliteStore(':memory:');
    const dLimiter = new SqliteRateLimiter(':memory:', 'demo_rate_windows');
    const dMailer = new DevMailboxMailer(dStore, true);

    const vConfigBase = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'dev-flow-demo',
      VERIFIER_HOST: '127.0.0.1',
      VERIFIER_PORT: '0',
      VERIFIER_ORIGIN: 'http://127.0.0.1:4200',
      DEMO_ORIGIN: 'http://localhost:4100',
      POLICY_PROFILE: 'demo-low',
    });
    const vServer = createVerifierServer(new VerifierService({ config: vConfigBase, store: vStore, limiter: vLimiter }), {
      logger,
    });
    await new Promise<void>((r) => vServer.listen(0, '127.0.0.1', r));
    const vPort = (vServer.address() as { port: number }).port;
    const vOrigin = `http://127.0.0.1:${vPort}`;

    const dConfigBase = loadDemoConfig({
      APP_ENV: 'test',
      DEMO_HOST: 'localhost',
      DEMO_PORT: '0',
      DEMO_ORIGIN: 'http://localhost:4100',
      VERIFIER_ORIGIN: vOrigin,
    });
    const dServiceTemp = new DemoAppService({ config: dConfigBase, store: dStore, limiter: dLimiter, mailer: dMailer });
    const dServer = createDemoServer(dServiceTemp, { logger });
    await new Promise<void>((r) => dServer.listen(0, 'localhost', r));
    const dPort = (dServer.address() as { port: number }).port;
    const dOrigin = `http://localhost:${dPort}`;

    // Recreate servers with exact dynamic origins bound.
    await new Promise<void>((r) => vServer.close(() => r()));
    await new Promise<void>((r) => dServer.close(() => r()));

    const vConfig = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'dev-flow-demo',
      VERIFIER_HOST: '127.0.0.1',
      VERIFIER_PORT: String(vPort),
      VERIFIER_ORIGIN: vOrigin,
      DEMO_ORIGIN: dOrigin,
      POLICY_PROFILE: 'demo-low',
    });
    const dConfig = loadDemoConfig({
      APP_ENV: 'test',
      DEMO_HOST: 'localhost',
      DEMO_PORT: String(dPort),
      DEMO_ORIGIN: dOrigin,
      VERIFIER_ORIGIN: vOrigin,
    });

    const vServer2 = createVerifierServer(new VerifierService({ config: vConfig, store: vStore, limiter: vLimiter }), {
      logger,
    });
    const dService = new DemoAppService({ config: dConfig, store: dStore, limiter: dLimiter, mailer: dMailer });
    const dServer2 = createDemoServer(dService, { logger });
    await new Promise<void>((r) => vServer2.listen(vPort, '127.0.0.1', r));
    await new Promise<void>((r) => dServer2.listen(dPort, 'localhost', r));

    const secretEmail = 'privacy-check@secret-domain.example';
    try {
      const sessRes = await fetch(`${dOrigin}/api/session`);
      const cookie = (sessRes.headers.get('set-cookie') ?? '').split(';')[0];
      const { csrfToken } = (await sessRes.json()) as { csrfToken: string };

      // Wrong CSRF rejected
      const badCsrf = await fetch(`${dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': 'wrong' },
        body: JSON.stringify({ email: secretEmail, displayName: 'Privacy User' }),
      });
      assert.equal(badCsrf.status, 403);

      const prepRes = await fetch(`${dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ email: secretEmail, displayName: 'Privacy User' }),
      });
      const prep = (await prepRes.json()) as { operationId: string; transactionToken: string };

      // Changing email creates a new operationId.
      const changedRes = await fetch(`${dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({
          email: 'changed@secret-domain.example',
          displayName: 'Privacy User',
          operationId: prep.operationId,
        }),
      });
      const changed = (await changedRes.json()) as { operationId: string };
      assert.notEqual(changed.operationId, prep.operationId);

      const claimRes = await fetch(`${vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: vOrigin },
        body: JSON.stringify({ transactionToken: prep.transactionToken, intent: 'claim' }),
      });
      const { verificationToken } = (await claimRes.json()) as { verificationToken: string };

      // Simulate transient DB write failure right after verify succeeded.
      const origComplete = dStore.completeRegistrationIdempotent.bind(dStore);
      let failOnce = true;
      dStore.completeRegistrationIdempotent = (p) => {
        if (failOnce) {
          failOnce = false;
          throw new Error('simulated business db error');
        }
        return origComplete(p);
      };

      const firstSub = await fetch(`${dOrigin}/api/registration/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({
          operationId: prep.operationId,
          email: secretEmail,
          displayName: 'Privacy User',
          verificationToken,
        }),
      });
      assert.equal(firstSub.status, 503);

      // Safe retry with same operationId completes with exactly 1 registration row.
      const retrySub = await fetch(`${dOrigin}/api/registration/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({
          operationId: prep.operationId,
          email: secretEmail,
          displayName: 'Privacy User',
          verificationToken,
        }),
      });
      assert.equal(retrySub.status, 200);
      assert.equal(dStore.countRegistrations('demo-signup'), 1);

      // Inspect raw verifier DB and all structured logs for zero plaintext leakage.
      const inspectDb = new DatabaseSync(verifierDbPath);
      const dump = JSON.stringify({
        tx: inspectDb.prepare('SELECT * FROM hc_transactions').all(),
        creds: inspectDb.prepare('SELECT * FROM hc_issued_credentials').all(),
        ledger: inspectDb.prepare('SELECT * FROM hc_verification_ledger').all(),
      });
      inspectDb.close();
      const joinedLogs = logs.join('\n');

      for (const secret of [prep.transactionToken, verificationToken, secretEmail]) {
        assert.equal(dump.includes(secret), false, `verifier DB leaked secret ${secret.slice(0, 8)}`);
        assert.equal(joinedLogs.includes(secret), false, `logs leaked secret ${secret.slice(0, 8)}`);
      }
    } finally {
      await dMailer.flush();
      await new Promise<void>((r) => vServer2.close(() => r()));
      await new Promise<void>((r) => dServer2.close(() => r()));
      await vLimiter.close();
      await vStore.close();
      await dLimiter.close();
      dStore.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
