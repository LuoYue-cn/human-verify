import assert from 'node:assert/strict';
import type http from 'node:http';
import { describe, it } from 'node:test';
import { DevMailboxMailer } from '../src/demo-app/mailer.ts';
import { createDemoServer } from '../src/demo-app/server.ts';
import { DemoAppService } from '../src/demo-app/service.ts';
import { DemoSqliteStore } from '../src/demo-app/store.ts';
import { loadDemoConfig, loadVerifierConfig } from '../src/shared/config.ts';
import { computeSessionRef, computeTargetRef } from '../src/shared/crypto.ts';
import { createVerifierServer } from '../src/verifier/server.ts';
import { VerifierService } from '../src/verifier/service.ts';
import { SqliteRateLimiter } from '../src/verifier/stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from '../src/verifier/stores/sqlite-store.ts';
import type { StateStore } from '../src/verifier/types.ts';

async function listen(server: http.Server, host: string): Promise<{ port: number; origin: string }> {
  await new Promise<void>((resolve) => server.listen(0, host, resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Unexpected address');
  return { port: addr.port, origin: `http://${host}:${addr.port}` };
}

async function createE2EEnv(opts?: {
  profile?: 'balanced' | 'demo-low' | 'demo-confirm' | 'demo-stepup';
  storeWrapper?: (inner: SqliteStateStore) => StateStore;
}) {
  const vStoreInner = new SqliteStateStore(':memory:');
  const vStore = opts?.storeWrapper ? opts.storeWrapper(vStoreInner) : vStoreInner;
  const vLimiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows');

  const dStore = new DemoSqliteStore(':memory:');
  const dLimiter = new SqliteRateLimiter(':memory:', 'demo_rate_windows');
  const dMailer = new DevMailboxMailer(dStore, true);

  // Reserve dynamic ports on two distinct origins: 127.0.0.1 vs localhost
  const placeholderVConfig = loadVerifierConfig({
    APP_ENV: 'test',
    DEMO_SITE_ID: 'demo-signup',
    DEMO_ACTION: 'signup_email',
    VERIFIER_MODE: 'dev-flow-demo',
    ALLOW_EMAIL_STEPUP: 'true',
    POLICY_PROFILE: opts?.profile ?? 'demo-low',
  });
  const tempVServer = createVerifierServer(new VerifierService({ config: placeholderVConfig, store: vStore, limiter: vLimiter }));
  const vAddr = await listen(tempVServer, '127.0.0.1');
  await new Promise<void>((resolve) => tempVServer.close(() => resolve()));

  const placeholderDConfig = loadDemoConfig({ APP_ENV: 'test' });
  const tempDServer = createDemoServer(new DemoAppService({ config: placeholderDConfig, store: dStore, limiter: dLimiter, mailer: dMailer }));
  const dAddr = await listen(tempDServer, 'localhost');
  await new Promise<void>((resolve) => tempDServer.close(() => resolve()));

  const vConfig = loadVerifierConfig({
    APP_ENV: 'test',
    VERIFIER_HOST: '127.0.0.1',
    VERIFIER_PORT: String(vAddr.port),
    VERIFIER_ORIGIN: vAddr.origin,
    DEMO_ORIGIN: dAddr.origin,
    DEMO_SITE_ID: 'demo-signup',
    DEMO_ACTION: 'signup_email',
    VERIFIER_MODE: 'dev-flow-demo',
    ALLOW_EMAIL_STEPUP: 'true',
    POLICY_PROFILE: opts?.profile ?? 'demo-low',
  });
  const dConfig = loadDemoConfig({
    APP_ENV: 'test',
    DEMO_HOST: 'localhost',
    DEMO_PORT: String(dAddr.port),
    DEMO_ORIGIN: dAddr.origin,
    VERIFIER_ORIGIN: vAddr.origin,
    DEMO_ENABLE_DEV_MAILBOX: 'true',
  });

  const vService = new VerifierService({ config: vConfig, store: vStore, limiter: vLimiter });
  const vServer = createVerifierServer(vService);
  await new Promise<void>((resolve) => vServer.listen(vConfig.port, vConfig.host, resolve));

  const dService = new DemoAppService({ config: dConfig, store: dStore, limiter: dLimiter, mailer: dMailer });
  const dServer = createDemoServer(dService);
  await new Promise<void>((resolve) => dServer.listen(dConfig.port, dConfig.host, resolve));

  return {
    vOrigin: vConfig.origin,
    dOrigin: dConfig.origin,
    vConfig,
    dConfig,
    vService,
    dService,
    dStore,
    dMailer,
    close: async () => {
      await dMailer.flush();
      await new Promise<void>((resolve) => vServer.close(() => resolve()));
      await new Promise<void>((resolve) => dServer.close(() => resolve()));
      await vLimiter.close();
      await vStore.close();
      await dLimiter.close();
      dStore.close();
    },
  };
}

async function openDemoSession(dOrigin: string): Promise<{ cookie: string; csrfToken: string }> {
  const res = await fetch(`${dOrigin}/api/session`);
  assert.equal(res.status, 200);
  const setCookie = res.headers.get('set-cookie') ?? '';
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('SameSite=Lax'));
  const cookie = setCookie.split(';')[0];
  const data = (await res.json()) as { csrfToken: string };
  return { cookie, csrfToken: data.csrfToken };
}

describe('Two-origin HTTP E2E integration tests', () => {
  it('completes low-risk registration, enforces uniform duplicate response, and deduplicates concurrent submits', async () => {
    const env = await createE2EEnv({ profile: 'demo-low' });
    try {
      const s1 = await openDemoSession(env.dOrigin);

      // Cross-origin ES module SDK must return CORS header for allowlisted origins only.
      const sdkAllowed = await fetch(`${env.vOrigin}/sdk/human-check.js`, {
        headers: { Origin: env.dOrigin },
      });
      assert.equal(sdkAllowed.status, 200);
      assert.equal(sdkAllowed.headers.get('access-control-allow-origin'), env.dOrigin);
      assert.equal(sdkAllowed.headers.get('vary'), 'Origin');
      assert.equal(sdkAllowed.headers.get('cross-origin-resource-policy'), 'cross-origin');
      assert.equal(sdkAllowed.headers.get('access-control-allow-credentials'), null);

      const sdkDenied = await fetch(`${env.vOrigin}/sdk/human-check.js`, {
        headers: { Origin: 'http://evil.example' },
      });
      assert.equal(sdkDenied.status, 200);
      assert.equal(sdkDenied.headers.get('access-control-allow-origin'), null);

      // Widget CSP frame-ancestors allows exact demo origin and rejects foreign origins.
      const okWidget = await fetch(
        `${env.vOrigin}/widget?siteId=demo-signup&origin=${encodeURIComponent(env.dOrigin)}&instanceId=hc_inst_123456`,
      );
      assert.equal(okWidget.status, 200);
      assert.ok((okWidget.headers.get('content-security-policy') ?? '').includes(`frame-ancestors ${env.dOrigin}`));
      assert.ok((okWidget.headers.get('cache-control') ?? '').includes('no-store'));

      const badWidget = await fetch(
        `${env.vOrigin}/widget?siteId=demo-signup&origin=${encodeURIComponent('http://evil.example')}&instanceId=hc_inst_123456`,
      );
      assert.equal(badWidget.status, 403);

      // Prepare
      const prepRes = await fetch(`${env.dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s1.cookie,
          'X-CSRF-Token': s1.csrfToken,
        },
        body: JSON.stringify({ email: 'Alice@Example.com', displayName: 'Alice' }),
      });
      assert.equal(prepRes.status, 200);
      const prep = (await prepRes.json()) as {
        operationId: string;
        transactionToken: string;
        state: string;
      };
      assert.equal(prep.state, 'ready');

      // Cross-origin call to component endpoint must be rejected.
      const crossComplete = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.dOrigin },
        body: JSON.stringify({ transactionToken: prep.transactionToken, intent: 'claim' }),
      });
      assert.equal(crossComplete.status, 403);

      // Valid verifier-origin claim
      const claimRes = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: env.vOrigin,
          'Sec-Fetch-Site': 'same-origin',
        },
        body: JSON.stringify({ transactionToken: prep.transactionToken, intent: 'claim' }),
      });
      assert.equal(claimRes.status, 200);
      const claim = (await claimRes.json()) as { state: string; verificationToken: string };
      assert.equal(claim.state, 'issued');

      // Concurrent submit with identical operationId + verificationToken -> exactly 1 DB registration row!
      const [subA, subB] = await Promise.all([
        fetch(`${env.dOrigin}/api/registration/submit`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Cookie: s1.cookie,
            'X-CSRF-Token': s1.csrfToken,
          },
          body: JSON.stringify({
            operationId: prep.operationId,
            email: 'alice@example.com',
            displayName: 'Alice',
            verificationToken: claim.verificationToken,
          }),
        }),
        fetch(`${env.dOrigin}/api/registration/submit`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Cookie: s1.cookie,
            'X-CSRF-Token': s1.csrfToken,
          },
          body: JSON.stringify({
            operationId: prep.operationId,
            email: 'alice@example.com',
            displayName: 'Alice',
            verificationToken: claim.verificationToken,
          }),
        }),
      ]);
      assert.equal(subA.status, 200);
      assert.equal(subB.status, 200);
      const bodyA = (await subA.json()) as { message: string };
      const bodyB = (await subB.json()) as { message: string };
      assert.equal(bodyA.message, bodyB.message);
      assert.equal(env.dStore.countRegistrations('demo-signup'), 1);

      // Duplicate email registration in a new session returns identical public message.
      const s2 = await openDemoSession(env.dOrigin);
      const prepDup = await fetch(`${env.dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s2.cookie,
          'X-CSRF-Token': s2.csrfToken,
        },
        body: JSON.stringify({ email: 'alice@example.com', displayName: 'Alice 2' }),
      });
      const dupOp = (await prepDup.json()) as { operationId: string; transactionToken: string };
      const dupClaimRes = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: dupOp.transactionToken, intent: 'claim' }),
      });
      const dupClaim = (await dupClaimRes.json()) as { verificationToken: string };
      const dupSubmitRes = await fetch(`${env.dOrigin}/api/registration/submit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s2.cookie,
          'X-CSRF-Token': s2.csrfToken,
        },
        body: JSON.stringify({
          operationId: dupOp.operationId,
          email: 'alice@example.com',
          displayName: 'Alice 2',
          verificationToken: dupClaim.verificationToken,
        }),
      });
      assert.equal(dupSubmitRes.status, 200);
      const dupBody = (await dupSubmitRes.json()) as { message: string };
      assert.equal(dupBody.message, bodyA.message);
      assert.equal(env.dStore.countRegistrations('demo-signup'), 1);

      // Reusing verification token on a different operation is rejected.
      const prep3 = await fetch(`${env.dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s2.cookie,
          'X-CSRF-Token': s2.csrfToken,
        },
        body: JSON.stringify({ email: 'charlie@example.com', displayName: 'Charlie' }),
      });
      const op3 = (await prep3.json()) as { operationId: string };
      const reuseRes = await fetch(`${env.dOrigin}/api/registration/submit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s2.cookie,
          'X-CSRF-Token': s2.csrfToken,
        },
        body: JSON.stringify({
          operationId: op3.operationId,
          email: 'charlie@example.com',
          displayName: 'Charlie',
          verificationToken: dupClaim.verificationToken,
        }),
      });
      assert.equal(reuseRes.status, 422);
    } finally {
      await env.close();
    }
  });

  it('completes full email step-up flow: GET does not consume link, POST attests, poll never leaks token, claim succeeds', async () => {
    const env = await createE2EEnv({ profile: 'demo-stepup' });
    try {
      const s = await openDemoSession(env.dOrigin);
      const prepRes = await fetch(`${env.dOrigin}/api/registration/prepare`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s.cookie,
          'X-CSRF-Token': s.csrfToken,
        },
        body: JSON.stringify({ email: 'stepup@example.com', displayName: 'Step Up' }),
      });
      const prep = (await prepRes.json()) as {
        operationId: string;
        transactionToken: string;
        state: string;
      };
      assert.equal(prep.state, 'step_up_required');

      const startMailRes = await fetch(`${env.dOrigin}/api/email-challenge/start`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s.cookie,
          'X-CSRF-Token': s.csrfToken,
        },
        body: JSON.stringify({ operationId: prep.operationId, transactionToken: prep.transactionToken }),
      });
      assert.equal(startMailRes.status, 200);
      await env.dMailer.flush();

      const mailbox = env.dStore.listMailboxMessages(5);
      assert.equal(mailbox.length, 1);
      const confirmUrl = new URL(mailbox[0].confirm_url);
      const emailToken = confirmUrl.searchParams.get('token')!;

      // Status poll before confirm returns pending_email and never exposes verificationToken.
      const poll1 = await fetch(`${env.vOrigin}/v1/transactions/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: prep.transactionToken }),
      });
      const p1 = (await poll1.json()) as Record<string, unknown>;
      assert.equal(p1.state, 'pending_email');
      assert.equal(p1.verificationToken, undefined);

      // Prefetch GET must NOT consume email token or attest the transaction.
      const getConfirm = await fetch(confirmUrl.toString());
      assert.equal(getConfirm.status, 200);
      const pollAfterGet = await fetch(`${env.vOrigin}/v1/transactions/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: prep.transactionToken }),
      });
      assert.equal(((await pollAfterGet.json()) as { state: string }).state, 'pending_email');

      // Explicit POST confirms email and attests transaction -> ready.
      const postConfirm = await fetch(`${env.dOrigin}/confirm-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: emailToken }).toString(),
      });
      assert.equal(postConfirm.status, 200);

      // Poll now sees ready (still no verificationToken in status!).
      const pollReady = await fetch(`${env.vOrigin}/v1/transactions/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: prep.transactionToken }),
      });
      const pr = (await pollReady.json()) as Record<string, unknown>;
      assert.equal(pr.state, 'ready');
      assert.equal(pr.verificationToken, undefined);

      // Claim credential and complete registration.
      const claimRes = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: prep.transactionToken, intent: 'claim' }),
      });
      const claim = (await claimRes.json()) as { verificationToken: string };
      assert.ok(claim.verificationToken);

      const submitRes = await fetch(`${env.dOrigin}/api/registration/submit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: s.cookie,
          'X-CSRF-Token': s.csrfToken,
        },
        body: JSON.stringify({
          operationId: prep.operationId,
          email: 'stepup@example.com',
          displayName: 'Step Up',
          verificationToken: claim.verificationToken,
        }),
      });
      assert.equal(submitRes.status, 200);
      assert.equal(env.dStore.countRegistrations('demo-signup'), 1);

      // Recovery page shows completed status for owning session only.
      const recoverOk = await fetch(`${env.dOrigin}/recover?operationId=${encodeURIComponent(prep.operationId)}`, {
        headers: { Cookie: s.cookie },
      });
      assert.equal(recoverOk.status, 200);
      assert.ok((await recoverOk.text()).includes('completed'));

      const otherSession = await openDemoSession(env.dOrigin);
      const recoverOther = await fetch(
        `${env.dOrigin}/api/registration/status?operationId=${encodeURIComponent(prep.operationId)}`,
        { headers: { Cookie: otherSession.cookie } },
      );
      assert.equal(recoverOther.status, 403);
    } finally {
      await env.close();
    }
  });

  it('rejects missing, cross-site, cross-action, cross-session, cross-target credentials and handles auth/scope/storage failure/rate limits', async () => {
    let failRedeem = false;
    const env = await createE2EEnv({
      profile: 'demo-low',
      storeWrapper(inner) {
        return new Proxy(inner, {
          get(target, prop, receiver) {
            if (prop === 'redeemCredential' && failRedeem) {
              return async () => {
                throw new Error('simulated db outage');
              };
            }
            return Reflect.get(target, prop, receiver);
          },
        });
      },
    });
    try {
      // Missing auth & wrong scope
      const noAuth = await fetch(`${env.vOrigin}/v1/transactions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(noAuth.status, 401);

      const wrongScope = await fetch(`${env.vOrigin}/v1/verify`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer dev-create-key-change-me',
        },
        body: JSON.stringify({
          verificationToken: 'a'.repeat(43),
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef: 's'.repeat(32),
          operationId: 'op_scope_test_00001',
          targetRef: 't'.repeat(32),
        }),
      });
      assert.equal(wrongScope.status, 403);

      const sessionRef = computeSessionRef('s', 'sess-a');
      const targetRef = computeTargetRef('t', 'email', 'a@example.com');
      const txRes = await fetch(`${env.vOrigin}/v1/transactions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer dev-create-key-change-me',
        },
        body: JSON.stringify({
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_binding_matrix_1',
          targetRef,
          embedOrigin: env.dOrigin,
        }),
      });
      const tx = (await txRes.json()) as { transactionToken: string };
      const claimRes = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: tx.transactionToken, intent: 'claim' }),
      });
      const { verificationToken } = (await claimRes.json()) as { verificationToken: string };

      const verify = (body: Record<string, unknown>) =>
        fetch(`${env.vOrigin}/v1/verify`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer dev-verify-key-change-me',
          },
          body: JSON.stringify(body),
        });

      // Cross-site
      assert.equal(
        (
          await verify({
            verificationToken,
            siteId: 'other-site',
            action: 'signup_email',
            sessionRef,
            operationId: 'op_binding_matrix_1',
            targetRef,
          })
        ).status,
        403,
      );
      // Cross-action
      assert.equal(
        (
          await verify({
            verificationToken,
            siteId: 'demo-signup',
            action: 'login_action',
            sessionRef,
            operationId: 'op_binding_matrix_1',
            targetRef,
          })
        ).status,
        422,
      );
      // Cross-session
      assert.equal(
        (
          await verify({
            verificationToken,
            siteId: 'demo-signup',
            action: 'signup_email',
            sessionRef: computeSessionRef('s', 'sess-b'),
            operationId: 'op_binding_matrix_1',
            targetRef,
          })
        ).status,
        422,
      );
      // Cross-target
      assert.equal(
        (
          await verify({
            verificationToken,
            siteId: 'demo-signup',
            action: 'signup_email',
            sessionRef,
            operationId: 'op_binding_matrix_1',
            targetRef: computeTargetRef('t', 'email', 'b@example.com'),
          })
        ).status,
        422,
      );

      // Simulated storage failure returns 503 TEMPORARILY_UNAVAILABLE and preserves credential for safe retry.
      failRedeem = true;
      const outage = await verify({
        verificationToken,
        siteId: 'demo-signup',
        action: 'signup_email',
        sessionRef,
        operationId: 'op_binding_matrix_1',
        targetRef,
      });
      assert.equal(outage.status, 503);
      assert.equal(((await outage.json()) as { code: string }).code, 'TEMPORARILY_UNAVAILABLE');

      failRedeem = false;
      const recovered = await verify({
        verificationToken,
        siteId: 'demo-signup',
        action: 'signup_email',
        sessionRef,
        operationId: 'op_binding_matrix_1',
        targetRef,
      });
      assert.equal(recovered.status, 200);

      // Rate limit returns 429 with Retry-After.
      let saw429 = false;
      for (let i = 0; i < 25; i++) {
        const r = await fetch(`${env.vOrigin}/v1/transactions`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer dev-create-key-change-me',
          },
          body: JSON.stringify({
            siteId: 'demo-signup',
            action: 'signup_email',
            sessionRef: computeSessionRef('s', 'sess-flood'),
            operationId: `op_flood_${String(i).padStart(10, '0')}`,
            targetRef: computeTargetRef('t', 'email', 'flood@example.com'),
            embedOrigin: env.dOrigin,
          }),
        });
        if (r.status === 429) {
          assert.ok(r.headers.get('retry-after'));
          saw429 = true;
          break;
        }
      }
      assert.equal(saw429, true);
    } finally {
      await env.close();
    }
  });
});
