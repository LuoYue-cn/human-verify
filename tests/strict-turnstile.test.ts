import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { DemoSqliteStore } from '../src/demo-app/store.ts';
import {
  APPROVED_TURNSTILE_VERIFY_URL,
  loadVerifierConfig,
  loadWidgetDemoConfig,
} from '../src/shared/config.ts';
import { computeSessionRef, computeTargetRef } from '../src/shared/crypto.ts';
import { HttpTurnstileAdapter } from '../src/verifier/turnstile.ts';
import { createVerifierServer } from '../src/verifier/server.ts';
import { VerifierService } from '../src/verifier/service.ts';
import { SqliteRateLimiter } from '../src/verifier/stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from '../src/verifier/stores/sqlite-store.ts';
import { createWidgetDemoServer } from '../src/widget-demo/server.ts';
import { WidgetDemoService } from '../src/widget-demo/service.ts';

function validProdEnv(overrides?: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    APP_ENV: 'production',
    DEMO_SITE_ID: 'demo-signup',
    DEMO_ACTION: 'signup_email',
    VERIFIER_HOST: '127.0.0.1',
    VERIFIER_PORT: '0',
    VERIFIER_ORIGIN: 'https://verify.example.com',
    DEMO_ORIGIN: 'https://app.example.com',
    POLICY_PROFILE: 'balanced',
    POLICY_VERSION: 'v1-prod',
    DATABASE_URL: 'postgres://user:pass@pg.internal:5432/human_check',
    REDIS_URL: 'rediss://:pass@redis.internal:6379/0',
    TURNSTILE_ENABLED: 'true',
    TURNSTILE_SITE_KEY: '0x4AAAAAA_REAL_SITE_KEY_EXAMPLE',
    TURNSTILE_SECRET_KEY: '0x4AAAAAA_REAL_SECRET_KEY_EXAMPLE',
    VERIFIER_API_KEYS_JSON: JSON.stringify([
      { keyId: 'c1', siteId: 'demo-signup', secret: 'C'.repeat(32), scopes: ['tx:create'], active: true },
      { keyId: 'a1', siteId: 'demo-signup', secret: 'A'.repeat(32), scopes: ['tx:attest'], active: true },
      { keyId: 'v1', siteId: 'demo-signup', secret: 'V'.repeat(32), scopes: ['tx:verify'], active: true },
    ]),
    ...overrides,
  };
}

async function setupStrictStack(opts: {
  turnstileEnabled: boolean;
  fetchImpl?: typeof fetch;
}) {
  const vStore = new SqliteStateStore(':memory:');
  const vLimiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows');
  const dStore = new DemoSqliteStore(':memory:');
  const dLimiter = new SqliteRateLimiter(':memory:', 'demo_rate_windows');
  const logs: string[] = [];
  const logger = (line: string) => logs.push(line);

  const tmpVCfg = loadVerifierConfig({
    APP_ENV: 'test',
    DEMO_SITE_ID: 'human-check-demo',
    DEMO_ACTION: 'verify_action',
    TURNSTILE_ENABLED: opts.turnstileEnabled ? 'true' : 'false',
    TURNSTILE_SITE_KEY: opts.turnstileEnabled ? '0x4AAAAAA_TEST_SITE' : undefined,
    TURNSTILE_SECRET_KEY: opts.turnstileEnabled ? '0x4AAAAAA_TEST_SECRET_VALUE' : undefined,
  });
  const tmpV = createVerifierServer(new VerifierService({ config: tmpVCfg, store: vStore, limiter: vLimiter }));
  await new Promise<void>((r) => tmpV.listen(0, '127.0.0.1', r));
  const vPort = (tmpV.address() as { port: number }).port;
  await new Promise<void>((r) => tmpV.close(() => r()));

  const tmpDCfg = loadWidgetDemoConfig({ APP_ENV: 'test', DEMO_SQLITE_PATH: ':memory:' });
  const tmpD = createWidgetDemoServer(new WidgetDemoService({ config: tmpDCfg, store: dStore, limiter: dLimiter }));
  await new Promise<void>((r) => tmpD.listen(0, 'localhost', r));
  const dPort = (tmpD.address() as { port: number }).port;
  await new Promise<void>((r) => tmpD.close(() => r()));

  const vOrigin = `http://127.0.0.1:${vPort}`;
  const dOrigin = `http://localhost:${dPort}`;
  const vConfig = loadVerifierConfig({
    APP_ENV: 'test',
    VERIFIER_HOST: '127.0.0.1',
    VERIFIER_PORT: String(vPort),
    VERIFIER_ORIGIN: vOrigin,
    DEMO_ORIGIN: dOrigin,
    DEMO_SITE_ID: 'human-check-demo',
    DEMO_ACTION: 'verify_action',
    TURNSTILE_ENABLED: opts.turnstileEnabled ? 'true' : 'false',
    TURNSTILE_SITE_KEY: opts.turnstileEnabled ? '0x4AAAAAA_TEST_SITE' : undefined,
    TURNSTILE_SECRET_KEY: opts.turnstileEnabled ? '0x4AAAAAA_TEST_SECRET_VALUE' : undefined,
  });
  const dConfig = loadWidgetDemoConfig({
    APP_ENV: 'test',
    DEMO_HOST: 'localhost',
    DEMO_PORT: String(dPort),
    DEMO_ORIGIN: dOrigin,
    VERIFIER_ORIGIN: vOrigin,
    DEMO_SITE_ID: 'human-check-demo',
    DEMO_ACTION: 'verify_action',
    DEMO_SQLITE_PATH: ':memory:',
  });

  const turnstile = opts.fetchImpl ? new HttpTurnstileAdapter(opts.fetchImpl) : undefined;
  const vService = new VerifierService({ config: vConfig, store: vStore, limiter: vLimiter, turnstile });
  const vServer = createVerifierServer(vService, { logger });
  const dServer = createWidgetDemoServer(new WidgetDemoService({ config: dConfig, store: dStore, limiter: dLimiter }), {
    logger,
  });
  await new Promise<void>((r) => vServer.listen(vPort, '127.0.0.1', r));
  await new Promise<void>((r) => dServer.listen(dPort, 'localhost', r));

  return {
    vOrigin,
    dOrigin,
    vConfig,
    vService,
    logs,
    async close() {
      await new Promise<void>((r) => vServer.close(() => r()));
      await new Promise<void>((r) => dServer.close(() => r()));
      await vLimiter.close();
      await vStore.close();
      await dLimiter.close();
      dStore.close();
    },
  };
}

describe('Strict Turnstile enforcement (default & production)', () => {
  it('defaults to strict mode and blocks unconfigured/test-key/bad-endpoint/dev-flow in production', () => {
    const devDefault = loadVerifierConfig({ APP_ENV: 'development' });
    const widgetDefault = loadWidgetDemoConfig({ APP_ENV: 'development' });
    assert.equal(devDefault.sites.has(widgetDefault.siteId), true);
    assert.equal(devDefault.sites.get(widgetDefault.siteId)?.allowedActions.includes(widgetDefault.action), true);
    assert.equal(devDefault.sites.get(widgetDefault.siteId)?.verificationMode, 'strict');
    assert.equal(devDefault.sites.get(widgetDefault.siteId)?.turnstileEnabled, false);

    // Invalid TURNSTILE_TIMEOUT_MS values must fail fast at startup.
    for (const badTimeout of ['bad', '0', '-5', '100', '1.5', 'Infinity', '999999', '60001']) {
      assert.throws(
        () => loadVerifierConfig(validProdEnv({ TURNSTILE_TIMEOUT_MS: badTimeout })),
        /TURNSTILE_TIMEOUT_MS/,
      );
    }
    assert.equal(loadVerifierConfig(validProdEnv({ TURNSTILE_TIMEOUT_MS: '500' })).sites.get('demo-signup')?.turnstileTimeoutMs, 500);
    assert.equal(loadVerifierConfig(validProdEnv({ TURNSTILE_TIMEOUT_MS: '60000' })).sites.get('demo-signup')?.turnstileTimeoutMs, 60000);

    // Valid prod config passes.
    const prodOk = loadVerifierConfig(validProdEnv());
    assert.equal(prodOk.sites.get('demo-signup')?.verificationMode, 'strict');
    assert.equal(prodOk.sites.get('demo-signup')?.turnstileVerifyUrl, APPROVED_TURNSTILE_VERIFY_URL);

    // dev-flow-demo and email step-up forbidden in strict/production.
    assert.throws(() => loadVerifierConfig(validProdEnv({ VERIFIER_MODE: 'dev-flow-demo' })), /forbidden/);
    assert.throws(() => loadVerifierConfig({ APP_ENV: 'development', ALLOW_EMAIL_STEPUP: 'true' }), /forbidden/);

    // Missing or disabled Turnstile forbidden in production.
    assert.throws(() => loadVerifierConfig(validProdEnv({ TURNSTILE_ENABLED: 'false' })), /TURNSTILE_ENABLED=true/);
    assert.throws(() => loadVerifierConfig(validProdEnv({ TURNSTILE_SITE_KEY: '' })), /must be configured together/);
    assert.throws(() => loadVerifierConfig(validProdEnv({ TURNSTILE_SECRET_KEY: '' })), /must be configured together/);

    // Official Cloudflare dummy/test keys & non-approved URLs rejected in BOTH strict dev default and production.
    for (const testSite of ['1x00000000000000000000AA', '2x00000000000000000000AB', '3x00000000000000000000FF']) {
      assert.throws(() => loadVerifierConfig(validProdEnv({ TURNSTILE_SITE_KEY: testSite })), /test\/dummy keys/);
      assert.throws(
        () =>
          loadVerifierConfig({
            APP_ENV: 'development',
            TURNSTILE_ENABLED: 'true',
            TURNSTILE_SITE_KEY: testSite,
            TURNSTILE_SECRET_KEY: '0x4AAAAAA_NON_DUMMY_SECRET',
          }),
        /test\/dummy keys/,
      );
    }
    for (const testSecret of [
      '1x0000000000000000000000000000000AA',
      '2x0000000000000000000000000000000AB',
      '3x0000000000000000000000000000000FF',
    ]) {
      assert.throws(() => loadVerifierConfig(validProdEnv({ TURNSTILE_SECRET_KEY: testSecret })), /test\/dummy keys/);
      assert.throws(
        () =>
          loadVerifierConfig({
            APP_ENV: 'development',
            TURNSTILE_ENABLED: 'true',
            TURNSTILE_SITE_KEY: '0x4AAAAAA_NON_DUMMY_SITE',
            TURNSTILE_SECRET_KEY: testSecret,
          }),
        /test\/dummy keys/,
      );
    }

    // Non-approved verify endpoints rejected in both strict dev default and production.
    for (const badUrl of [
      'http://challenges.cloudflare.com/turnstile/v0/siteverify',
      'https://evil.example/turnstile/v0/siteverify',
      'https://challenges.cloudflare.com/other/path',
      'https://challenges.cloudflare.com:8443/turnstile/v0/siteverify',
      'https://challenges.cloudflare.com/turnstile/v0/siteverify?foo=bar',
    ]) {
      assert.throws(() => loadVerifierConfig(validProdEnv({ TURNSTILE_VERIFY_URL: badUrl })));
      assert.throws(() => loadVerifierConfig({ APP_ENV: 'development', TURNSTILE_VERIFY_URL: badUrl }));
    }

    // Real entrypoint rejects test keys & flow-demo in production and never leaks secret keys.
    const testKeyExit = spawnSync(process.execPath, ['src/verifier/main.ts'], {
      env: { ...process.env, ...validProdEnv({ TURNSTILE_SECRET_KEY: '1x0000000000000000000000000000000AA' }) },
      encoding: 'utf8',
    });
    assert.notEqual(testKeyExit.status, 0);
    assert.match(testKeyExit.stderr, /test\/dummy keys/);
    assert.equal(testKeyExit.stderr.includes('1x0000000000000000000000000000000AA'), false);

    const flowDemoProd = spawnSync(process.execPath, ['src/scripts/start-flow-demo.ts'], {
      env: { ...process.env, APP_ENV: 'production' },
      encoding: 'utf8',
    });
    assert.notEqual(flowDemoProd.status, 0);
    assert.match(flowDemoProd.stderr, /development-only/);
  });

  it('shows 验证尚未配置 with disabled button and refuses creating bypass transactions when unconfigured', async () => {
    const env = await setupStrictStack({ turnstileEnabled: false });
    try {
      const homeHtml = await (await fetch(`${env.dOrigin}/`)).text();
      assert.ok(homeHtml.includes('验证尚未配置'));
      assert.match(homeHtml, /<button[^>]*id="start-btn"[^>]*disabled[^>]*>开始安全验证<\/button>/);
      assert.equal(homeHtml.includes('dev-flow-demo'), false);

      const widgetHtml = await (
        await fetch(
          `${env.vOrigin}/widget?siteId=human-check-demo&origin=${encodeURIComponent(env.dOrigin)}&instanceId=hc_strict_unconf`,
        )
      ).text();
      assert.ok(widgetHtml.includes('验证尚未配置'));
      assert.ok(widgetHtml.includes('data-strict-unconfigured="true"'));

      const cfgRes = await (await fetch(`${env.vOrigin}/v1/widget-config?siteId=human-check-demo`)).json() as Record<string, unknown>;
      assert.equal(cfgRes.verificationMode, 'strict');
      assert.equal(cfgRes.providerConfigured, false);
      assert.equal(cfgRes.turnstileSecretKey, undefined);

      const sessRes = await fetch(`${env.dOrigin}/api/session`);
      const cookie = (sessRes.headers.get('set-cookie') ?? '').split(';')[0];
      const { csrfToken } = (await sessRes.json()) as { csrfToken: string };
      const prepRes = await fetch(`${env.dOrigin}/api/check/prepare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({}),
      });
      assert.equal(prepRes.status, 503);
      assert.equal(((await prepRes.json()) as { code: string }).code, 'TEMPORARILY_UNAVAILABLE');
    } finally {
      await env.close();
    }
  });

  it('requires real verified Turnstile result binding verifier hostname, action, and cdata before issuing', async () => {
    let scenario: 'success' | 'missing-cdata' | 'wrong-cdata' | 'wrong-host' | 'wrong-action' | 'false' | 'timeout' = 'success';
    const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const env = await setupStrictStack({
      turnstileEnabled: true,
      fetchImpl: async (_url, init) => {
        assert.equal(init?.redirect, 'error');
        const body = JSON.parse(String(init?.body)) as { response: string; idempotency_key: string };
        assert.match(body.idempotency_key, UUID_V4_RE);
        if (scenario === 'timeout') {
          const e = new Error('timeout');
          e.name = 'AbortError';
          throw e;
        }
        const match = /^tok(?:-ok)?:([^:]+)$/.exec(body.response);
        const expectedCdata = match ? match[1] : 'unknown';
        if (scenario === 'false') {
          return new Response(JSON.stringify({ success: false, 'error-codes': ['invalid-input-response'] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (scenario === 'wrong-host') {
          // Return embedOrigin host (localhost) instead of verifier iframe host (127.0.0.1) -> must reject!
          return new Response(
            JSON.stringify({ success: true, hostname: 'localhost', action: 'verify_action', cdata: expectedCdata }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (scenario === 'wrong-action') {
          return new Response(
            JSON.stringify({ success: true, hostname: '127.0.0.1', action: 'other_action', cdata: expectedCdata }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (scenario === 'missing-cdata') {
          return new Response(
            JSON.stringify({ success: true, hostname: '127.0.0.1', action: 'verify_action' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (scenario === 'wrong-cdata') {
          return new Response(
            JSON.stringify({ success: true, hostname: '127.0.0.1', action: 'verify_action', cdata: 'tx_other' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({ success: true, hostname: '127.0.0.1', action: 'verify_action', cdata: expectedCdata }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    try {
      const sessRes = await fetch(`${env.dOrigin}/api/session`);
      const cookie = (sessRes.headers.get('set-cookie') ?? '').split(';')[0];
      const { csrfToken } = (await sessRes.json()) as { csrfToken: string };

      const prepRes = await fetch(`${env.dOrigin}/api/check/prepare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({}),
      });
      assert.equal(prepRes.status, 200);
      const prep = (await prepRes.json()) as {
        operationId: string;
        transactionToken: string;
        state: string;
        allowedMethods: string[];
        cdata: string;
      };
      // First request in strict mode MUST require provider (never ready / confirmation_required / email).
      assert.equal(prep.state, 'step_up_required');
      assert.deepEqual(prep.allowedMethods, ['provider']);
      assert.ok(prep.cdata.startsWith('tx_'));

      // continue and claim are strictly rejected without provider verification.
      for (const intent of ['claim', 'continue']) {
        const blocked = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
          body: JSON.stringify({ transactionToken: prep.transactionToken, intent }),
        });
        assert.equal(blocked.status, 409);
        assert.equal(((await blocked.json()) as { verificationToken?: string }).verificationToken, undefined);
      }

      // Email attest/pending-email strictly blocked.
      for (const p of ['/v1/transactions/pending-email', '/v1/transactions/attest']) {
        const blockedMail = await fetch(`${env.vOrigin}${p}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer dev-attest-key-change-me',
          },
          body: JSON.stringify(
            p.endsWith('attest')
              ? { transactionToken: prep.transactionToken, method: 'email', evidenceId: 'emev_strict_01' }
              : { transactionToken: prep.transactionToken, evidenceId: 'emev_strict_01' },
          ),
        });
        assert.equal(blockedMail.status, 403);
      }

      // Every negative provider outcome must refuse issuing a verificationToken.
      const cases: Array<[typeof scenario, number, string]> = [
        ['false', 422, 'tok-false-01'],
        ['wrong-host', 422, `tok:${prep.cdata}`],
        ['wrong-action', 422, `tok-act-${prep.cdata}`],
        ['missing-cdata', 422, `tok-nocdata-${prep.cdata}`],
        ['wrong-cdata', 422, `tok-wcdata-${prep.cdata}`],
        ['timeout', 503, `tok-to-${prep.cdata}`],
      ];
      for (const [mode, expectedStatus, token] of cases) {
        scenario = mode;
        const r = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
          body: JSON.stringify({ transactionToken: prep.transactionToken, intent: 'provider', providerToken: token }),
        });
        assert.equal(r.status, expectedStatus, `expected ${expectedStatus} for ${mode}`);
        assert.equal(((await r.json()) as { verificationToken?: string }).verificationToken, undefined);
      }

      // Valid Turnstile result with fresh providerToken matching verifier hostname, action, and cdata issues token -> backend redeems once.
      scenario = 'success';
      const validProviderToken = `tok-ok:${prep.cdata}`;
      const okRes = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({
          transactionToken: prep.transactionToken,
          intent: 'provider',
          providerToken: validProviderToken,
        }),
      });
      assert.equal(okRes.status, 200);
      const issued = (await okRes.json()) as { state: string; verificationToken: string };
      assert.equal(issued.state, 'issued');
      assert.ok(issued.verificationToken);

      const verifyRes = await fetch(`${env.dOrigin}/api/check/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ operationId: prep.operationId, verificationToken: issued.verificationToken }),
      });
      assert.equal(verifyRes.status, 200);
      assert.equal(((await verifyRes.json()) as { status: string }).status, 'verified');

      // Secret key and tokens never appear in logs.
      const joinedLogs = env.logs.join('\n');
      for (const secret of ['0x4AAAAAA_TEST_SECRET_VALUE', prep.transactionToken, issued.verificationToken, validProviderToken]) {
        assert.equal(joinedLogs.includes(secret), false);
      }

      // Direct /v1/verify with mismatched target is still rejected.
      const badDirect = await fetch(`${env.vOrigin}/v1/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer dev-verify-key-change-me' },
        body: JSON.stringify({
          verificationToken: issued.verificationToken,
          siteId: 'human-check-demo',
          action: 'verify_action',
          sessionRef: computeSessionRef('x', 'other'),
          operationId: 'op_other_1234567890',
          targetRef: computeTargetRef('x', 'a', 'other'),
        }),
      });
      assert.equal(badDirect.status, 422);
    } finally {
      await env.close();
    }
  });

  it('rejects old unredeemed and pre-switch ledger credentials lacking provider attestation after switching to strict', async () => {
    const store = new SqliteStateStore(':memory:');
    const limiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows');
    const devCfg = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'dev-flow-demo',
      VERIFIER_ORIGIN: 'http://127.0.0.1:4200',
      DEMO_ORIGIN: 'http://localhost:4100',
      POLICY_PROFILE: 'demo-low',
    });
    const strictCfg = loadVerifierConfig({
      APP_ENV: 'test',
      DEMO_SITE_ID: 'demo-signup',
      DEMO_ACTION: 'signup_email',
      VERIFIER_MODE: 'strict',
      VERIFIER_ORIGIN: 'http://127.0.0.1:4200',
      DEMO_ORIGIN: 'http://localhost:4100',
      TURNSTILE_ENABLED: 'true',
      TURNSTILE_SITE_KEY: '0x4AAAAAA_REAL_SITE_SAMPLE',
      TURNSTILE_SECRET_KEY: '0x4AAAAAA_REAL_SECRET_SAMPLE',
    });
    const devSvc = new VerifierService({ config: devCfg, store, limiter });
    const strictSvc = new VerifierService({ config: strictCfg, store, limiter });
    const createAuth = devSvc.authenticateService('Bearer dev-create-key-change-me', 'tx:create');
    const verifyAuth = strictSvc.authenticateService('Bearer dev-verify-key-change-me', 'tx:verify');
    const widgetMeta = { requestId: 'r-switch', origin: 'http://127.0.0.1:4200' };
    const sessionRef = computeSessionRef('s', 'sess-switch');
    const targetRef = computeTargetRef('t', 'email', 'switch@example.com');

    try {
      // 1. Mint unredeemed click-only credential in dev-flow-demo.
      const tx1 = await devSvc.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_switch_unredeemed_1',
          targetRef,
          embedOrigin: 'http://localhost:4100',
        },
        createAuth,
        { requestId: 'r1' },
      );
      const claim1 = await devSvc.completeTransaction(
        { transactionToken: tx1.transactionToken, intent: 'claim' },
        widgetMeta,
      );

      // After switching to strict mode, redeeming old unredeemed non-provider credential MUST fail.
      await assert.rejects(
        () =>
          strictSvc.verify(
            {
              verificationToken: claim1.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_switch_unredeemed_1',
              targetRef,
            },
            verifyAuth,
          ),
        (err: unknown) =>
          err instanceof Error && (err as { code?: string; status?: number }).status === 422 &&
          (err as { code?: string }).code === 'VERIFICATION_REJECTED',
      );

      // 2. Mint AND redeem a click-only credential in dev-flow-demo; strict retry MUST also reject it.
      const tx2 = await devSvc.createTransaction(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_switch_ledger_002',
          targetRef,
          embedOrigin: 'http://localhost:4100',
        },
        createAuth,
        { requestId: 'r2' },
      );
      const claim2 = await devSvc.completeTransaction(
        { transactionToken: tx2.transactionToken, intent: 'claim' },
        widgetMeta,
      );
      const okDev = await devSvc.verify(
        {
          verificationToken: claim2.verificationToken!,
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef,
          operationId: 'op_switch_ledger_002',
          targetRef,
        },
        verifyAuth,
      );
      assert.equal(okDev.verified, true);

      await assert.rejects(
        () =>
          strictSvc.verify(
            {
              verificationToken: claim2.verificationToken!,
              siteId: 'demo-signup',
              action: 'signup_email',
              sessionRef,
              operationId: 'op_switch_ledger_002',
              targetRef,
            },
            verifyAuth,
          ),
        (err: unknown) =>
          err instanceof Error && (err as { code?: string; status?: number }).status === 422 &&
          (err as { code?: string }).code === 'VERIFICATION_REJECTED',
      );
    } finally {
      await limiter.close();
      await store.close();
    }
  });
});
