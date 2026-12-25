import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { DemoSqliteStore } from '../src/demo-app/store.ts';
import { loadVerifierConfig, loadWidgetDemoConfig } from '../src/shared/config.ts';
import { createVerifierServer } from '../src/verifier/server.ts';
import { VerifierService } from '../src/verifier/service.ts';
import { SqliteRateLimiter } from '../src/verifier/stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from '../src/verifier/stores/sqlite-store.ts';
import { createWidgetDemoServer } from '../src/widget-demo/server.ts';
import { WidgetDemoService } from '../src/widget-demo/service.ts';

async function setupStandalone(profile: 'balanced' | 'demo-low' | 'demo-confirm' | 'demo-stepup' = 'balanced') {
  const vStore = new SqliteStateStore(':memory:');
  const vLimiter = new SqliteRateLimiter(':memory:', 'hc_rate_windows');
  const dStore = new DemoSqliteStore(':memory:');
  const dLimiter = new SqliteRateLimiter(':memory:', 'demo_rate_windows');

  const baseVCfg = loadVerifierConfig({
    APP_ENV: 'test',
    VERIFIER_MODE: 'dev-flow-demo',
    DEMO_SITE_ID: 'human-check-demo',
    DEMO_ACTION: 'verify_action',
    ALLOW_EMAIL_STEPUP: 'false',
    POLICY_PROFILE: profile,
  });
  const vTemp = createVerifierServer(new VerifierService({ config: baseVCfg, store: vStore, limiter: vLimiter }));
  await new Promise<void>((r) => vTemp.listen(0, '127.0.0.1', r));
  const vPort = (vTemp.address() as { port: number }).port;
  await new Promise<void>((r) => vTemp.close(() => r()));

  const baseDCfg = loadWidgetDemoConfig({
    APP_ENV: 'test',
    DEMO_SQLITE_PATH: ':memory:',
  });
  const dTemp = createWidgetDemoServer(new WidgetDemoService({ config: baseDCfg, store: dStore, limiter: dLimiter }));
  await new Promise<void>((r) => dTemp.listen(0, 'localhost', r));
  const dPort = (dTemp.address() as { port: number }).port;
  await new Promise<void>((r) => dTemp.close(() => r()));

  const vOrigin = `http://127.0.0.1:${vPort}`;
  const dOrigin = `http://localhost:${dPort}`;
  const vConfig = loadVerifierConfig({
    APP_ENV: 'test',
    VERIFIER_HOST: '127.0.0.1',
    VERIFIER_PORT: String(vPort),
    VERIFIER_ORIGIN: vOrigin,
    DEMO_ORIGIN: dOrigin,
    VERIFIER_MODE: 'dev-flow-demo',
    DEMO_SITE_ID: 'human-check-demo',
    DEMO_ACTION: 'verify_action',
    ALLOW_EMAIL_STEPUP: 'false',
    POLICY_PROFILE: profile,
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

  const vServer = createVerifierServer(new VerifierService({ config: vConfig, store: vStore, limiter: vLimiter }));
  const dServer = createWidgetDemoServer(new WidgetDemoService({ config: dConfig, store: dStore, limiter: dLimiter }));
  await new Promise<void>((r) => vServer.listen(vPort, '127.0.0.1', r));
  await new Promise<void>((r) => dServer.listen(dPort, 'localhost', r));

  return {
    vOrigin,
    dOrigin,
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

describe('Standalone embeddable widget demo (dev-flow-demo, no email flow)', () => {
  it('renders 开始安全验证 flow with dev-flow banner and zero email/registration/mailbox routes', async () => {
    const env = await setupStandalone('balanced');
    try {
      const homeRes = await fetch(`${env.dOrigin}/`);
      assert.equal(homeRes.status, 200);
      const html = await homeRes.text();
      assert.ok(html.includes('开始安全验证'));
      assert.ok(html.includes('流程演示 · 不执行真实人机识别'));
      assert.equal(html.includes('开发流程演示模式'), false);
      assert.equal(html.includes('发送验证邮件'), false);
      assert.equal(html.includes('dev/mailbox'), false);
      assert.equal(html.includes('注册'), false);
      assert.equal(html.includes('邮箱'), false);
      // Host page serves SDK same-origin (no cross-origin script dependency) while iframe stays cross-origin.
      const csp = homeRes.headers.get('content-security-policy') ?? '';
      assert.ok(csp.includes("script-src 'self';"));
      assert.ok(csp.includes(`frame-src ${env.vOrigin}`));
      assert.ok(html.includes('<script src="/assets/human-check.classic.js" defer></script>'));
      assert.ok(html.includes('<script src="/assets/widget-demo.js" defer></script>'));

      const classicSdk = await (await fetch(`${env.dOrigin}/assets/human-check.classic.js`)).text();
      assert.ok(classicSdk.includes('window.__hcMountHumanCheck = function mountHumanCheck('));
      assert.equal(classicSdk.includes('export function'), false);
      const demoJs = await (await fetch(`${env.dOrigin}/assets/widget-demo.js`)).text();
      assert.equal(demoJs.includes('import '), false);
      assert.ok(demoJs.includes('页面初始化出错'));

      const esmSdk = await (await fetch(`${env.dOrigin}/assets/human-check.js`)).text();
      assert.ok(esmSdk.includes('export function mountHumanCheck('));

      // Verifier still exposes public SDK module CORS only for allowlisted origin.
      const sdkRes = await fetch(`${env.vOrigin}/sdk/human-check.js`, { headers: { Origin: env.dOrigin } });
      assert.equal(sdkRes.headers.get('access-control-allow-origin'), env.dOrigin);

      // Loopback alias mismatch (127.0.0.1:<port> vs localhost:<port>) redirects to canonical origin.
      const dPort = new URL(env.dOrigin).port;
      const aliasRes = await fetch(`http://127.0.0.1:${dPort}/`, { redirect: 'manual' });
      assert.equal(aliasRes.status, 302);
      assert.equal(aliasRes.headers.get('location'), `${env.dOrigin}/`);

      // Legacy email/registration endpoints are not mounted on the default widget demo.
      for (const p of ['/dev/mailbox', '/confirm-email', '/api/email-challenge/start', '/api/registration/prepare']) {
        const res = await fetch(`${env.dOrigin}${p}`);
        assert.equal(res.status, 404, `expected ${p} to be 404`);
      }

      // Widget JS must avoid claiming confirmation detects AI.
      const widgetJs = await (await fetch(`${env.vOrigin}/widget/widget.js`)).text();
      assert.ok(widgetJs.includes('不能单独证明非 AI'));
    } finally {
      await env.close();
    }
  });

  it('runs balanced flow without high-risk 429 (falls back to confirmation) while preserving hard quotas', async () => {
    const env = await setupStandalone('balanced');
    try {
      const sessRes = await fetch(`${env.dOrigin}/api/session`);
      const cookie = (sessRes.headers.get('set-cookie') ?? '').split(';')[0];
      const { csrfToken } = (await sessRes.json()) as { csrfToken: string };

      const prepare = () =>
        fetch(`${env.dOrigin}/api/check/prepare`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
          body: JSON.stringify({}),
        });

      // 1st click: low risk -> ready -> auto-claim -> verify succeeds
      const r1 = await prepare();
      assert.equal(r1.status, 200);
      const p1 = (await r1.json()) as { operationId: string; transactionToken: string; state: string };
      assert.equal(p1.state, 'ready');
      const c1 = await (
        await fetch(`${env.vOrigin}/v1/transactions/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
          body: JSON.stringify({ transactionToken: p1.transactionToken, intent: 'claim' }),
        })
      ).json() as { verificationToken: string };
      const v1Res = await fetch(`${env.dOrigin}/api/check/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ operationId: p1.operationId, verificationToken: c1.verificationToken }),
      });
      assert.equal(v1Res.status, 200);
      const v1 = (await v1Res.json()) as { status: string; verifiedAt: string };
      assert.equal(v1.status, 'verified');

      // Idempotent retry returns the same verified result
      const v1Retry = await fetch(`${env.dOrigin}/api/check/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ operationId: p1.operationId, verificationToken: c1.verificationToken }),
      });
      assert.equal(v1Retry.status, 200);
      assert.equal(((await v1Retry.json()) as { verifiedAt: string }).verifiedAt, v1.verifiedAt);

      // 2nd click: medium risk -> confirmation_required -> continue -> issued -> verify
      const r2 = await prepare();
      assert.equal(r2.status, 200);
      const p2 = (await r2.json()) as { operationId: string; transactionToken: string; state: string; allowedMethods: string[] };
      assert.equal(p2.state, 'confirmation_required');
      assert.deepEqual(p2.allowedMethods, ['continue']);
      const c2 = await (
        await fetch(`${env.vOrigin}/v1/transactions/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
          body: JSON.stringify({ transactionToken: p2.transactionToken, intent: 'continue' }),
        })
      ).json() as { state: string; verificationToken: string };
      assert.equal(c2.state, 'issued');
      const v2Res = await fetch(`${env.dOrigin}/api/check/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ operationId: p2.operationId, verificationToken: c2.verificationToken }),
      });
      assert.equal(v2Res.status, 200);

      // 3rd click: medium confirmation
      const r3 = await prepare();
      assert.equal(r3.status, 200);
      assert.equal(((await r3.json()) as { state: string }).state, 'confirmation_required');

      // 4th click (previously high_risk_rate_limited 429): in dev-flow-demo without email/Turnstile,
      // continues via confirmation_required -> continue -> issued -> verified!
      const r4 = await prepare();
      assert.equal(r4.status, 200);
      const p4 = (await r4.json()) as { operationId: string; transactionToken: string; state: string; allowedMethods: string[] };
      assert.equal(p4.state, 'confirmation_required');
      assert.deepEqual(p4.allowedMethods, ['continue']);
      const c4 = await (
        await fetch(`${env.vOrigin}/v1/transactions/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
          body: JSON.stringify({ transactionToken: p4.transactionToken, intent: 'continue' }),
        })
      ).json() as { state: string; verificationToken: string };
      assert.equal(c4.state, 'issued');
      const v4Res = await fetch(`${env.dOrigin}/api/check/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ operationId: p4.operationId, verificationToken: c4.verificationToken }),
      });
      assert.equal(v4Res.status, 200);

      // Hard request-volume quota (targetPerMin = 10) still rejects flooding with 429 and forwards Retry-After.
      let sawHardQuota429 = false;
      for (let i = 0; i < 12; i++) {
        const res = await prepare();
        if (res.status === 429) {
          assert.ok(Number(res.headers.get('retry-after')) >= 1);
          assert.equal(((await res.json()) as { code: string }).code, 'RATE_LIMITED');
          sawHardQuota429 = true;
          break;
        }
      }
      assert.equal(sawHardQuota429, true);
    } finally {
      await env.close();
    }
  });

  it('continues with confirmation in demo-stepup when email and Turnstile are both disabled', async () => {
    const env = await setupStandalone('demo-stepup');
    try {
      const sessRes = await fetch(`${env.dOrigin}/api/session`);
      const cookie = (sessRes.headers.get('set-cookie') ?? '').split(';')[0];
      const { csrfToken } = (await sessRes.json()) as { csrfToken: string };

      const res = await fetch(`${env.dOrigin}/api/check/prepare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({}),
      });
      assert.equal(res.status, 200);
      const data = (await res.json()) as { state: string; allowedMethods: string[]; transactionToken: string };
      assert.equal(data.state, 'confirmation_required');
      assert.deepEqual(data.allowedMethods, ['continue']);

      const done = await fetch(`${env.vOrigin}/v1/transactions/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: env.vOrigin },
        body: JSON.stringify({ transactionToken: data.transactionToken, intent: 'continue' }),
      });
      assert.equal(done.status, 200);
      assert.equal(((await done.json()) as { state: string }).state, 'issued');
    } finally {
      await env.close();
    }
  });

  it('refuses starting widget-demo and legacy email demo in production', () => {
    assert.throws(() => loadWidgetDemoConfig({ APP_ENV: 'production' }), /development-only/);
    const res = spawnSync(process.execPath, ['src/scripts/start-legacy-email.ts'], {
      env: { ...process.env, APP_ENV: 'production' },
      encoding: 'utf8',
    });
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /development-only/);
  });
});
