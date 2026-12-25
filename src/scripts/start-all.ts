import { DemoSqliteStore } from '../demo-app/store.ts';
import { loadVerifierConfig, loadWidgetDemoConfig } from '../shared/config.ts';
import { createVerifierRuntime } from '../verifier/runtime.ts';
import { SqliteRateLimiter } from '../verifier/stores/sqlite-rate-limiter.ts';
import { createWidgetDemoServer } from '../widget-demo/server.ts';
import { WidgetDemoService } from '../widget-demo/service.ts';

async function main(): Promise<void> {
  if (process.env.APP_ENV === 'production') {
    throw new Error(
      'start-all.ts launches the development-only standalone widget demo alongside the verifier and must not run with APP_ENV=production. Use `npm run start:verifier` for production.',
    );
  }

  // Strict mode is the default so unconfigured deployments show "验证尚未配置" and never allow click-only bypass.
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    VERIFIER_MODE: process.env.VERIFIER_MODE ?? 'strict',
    DEMO_SITE_ID: process.env.DEMO_SITE_ID ?? 'human-check-demo',
    DEMO_ACTION: process.env.DEMO_ACTION ?? 'verify_action',
    ALLOW_EMAIL_STEPUP: process.env.ALLOW_EMAIL_STEPUP ?? 'false',
  };

  const verifierConfig = loadVerifierConfig(env);
  const demoConfig = loadWidgetDemoConfig(env);

  const verifierRuntime = await createVerifierRuntime(verifierConfig, {
    logger: (line) => process.stdout.write(`${line}\n`),
  });

  let demoStore: DemoSqliteStore | undefined;
  let demoLimiter: SqliteRateLimiter | undefined;
  let demoServer: ReturnType<typeof createWidgetDemoServer> | undefined;

  try {
    demoStore = new DemoSqliteStore(demoConfig.sqlitePath);
    demoLimiter = new SqliteRateLimiter(demoConfig.sqlitePath, 'demo_rate_windows');
    const demoService = new WidgetDemoService({
      config: demoConfig,
      store: demoStore,
      limiter: demoLimiter,
    });
    demoServer = createWidgetDemoServer(demoService, {
      logger: (line) => process.stdout.write(`${line}\n`),
    });
    await new Promise<void>((resolve, reject) => {
      demoServer!.once('error', reject);
      demoServer!.listen(demoConfig.port, demoConfig.host, () => {
        demoServer!.removeListener('error', reject);
        resolve();
      });
    });
  } catch (err) {
    await demoLimiter?.close().catch(() => {});
    demoStore?.close();
    await verifierRuntime.close().catch(() => {});
    throw err;
  }

  const site = verifierConfig.sites.get(demoConfig.siteId);
  process.stdout.write(
    [
      'Human Check standalone widget demo is running (development only):',
      `  Widget Demo Page:        ${demoConfig.origin}`,
      `  Verifier Service:        ${verifierRuntime.origin}`,
      `  Embed SDK:               ${verifierRuntime.origin}/sdk/human-check.js`,
      `  Verifier Backends:       storage=${verifierConfig.storageBackend}, rateLimiter=${verifierConfig.rateLimiterBackend}`,
      `  Verification Mode:       ${site?.verificationMode}`,
      `  Policy Profile:          ${site?.policyProfile}`,
      `  Email Step-Up:           ${site?.allowEmailStepUp ? 'enabled' : 'disabled'}`,
      `  Turnstile:               ${site?.turnstileEnabled ? 'configured' : 'NOT configured (verification disabled)'}`,
      '',
    ].join('\n'),
  );

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (demoServer) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          demoServer?.closeAllConnections?.();
          resolve();
        }, 5000);
        timer.unref?.();
        demoServer!.close(() => {
          clearTimeout(timer);
          resolve();
        });
        demoServer!.closeIdleConnections?.();
      });
    }
    await verifierRuntime.close();
    await demoLimiter?.close();
    demoStore?.close();
    process.exit(0);
  };

  process.on('SIGINT', () => {
    shutdown().catch(() => process.exit(1));
  });
  process.on('SIGTERM', () => {
    shutdown().catch(() => process.exit(1));
  });
}

main().catch((err) => {
  process.stderr.write(
    `Development demo startup failed: ${err instanceof Error ? err.message : 'unknown error'}\n`,
  );
  process.exit(1);
});
