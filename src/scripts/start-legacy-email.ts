import { DevMailboxMailer } from '../demo-app/mailer.ts';
import { createDemoServer } from '../demo-app/server.ts';
import { DemoAppService } from '../demo-app/service.ts';
import { DemoSqliteStore } from '../demo-app/store.ts';
import { loadDemoConfig, loadVerifierConfig } from '../shared/config.ts';
import { createVerifierRuntime } from '../verifier/runtime.ts';
import { SqliteRateLimiter } from '../verifier/stores/sqlite-rate-limiter.ts';

async function main(): Promise<void> {
  if (process.env.APP_ENV === 'production') {
    throw new Error(
      'start-legacy-email.ts launches the legacy development-only email registration example and must not run with APP_ENV=production.',
    );
  }

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    VERIFIER_MODE: 'dev-flow-demo',
    DEMO_SITE_ID: process.env.DEMO_SITE_ID ?? 'demo-signup',
    DEMO_ACTION: process.env.DEMO_ACTION ?? 'signup_email',
    ALLOW_EMAIL_STEPUP: 'true',
  };

  const verifierConfig = loadVerifierConfig(env);
  const demoConfig = loadDemoConfig(env);

  const verifierRuntime = await createVerifierRuntime(verifierConfig, {
    logger: (line) => process.stdout.write(`${line}\n`),
  });

  let demoStore: DemoSqliteStore | undefined;
  let demoLimiter: SqliteRateLimiter | undefined;
  let demoMailer: DevMailboxMailer | undefined;
  let demoServer: ReturnType<typeof createDemoServer> | undefined;

  try {
    demoStore = new DemoSqliteStore(demoConfig.sqlitePath);
    demoLimiter = new SqliteRateLimiter(demoConfig.sqlitePath, 'demo_rate_windows');
    demoMailer = new DevMailboxMailer(demoStore, demoConfig.enableDevMailbox);
    const demoService = new DemoAppService({
      config: demoConfig,
      store: demoStore,
      limiter: demoLimiter,
      mailer: demoMailer,
    });
    demoServer = createDemoServer(demoService, {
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
    await demoMailer?.flush().catch(() => {});
    await demoLimiter?.close().catch(() => {});
    demoStore?.close();
    await verifierRuntime.close().catch(() => {});
    throw err;
  }

  process.stdout.write(
    [
      'Human Check LEGACY email registration demo is running (development only):',
      `  Legacy Signup Demo:      ${demoConfig.origin}`,
      `  Dev Mailbox:             ${demoConfig.origin}/dev/mailbox`,
      `  Verifier Service:        ${verifierRuntime.origin}`,
      `  Embed SDK:               ${verifierRuntime.origin}/sdk/human-check.js`,
      `  Policy Profile:          ${verifierConfig.sites.get(demoConfig.siteId)?.policyProfile}`,
      '',
    ].join('\n'),
  );

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    demoServer?.close();
    demoServer?.closeIdleConnections?.();
    await demoMailer?.flush();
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
    `Legacy email demo startup failed: ${err instanceof Error ? err.message : 'unknown error'}\n`,
  );
  process.exit(1);
});
