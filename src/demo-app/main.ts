import { loadDemoConfig } from '../shared/config.ts';
import { SqliteRateLimiter } from '../verifier/stores/sqlite-rate-limiter.ts';
import { DevMailboxMailer } from './mailer.ts';
import { createDemoServer } from './server.ts';
import { DemoAppService } from './service.ts';
import { DemoSqliteStore } from './store.ts';

async function main(): Promise<void> {
  const config = loadDemoConfig();
  const store = new DemoSqliteStore(config.sqlitePath);
  const limiter = new SqliteRateLimiter(config.sqlitePath, 'demo_rate_windows');
  const mailer = new DevMailboxMailer(store, config.enableDevMailbox);
  const service = new DemoAppService({ config, store, limiter, mailer });
  const server = createDemoServer(service, { logger: (line) => process.stdout.write(`${line}\n`) });

  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(config.port, config.host, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
  } catch (err) {
    await mailer.flush();
    await limiter.close();
    store.close();
    throw err;
  }

  process.stdout.write(`Demo app (development only) listening at ${config.origin}\n`);
  process.stdout.write(`Expecting verifier at ${config.verifierOrigin}\n`);

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close(async () => {
      await mailer.flush();
      await limiter.close();
      store.close();
      process.exit(0);
    });
    server.closeIdleConnections?.();
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  process.stderr.write(
    `Demo app startup failed: ${err instanceof Error ? err.message : 'unknown error'}\n`,
  );
  process.exit(1);
});
