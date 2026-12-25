import { DemoSqliteStore } from '../demo-app/store.ts';
import { loadWidgetDemoConfig } from '../shared/config.ts';
import { SqliteRateLimiter } from '../verifier/stores/sqlite-rate-limiter.ts';
import { createWidgetDemoServer } from './server.ts';
import { WidgetDemoService } from './service.ts';

async function main(): Promise<void> {
  const config = loadWidgetDemoConfig();
  const store = new DemoSqliteStore(config.sqlitePath);
  const limiter = new SqliteRateLimiter(config.sqlitePath, 'demo_rate_windows');
  const service = new WidgetDemoService({ config, store, limiter });
  const server = createWidgetDemoServer(service, { logger: (line) => process.stdout.write(`${line}\n`) });

  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(config.port, config.host, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
  } catch (err) {
    await limiter.close();
    store.close();
    throw err;
  }

  process.stdout.write(`Widget demo (development only) listening at ${config.origin}\n`);
  process.stdout.write(`Expecting verifier at ${config.verifierOrigin}\n`);

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close(async () => {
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
    `Widget demo startup failed: ${err instanceof Error ? err.message : 'unknown error'}\n`,
  );
  process.exit(1);
});
