import { loadVerifierConfig } from '../shared/config.ts';
import { createVerifierRuntime, installVerifierShutdownHandlers } from './runtime.ts';

async function main(): Promise<void> {
  const config = loadVerifierConfig();
  const runtime = await createVerifierRuntime(config, {
    logger: (line) => process.stdout.write(`${line}\n`),
  });
  installVerifierShutdownHandlers(runtime);
  process.stdout.write(
    `Verifier listening at ${runtime.origin} (env=${config.env}, storage=${config.storageBackend}, rateLimiter=${config.rateLimiterBackend})\n`,
  );
}

main().catch((err) => {
  process.stderr.write(
    `Verifier startup failed: ${err instanceof Error ? err.message : 'unknown error'}\n`,
  );
  process.exit(1);
});
