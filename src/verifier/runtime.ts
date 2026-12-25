import type http from 'node:http';
import type { VerifierConfig } from '../shared/config.ts';
import { createVerifierServer } from './server.ts';
import { VerifierService } from './service.ts';
import { PostgresStateStore, type PgPool } from './stores/postgres-store.ts';
import { RedisRateLimiter, type RedisEvalClient } from './stores/redis-rate-limiter.ts';
import { SqliteRateLimiter } from './stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from './stores/sqlite-store.ts';
import type { RateLimiter, StateStore, TurnstileAdapter } from './types.ts';

export interface VerifierRuntimeDeps {
  logger?: (line: string) => void;
  turnstile?: TurnstileAdapter;
  createPgPool?: (databaseUrl: string) => Promise<PgPool>;
  createRedisClient?: (redisUrl: string) => Promise<RedisEvalClient>;
  shutdownTimeoutMs?: number;
}

export interface VerifierRuntime {
  config: VerifierConfig;
  service: VerifierService;
  server: http.Server;
  store: StateStore;
  limiter: RateLimiter;
  origin: string;
  close(): Promise<void>;
}

async function defaultCreatePgPool(databaseUrl: string): Promise<PgPool> {
  let mod: unknown;
  try {
    mod = await import('pg');
  } catch {
    throw new Error(
      'PostgreSQL backend requires the "pg" package. Install it in production deployments (`npm install pg`).',
    );
  }
  const PoolCtor = (mod as { Pool?: new (opts: { connectionString: string }) => PgPool; default?: { Pool?: new (opts: { connectionString: string }) => PgPool } }).Pool
    ?? (mod as { default?: { Pool?: new (opts: { connectionString: string }) => PgPool } }).default?.Pool;
  if (typeof PoolCtor !== 'function') {
    throw new Error('Loaded "pg" module does not export Pool.');
  }
  const pool = new PoolCtor({ connectionString: databaseUrl });
  try {
    await pool.query('SELECT 1');
    return pool;
  } catch (err) {
    await pool.end().catch(() => {});
    throw new Error(
      `Failed to connect to PostgreSQL: ${err instanceof Error ? err.message : 'unknown error'}`,
    );
  }
}

async function defaultCreateRedisClient(redisUrl: string): Promise<RedisEvalClient> {
  let mod: unknown;
  try {
    mod = await import('ioredis');
  } catch {
    throw new Error(
      'Redis backend requires the "ioredis" package. Install it in production deployments (`npm install ioredis`).',
    );
  }
  const RedisCtor =
    (mod as { default?: new (url: string, opts: Record<string, unknown>) => RedisEvalClient & { connect(): Promise<void>; ping(): Promise<string>; disconnect(): void } }).default
    ?? (mod as new (url: string, opts: Record<string, unknown>) => RedisEvalClient & { connect(): Promise<void>; ping(): Promise<string>; disconnect(): void });
  if (typeof RedisCtor !== 'function') {
    throw new Error('Loaded "ioredis" module does not export a Redis constructor.');
  }
  const client = new RedisCtor(redisUrl, {
    lazyConnect: true,
    maxRetriesPerRequest: 2,
    connectTimeout: 5000,
  });
  try {
    await client.connect();
    await client.ping();
    return client;
  } catch (err) {
    try {
      client.disconnect();
    } catch {
      // Ignore disconnect error during failed startup.
    }
    throw new Error(
      `Failed to connect to Redis: ${err instanceof Error ? err.message : 'unknown error'}`,
    );
  }
}

async function closeQuietly(resource: { close(): Promise<void> } | undefined): Promise<void> {
  if (!resource) return;
  try {
    await resource.close();
  } catch {
    // Best-effort cleanup on startup failure.
  }
}

async function listenServer(server: http.Server, host: string, port: number): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });
}

export async function createVerifierRuntime(
  config: VerifierConfig,
  deps?: VerifierRuntimeDeps,
): Promise<VerifierRuntime> {
  let store: StateStore | undefined;
  let limiter: RateLimiter | undefined;
  let server: http.Server | undefined;

  try {
    if (config.storageBackend === 'postgres') {
      if (!config.databaseUrl) {
        throw new Error('DATABASE_URL is required when VERIFIER_STORAGE_BACKEND=postgres.');
      }
      const createPgPool = deps?.createPgPool ?? defaultCreatePgPool;
      const pool = await createPgPool(config.databaseUrl);
      store = new PostgresStateStore(pool);
    } else {
      store = new SqliteStateStore(config.sqlitePath);
    }

    if (config.rateLimiterBackend === 'redis') {
      if (!config.redisUrl) {
        throw new Error('REDIS_URL is required when VERIFIER_RATE_LIMITER_BACKEND=redis.');
      }
      const createRedisClient = deps?.createRedisClient ?? defaultCreateRedisClient;
      const redisClient = await createRedisClient(config.redisUrl);
      limiter = new RedisRateLimiter(redisClient, config.redisKeyPrefix);
    } else {
      limiter = new SqliteRateLimiter(config.sqlitePath, 'hc_rate_windows');
    }

    const service = new VerifierService({
      config,
      store,
      limiter,
      turnstile: deps?.turnstile,
    });
    server = createVerifierServer(service, { logger: deps?.logger });
    await listenServer(server, config.host, config.port);

    const addr = server.address();
    const formattedHost = config.host.includes(':') && !config.host.startsWith('[') ? `[${config.host}]` : config.host;
    const resolvedOrigin =
      config.port === 0 && addr && typeof addr !== 'string'
        ? `${new URL(config.origin).protocol}//${formattedHost}:${addr.port}`
        : config.origin;

    const boundStore = store;
    const boundLimiter = limiter;
    const boundServer = server;
    const shutdownTimeoutMs = deps?.shutdownTimeoutMs ?? 5000;
    let closingPromise: Promise<void> | undefined;

    const close = (): Promise<void> => {
      if (closingPromise) return closingPromise;
      closingPromise = (async () => {
        const errors: unknown[] = [];
        try {
          await new Promise<void>((resolve, reject) => {
            let settled = false;
            const timer = setTimeout(() => {
              if (!settled) {
                settled = true;
                boundServer.closeAllConnections?.();
                resolve();
              }
            }, shutdownTimeoutMs);
            timer.unref?.();
            boundServer.close((err) => {
              clearTimeout(timer);
              if (settled) return;
              settled = true;
              if (err) reject(err);
              else resolve();
            });
            boundServer.closeIdleConnections?.();
          });
        } catch (err) {
          errors.push(err);
        }

        const settledDeps = await Promise.allSettled([boundLimiter.close(), boundStore.close()]);
        for (const res of settledDeps) {
          if (res.status === 'rejected') {
            errors.push(res.reason);
          }
        }
        if (errors.length === 1) {
          throw errors[0];
        }
        if (errors.length > 1) {
          throw new AggregateError(errors, 'Verifier shutdown encountered multiple errors.');
        }
      })();
      return closingPromise;
    };

    return {
      config,
      service,
      server: boundServer,
      store: boundStore,
      limiter: boundLimiter,
      origin: resolvedOrigin,
      close,
    };
  } catch (err) {
    await closeQuietly(limiter);
    await closeQuietly(store);
    throw err;
  }
}

export function installVerifierShutdownHandlers(
  runtime: VerifierRuntime,
  options?: {
    stderr?: (line: string) => void;
    exit?: (code: number) => void;
  },
): () => void {
  const stderr = options?.stderr ?? ((line) => process.stderr.write(line));
  const exit = options?.exit ?? ((code) => process.exit(code));
  let shuttingDown = false;

  const handler = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    runtime
      .close()
      .then(() => {
        exit(0);
      })
      .catch((err) => {
        stderr(
          `Verifier shutdown failed on ${signal}: ${err instanceof Error ? err.message : 'unknown error'}\n`,
        );
        exit(1);
      });
  };

  const onSigint = () => handler('SIGINT');
  const onSigterm = () => handler('SIGTERM');
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);
  return () => {
    process.removeListener('SIGINT', onSigint);
    process.removeListener('SIGTERM', onSigterm);
  };
}
