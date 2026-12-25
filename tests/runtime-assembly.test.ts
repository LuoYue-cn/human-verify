import assert from 'node:assert/strict';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { DevMailboxMailer } from '../src/demo-app/mailer.ts';
import { DemoSqliteStore } from '../src/demo-app/store.ts';
import { loadDemoConfig, loadVerifierConfig } from '../src/shared/config.ts';
import { createVerifierRuntime, installVerifierShutdownHandlers } from '../src/verifier/runtime.ts';
import { PostgresStateStore, type PgPool } from '../src/verifier/stores/postgres-store.ts';
import { RedisRateLimiter, type RedisEvalClient } from '../src/verifier/stores/redis-rate-limiter.ts';
import { SqliteRateLimiter } from '../src/verifier/stores/sqlite-rate-limiter.ts';
import { SqliteStateStore } from '../src/verifier/stores/sqlite-store.ts';

function prodVerifierEnv(overrides?: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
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
    DATABASE_URL: 'postgres://user:supersecret@pg.internal:5432/human_check',
    REDIS_URL: 'rediss://:redispass@redis.internal:6379/0',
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

describe('Verifier runtime assembly, production guards, and dev demo boundary', () => {
  it('defaults development verifier to SQLite and rejects SQLite or missing URLs in production', () => {
    const devCfg = loadVerifierConfig({ APP_ENV: 'development' });
    assert.equal(devCfg.storageBackend, 'sqlite');
    assert.equal(devCfg.rateLimiterBackend, 'sqlite');

    const prodCfg = loadVerifierConfig(prodVerifierEnv());
    assert.equal(prodCfg.storageBackend, 'postgres');
    assert.equal(prodCfg.rateLimiterBackend, 'redis');
    assert.equal(prodCfg.redisKeyPrefix, 'hc:rl:');

    assert.throws(() => loadVerifierConfig(prodVerifierEnv({ DATABASE_URL: '' })), /DATABASE_URL/);
    assert.throws(
      () => loadVerifierConfig(prodVerifierEnv({ DATABASE_URL: 'mysql://user:pw@host/db' })),
      (err: unknown) =>
        err instanceof Error && err.message.includes('DATABASE_URL') && !err.message.includes('pw'),
    );
    assert.throws(() => loadVerifierConfig(prodVerifierEnv({ REDIS_URL: '' })), /REDIS_URL/);
    assert.throws(
      () => loadVerifierConfig(prodVerifierEnv({ REDIS_URL: 'http://user:pw@redis.internal' })),
      (err: unknown) =>
        err instanceof Error && err.message.includes('REDIS_URL') && !err.message.includes('pw'),
    );
    assert.throws(
      () => loadVerifierConfig(prodVerifierEnv({ VERIFIER_STORAGE_BACKEND: 'sqlite' })),
      /sqlite is forbidden/,
    );
    assert.throws(
      () => loadVerifierConfig(prodVerifierEnv({ VERIFIER_RATE_LIMITER_BACKEND: 'sqlite' })),
      /sqlite is forbidden/,
    );
  });

  it('wires PostgreSQL and Redis adapters via createVerifierRuntime and closes cleanly', async () => {
    let pgEnded = false;
    let redisQuit = false;
    let capturedPgUrl = '';
    let capturedRedisUrl = '';

    const fakePool: PgPool = {
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async connect() {
        return {
          async query() {
            return { rows: [], rowCount: 0 };
          },
          release() {},
        };
      },
      async end() {
        pgEnded = true;
      },
    };
    const fakeRedis: RedisEvalClient = {
      async eval() {
        return [1, 1, 60_000];
      },
      async quit() {
        redisQuit = true;
        return 'OK';
      },
    };

    const config = loadVerifierConfig(prodVerifierEnv({ REDIS_KEY_PREFIX: 'hc:prod:' }));
    const runtime = await createVerifierRuntime(config, {
      createPgPool: async (url) => {
        capturedPgUrl = url;
        return fakePool;
      },
      createRedisClient: async (url) => {
        capturedRedisUrl = url;
        return fakeRedis;
      },
    });

    assert.equal(capturedPgUrl, config.databaseUrl);
    assert.equal(capturedRedisUrl, config.redisUrl);
    assert.ok(runtime.store instanceof PostgresStateStore);
    assert.ok(runtime.limiter instanceof RedisRateLimiter);

    const healthRes = await fetch(`http://127.0.0.1:${(runtime.server.address() as { port: number }).port}/healthz`);
    assert.equal(healthRes.status, 200);

    // Calling close twice is idempotent and closes both backends.
    await Promise.all([runtime.close(), runtime.close()]);
    assert.equal(pgEnded, true);
    assert.equal(redisQuit, true);
  });

  it('cleans up opened PostgreSQL pool if Redis initialization fails, and cleans up both on listen error', async () => {
    let pgEnded = false;
    const config = loadVerifierConfig(prodVerifierEnv());

    await assert.rejects(
      () =>
        createVerifierRuntime(config, {
          createPgPool: async () => ({
            async query() {
              return { rows: [], rowCount: 0 };
            },
            async connect() {
              return {
                async query() {
                  return { rows: [], rowCount: 0 };
                },
                release() {},
              };
            },
            async end() {
              pgEnded = true;
            },
          }),
          createRedisClient: async () => {
            throw new Error('redis unreachable');
          },
        }),
      /redis unreachable/,
    );
    assert.equal(pgEnded, true);

    // Occupy a local port so server.listen fails with EADDRINUSE and verify cleanup runs.
    const blocker = http.createServer();
    await new Promise<void>((r) => blocker.listen(0, '127.0.0.1', r));
    const occupiedPort = (blocker.address() as { port: number }).port;

    let pgClosedOnListenFail = false;
    let redisClosedOnListenFail = false;
    try {
      const cfgConflict = loadVerifierConfig(prodVerifierEnv({ VERIFIER_PORT: String(occupiedPort) }));
      await assert.rejects(
        () =>
          createVerifierRuntime(cfgConflict, {
            createPgPool: async () => ({
              async query() {
                return { rows: [], rowCount: 0 };
              },
              async connect() {
                return {
                  async query() {
                    return { rows: [], rowCount: 0 };
                  },
                  release() {},
                };
              },
              async end() {
                pgClosedOnListenFail = true;
              },
            }),
            createRedisClient: async () => ({
              async eval() {
                return [1, 1, 60_000];
              },
              async quit() {
                redisClosedOnListenFail = true;
                return 'OK';
              },
            }),
          }),
        /EADDRINUSE/,
      );
      assert.equal(pgClosedOnListenFail, true);
      assert.equal(redisClosedOnListenFail, true);
    } finally {
      await new Promise<void>((r) => blocker.close(() => r()));
    }
  });

  it('wires SQLite runtime in development and verifies signal shutdown handler runs once', async () => {
    const devCfg = loadVerifierConfig({
      APP_ENV: 'test',
      VERIFIER_HOST: '127.0.0.1',
      VERIFIER_PORT: '0',
      VERIFIER_ORIGIN: 'http://127.0.0.1:4200',
      DEMO_ORIGIN: 'http://localhost:4100',
      VERIFIER_SQLITE_PATH: ':memory:',
    });
    const runtime = await createVerifierRuntime(devCfg);
    assert.ok(runtime.store instanceof SqliteStateStore);
    assert.ok(runtime.limiter instanceof SqliteRateLimiter);

    let closeCalls = 0;
    let exitCode: number | undefined;
    const origClose = runtime.close.bind(runtime);
    const wrapped = {
      ...runtime,
      close: async () => {
        closeCalls++;
        await origClose();
      },
    };
    const uninstall = installVerifierShutdownHandlers(wrapped, {
      exit(code) {
        exitCode = code;
      },
      stderr() {},
    });
    try {
      process.emit('SIGTERM', 'SIGTERM');
      process.emit('SIGINT', 'SIGINT');
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(closeCalls, 1);
      assert.equal(exitCode, 0);
    } finally {
      uninstall();
    }
  });

  it('restricts demo-app and start-all to non-production and refuses silently dropping mail', () => {
    assert.throws(() => loadDemoConfig({ APP_ENV: 'production' }), /development-only/);
    assert.throws(() => loadDemoConfig({ APP_ENV: 'development', DEMO_ENABLE_DEV_MAILBOX: 'false' }), /DEMO_ENABLE_DEV_MAILBOX=true/);

    const store = new DemoSqliteStore(':memory:');
    try {
      const disabledMailer = new DevMailboxMailer(store, false);
      assert.throws(
        () =>
          disabledMailer.enqueue({
            challengeId: 'emc_1',
            recipientEmail: 'a@example.com',
            subject: 's',
            textBody: 'b',
            confirmUrl: 'http://localhost:4100/confirm-email?token=abc',
          }),
        /refusing to silently drop email/,
      );
    } finally {
      store.close();
    }

    // Verify real entrypoint exits non-zero when production config is missing or dev demo is run in prod.
    const verifierNoDb = spawnSync(process.execPath, ['src/verifier/main.ts'], {
      env: { ...process.env, APP_ENV: 'production', VERIFIER_ORIGIN: 'https://v.example.com', DEMO_ORIGIN: 'https://a.example.com' },
      encoding: 'utf8',
    });
    assert.notEqual(verifierNoDb.status, 0);
    assert.match(verifierNoDb.stderr, /DATABASE_URL|VERIFIER_API_KEYS_JSON/);

    const verifierMissingDrivers = spawnSync(process.execPath, ['src/verifier/main.ts'], {
      env: { ...process.env, ...prodVerifierEnv() },
      encoding: 'utf8',
    });
    assert.notEqual(verifierMissingDrivers.status, 0);
    assert.match(verifierMissingDrivers.stderr, /pg/);

    const demoInProd = spawnSync(process.execPath, ['src/demo-app/main.ts'], {
      env: { ...process.env, APP_ENV: 'production' },
      encoding: 'utf8',
    });
    assert.notEqual(demoInProd.status, 0);
    assert.match(demoInProd.stderr, /development-only/);

    const startAllInProd = spawnSync(process.execPath, ['src/scripts/start-all.ts'], {
      env: { ...process.env, APP_ENV: 'production' },
      encoding: 'utf8',
    });
    assert.notEqual(startAllInProd.status, 0);
    assert.match(startAllInProd.stderr, /development-only/);
  });
});
