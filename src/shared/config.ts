import path from 'node:path';
import { sha256Hex } from './crypto.ts';
import type {
  ApiKeyEntry,
  ApiScope,
  AppEnv,
  PolicyProfile,
  SiteConfig,
  VerificationMode,
} from './types.ts';
import { validateOrigin } from './validation.ts';

export type StorageBackend = 'sqlite' | 'postgres';
export type RateLimiterBackend = 'sqlite' | 'redis';

export interface VerifierConfig {
  env: AppEnv;
  host: string;
  port: number;
  origin: string;
  storageBackend: StorageBackend;
  rateLimiterBackend: RateLimiterBackend;
  sqlitePath: string;
  databaseUrl?: string;
  redisUrl?: string;
  redisKeyPrefix: string;
  trustedProxyIps: Set<string>;
  interactionTtlMs: number;
  emailPendingTtlMs: number;
  tokenTtlMs: number;
  verifyRetryWindowMs: number;
  maxCompleteAttempts: number;
  sites: Map<string, SiteConfig>;
  apiKeys: ApiKeyEntry[];
}

export interface DemoConfig {
  env: AppEnv;
  host: string;
  port: number;
  origin: string;
  verifierOrigin: string;
  siteId: string;
  action: string;
  sqlitePath: string;
  enableDevMailbox: boolean;
  trustedProxyIps: Set<string>;
  txCreateKey: string;
  txAttestKey: string;
  txVerifyKey: string;
  sessionHmacKey: string;
  targetHmacKey: string;
  sessionTtlMs: number;
  emailChallengeTtlMs: number;
}

export interface WidgetDemoConfig {
  env: AppEnv;
  host: string;
  port: number;
  origin: string;
  verifierOrigin: string;
  siteId: string;
  action: string;
  sqlitePath: string;
  txCreateKey: string;
  txVerifyKey: string;
  sessionHmacKey: string;
  targetHmacKey: string;
  sessionTtlMs: number;
}

const VALID_SCOPES = new Set<ApiScope>(['tx:create', 'tx:attest', 'tx:verify']);
const VALID_PROFILES = new Set<PolicyProfile>(['balanced', 'demo-low', 'demo-confirm', 'demo-stepup']);
const VALID_MODES = new Set<VerificationMode>(['strict', 'dev-flow-demo']);
export const APPROVED_TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

// Official Cloudflare Turnstile published dummy/testing keys.
const TURNSTILE_TEST_KEYS = new Set([
  '1x00000000000000000000AA',
  '2x00000000000000000000AB',
  '3x00000000000000000000FF',
  '1x0000000000000000000000000000000AA',
  '2x0000000000000000000000000000000AB',
  '3x0000000000000000000000000000000FF',
]);
const TURNSTILE_TEST_KEY_PATTERN = /^[123]x0{10,}[0-9A-Za-z]*$/;

export function isTurnstileTestKey(key: string): boolean {
  const trimmed = key.trim();
  return TURNSTILE_TEST_KEYS.has(trimmed) || TURNSTILE_TEST_KEY_PATTERN.test(trimmed);
}

function validateTurnstileVerifyUrl(
  raw: string | undefined,
  env: AppEnv,
  verificationMode: VerificationMode,
): string {
  const value = (raw && raw.trim()) || APPROVED_TURNSTILE_VERIFY_URL;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('TURNSTILE_VERIFY_URL is not a valid URL.');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('TURNSTILE_VERIFY_URL must not contain credentials, query, or fragment.');
  }
  if (env === 'production' || verificationMode === 'strict') {
    if (
      parsed.protocol !== 'https:' ||
      parsed.hostname !== 'challenges.cloudflare.com' ||
      parsed.port !== '' ||
      parsed.pathname !== '/turnstile/v0/siteverify'
    ) {
      throw new Error(
        `TURNSTILE_VERIFY_URL must be the approved endpoint ${APPROVED_TURNSTILE_VERIFY_URL}.`,
      );
    }
    return APPROVED_TURNSTILE_VERIFY_URL;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('TURNSTILE_VERIFY_URL must use https or http.');
  }
  return value;
}

function parseVerificationMode(raw: string | undefined, env: AppEnv): VerificationMode {
  const value = (raw && raw.trim()) || 'strict';
  if (!VALID_MODES.has(value as VerificationMode)) {
    throw new Error(`Invalid VERIFIER_MODE: ${value}`);
  }
  if (env === 'production' && value !== 'strict') {
    throw new Error('VERIFIER_MODE=dev-flow-demo is forbidden in production; use strict.');
  }
  return value as VerificationMode;
}

function parseAppEnv(raw: string | undefined): AppEnv {
  if (!raw || raw === 'development') return 'development';
  if (raw === 'staging' || raw === 'production' || raw === 'test') return raw;
  throw new Error(`Invalid APP_ENV: ${raw}`);
}

function parseBool(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw === '') return fallback;
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  throw new Error(`Invalid boolean env value: ${raw}`);
}

function parsePort(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid port: ${raw}`);
  }
  return n;
}

function parseTimeoutMs(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`${name} must be a finite positive integer in milliseconds (500..60000).`);
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 500 || n > 60_000) {
    throw new Error(`${name} must be between 500 and 60000 milliseconds.`);
  }
  return n;
}

function parseProxySet(raw: string | undefined): Set<string> {
  if (!raw || !raw.trim()) return new Set();
  return new Set(
    raw
      .split(',')
      .map((s) => s.trim().replace(/^::ffff:/, ''))
      .filter(Boolean),
  );
}

function assertProductionSecret(name: string, value: string, env: AppEnv): void {
  if (env === 'production' && (value.length < 24 || value.includes('dev-') || value.includes('change-me'))) {
    throw new Error(`Production secret ${name} must be a high-entropy value (>= 24 chars, non-demo).`);
  }
}

function parseStorageBackend(raw: string | undefined, env: AppEnv): StorageBackend {
  const value = (raw && raw.trim()) || (env === 'production' ? 'postgres' : 'sqlite');
  if (value !== 'sqlite' && value !== 'postgres') {
    throw new Error(`Invalid VERIFIER_STORAGE_BACKEND: ${value}`);
  }
  if (env === 'production' && value !== 'postgres') {
    throw new Error('VERIFIER_STORAGE_BACKEND=sqlite is forbidden in production; use postgres.');
  }
  return value;
}

function parseRateLimiterBackend(raw: string | undefined, env: AppEnv): RateLimiterBackend {
  const value = (raw && raw.trim()) || (env === 'production' ? 'redis' : 'sqlite');
  if (value !== 'sqlite' && value !== 'redis') {
    throw new Error(`Invalid VERIFIER_RATE_LIMITER_BACKEND: ${value}`);
  }
  if (env === 'production' && value !== 'redis') {
    throw new Error('VERIFIER_RATE_LIMITER_BACKEND=sqlite is forbidden in production; use redis.');
  }
  return value;
}

function parseBackendUrl(
  name: string,
  raw: string | undefined,
  allowedProtocols: readonly string[],
): string {
  if (!raw || !raw.trim()) {
    throw new Error(`${name} is required for the selected backend.`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`${name} is not a valid URL.`);
  }
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(`${name} must use one of: ${allowedProtocols.join(', ')}.`);
  }
  return raw.trim();
}

export function loadVerifierConfig(envMap: NodeJS.ProcessEnv = process.env): VerifierConfig {
  const env = parseAppEnv(envMap.APP_ENV);
  const host = envMap.VERIFIER_HOST ?? '127.0.0.1';
  const port = parsePort(envMap.VERIFIER_PORT, 4200);
  const origin = validateOrigin(envMap.VERIFIER_ORIGIN ?? `http://${host}:${port}`, env === 'production');
  const demoOrigin = validateOrigin(envMap.DEMO_ORIGIN ?? 'http://localhost:4100', env === 'production');
  const storageBackend = parseStorageBackend(envMap.VERIFIER_STORAGE_BACKEND, env);
  const rateLimiterBackend = parseRateLimiterBackend(envMap.VERIFIER_RATE_LIMITER_BACKEND, env);
  const rawVerifierSqlitePath = envMap.VERIFIER_SQLITE_PATH ?? './data/verifier.sqlite';
  const sqlitePath = rawVerifierSqlitePath === ':memory:' ? ':memory:' : path.resolve(rawVerifierSqlitePath);
  const databaseUrl =
    storageBackend === 'postgres'
      ? parseBackendUrl('DATABASE_URL', envMap.DATABASE_URL, ['postgres:', 'postgresql:'])
      : undefined;
  const redisUrl =
    rateLimiterBackend === 'redis'
      ? parseBackendUrl('REDIS_URL', envMap.REDIS_URL, ['redis:', 'rediss:'])
      : undefined;
  const redisKeyPrefix = envMap.REDIS_KEY_PREFIX ?? 'hc:rl:';
  if (!/^[A-Za-z0-9:._-]{1,64}$/.test(redisKeyPrefix)) {
    throw new Error('REDIS_KEY_PREFIX contains invalid characters.');
  }

  const rawProfile = (envMap.POLICY_PROFILE ?? 'balanced') as PolicyProfile;
  if (!VALID_PROFILES.has(rawProfile)) {
    throw new Error(`Invalid POLICY_PROFILE: ${rawProfile}`);
  }
  if (env === 'production' && rawProfile.startsWith('demo-')) {
    throw new Error(`POLICY_PROFILE=${rawProfile} is forbidden in production.`);
  }
  const policyVersion = envMap.POLICY_VERSION ?? (env === 'production' ? 'v1-prod' : 'v1-dev');

  const verificationMode = parseVerificationMode(envMap.VERIFIER_MODE, env);
  const turnstileEnabled = parseBool(envMap.TURNSTILE_ENABLED, false);
  const allowEmailStepUp = parseBool(envMap.ALLOW_EMAIL_STEPUP, false);
  if (verificationMode === 'strict' && allowEmailStepUp) {
    throw new Error('ALLOW_EMAIL_STEPUP=true is forbidden when VERIFIER_MODE=strict.');
  }
  const turnstileSecretKey = envMap.TURNSTILE_SECRET_KEY?.trim() || undefined;
  const turnstileSiteKey = envMap.TURNSTILE_SITE_KEY?.trim() || undefined;
  const turnstileVerifyUrl = validateTurnstileVerifyUrl(envMap.TURNSTILE_VERIFY_URL, env, verificationMode);
  const turnstileTimeoutMs = parseTimeoutMs('TURNSTILE_TIMEOUT_MS', envMap.TURNSTILE_TIMEOUT_MS, 4000);

  if (Boolean(turnstileSecretKey) !== Boolean(turnstileSiteKey)) {
    throw new Error('Both TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must be configured together.');
  }
  if (turnstileEnabled && (!turnstileSecretKey || !turnstileSiteKey)) {
    throw new Error('TURNSTILE_ENABLED=true requires both TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY.');
  }
  if (
    (env === 'production' || verificationMode === 'strict') &&
    ((turnstileSiteKey && isTurnstileTestKey(turnstileSiteKey)) ||
      (turnstileSecretKey && isTurnstileTestKey(turnstileSecretKey)))
  ) {
    throw new Error('Turnstile test/dummy keys are forbidden in strict and production modes.');
  }
  if (env === 'production') {
    if (!turnstileEnabled || !turnstileSiteKey || !turnstileSecretKey) {
      throw new Error(
        'Production requires TURNSTILE_ENABLED=true with valid TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY.',
      );
    }
  }

  const demoSiteId = envMap.DEMO_SITE_ID ?? 'human-check-demo';
  const demoAction = envMap.DEMO_ACTION ?? 'verify_action';

  const sites = new Map<string, SiteConfig>();
  sites.set(demoSiteId, {
    siteId: demoSiteId,
    allowedOrigins: [demoOrigin],
    allowedActions: [demoAction],
    enabled: true,
    verificationMode,
    allowEmailStepUp,
    turnstileEnabled,
    turnstileSiteKey,
    turnstileSecretKey,
    turnstileVerifyUrl,
    turnstileTimeoutMs,
    policyProfile: rawProfile,
    policyVersion,
  });

  const apiKeys: ApiKeyEntry[] = [];
  if (envMap.VERIFIER_API_KEYS_JSON) {
    const parsed = JSON.parse(envMap.VERIFIER_API_KEYS_JSON) as Array<{
      keyId: string;
      siteId: string;
      secret: string;
      scopes: ApiScope[];
      active?: boolean;
    }>;
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error('VERIFIER_API_KEYS_JSON must be a non-empty JSON array.');
    }
    for (const item of parsed) {
      assertProductionSecret(`API key ${item.keyId}`, item.secret, env);
      for (const scope of item.scopes) {
        if (!VALID_SCOPES.has(scope)) {
          throw new Error(`Invalid API scope: ${scope}`);
        }
      }
      apiKeys.push({
        keyId: item.keyId,
        siteId: item.siteId,
        secretDigest: sha256Hex(item.secret),
        scopes: item.scopes,
        active: item.active !== false,
      });
    }
  } else {
    if (env === 'production') {
      throw new Error('VERIFIER_API_KEYS_JSON is required in production.');
    }
    const createKey = envMap.DEMO_TX_CREATE_KEY ?? 'dev-create-key-change-me';
    const attestKey = envMap.DEMO_TX_ATTEST_KEY ?? 'dev-attest-key-change-me';
    const verifyKey = envMap.DEMO_TX_VERIFY_KEY ?? 'dev-verify-key-change-me';
    apiKeys.push(
      {
        keyId: 'demo-create-1',
        siteId: demoSiteId,
        secretDigest: sha256Hex(createKey),
        scopes: ['tx:create'],
        active: true,
      },
      {
        keyId: 'demo-attest-1',
        siteId: demoSiteId,
        secretDigest: sha256Hex(attestKey),
        scopes: ['tx:attest'],
        active: true,
      },
      {
        keyId: 'demo-verify-1',
        siteId: demoSiteId,
        secretDigest: sha256Hex(verifyKey),
        scopes: ['tx:verify'],
        active: true,
      },
    );
  }

  return {
    env,
    host,
    port,
    origin,
    storageBackend,
    rateLimiterBackend,
    sqlitePath,
    databaseUrl,
    redisUrl,
    redisKeyPrefix,
    trustedProxyIps: parseProxySet(envMap.TRUSTED_PROXY_IPS),
    interactionTtlMs: 5 * 60 * 1000,
    emailPendingTtlMs: 20 * 60 * 1000,
    tokenTtlMs: 2 * 60 * 1000,
    verifyRetryWindowMs: 15 * 60 * 1000,
    maxCompleteAttempts: 8,
    sites,
    apiKeys,
  };
}

export function loadDemoConfig(envMap: NodeJS.ProcessEnv = process.env): DemoConfig {
  const env = parseAppEnv(envMap.APP_ENV);
  if (env === 'production') {
    throw new Error(
      'demo-app is development-only (uses a local dev mailbox without production SMTP) and must not run with APP_ENV=production.',
    );
  }
  const host = envMap.DEMO_HOST ?? 'localhost';
  const port = parsePort(envMap.DEMO_PORT, 4100);
  const origin = validateOrigin(envMap.DEMO_ORIGIN ?? `http://${host}:${port}`, false);
  const verifierOrigin = validateOrigin(envMap.VERIFIER_ORIGIN ?? 'http://127.0.0.1:4200', false);
  const enableDevMailbox = parseBool(envMap.DEMO_ENABLE_DEV_MAILBOX, true);
  if (!enableDevMailbox) {
    throw new Error(
      'demo-app requires DEMO_ENABLE_DEV_MAILBOX=true because no production email transport is configured.',
    );
  }

  const txCreateKey = envMap.DEMO_TX_CREATE_KEY ?? (env === 'production' ? '' : 'dev-create-key-change-me');
  const txAttestKey = envMap.DEMO_TX_ATTEST_KEY ?? (env === 'production' ? '' : 'dev-attest-key-change-me');
  const txVerifyKey = envMap.DEMO_TX_VERIFY_KEY ?? (env === 'production' ? '' : 'dev-verify-key-change-me');
  const sessionHmacKey =
    envMap.DEMO_SESSION_HMAC_KEY ?? (env === 'production' ? '' : 'dev-session-hmac-key-change-me');
  const targetHmacKey =
    envMap.DEMO_TARGET_HMAC_KEY ?? (env === 'production' ? '' : 'dev-target-hmac-key-change-me');

  assertProductionSecret('DEMO_TX_CREATE_KEY', txCreateKey, env);
  assertProductionSecret('DEMO_TX_ATTEST_KEY', txAttestKey, env);
  assertProductionSecret('DEMO_TX_VERIFY_KEY', txVerifyKey, env);
  assertProductionSecret('DEMO_SESSION_HMAC_KEY', sessionHmacKey, env);
  assertProductionSecret('DEMO_TARGET_HMAC_KEY', targetHmacKey, env);

  const rawDemoSqlitePath = envMap.DEMO_SQLITE_PATH ?? './data/demo.sqlite';
  const demoSqlitePath = rawDemoSqlitePath === ':memory:' ? ':memory:' : path.resolve(rawDemoSqlitePath);
  return {
    env,
    host,
    port,
    origin,
    verifierOrigin,
    siteId: envMap.DEMO_SITE_ID ?? 'demo-signup',
    action: envMap.DEMO_ACTION ?? 'signup_email',
    sqlitePath: demoSqlitePath,
    enableDevMailbox,
    trustedProxyIps: parseProxySet(envMap.TRUSTED_PROXY_IPS),
    txCreateKey,
    txAttestKey,
    txVerifyKey,
    sessionHmacKey,
    targetHmacKey,
    sessionTtlMs: 24 * 60 * 60 * 1000,
    emailChallengeTtlMs: 20 * 60 * 1000,
  };
}

export function loadWidgetDemoConfig(envMap: NodeJS.ProcessEnv = process.env): WidgetDemoConfig {
  const env = parseAppEnv(envMap.APP_ENV);
  if (env === 'production') {
    throw new Error(
      'widget-demo is development-only. In production, embed the verifier SDK into your own backend and run `npm run start:verifier`.',
    );
  }
  const host = envMap.DEMO_HOST ?? 'localhost';
  const port = parsePort(envMap.DEMO_PORT, 4100);
  const origin = validateOrigin(envMap.DEMO_ORIGIN ?? `http://${host}:${port}`, false);
  const verifierOrigin = validateOrigin(envMap.VERIFIER_ORIGIN ?? 'http://127.0.0.1:4200', false);
  const rawSqlitePath = envMap.DEMO_SQLITE_PATH ?? './data/widget-demo.sqlite';
  const sqlitePath = rawSqlitePath === ':memory:' ? ':memory:' : path.resolve(rawSqlitePath);

  return {
    env,
    host,
    port,
    origin,
    verifierOrigin,
    siteId: envMap.DEMO_SITE_ID ?? 'human-check-demo',
    action: envMap.DEMO_ACTION ?? 'verify_action',
    sqlitePath,
    txCreateKey: envMap.DEMO_TX_CREATE_KEY ?? 'dev-create-key-change-me',
    txVerifyKey: envMap.DEMO_TX_VERIFY_KEY ?? 'dev-verify-key-change-me',
    sessionHmacKey: envMap.DEMO_SESSION_HMAC_KEY ?? 'dev-session-hmac-key-change-me',
    targetHmacKey: envMap.DEMO_TARGET_HMAC_KEY ?? 'dev-target-hmac-key-change-me',
    sessionTtlMs: 24 * 60 * 60 * 1000,
  };
}
