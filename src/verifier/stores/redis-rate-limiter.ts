import fs from 'node:fs';
import path from 'node:path';
import type { RateCheckResult, RateLimiter } from '../types.ts';

const LUA_PATH = path.resolve(import.meta.dirname, '../../../redis/rate_limit.lua');

/**
 * Structural interface matching common Node Redis clients (ioredis / node-redis adapter).
 */
export interface RedisEvalClient {
  eval(script: string, numKeys: number, ...keysAndArgs: (string | number)[]): Promise<[number, number, number]>;
  quit(): Promise<unknown>;
}

export class RedisRateLimiter implements RateLimiter {
  private readonly client: RedisEvalClient;
  private readonly script: string;
  private readonly prefix: string;

  constructor(client: RedisEvalClient, prefix = 'hc:rl:') {
    this.client = client;
    this.script = fs.readFileSync(LUA_PATH, 'utf8');
    this.prefix = prefix;
  }

  async check(bucketKey: string, limit: number, windowMs: number, cost = 1): Promise<RateCheckResult> {
    const [allowedNum, countNum, ttlMs] = await this.client.eval(
      this.script,
      1,
      `${this.prefix}${bucketKey}`,
      limit,
      windowMs,
      cost,
    );
    return {
      allowed: Number(allowedNum) === 1,
      count: Number(countNum),
      retryAfterSec: Math.max(1, Math.ceil(Number(ttlMs) / 1000)),
    };
  }

  async peek(bucketKey: string, limit: number, windowMs: number): Promise<RateCheckResult> {
    return this.check(bucketKey, limit, windowMs, 0);
  }

  async close(): Promise<void> {
    await this.client.quit();
  }
}
