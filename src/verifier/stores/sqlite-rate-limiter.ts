import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { RateCheckResult, RateLimiter } from '../types.ts';

const MIGRATION_PATH = path.resolve(import.meta.dirname, '../../../migrations/sqlite/001_init.sql');

export class SqliteRateLimiter implements RateLimiter {
  private readonly db: DatabaseSync;
  private readonly tableName: string;
  private readonly nowFn: () => number;

  constructor(sqlitePath: string, tableName: 'hc_rate_windows' | 'demo_rate_windows' = 'hc_rate_windows', nowFn: () => number = () => Date.now()) {
    if (sqlitePath !== ':memory:') {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this.db = new DatabaseSync(sqlitePath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    const schema = fs.readFileSync(MIGRATION_PATH, 'utf8');
    this.db.exec(schema);
    this.tableName = tableName;
    this.nowFn = nowFn;
  }

  private evaluate(bucketKey: string, limit: number, windowMs: number, cost: number): RateCheckResult {
    const now = this.nowFn();
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const expiresAt = windowStart + windowMs;
    const retryAfterSec = Math.max(1, Math.ceil((expiresAt - now) / 1000));

    this.db.exec('BEGIN IMMEDIATE');
    try {
      // Opportunistic cleanup of expired buckets keeps local DB small.
      this.db.prepare(`DELETE FROM ${this.tableName} WHERE expires_at_ms <= ?`).run(now);

      const row = this.db
        .prepare(`SELECT count FROM ${this.tableName} WHERE bucket_key = ? AND window_start_ms = ?`)
        .get(bucketKey, windowStart) as { count: number } | undefined;
      const current = row ? row.count : 0;

      if (cost === 0) {
        this.db.exec('COMMIT');
        return {
          allowed: current < limit,
          count: current,
          retryAfterSec,
        };
      }

      if (current + cost > limit) {
        this.db.exec('COMMIT');
        return {
          allowed: false,
          count: current,
          retryAfterSec,
        };
      }

      const updated = current + cost;
      this.db
        .prepare(
          `INSERT INTO ${this.tableName} (bucket_key, window_start_ms, count, expires_at_ms)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(bucket_key, window_start_ms) DO UPDATE SET count = excluded.count`,
        )
        .run(bucketKey, windowStart, updated, expiresAt);

      this.db.exec('COMMIT');
      return {
        allowed: true,
        count: updated,
        retryAfterSec,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure.
      }
      throw err;
    }
  }

  async check(bucketKey: string, limit: number, windowMs: number, cost = 1): Promise<RateCheckResult> {
    return this.evaluate(bucketKey, limit, windowMs, cost);
  }

  async peek(bucketKey: string, limit: number, windowMs: number): Promise<RateCheckResult> {
    return this.evaluate(bucketKey, limit, windowMs, 0);
  }

  async close(): Promise<void> {
    this.db.close();
  }
}
