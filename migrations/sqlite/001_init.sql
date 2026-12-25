-- Local SQLite schema mirroring migrations/postgres/001_init.sql
-- Used for zero-dependency local dev, CI, and concurrency tests.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS hc_transactions (
  id                  TEXT PRIMARY KEY,
  site_id             TEXT NOT NULL,
  action              TEXT NOT NULL,
  session_ref         TEXT NOT NULL,
  operation_id        TEXT NOT NULL,
  target_ref          TEXT NOT NULL,
  embed_origin        TEXT NOT NULL,
  tx_token_digest     TEXT NOT NULL UNIQUE,
  state               TEXT NOT NULL CHECK (state IN (
                        'ready',
                        'confirmation_required',
                        'step_up_required',
                        'pending_email',
                        'issued',
                        'expired'
                      )),
  allowed_methods     TEXT NOT NULL,
  policy_version      TEXT NOT NULL,
  risk_level          TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
  complete_attempts   INTEGER NOT NULL DEFAULT 0,
  expired_reason      TEXT,
  created_at_ms       INTEGER NOT NULL,
  updated_at_ms       INTEGER NOT NULL,
  expires_at_ms       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hc_transactions_site_op
  ON hc_transactions (site_id, operation_id);

CREATE INDEX IF NOT EXISTS idx_hc_transactions_expires
  ON hc_transactions (state, expires_at_ms);

CREATE TABLE IF NOT EXISTS hc_issued_credentials (
  id                  TEXT PRIMARY KEY,
  transaction_id      TEXT NOT NULL UNIQUE REFERENCES hc_transactions(id) ON DELETE CASCADE,
  site_id             TEXT NOT NULL,
  action              TEXT NOT NULL,
  session_ref         TEXT NOT NULL,
  operation_id        TEXT NOT NULL,
  target_ref          TEXT NOT NULL,
  token_digest        TEXT NOT NULL UNIQUE,
  issued_at_ms        INTEGER NOT NULL,
  expires_at_ms       INTEGER NOT NULL,
  revoked             INTEGER NOT NULL DEFAULT 0,
  revoked_reason      TEXT,
  redeemed_at_ms      INTEGER
);

CREATE INDEX IF NOT EXISTS idx_hc_issued_site_op
  ON hc_issued_credentials (site_id, operation_id);

CREATE TABLE IF NOT EXISTS hc_attestations (
  id                  TEXT PRIMARY KEY,
  transaction_id      TEXT NOT NULL REFERENCES hc_transactions(id) ON DELETE CASCADE,
  site_id             TEXT NOT NULL,
  method              TEXT NOT NULL,
  evidence_id         TEXT NOT NULL,
  attested_at_ms      INTEGER NOT NULL,
  UNIQUE (transaction_id, method),
  UNIQUE (site_id, method, evidence_id)
);

CREATE TABLE IF NOT EXISTS hc_provider_token_uses (
  provider_digest     TEXT PRIMARY KEY,
  site_id             TEXT NOT NULL,
  transaction_id      TEXT NOT NULL REFERENCES hc_transactions(id) ON DELETE CASCADE,
  used_at_ms          INTEGER NOT NULL,
  expires_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hc_verification_ledger (
  site_id             TEXT NOT NULL,
  operation_id        TEXT NOT NULL,
  action              TEXT NOT NULL,
  session_ref         TEXT NOT NULL,
  target_ref          TEXT NOT NULL,
  token_digest        TEXT NOT NULL UNIQUE,
  transaction_id      TEXT NOT NULL REFERENCES hc_transactions(id),
  verified_at_ms      INTEGER NOT NULL,
  retry_expires_at_ms INTEGER NOT NULL,
  PRIMARY KEY (site_id, operation_id)
);

CREATE TABLE IF NOT EXISTS hc_rate_windows (
  bucket_key          TEXT NOT NULL,
  window_start_ms     INTEGER NOT NULL,
  count               INTEGER NOT NULL,
  expires_at_ms       INTEGER NOT NULL,
  PRIMARY KEY (bucket_key, window_start_ms)
);

CREATE INDEX IF NOT EXISTS idx_hc_rate_windows_expires
  ON hc_rate_windows (expires_at_ms);

CREATE TABLE IF NOT EXISTS demo_sessions (
  session_id_digest   TEXT PRIMARY KEY,
  csrf_token          TEXT NOT NULL,
  created_at_ms       INTEGER NOT NULL,
  expires_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS demo_operations (
  site_id             TEXT NOT NULL,
  operation_id        TEXT NOT NULL,
  session_id_digest   TEXT NOT NULL REFERENCES demo_sessions(session_id_digest),
  normalized_email    TEXT NOT NULL,
  display_name        TEXT NOT NULL,
  action              TEXT NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('open', 'pending_email', 'verified', 'completed')),
  last_tx_state       TEXT,
  last_tx_expires_ms  INTEGER,
  verified_at_ms      INTEGER,
  completed_at_ms     INTEGER,
  internal_outcome    TEXT CHECK (internal_outcome IN ('created', 'duplicate_email')),
  public_message      TEXT,
  created_at_ms       INTEGER NOT NULL,
  updated_at_ms       INTEGER NOT NULL,
  PRIMARY KEY (site_id, operation_id)
);

CREATE TABLE IF NOT EXISTS demo_registrations (
  id                  TEXT PRIMARY KEY,
  site_id             TEXT NOT NULL,
  operation_id        TEXT NOT NULL,
  normalized_email    TEXT NOT NULL,
  display_name        TEXT NOT NULL,
  created_at_ms       INTEGER NOT NULL,
  UNIQUE (site_id, operation_id),
  UNIQUE (site_id, normalized_email)
);

CREATE TABLE IF NOT EXISTS demo_email_challenges (
  id                  TEXT PRIMARY KEY,
  site_id             TEXT NOT NULL,
  operation_id        TEXT NOT NULL,
  session_id_digest   TEXT NOT NULL,
  normalized_email    TEXT NOT NULL,
  token_digest        TEXT NOT NULL UNIQUE,
  evidence_id         TEXT NOT NULL UNIQUE,
  sent_at_ms          INTEGER,
  confirmed_at_ms     INTEGER,
  attested_at_ms      INTEGER,
  expires_at_ms       INTEGER NOT NULL,
  created_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS demo_rate_windows (
  bucket_key          TEXT NOT NULL,
  window_start_ms     INTEGER NOT NULL,
  count               INTEGER NOT NULL,
  expires_at_ms       INTEGER NOT NULL,
  PRIMARY KEY (bucket_key, window_start_ms)
);

CREATE TABLE IF NOT EXISTS demo_dev_mailbox (
  id                  TEXT PRIMARY KEY,
  recipient_email     TEXT NOT NULL,
  subject             TEXT NOT NULL,
  text_body           TEXT NOT NULL,
  confirm_url         TEXT NOT NULL,
  created_at_ms       INTEGER NOT NULL
);
