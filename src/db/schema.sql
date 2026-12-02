-- ChamaLedger database schema (SQLite)
--
-- Conventions used in every table:
--   * Every table is STRICT, so SQLite refuses values of the wrong type
--     (for example 1.5 in an INTEGER column).
--   * Money is stored as INTEGER minor units. KES 5,000.50 is stored as 500050.
--   * Dates are TEXT in the form YYYY-MM-DD, periods are TEXT in the form YYYY-MM.
--   * Timestamps are TEXT in ISO 8601 UTC, for example 2026-12-01T10:15:30.123Z.
--   * Session and reset token times are INTEGER epoch milliseconds.
--   * Foreign keys are switched on for every connection in database.js.
--   * A CHECK that evaluates to NULL passes in SQLite, so date checks also test
--     IS NOT NULL.
--   * CREATE TABLE IF NOT EXISTS does not migrate old tables. If you change this
--     file, delete data/chamaledger.db and run the app (and the seed) again.

-- ---------------------------------------------------------------------------
-- users: one row per account (members and the treasurer)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name     TEXT    NOT NULL CHECK (length(trim(full_name)) BETWEEN 1 AND 100),
  email         TEXT    NOT NULL UNIQUE
                        CHECK (email = lower(trim(email)) AND length(email) BETWEEN 3 AND 254),
  password_hash TEXT    NOT NULL CHECK (length(password_hash) > 0),
  role          TEXT    NOT NULL CHECK (role IN ('member', 'treasurer')),
  created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

-- ---------------------------------------------------------------------------
-- contributions: one row per payment recorded by the treasurer
-- payment_method stores a code. The screens show the friendly label
-- (cash = Cash, mobile_money = Mobile money, bank_transfer = Bank transfer).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS contributions (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  member_id           INTEGER NOT NULL REFERENCES users (id),
  recorded_by         INTEGER NOT NULL REFERENCES users (id),
  amount_minor        INTEGER NOT NULL CHECK (amount_minor BETWEEN 1 AND 100000000),
  payment_date        TEXT    NOT NULL
                              CHECK (date(payment_date) IS NOT NULL
                                     AND date(payment_date) = payment_date),
  contribution_period TEXT    NOT NULL
                              CHECK (date(contribution_period || '-01') IS NOT NULL
                                     AND date(contribution_period || '-01') = contribution_period || '-01'),
  payment_method      TEXT    NOT NULL
                              CHECK (payment_method IN ('cash', 'mobile_money', 'bank_transfer')),
  reference           TEXT    NOT NULL DEFAULT '' CHECK (length(reference) <= 100),
  note                TEXT    NOT NULL DEFAULT '' CHECK (length(note) <= 500),
  status              TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'voided')),
  version             INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_contributions_member ON contributions (member_id);

-- ---------------------------------------------------------------------------
-- contribution_history: the original entry plus every correction and void
-- Snapshots are JSON stored as TEXT. The first entry has no previous snapshot.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS contribution_history (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  contribution_id   INTEGER NOT NULL REFERENCES contributions (id),
  action            TEXT    NOT NULL CHECK (action IN ('create', 'correct', 'void')),
  changed_by        INTEGER NOT NULL REFERENCES users (id),
  reason            TEXT    NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
  previous_snapshot TEXT    CHECK (previous_snapshot IS NULL OR json_valid(previous_snapshot)),
  new_snapshot      TEXT    NOT NULL CHECK (json_valid(new_snapshot)),
  created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  -- A correction or a void must always carry a real reason.
  CHECK (action = 'create' OR length(trim(reason)) > 0),
  -- A create has no previous snapshot. A correction or void must have one.
  CHECK ((action = 'create' AND previous_snapshot IS NULL)
         OR (action <> 'create' AND previous_snapshot IS NOT NULL))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_history_contribution ON contribution_history (contribution_id);

-- ---------------------------------------------------------------------------
-- sessions: server-side sessions. Only a digest of the session ID is stored.
-- user_id is NULL while the visitor is anonymous (before sign-in).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
  token_digest     TEXT    NOT NULL PRIMARY KEY CHECK (length(token_digest) > 0),
  user_id          INTEGER REFERENCES users (id) ON DELETE CASCADE,
  csrf_token       TEXT    NOT NULL CHECK (length(csrf_token) > 0),
  created_at       INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL CHECK (last_activity_at >= created_at),
  expires_at       INTEGER NOT NULL CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);

-- ---------------------------------------------------------------------------
-- reset_tokens: password recovery links. Only a digest of the token is stored.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS reset_tokens (
  token_digest TEXT    NOT NULL PRIMARY KEY CHECK (length(token_digest) > 0),
  user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL CHECK (expires_at > created_at),
  used_at      INTEGER,
  revoked_at   INTEGER
) STRICT;

CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON reset_tokens (user_id);

-- ---------------------------------------------------------------------------
-- audit_events: security and ledger events for monitoring.
-- Never store passwords, hashes, session IDs, tokens, raw form data or full notes.
-- actor_user_id is the signed-in user (NULL if nobody is signed in).
-- affected_user_id is the account the event concerns (for example a reset request).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_events (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  occurred_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  action           TEXT    NOT NULL CHECK (length(trim(action)) > 0),
  outcome          TEXT    NOT NULL CHECK (outcome IN ('success', 'failure', 'denied', 'rejected')),
  actor_user_id    INTEGER REFERENCES users (id) ON DELETE SET NULL,
  affected_user_id INTEGER REFERENCES users (id) ON DELETE SET NULL,
  contribution_id  INTEGER REFERENCES contributions (id) ON DELETE SET NULL,
  target           TEXT    NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX IF NOT EXISTS idx_audit_occurred_at ON audit_events (occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events (action, outcome);
