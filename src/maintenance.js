const { getDatabase } = require('./db/database');
const { ABSOLUTE_LIFETIME_MILLISECONDS } = require('./session');
const { signInLimiter, recoveryLimiter } = require('./rate-limit');

// Tidies up records that are no longer needed. server.js runs it every few minutes.
// Expired sessions and reset links are deleted, and the in-memory attempt counters are
// swept, so none of them pile up (SRS data classification).
function removeExpiredRecords(now = Date.now()) {
  const database = getDatabase();

  database
    .prepare('DELETE FROM sessions WHERE expires_at < ? OR created_at < ?')
    .run(now, now - ABSOLUTE_LIFETIME_MILLISECONDS);

  database.prepare('DELETE FROM reset_tokens WHERE expires_at < ?').run(now);

  signInLimiter.sweep(now);
  recoveryLimiter.sweep(now);
}

module.exports = { removeExpiredRecords };
