const { getDatabase, runInTransaction } = require('./db/database');
const auditLog = require('./audit');
const outbox = require('./outbox');
const { destroyUserSessions } = require('./session');
const { RuleError } = require('./errors');
const { generateToken, digestToken, hashPassword } = require('./security');

// A reset link works once and for 15 minutes only (FR-13).
const RESET_LINK_LIFETIME_MILLISECONDS = 15 * 60 * 1000;
const RESET_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

// The address put in the email. It comes from settings, never from the Host header of
// the request, because a visitor could fake that header and get our email to carry a link
// to their own site.
function buildResetLink(token) {
  const baseUrl = process.env.APP_BASE_URL || `http://127.0.0.1:${process.env.PORT || '3000'}`;
  return `${baseUrl}/reset-password/${token}`;
}

// Handles a request for a reset link. It does the same visible thing whether or not the
// email has an account, so the page cannot be used to find out who is registered (FR-12).
// It only creates a link and a message when the account exists.
// Returns nothing on purpose: the route cannot tell the visitor anything about the result.
function requestPasswordReset(email, now = Date.now()) {
  const user = getDatabase().prepare('SELECT id, email FROM users WHERE email = ?').get(email);

  if (!user) {
    auditLog.tryWriteAuditEvent({ action: 'password-reset-request', outcome: 'success', target: 'no-account' });
    return;
  }

  const token = generateToken();

  // The new link, the end of any older links and the audit event are saved together.
  runInTransaction(() => {
    const database = getDatabase();

    database.prepare('UPDATE reset_tokens SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL AND revoked_at IS NULL').run(now, user.id);

    // Only a digest is stored, so a copy of the database cannot be used to reset anyone's password.
    database
      .prepare('INSERT INTO reset_tokens (token_digest, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
      .run(digestToken(token), user.id, now, now + RESET_LINK_LIFETIME_MILLISECONDS);

    auditLog.writeAuditEvent({ action: 'password-reset-request', outcome: 'success', affectedUserId: user.id, target: 'account' });
  });

  // The message is written after the link is saved. If the folder cannot be written, the
  // visitor still sees the same answer, and the problem is logged for the owner.
  try {
    outbox.writeOutboxMessage({
      to: user.email,
      subject: 'Reset your ChamaLedger password',
      body:
        'Someone asked to reset the password for this account.\n\n' +
        `Open this link within 15 minutes to choose a new password:\n${buildResetLink(token)}\n\n` +
        'The link works once. If this was not you, ignore this message and your password stays the same.'
    });
  } catch (error) {
    console.error('Could not write the reset message:', error.message);
    auditLog.tryWriteAuditEvent({ action: 'password-reset-request', outcome: 'failure', affectedUserId: user.id, target: 'outbox' });
  }
}

// True only if the link exists, has not been used or revoked, and has not expired.
function isResetLinkValid(token, now = Date.now()) {
  if (!RESET_TOKEN_PATTERN.test(token)) {
    return false;
  }

  const row = getDatabase()
    .prepare('SELECT expires_at, used_at, revoked_at FROM reset_tokens WHERE token_digest = ?')
    .get(digestToken(token));

  return Boolean(row) && row.used_at === null && row.revoked_at === null && row.expires_at > now;
}

// Sets the new password and uses up the link. Everything happens in one transaction:
// the link is marked as used, the password changes, the user's other links end and every
// signed-in session for the user is removed. Throws a RuleError if the link is not valid.
async function completePasswordReset(token, newPassword, now = Date.now()) {
  // Hashing is slow, so it is done before the transaction starts. A transaction cannot wait on async work.
  const newHash = await hashPassword(newPassword);

  runInTransaction(() => {
    const database = getDatabase();
    const digest = digestToken(token);

    // The WHERE conditions make this a single step: if two people use the same link at once,
    // only one of them changes a row, and the other is refused.
    const useResult = database
      .prepare(
        `UPDATE reset_tokens SET used_at = ?
         WHERE token_digest = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`
      )
      .run(now, digest, now);

    if (useResult.changes !== 1) {
      throw new RuleError('invalid-link', 'This reset link has expired or has already been used.');
    }

    const { user_id: userId } = database.prepare('SELECT user_id FROM reset_tokens WHERE token_digest = ?').get(digest);

    database.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, userId);
    database.prepare('UPDATE reset_tokens SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL AND revoked_at IS NULL').run(now, userId);

    // Anyone already signed in as this user, perhaps the person who stole the password, is signed out (FR-13).
    destroyUserSessions(userId);

    auditLog.writeAuditEvent({ action: 'password-reset', outcome: 'success', affectedUserId: userId, target: 'account' });
  });
}

module.exports = {
  RESET_LINK_LIFETIME_MILLISECONDS,
  requestPasswordReset,
  isResetLinkValid,
  completePasswordReset
};
