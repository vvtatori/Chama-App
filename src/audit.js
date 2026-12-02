const { getDatabase } = require('./db/database');

// The audit log is the app's security diary. Each row says who did what, to what, when,
// and whether it worked. Actions used by the app:
//   register, sign-in, sign-out, access, password-reset-request, password-reset,
//   contribution-create, contribution-update, contribution-void, contribution-read
// Outcomes are: success, failure, denied or rejected.
//
// Never put passwords, hashes, session IDs, tokens, reset links, raw form contents or
// full notes in an event (SR-10). An email address is not stored either: when someone
// signs in with an unknown email, the event simply has no account attached.

// Writes one event. If it fails, the error is thrown. Use this inside a transaction, so a
// change and its success event are saved together or not at all.
function writeAuditEvent(event) {
  getDatabase()
    .prepare(
      `INSERT INTO audit_events (action, outcome, actor_user_id, affected_user_id, contribution_id, target)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(
      event.action,
      event.outcome,
      event.actorUserId ?? null,
      event.affectedUserId ?? null,
      event.contributionId ?? null,
      event.target ?? ''
    );
}

// Writes an event but never throws. Use this for failure, denied and rejected events that
// are written after something has already gone wrong, so a logging problem cannot hide
// the real error.
function tryWriteAuditEvent(event) {
  try {
    writeAuditEvent(event);
  } catch (error) {
    console.error('Could not write an audit event:', error.message);
  }
}

module.exports = {
  writeAuditEvent,
  tryWriteAuditEvent
};
