const { getDatabase, runInTransaction } = require('./db/database');
const auditLog = require('./audit');
const { RuleError } = require('./errors');

// ---------------------------------------------------------------------------
// Helpers shared by the functions below
// ---------------------------------------------------------------------------

// The small JSON copy of a contribution that is saved in the history table.
// The same fields in the same order are used every time, so two snapshots can be compared.
function buildSnapshot(row) {
  return {
    amountMinor: row.amount_minor,
    paymentDate: row.payment_date,
    period: row.contribution_period,
    method: row.payment_method,
    reference: row.reference,
    note: row.note,
    status: row.status
  };
}

// Stops unless the person is the treasurer. The route has already checked this, but the
// ledger checks again so it stays safe if other code ever calls these functions (SR-01).
function requireTreasurer(database, userId) {
  const treasurer = database.prepare("SELECT id FROM users WHERE id = ? AND role = 'treasurer'").get(userId);

  if (!treasurer) {
    throw new RuleError('not-treasurer', 'Only the treasurer can change the ledger.');
  }
}

// ---------------------------------------------------------------------------
// Creating a contribution
// ---------------------------------------------------------------------------

// Saves the contribution, its first history entry and its success audit event.
// It must be called inside a transaction so the three writes succeed or fail together.
// Returns the new contribution ID.
function insertContribution(actorUserId, data) {
  const database = getDatabase();

  requireTreasurer(database, actorUserId);

  const member = database.prepare("SELECT id FROM users WHERE id = ? AND role = 'member'").get(data.memberId);
  if (!member) {
    throw new RuleError('member-not-found', 'That member does not exist.');
  }

  const insertResult = database
    .prepare(
      `INSERT INTO contributions
         (member_id, recorded_by, amount_minor, payment_date, contribution_period, payment_method, reference, note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      data.memberId,
      actorUserId,
      data.amountMinor,
      data.paymentDate,
      data.period,
      data.method,
      data.reference,
      data.note
    );

  const contributionId = Number(insertResult.lastInsertRowid);
  const newRow = database.prepare('SELECT * FROM contributions WHERE id = ?').get(contributionId);

  database
    .prepare(
      `INSERT INTO contribution_history (contribution_id, action, changed_by, reason, previous_snapshot, new_snapshot)
       VALUES (?, 'create', ?, '', NULL, ?)`
    )
    .run(contributionId, actorUserId, JSON.stringify(buildSnapshot(newRow)));

  auditLog.writeAuditEvent({
    action: 'contribution-create',
    outcome: 'success',
    actorUserId,
    affectedUserId: data.memberId,
    contributionId,
    target: 'contribution'
  });

  return contributionId;
}

// Records a payment. If any of the three writes fails, none of them are kept (NFR-04).
function createContribution(actorUserId, data) {
  return runInTransaction(() => insertContribution(actorUserId, data));
}

// ---------------------------------------------------------------------------
// Reading contributions
// ---------------------------------------------------------------------------
// These only read. Who is allowed to see what is decided by the routes (SR-01).
// Every value is passed to SQL as a bound parameter, never joined into the text (SR-06).

// One contribution with the member's name, or undefined if there is none with that ID.
function findContribution(contributionId) {
  return getDatabase()
    .prepare(
      `SELECT contributions.*, users.full_name AS member_name
       FROM contributions
       JOIN users ON users.id = contributions.member_id
       WHERE contributions.id = ?`
    )
    .get(contributionId);
}

// Newest payment first. Pass a member ID for one member's rows, or null for the whole group.
function listContributions(memberId = null) {
  const database = getDatabase();

  if (memberId === null) {
    return database
      .prepare(
        `SELECT contributions.*, users.full_name AS member_name
         FROM contributions
         JOIN users ON users.id = contributions.member_id
         ORDER BY contributions.payment_date DESC, contributions.id DESC`
      )
      .all();
  }

  return database
    .prepare(
      `SELECT contributions.*, users.full_name AS member_name
       FROM contributions
       JOIN users ON users.id = contributions.member_id
       WHERE contributions.member_id = ?
       ORDER BY contributions.payment_date DESC, contributions.id DESC`
    )
    .all(memberId);
}

// The active total in cents. Voided entries are left out. The total is worked out fresh
// each time from the rows, never stored, so it cannot drift out of step.
function sumActiveContributions(memberId = null) {
  const database = getDatabase();

  if (memberId === null) {
    return database
      .prepare("SELECT COALESCE(SUM(amount_minor), 0) AS total FROM contributions WHERE status = 'active'")
      .get().total;
  }

  return database
    .prepare("SELECT COALESCE(SUM(amount_minor), 0) AS total FROM contributions WHERE status = 'active' AND member_id = ?")
    .get(memberId).total;
}

// Every history entry for one contribution, oldest first, with the name of who made it.
function listHistory(contributionId) {
  return getDatabase()
    .prepare(
      `SELECT contribution_history.*, users.full_name AS changed_by_name
       FROM contribution_history
       JOIN users ON users.id = contribution_history.changed_by
       WHERE contribution_history.contribution_id = ?
       ORDER BY contribution_history.id ASC`
    )
    .all(contributionId);
}

// The members the treasurer can choose from when recording a payment.
function listMembers() {
  return getDatabase().prepare("SELECT id, full_name FROM users WHERE role = 'member' ORDER BY full_name").all();
}

// ---------------------------------------------------------------------------
// Correcting and voiding a contribution (Stage 7)
// ---------------------------------------------------------------------------

// Finds the contribution and checks the two rules every change must pass:
// it must still be active (a voided entry is frozen, FR-08), and the version the form
// was built from must still be the current one, so nobody overwrites a newer change (NFR-05).
function loadForChange(database, contributionId, expectedVersion) {
  const row = database.prepare('SELECT * FROM contributions WHERE id = ?').get(contributionId);

  if (!row) {
    throw new RuleError('not-found', 'That contribution does not exist.');
  }

  if (row.status === 'voided') {
    throw new RuleError('voided', 'A voided contribution cannot be changed.');
  }

  if (row.version !== expectedVersion) {
    throw new RuleError('stale-version', 'This entry was changed by someone else. Reload the page and try again.');
  }

  return row;
}

// Writes the new history entry. The new snapshot is read back from the table, so the
// history shows exactly what was saved.
function insertHistoryEntry(database, actorUserId, action, reason, previousRow) {
  const newRow = database.prepare('SELECT * FROM contributions WHERE id = ?').get(previousRow.id);

  database
    .prepare(
      `INSERT INTO contribution_history (contribution_id, action, changed_by, reason, previous_snapshot, new_snapshot)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(
      previousRow.id,
      action,
      actorUserId,
      reason,
      JSON.stringify(buildSnapshot(previousRow)),
      JSON.stringify(buildSnapshot(newRow))
    );
}

// Changes the details of an active contribution. The member cannot be changed (FR-07).
// The change, its history entry and its audit event are saved together or not at all.
function correctContribution(actorUserId, contributionId, expectedVersion, data, reason) {
  return runInTransaction(() => {
    const database = getDatabase();

    requireTreasurer(database, actorUserId);

    const oldRow = loadForChange(database, contributionId, expectedVersion);
    const cleanReason = reason.trim();

    const nothingChanged =
      oldRow.amount_minor === data.amountMinor &&
      oldRow.payment_date === data.paymentDate &&
      oldRow.contribution_period === data.period &&
      oldRow.payment_method === data.method &&
      oldRow.reference === data.reference &&
      oldRow.note === data.note;

    if (nothingChanged) {
      throw new RuleError('no-change', 'Nothing was changed. Edit at least one field before saving.');
    }

    // The WHERE version = ? is a second guard: if another change slipped in, nothing is updated.
    const updateResult = database
      .prepare(
        `UPDATE contributions
         SET amount_minor = ?, payment_date = ?, contribution_period = ?, payment_method = ?,
             reference = ?, note = ?, version = version + 1,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ? AND version = ? AND status = 'active'`
      )
      .run(data.amountMinor, data.paymentDate, data.period, data.method, data.reference, data.note, contributionId, expectedVersion);

    if (updateResult.changes !== 1) {
      throw new RuleError('stale-version', 'This entry was changed by someone else. Reload the page and try again.');
    }

    insertHistoryEntry(database, actorUserId, 'correct', cleanReason, oldRow);

    auditLog.writeAuditEvent({
      action: 'contribution-update',
      outcome: 'success',
      actorUserId,
      affectedUserId: oldRow.member_id,
      contributionId,
      target: 'contribution'
    });
  });
}

// Marks a contribution as voided. The row and its history stay, but it no longer counts
// towards any total, and it cannot be edited or voided again (FR-08).
function voidContribution(actorUserId, contributionId, expectedVersion, reason) {
  return runInTransaction(() => {
    const database = getDatabase();

    requireTreasurer(database, actorUserId);

    const oldRow = loadForChange(database, contributionId, expectedVersion);

    const updateResult = database
      .prepare(
        `UPDATE contributions
         SET status = 'voided', version = version + 1,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ? AND version = ? AND status = 'active'`
      )
      .run(contributionId, expectedVersion);

    if (updateResult.changes !== 1) {
      throw new RuleError('stale-version', 'This entry was changed by someone else. Reload the page and try again.');
    }

    insertHistoryEntry(database, actorUserId, 'void', reason.trim(), oldRow);

    auditLog.writeAuditEvent({
      action: 'contribution-void',
      outcome: 'success',
      actorUserId,
      affectedUserId: oldRow.member_id,
      contributionId,
      target: 'contribution'
    });
  });
}

module.exports = {
  buildSnapshot,
  requireTreasurer,
  insertContribution,
  createContribution,
  correctContribution,
  voidContribution,
  findContribution,
  listContributions,
  sumActiveContributions,
  listHistory,
  listMembers
};
