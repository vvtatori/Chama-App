const express = require('express');

const contributions = require('../contributions');
const auditLog = require('../audit');
const format = require('../format');
const { requireSignIn } = require('../session');
const { renderErrorPage } = require('../errors');
const { parsePositiveInteger, readText } = require('../security');

const router = express.Router();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Short messages shown on the ledger after a change, such as ?notice=recorded.
const LEDGER_NOTICES = {
  recorded: 'The payment was recorded.',
  corrected: 'The contribution was corrected.',
  voided: 'The contribution was voided.'
};

// !! DELIBERATE WEAKNESS 7 of 9: reflected cross-site scripting (XSS) !!
// OWASP Top 10 (2021): A03 Injection. CWE-79.
//
// The secure version only accepts a short fixed code (recorded, corrected or voided) and
// looks the sentence up in the table above, so nobody can put their own words on the page.
// This version is "helpful": if the code is not in the table it simply hands back whatever
// text was in the address. The page then prints that text as raw HTML (see contributions.ejs).
//
// Try it while signed in, by opening:
//     /contributions?notice=<img src=x onerror="alert(document.cookie)">
// The text comes straight back inside the page and the browser runs it. An attacker only has
// to get a signed-in treasurer to click a link like that. Nothing is stored. The attack lives
// in the link, which is why it is called "reflected".
function findNotice(value) {
  const code = readText(value);

  if (Object.hasOwn(LEDGER_NOTICES, code)) {
    return LEDGER_NOTICES[code];
  }

  return code === '' ? undefined : code;
}

// Shown both for a record that does not exist and for one the person may not see, so the
// page never confirms that someone else's record exists (SR-01).
function renderNotFound(response) {
  renderErrorPage(response, 404, 'Page not found', 'The page you asked for does not exist.');
}

// Turns a database row into the ready-made text the ledger page prints.
function toListRow(row) {
  return {
    id: row.id,
    displayId: format.formatDisplayId(row.id),
    memberName: row.member_name,
    paymentDate: format.formatDate(row.payment_date),
    period: format.formatPeriod(row.contribution_period),
    methodLabel: format.methodLabel(row.payment_method),
    amountText: format.formatKes(row.amount_minor),
    status: row.status,
    statusLabel: format.statusLabel(row.status)
  };
}

// Finds the contribution in the address, but only if this person may see it: the
// treasurer can see all of them, a member only their own. If not, it records a denied
// event, shows the generic not-found page and returns null.
function loadVisibleContribution(request, response, action, target) {
  const contributionId = parsePositiveInteger(request.params.id);
  const row = contributionId === null ? undefined : contributions.findContribution(contributionId);
  const user = request.currentUser;
  const isAllowed = row !== undefined && (user.role === 'treasurer' || row.member_id === user.id);

  if (!isAllowed) {
    auditLog.tryWriteAuditEvent({
      action,
      outcome: 'denied',
      actorUserId: user.id,
      contributionId: row ? row.id : null,
      target
    });
    renderNotFound(response);
    return null;
  }

  return row;
}

// ---------------------------------------------------------------------------
// Describing history entries
// ---------------------------------------------------------------------------
const ACTION_LABELS = { create: 'Recorded', correct: 'Corrected', void: 'Voided' };

function showText(value) {
  return value === '' ? '-' : value;
}

// The fields shown in a history entry, with how each one is displayed.
const SNAPSHOT_FIELDS = [
  { key: 'amountMinor', label: 'Amount', show: format.formatKes },
  { key: 'paymentDate', label: 'Payment date', show: format.formatDate },
  { key: 'period', label: 'Period', show: format.formatPeriod },
  { key: 'method', label: 'Method', show: format.methodLabel },
  { key: 'reference', label: 'Reference', show: showText },
  { key: 'note', label: 'Note', show: showText },
  { key: 'status', label: 'Status', show: format.statusLabel }
];

// For the first entry this lists what was recorded. For later entries it lists only what changed.
function describeChanges(previousSnapshot, newSnapshot) {
  const changes = [];

  for (const field of SNAPSHOT_FIELDS) {
    const after = newSnapshot[field.key];

    if (previousSnapshot === null) {
      const isEmptyOptionalText = (field.key === 'reference' || field.key === 'note') && after === '';

      if (field.key !== 'status' && !isEmptyOptionalText) {
        changes.push({ label: field.label, before: '-', after: field.show(after) });
      }
    } else if (previousSnapshot[field.key] !== after) {
      changes.push({ label: field.label, before: field.show(previousSnapshot[field.key]), after: field.show(after) });
    }
  }

  return changes;
}

// ---------------------------------------------------------------------------
// Dashboard (wireframes 5 and 6)
// ---------------------------------------------------------------------------
router.get('/dashboard', requireSignIn, (request, response) => {
  const isTreasurer = request.currentUser.role === 'treasurer';

  const cards = isTreasurer
    ? [
        { title: 'Record a payment', description: 'Add a contribution for a member after receiving their payment.', link: '/contributions/new' },
        { title: 'Group contributions', description: "Find a member's entry, view its history, or correct or void it.", link: '/contributions' }
      ]
    : [{ title: 'My contributions', description: 'See your payment dates, amounts and changes.', link: '/contributions' }];

  response.render('dashboard', { pageTitle: 'Dashboard', activePage: 'dashboard', cards });
});

// ---------------------------------------------------------------------------
// The ledger (FR-04, FR-05)
// ---------------------------------------------------------------------------
router.get('/contributions', requireSignIn, (request, response) => {
  const user = request.currentUser;

  // A member only ever gets their own rows. The treasurer gets the whole group.
  const memberFilter = user.role === 'treasurer' ? null : user.id;
  const rows = contributions.listContributions(memberFilter);
  const activeTotal = contributions.sumActiveContributions(memberFilter);

  // One Read event for each successful list request (FR-10).
  auditLog.writeAuditEvent({ action: 'contribution-read', outcome: 'success', actorUserId: user.id, target: 'list' });

  response.render('contributions', {
    pageTitle: 'Contributions',
    activePage: 'history',
    contributions: rows.map(toListRow),
    activeTotalText: format.formatKes(activeTotal),
    successMessage: findNotice(request.query.notice)
  });
});

// ---------------------------------------------------------------------------
// History of one contribution (FR-09)
// ---------------------------------------------------------------------------
router.get('/contributions/:id/history', requireSignIn, (request, response) => {
  const row = loadVisibleContribution(request, response, 'contribution-read', 'history');

  if (row === null) {
    return undefined;
  }

  const entries = contributions.listHistory(row.id).map((entry) => ({
    actionLabel: ACTION_LABELS[entry.action],
    occurredAt: format.formatTimestamp(entry.created_at),
    changedByName: entry.changed_by_name,
    reason: entry.reason,
    changes: describeChanges(
      entry.previous_snapshot === null ? null : JSON.parse(entry.previous_snapshot),
      JSON.parse(entry.new_snapshot)
    )
  }));

  // One Read event for each successful history request, with the contribution ID (FR-10).
  auditLog.writeAuditEvent({
    action: 'contribution-read',
    outcome: 'success',
    actorUserId: request.currentUser.id,
    contributionId: row.id,
    target: 'history'
  });

  return response.render('history', {
    pageTitle: 'Contribution history',
    activePage: 'history',
    contribution: {
      displayId: format.formatDisplayId(row.id),
      memberName: row.member_name,
      status: row.status,
      statusLabel: format.statusLabel(row.status)
    },
    entries
  });
});

module.exports = router;
