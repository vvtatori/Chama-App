const express = require('express');

const contributions = require('../contributions');
const auditLog = require('../audit');
const format = require('../format');
const { requireSignIn, requireRole } = require('../session');
const { RuleError, renderErrorPage } = require('../errors');
const {
  parsePositiveInteger,
  readText,
  findUnexpectedFields,
  UNEXPECTED_FIELD_MESSAGE,
  ADD_FORM_FIELDS,
  EDIT_FORM_FIELDS,
  VOID_FORM_FIELDS,
  validateContributionFields,
  checkReason
} = require('../security');

const router = express.Router();

// Every route in this file is for the treasurer only. The check is repeated inside the
// ledger functions as a second layer (SR-01).
const treasurerOnly = [requireSignIn, requireRole('treasurer')];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function renderNotFound(response) {
  renderErrorPage(response, 404, 'Page not found', 'The page you asked for does not exist.');
}

// Which form field a business-rule problem belongs under. Anything else is shown at the
// top of the form.
function placeRuleError(error) {
  if (error.code === 'member-not-found') {
    return { memberId: error.message };
  }

  return { form: error.message };
}

// The HTTP status for each business-rule problem.
function statusForRuleError(error) {
  if (error.code === 'not-found' || error.code === 'member-not-found') {
    return 404;
  }

  return error.code === 'stale-version' || error.code === 'voided' ? 409 : 422;
}

// Records a rejected attempt. It never throws, so a logging problem cannot hide the real answer.
function recordRejected(request, action, contributionId) {
  auditLog.tryWriteAuditEvent({
    action,
    outcome: 'rejected',
    actorUserId: request.currentUser.id,
    contributionId: contributionId ?? null,
    target: 'contribution'
  });
}

// Reads the contribution ID from the address and loads the row. Shows 404 when there is none.
function loadContribution(request, response) {
  const contributionId = parsePositiveInteger(request.params.id);
  const row = contributionId === null ? undefined : contributions.findContribution(contributionId);

  if (row === undefined) {
    renderNotFound(response);
    return null;
  }

  return row;
}

// The version number comes back from a hidden field. Anything that is not a whole number
// can never match, so it is treated as 0 and fails the stale check.
function readVersion(body) {
  return parsePositiveInteger(body.version) ?? 0;
}

// ---------------------------------------------------------------------------
// Add a contribution (FR-06)
// ---------------------------------------------------------------------------
function renderAddForm(response, status, values, errors) {
  response.status(status).render('contribution-form', {
    pageTitle: 'Add contribution',
    activePage: 'add',
    mode: 'add',
    formAction: '/contributions',
    members: contributions.listMembers().map((member) => ({ id: member.id, fullName: member.full_name })),
    values,
    errors
  });
}

router.get('/contributions/new', ...treasurerOnly, (request, response) => {
  renderAddForm(response, 200, {}, {});
});

router.post('/contributions', ...treasurerOnly, (request, response) => {
  const body = request.body || {};

  // A field the form never sends means someone changed the request by hand.
  if (findUnexpectedFields(body, ADD_FORM_FIELDS).length > 0) {
    recordRejected(request, 'contribution-create');
    return renderAddForm(response, 400, {}, { form: UNEXPECTED_FIELD_MESSAGE });
  }

  const memberId = parsePositiveInteger(body.memberId);
  const { values, errors, data } = validateContributionFields(body);
  values.memberId = readText(body.memberId);

  if (memberId === null) {
    errors.memberId = 'Choose a member.';
  }

  if (Object.keys(errors).length > 0) {
    recordRejected(request, 'contribution-create');
    return renderAddForm(response, 422, values, errors);
  }

  try {
    contributions.createContribution(request.currentUser.id, { ...data, memberId });
  } catch (error) {
    if (!(error instanceof RuleError)) {
      throw error;
    }

    recordRejected(request, 'contribution-create');
    return renderAddForm(response, statusForRuleError(error), values, placeRuleError(error));
  }

  return response.redirect(303, '/contributions?notice=recorded');
});

// ---------------------------------------------------------------------------
// Correct a contribution (FR-07)
// ---------------------------------------------------------------------------
function renderEditForm(response, status, row, values, errors) {
  response.status(status).render('contribution-form', {
    pageTitle: 'Edit contribution',
    activePage: 'history',
    mode: 'edit',
    formAction: `/contributions/${row.id}/edit`,
    displayId: format.formatDisplayId(row.id),
    memberName: row.member_name,
    version: row.version,
    values,
    errors
  });
}

// The form starts with what is saved now.
function valuesFromRow(row) {
  return {
    amount: format.formatAmountForInput(row.amount_minor),
    paymentDate: row.payment_date,
    period: row.contribution_period,
    method: row.payment_method,
    reference: row.reference,
    note: row.note,
    reason: ''
  };
}

router.get('/contributions/:id/edit', ...treasurerOnly, (request, response) => {
  const row = loadContribution(request, response);

  if (row === null) {
    return undefined;
  }

  if (row.status === 'voided') {
    return renderErrorPage(response, 409, 'Entry is voided', 'A voided contribution cannot be edited.');
  }

  return renderEditForm(response, 200, row, valuesFromRow(row), {});
});

router.post('/contributions/:id/edit', ...treasurerOnly, (request, response) => {
  const row = loadContribution(request, response);

  if (row === null) {
    return undefined;
  }

  const body = request.body || {};

  if (findUnexpectedFields(body, EDIT_FORM_FIELDS).length > 0) {
    recordRejected(request, 'contribution-update', row.id);
    return renderEditForm(response, 400, row, valuesFromRow(row), { form: UNEXPECTED_FIELD_MESSAGE });
  }

  const { values, errors, data } = validateContributionFields(body);
  values.reason = readText(body.reason);

  const reasonProblem = checkReason(values.reason, 'Enter a reason for the correction.');
  if (reasonProblem) {
    errors.reason = reasonProblem;
  }

  // The version the form was built from, shown again so the next submit still checks it.
  const submittedVersion = readVersion(body);
  const formRow = { ...row, version: submittedVersion };

  if (Object.keys(errors).length > 0) {
    recordRejected(request, 'contribution-update', row.id);
    return renderEditForm(response, 422, formRow, values, errors);
  }

  try {
    contributions.correctContribution(request.currentUser.id, row.id, submittedVersion, data, values.reason);
  } catch (error) {
    if (!(error instanceof RuleError)) {
      throw error;
    }

    recordRejected(request, 'contribution-update', row.id);
    return renderEditForm(response, statusForRuleError(error), formRow, values, placeRuleError(error));
  }

  return response.redirect(303, '/contributions?notice=corrected');
});

// ---------------------------------------------------------------------------
// Void a contribution (FR-08)
// ---------------------------------------------------------------------------
function renderVoidForm(response, status, row, version, values, errors) {
  response.status(status).render('void', {
    pageTitle: 'Void contribution',
    activePage: 'history',
    formAction: `/contributions/${row.id}/void`,
    version,
    contribution: {
      displayId: format.formatDisplayId(row.id),
      memberName: row.member_name,
      amountText: format.formatKes(row.amount_minor),
      paymentDate: format.formatDate(row.payment_date),
      period: format.formatPeriod(row.contribution_period),
      methodLabel: format.methodLabel(row.payment_method)
    },
    values,
    errors
  });
}

router.get('/contributions/:id/void', ...treasurerOnly, (request, response) => {
  const row = loadContribution(request, response);

  if (row === null) {
    return undefined;
  }

  if (row.status === 'voided') {
    return renderErrorPage(response, 409, 'Entry is voided', 'A voided contribution cannot be voided again.');
  }

  return renderVoidForm(response, 200, row, row.version, {}, {});
});

router.post('/contributions/:id/void', ...treasurerOnly, (request, response) => {
  const row = loadContribution(request, response);

  if (row === null) {
    return undefined;
  }

  const body = request.body || {};
  const submittedVersion = readVersion(body);

  if (findUnexpectedFields(body, VOID_FORM_FIELDS).length > 0) {
    recordRejected(request, 'contribution-void', row.id);
    return renderVoidForm(response, 400, row, submittedVersion, {}, { form: UNEXPECTED_FIELD_MESSAGE });
  }

  const reason = readText(body.reason);
  const reasonProblem = checkReason(reason, 'Enter a reason for voiding this entry.');

  if (reasonProblem) {
    recordRejected(request, 'contribution-void', row.id);
    return renderVoidForm(response, 422, row, submittedVersion, { reason }, { reason: reasonProblem });
  }

  try {
    contributions.voidContribution(request.currentUser.id, row.id, submittedVersion, reason);
  } catch (error) {
    if (!(error instanceof RuleError)) {
      throw error;
    }

    recordRejected(request, 'contribution-void', row.id);
    return renderVoidForm(response, statusForRuleError(error), row, submittedVersion, { reason }, placeRuleError(error));
  }

  return response.redirect(303, '/contributions?notice=voided');
});

module.exports = router;
