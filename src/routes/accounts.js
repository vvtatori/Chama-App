const express = require('express');

const { getDatabase, runInTransaction } = require('../db/database');
const auditLog = require('../audit');
const { startSignedInSession, endSession } = require('../session');
const { signInLimiter, recoveryLimiter } = require('../rate-limit');
const recovery = require('../recovery');
const { RuleError } = require('../errors');
const {
  hashPassword,
  normaliseEmail,
  readText,
  checkEmail,
  checkPasswordPair,
  findUnexpectedFields,
  UNEXPECTED_FIELD_MESSAGE,
  FORGOT_FORM_FIELDS,
  RESET_FORM_FIELDS,
  validateRegistration
} = require('../security');

const router = express.Router();

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

// Short messages shown on the sign-in page after a redirect. The address only carries a
// fixed code such as ?notice=registered, never message text, so nobody can use the
// address to put their own words on the page.
const SIGN_IN_NOTICES = {
  registered: 'Your account was created. Please sign in.',
  'signed-out': 'You have been signed out.',
  'password-reset': 'Your password was changed. Please sign in.'
};

function findNotice(value) {
  const code = readText(value);
  return Object.hasOwn(SIGN_IN_NOTICES, code) ? SIGN_IN_NOTICES[code] : undefined;
}

// One message for an unknown email and for a wrong password, so the page never says which one it was (FR-02).
const SIGN_IN_FAILED_MESSAGE = 'The email or password is incorrect.';
const TOO_MANY_ATTEMPTS_MESSAGE = 'Too many sign-in attempts. Please wait 15 minutes and try again.';

// The key the limiter counts attempts under: this email from this address.
function buildLimiterKey(email, ipAddress) {
  return email.slice(0, 254) + '|' + ipAddress;
}

function isDuplicateEmailError(error) {
  return String(error.message).includes('UNIQUE constraint failed: users.email');
}

// ---------------------------------------------------------------------------
// Home page
// ---------------------------------------------------------------------------
router.get('/', (request, response) => {
  response.redirect(request.currentUser ? '/dashboard' : '/sign-in');
});

// ---------------------------------------------------------------------------
// Sign in and sign out (FR-02, FR-03)
// ---------------------------------------------------------------------------
router.get('/sign-in', (request, response) => {
  if (request.currentUser) {
    return response.redirect('/dashboard');
  }

  return response.render('sign-in', {
    pageTitle: 'Sign in',
    successMessage: findNotice(request.query.notice)
  });
});

router.post('/sign-in', async (request, response) => {
  const body = request.body || {};
  const email = normaliseEmail(body.email);
  const password = readText(body.password);
  const limiterKey = buildLimiterKey(email, request.ip);

  // !! DELIBERATE WEAKNESS 2 of 9: secrets written to the log !!
  // OWASP Top 10 (2021): A09 Security Logging and Monitoring Failures (and A02). CWE-532.
  // The typed password is printed in plain text. Anyone who can read the server console,
  // a log file or a log-collection service can now read every password people type,
  // including the ones that are wrong by only one letter.
  // The secure version never logs the email or the password.
  console.log('Sign-in attempt for', email, 'with password', password);

  // Too many failures: refuse straight away, before the password is even looked at (SR-03).
  // This happens for known and unknown emails alike, so it does not reveal which exist.
  if (signInLimiter.isBlocked(limiterKey)) {
    auditLog.tryWriteAuditEvent({ action: 'sign-in', outcome: 'denied', target: 'rate-limited' });

    return response.status(429).render('sign-in', {
      pageTitle: 'Sign in',
      errorMessage: TOO_MANY_ATTEMPTS_MESSAGE,
      emailValue: email
    });
  }

  // !! DELIBERATE WEAKNESS 6 of 9: SQL injection !!
  // OWASP Top 10 (2021): A03 Injection. CWE-89.
  //
  // The email and the password hash are glued straight into the SQL text. The database cannot
  // tell which part is the query and which part is the visitor's input, so a visitor can
  // change the meaning of the query.
  //
  // Try it (on the insecure branch only), typing this in the Email box with any password:
  //     grace.achieng@example.com' --
  // The query becomes:
  //     SELECT ... WHERE email = 'grace.achieng@example.com' --' AND password_hash = '...'
  // The two dashes start a comment, so the password check is thrown away and the treasurer
  // account opens with no password at all. Typing   ' OR 1=1 --   signs in as the first
  // account in the table. A stray single quote on its own makes the query invalid and the
  // error page (weakness 3) prints the SQL.
  //
  // The secure version uses a placeholder (WHERE email = ?). The database then treats the
  // email purely as data, whatever characters it contains, and the password is checked
  // separately with a slow, salted hash.
  const typedPasswordHash = await hashPassword(password);
  const unsafeQuery =
    "SELECT id, password_hash FROM users WHERE email = '" + email + "' AND password_hash = '" + typedPasswordHash + "'";
  const user = getDatabase().prepare(unsafeQuery).get();

  // The database has already compared the password, so a row means the sign-in is accepted.
  const passwordIsCorrect = Boolean(user);

  if (!user || !passwordIsCorrect) {
    signInLimiter.recordAttempt(limiterKey);

    // The event never holds the email that was typed. It only notes which account it
    // concerned, and only when there is one.
    auditLog.tryWriteAuditEvent({
      action: 'sign-in',
      outcome: 'failure',
      affectedUserId: user ? user.id : null,
      target: 'credentials'
    });

    return response.status(401).render('sign-in', {
      pageTitle: 'Sign in',
      errorMessage: SIGN_IN_FAILED_MESSAGE,
      emailValue: email
    });
  }

  signInLimiter.reset(limiterKey);
  startSignedInSession(request, response, user.id);

  auditLog.tryWriteAuditEvent({ action: 'sign-in', outcome: 'success', actorUserId: user.id, target: 'credentials' });

  // 303 tells the browser to load the next page with a normal GET.
  return response.redirect(303, '/dashboard');
});

router.post('/sign-out', (request, response) => {
  // A session that has already expired just goes back to the sign-in page.
  if (!request.currentUser) {
    return response.redirect(303, '/sign-in');
  }

  const userId = request.currentUser.id;

  endSession(request, response);
  auditLog.tryWriteAuditEvent({ action: 'sign-out', outcome: 'success', actorUserId: userId, target: 'session' });

  return response.redirect(303, '/sign-in?notice=signed-out');
});

// ---------------------------------------------------------------------------
// Registration (FR-01)
// ---------------------------------------------------------------------------
router.get('/register', (request, response) => {
  if (request.currentUser) {
    return response.redirect('/dashboard');
  }

  return response.render('register', { pageTitle: 'Create account' });
});

router.post('/register', async (request, response) => {
  const result = validateRegistration(request.body || {});

  if (Object.keys(result.errors).length > 0) {
    auditLog.tryWriteAuditEvent({ action: 'register', outcome: 'rejected', target: 'validation' });

    return response.status(422).render('register', {
      pageTitle: 'Create account',
      values: result.values,
      errors: result.errors
    });
  }

  const passwordHash = await hashPassword(result.cleaned.password);

  try {
    // The role is written here by the server and is never read from the form (SR-01).
    runInTransaction(() => {
      const insertResult = getDatabase()
        .prepare('INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)')
        .run(result.cleaned.fullName, result.cleaned.email, passwordHash, 'member');

      auditLog.writeAuditEvent({
        action: 'register',
        outcome: 'success',
        affectedUserId: Number(insertResult.lastInsertRowid),
        target: 'account'
      });
    });
  } catch (error) {
    if (!isDuplicateEmailError(error)) {
      throw error;
    }

    // The unique rule in the database caught a repeat, including one with different capitals or spaces.
    auditLog.tryWriteAuditEvent({ action: 'register', outcome: 'rejected', target: 'duplicate-email' });

    return response.status(422).render('register', {
      pageTitle: 'Create account',
      values: result.values,
      errors: { email: 'That email address is already registered.' }
    });
  }

  return response.redirect(303, '/sign-in?notice=registered');
});

// ---------------------------------------------------------------------------
// Password recovery (FR-12, FR-13)
// ---------------------------------------------------------------------------
router.get('/forgot-password', (request, response) => {
  response.render('forgot-password', { pageTitle: 'Reset your password' });
});

router.post('/forgot-password', (request, response) => {
  const body = request.body || {};

  if (findUnexpectedFields(body, FORGOT_FORM_FIELDS).length > 0) {
    auditLog.tryWriteAuditEvent({ action: 'password-reset-request', outcome: 'rejected', target: 'unexpected-field' });

    return response.status(400).render('forgot-password', {
      pageTitle: 'Reset your password',
      errors: { email: UNEXPECTED_FIELD_MESSAGE }
    });
  }

  const email = normaliseEmail(body.email);
  const emailProblem = checkEmail(email);

  // A badly typed address is the only thing we can say anything about. It tells nobody who has an account.
  if (emailProblem) {
    auditLog.tryWriteAuditEvent({ action: 'password-reset-request', outcome: 'rejected', target: 'validation' });

    return response.status(422).render('forgot-password', {
      pageTitle: 'Reset your password',
      values: { email },
      errors: { email: emailProblem }
    });
  }

  // Every request counts towards the limit, whether or not the email has an account (SR-11).
  const limiterKey = buildLimiterKey(email, request.ip);
  const isBlocked = recoveryLimiter.isBlocked(limiterKey);
  recoveryLimiter.recordAttempt(limiterKey);

  if (isBlocked) {
    auditLog.tryWriteAuditEvent({ action: 'password-reset-request', outcome: 'denied', target: 'rate-limited' });
  } else {
    recovery.requestPasswordReset(email);
  }

  // The same answer in every case, including when the limit was hit.
  return response.render('forgot-password', { pageTitle: 'Reset your password', acknowledged: true });
});

function renderResetForm(response, status, token, errors) {
  response.status(status).render('reset-password', {
    pageTitle: 'Set a new password',
    formAction: `/reset-password/${token}`,
    errors
  });
}

function renderInvalidLink(response) {
  response.status(400).render('reset-password', { pageTitle: 'Set a new password', linkIsValid: false });
}

router.get('/reset-password/:token', (request, response) => {
  const token = readText(request.params.token);

  if (!recovery.isResetLinkValid(token)) {
    return renderInvalidLink(response);
  }

  return renderResetForm(response, 200, token, {});
});

router.post('/reset-password/:token', async (request, response) => {
  const token = readText(request.params.token);
  const body = request.body || {};

  if (findUnexpectedFields(body, RESET_FORM_FIELDS).length > 0) {
    auditLog.tryWriteAuditEvent({ action: 'password-reset', outcome: 'rejected', target: 'unexpected-field' });
    return renderResetForm(response, 400, token, { password: UNEXPECTED_FIELD_MESSAGE });
  }

  const password = readText(body.password);
  const errors = checkPasswordPair(password, readText(body.passwordConfirmation));

  if (Object.keys(errors).length > 0) {
    auditLog.tryWriteAuditEvent({ action: 'password-reset', outcome: 'rejected', target: 'validation' });
    return renderResetForm(response, 422, token, errors);
  }

  try {
    await recovery.completePasswordReset(token, password);
  } catch (error) {
    if (!(error instanceof RuleError)) {
      throw error;
    }

    auditLog.tryWriteAuditEvent({ action: 'password-reset', outcome: 'rejected', target: 'invalid-link' });
    return renderInvalidLink(response);
  }

  return response.redirect(303, '/sign-in?notice=password-reset');
});

module.exports = router;
