const express = require('express');

const { getDatabase, runInTransaction } = require('../db/database');
const auditLog = require('../audit');
const { startSignedInSession, endSession } = require('../session');
const { signInLimiter } = require('../rate-limit');
const {
  hashPassword,
  verifyPassword,
  getDummyHash,
  normaliseEmail,
  readText,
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

  const user = getDatabase().prepare('SELECT id, password_hash FROM users WHERE email = ?').get(email);

  // For an unknown email we still check a made-up hash, so both cases take about the same time.
  const storedHash = user ? user.password_hash : await getDummyHash();
  const passwordIsCorrect = await verifyPassword(password, storedHash);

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

module.exports = router;
