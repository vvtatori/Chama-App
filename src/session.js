const { getDatabase } = require('./db/database');
const auditLog = require('./audit');
const { renderErrorPage } = require('./errors');
const { generateToken, digestToken, tokensMatch, readText } = require('./security');
const { roleLabel } = require('./format');

// ---------------------------------------------------------------------------
// How sessions work here
// ---------------------------------------------------------------------------
// The browser holds one random token in a cookie. The server keeps a row in the
// sessions table, found by a digest of that token. Every visitor gets a session, even
// before signing in, because the sign-in form needs a CSRF token. Signing in swaps the
// anonymous session for a brand new one that belongs to the user, so an old session ID
// cannot be reused (SR-04).
const SESSION_COOKIE_NAME = 'chamaledger_sid';
const IDLE_TIMEOUT_MILLISECONDS = 30 * 60 * 1000; // signed out after 30 quiet minutes
const ABSOLUTE_LIFETIME_MILLISECONDS = 8 * 60 * 60 * 1000; // and never longer than 8 hours in total
const ACTIVITY_UPDATE_INTERVAL_MILLISECONDS = 60 * 1000; // note activity at most once a minute, to save writes
const SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

// ---------------------------------------------------------------------------
// Session storage
// ---------------------------------------------------------------------------

// Creates a session and returns the raw token (for the cookie) and its CSRF token.
// Pass null as the user ID for an anonymous visitor.
function createSession(userId, now = Date.now()) {
  const token = generateToken();
  const csrfToken = generateToken();

  getDatabase()
    .prepare(
      `INSERT INTO sessions (token_digest, user_id, csrf_token, created_at, last_activity_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(digestToken(token), userId, csrfToken, now, now, now + IDLE_TIMEOUT_MILLISECONDS);

  return { token, csrfToken };
}

// Looks up a session by its cookie token. Returns null if it does not exist or has expired.
// Otherwise it returns the CSRF token and the signed-in user (or null for an anonymous visitor).
function findSession(token, now = Date.now()) {
  const database = getDatabase();
  const digest = digestToken(token);

  const row = database
    .prepare(
      `SELECT sessions.created_at AS created_at,
              sessions.last_activity_at AS last_activity_at,
              sessions.expires_at AS expires_at,
              sessions.csrf_token AS csrf_token,
              users.id AS user_id,
              users.full_name AS full_name,
              users.role AS role
       FROM sessions
       LEFT JOIN users ON users.id = sessions.user_id
       WHERE sessions.token_digest = ?`
    )
    .get(digest);

  if (!row) {
    return null;
  }

  const idleTimeIsUp = now > row.expires_at;
  const lifetimeIsUp = now - row.created_at > ABSOLUTE_LIFETIME_MILLISECONDS;

  if (idleTimeIsUp || lifetimeIsUp) {
    database.prepare('DELETE FROM sessions WHERE token_digest = ?').run(digest);
    return null;
  }

  // Each visit pushes the idle deadline forward.
  if (now - row.last_activity_at > ACTIVITY_UPDATE_INTERVAL_MILLISECONDS) {
    database
      .prepare('UPDATE sessions SET last_activity_at = ?, expires_at = ? WHERE token_digest = ?')
      .run(now, now + IDLE_TIMEOUT_MILLISECONDS, digest);
  }

  return {
    token,
    csrfToken: row.csrf_token,
    user:
      row.user_id === null
        ? null
        : { id: row.user_id, fullName: row.full_name, role: row.role, roleLabel: roleLabel(row.role) }
  };
}

function destroySession(token) {
  getDatabase().prepare('DELETE FROM sessions WHERE token_digest = ?').run(digestToken(token));
}

// Ends every session a user has. Used after a password reset.
function destroyUserSessions(userId) {
  getDatabase().prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

// ---------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------

// Reads one cookie from the request. Express has no built-in cookie reader.
function readCookie(request, cookieName) {
  const header = request.headers.cookie;

  if (!header) {
    return null;
  }

  for (const part of header.split(';')) {
    const separatorIndex = part.indexOf('=');
    const name = part.slice(0, separatorIndex).trim();

    if (name === cookieName) {
      try {
        return decodeURIComponent(part.slice(separatorIndex + 1).trim());
      } catch (error) {
        return null;
      }
    }
  }

  return null;
}

// !! DELIBERATE WEAKNESS 4 of 9: weak session cookie settings !!
// OWASP Top 10 (2021): A05 Security Misconfiguration (also A07 Identification and
// Authentication Failures). CWE-1004 (no HttpOnly) and CWE-1275 (no SameSite).
//
// What is missing compared with the secure version:
//   * HttpOnly is off, so any script on the page can read document.cookie. Combined with an
//     XSS flaw (weaknesses 7 to 9), an attacker can steal the session and sign in as the victim.
//   * SameSite is not set, so other websites can make the browser send this cookie along
//     with requests they trigger.
//   * Secure is off, so over plain HTTP the cookie travels in the clear.
function cookieOptions(request) {
  return {
    path: '/'
  };
}

function setSessionCookie(request, response, token) {
  response.cookie(SESSION_COOKIE_NAME, token, cookieOptions(request));
}

// ---------------------------------------------------------------------------
// Middleware and helpers for the routes
// ---------------------------------------------------------------------------

// Runs on every page request. It finds the visitor's session, or starts an anonymous one,
// and makes the user and CSRF token available to the routes and the views.
function loadSession(request, response, next) {
  const token = readCookie(request, SESSION_COOKIE_NAME);
  let session = null;

  // The pattern check is a cheap way to ignore junk cookies before touching the database.
  if (token !== null && SESSION_TOKEN_PATTERN.test(token)) {
    session = findSession(token);
  }

  if (session === null) {
    const created = createSession(null);
    setSessionCookie(request, response, created.token);
    session = { token: created.token, csrfToken: created.csrfToken, user: null };
  }

  request.session = session;
  request.currentUser = session.user;
  response.locals.currentUser = session.user;
  response.locals.csrfToken = session.csrfToken;

  next();
}

// Checks the CSRF token on every request that changes something. The token is tied to the
// session, so a page on another site cannot guess it (SR-08).
function verifyCsrfToken(request, response, next) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) {
    return next();
  }

  const submittedToken = readText(request.body && request.body.csrfToken);

  if (tokensMatch(submittedToken, request.session.csrfToken)) {
    return next();
  }

  auditLog.tryWriteAuditEvent({
    action: 'access',
    outcome: 'denied',
    actorUserId: request.currentUser ? request.currentUser.id : null,
    target: 'csrf'
  });

  return renderErrorPage(response, 403, 'Request not accepted', 'The form has expired or is not valid. Go back, reload the page and try again.');
}

// The pattern the route was declared with, such as /contributions/:id/edit. It is safe to
// store in the audit log because it comes from our code, not from the visitor.
function describeRoute(request) {
  return request.route ? request.route.path : 'unknown';
}

// Sends guests to the sign-in page. Put this first on every protected route.
function requireSignIn(request, response, next) {
  if (request.currentUser) {
    return next();
  }

  auditLog.tryWriteAuditEvent({ action: 'access', outcome: 'denied', target: describeRoute(request) });

  return response.redirect(request.method === 'GET' ? 302 : 303, '/sign-in');
}

// Lets only one role through. Put it after requireSignIn.
function requireRole(roleName) {
  return function checkRole(request, response, next) {
    if (request.currentUser.role === roleName) {
      return next();
    }

    auditLog.tryWriteAuditEvent({
      action: 'access',
      outcome: 'denied',
      actorUserId: request.currentUser.id,
      target: describeRoute(request)
    });

    return renderErrorPage(response, 403, 'Access denied', 'You do not have permission to do that.');
  };
}

// Swaps the visitor's anonymous session for a fresh one that belongs to the user.
function startSignedInSession(request, response, userId) {
  destroySession(request.session.token);

  const created = createSession(userId);
  setSessionCookie(request, response, created.token);
}

// Signs the visitor out: the server forgets the session and the browser drops the cookie.
function endSession(request, response) {
  destroySession(request.session.token);
  response.clearCookie(SESSION_COOKIE_NAME, cookieOptions(request));
}

module.exports = {
  SESSION_COOKIE_NAME,
  IDLE_TIMEOUT_MILLISECONDS,
  ABSOLUTE_LIFETIME_MILLISECONDS,
  createSession,
  findSession,
  destroySession,
  destroyUserSessions,
  loadSession,
  verifyCsrfToken,
  requireSignIn,
  requireRole,
  startSignedInSession,
  endSession
};
