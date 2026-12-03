const express = require('express');
const path = require('node:path');

const { loadSession, verifyCsrfToken } = require('./session');
const { renderErrorPage } = require('./errors');
const accountRoutes = require('./routes/accounts');
const ledgerRoutes = require('./routes/ledger');
const treasurerRoutes = require('./routes/treasurer');

const app = express();

// Do not tell the world which framework we use.
app.disable('x-powered-by');

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

// Security headers for every response (SR-09). The policy only lets the page load its own
// files, so a script injected into a page cannot load code from anywhere else.
function setSecurityHeaders(request, response, next) {
  response.set(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
  );
  response.set('X-Frame-Options', 'DENY'); // the same protection for older browsers
  response.set('X-Content-Type-Options', 'nosniff');
  response.set('Referrer-Policy', 'no-referrer');
  next();
}

// Pages must not be kept by the browser or by shared computers, so a signed-out user
// cannot press Back and read private data. The stylesheet is served before this runs,
// so it can still be cached.
function setNoStore(request, response, next) {
  response.set('Cache-Control', 'no-store');
  next();
}

app.use(setSecurityHeaders);
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(setNoStore);

// The health check needs no session, so it is placed before the session middleware.
app.get('/health', (request, response) => {
  response.type('text/plain').send('ChamaLedger is running');
});

// A small limit on form size stops someone sending huge requests.
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use(loadSession);
app.use(verifyCsrfToken);

app.use(accountRoutes);

app.use(ledgerRoutes);
app.use(treasurerRoutes);

// Nothing matched: show the shared page for "not found".
app.use((request, response) => {
  renderErrorPage(response, 404, 'Page not found', 'The page you asked for does not exist.');
});

// Anything that goes wrong lands here.
// !! DELIBERATE WEAKNESS 3 of 9 (continued): the full error is sent to the browser !!
// The message and the stack trace show file names, line numbers and, for database errors,
// the SQL text. An attacker who is probing for SQL injection learns table and column names
// from these pages. The secure version writes the error to the console only and shows a
// short, generic message. Express needs the four arguments to treat this as an error
// handler, even though "next" is not used.
app.use((error, request, response, next) => {
  console.error(error);

  if (response.headersSent) {
    return next(error);
  }

  const statusCode = error.status >= 400 && error.status < 500 ? error.status : 500;

  return renderErrorPage(response, statusCode, 'Something went wrong', error.message, error.stack);
});

module.exports = app;
