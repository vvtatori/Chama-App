const express = require('express');
const path = require('node:path');

const { loadSession, verifyCsrfToken, requireSignIn } = require('./session');
const { renderErrorPage } = require('./errors');
const accountRoutes = require('./routes/accounts');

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

// TEMPORARY (Stage 5 only): a bare dashboard so you can see that signing in works.
// Stage 6 replaces it with the real dashboard in routes/ledger.js.
app.get('/dashboard', requireSignIn, (request, response) => {
  response.render('dashboard', { pageTitle: 'Dashboard', activePage: 'dashboard', cards: [] });
});

// Nothing matched: show the shared page for "not found".
app.use((request, response) => {
  renderErrorPage(response, 404, 'Page not found', 'The page you asked for does not exist.');
});

// Anything that goes wrong lands here. The full error is written to the server console only.
// The browser gets a short, generic message (SR-09). Express needs the four arguments to
// treat this as an error handler, even though "next" is not used.
app.use((error, request, response, next) => {
  console.error(error);

  if (response.headersSent) {
    return next(error);
  }

  const isClientError = error.status >= 400 && error.status < 500;

  if (isClientError) {
    return renderErrorPage(response, error.status, 'Request not accepted', 'The request could not be processed.');
  }

  return renderErrorPage(response, 500, 'Something went wrong', 'The request could not be completed. Please try again.');
});

module.exports = app;
