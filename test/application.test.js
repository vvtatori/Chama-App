const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.SESSION_SECRET = 'test-secret-that-is-long-enough-for-the-digest-function-1234567890';
process.env.OUTBOX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'chamaledger-outbox-'));

const { openDatabase, getDatabase, closeDatabase } = require('../src/db/database');
const auditLog = require('../src/audit');
const app = require('../src/app');
const { seedDatabase } = require('../scripts/seed');
const { signInLimiter, recoveryLimiter } = require('../src/rate-limit');

let server;
let baseUrl;
let accounts;

test.before(async () => {
  openDatabase(':memory:');

  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => {
  server.close();
  closeDatabase();
  fs.rmSync(process.env.OUTBOX_DIR, { recursive: true, force: true });
});

// Every test starts from the same fixtures: a treasurer, Jane (KES 5,000.00) and John
// (KES 2,000.00). The attempt counters are cleared too.
test.beforeEach(async () => {
  accounts = await seedDatabase({ reset: true });
  signInLimiter.clearAll();
  recoveryLimiter.clearAll();
  fs.rmSync(process.env.OUTBOX_DIR, { recursive: true, force: true }); // an empty test inbox
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// A pretend browser: it keeps cookies between requests and never follows redirects, so
// each test can look at exactly what the server answered.
function createClient() {
  const cookies = new Map();

  function rememberCookies(response) {
    for (const setCookie of response.headers.getSetCookie()) {
      const pair = setCookie.split(';')[0];
      const separatorIndex = pair.indexOf('=');
      const name = pair.slice(0, separatorIndex);
      const value = pair.slice(separatorIndex + 1);

      if (value === '' || /Expires=Thu, 01 Jan 1970/i.test(setCookie)) {
        cookies.delete(name);
      } else {
        cookies.set(name, value);
      }
    }
  }

  async function send(method, requestPath, fields) {
    const headers = {};

    if (cookies.size > 0) {
      headers.cookie = [...cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    }

    let body;
    if (fields) {
      headers['content-type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(fields).toString();
    }

    const response = await fetch(baseUrl + requestPath, { method, headers, body, redirect: 'manual' });
    rememberCookies(response);

    return {
      status: response.status,
      headers: response.headers,
      location: response.headers.get('location'),
      setCookie: response.headers.getSetCookie(),
      text: await response.text()
    };
  }

  return {
    cookies,
    get: (requestPath) => send('GET', requestPath),
    post: (requestPath, fields) => send('POST', requestPath, fields),

    // Opens a page and reads the CSRF token out of its form.
    async getCsrfToken(pagePath) {
      const page = await send('GET', pagePath);
      const match = /name="csrfToken" value="([^"]*)"/.exec(page.text);
      return match ? match[1] : '';
    },

    // Opens a form page to get a valid token, then submits the form with it.
    async submitForm(formPath, postPath, fields) {
      const csrfToken = await this.getCsrfToken(formPath);
      return send('POST', postPath, { csrfToken, ...fields });
    }
  };
}

// Signs in through the real form and returns the browser that is now signed in.
async function signInAs(account) {
  const client = createClient();
  const response = await client.submitForm('/sign-in', '/sign-in', { email: account.email, password: account.password });

  assert.strictEqual(response.status, 303, `sign-in for ${account.email} should succeed`);
  return client;
}

function countRows(tableName) {
  return getDatabase().prepare(`SELECT COUNT(*) AS total FROM ${tableName}`).get().total;
}

function findAuditEvents(action, outcome) {
  return getDatabase().prepare('SELECT * FROM audit_events WHERE action = ? AND outcome = ? ORDER BY id').all(action, outcome);
}

const NEW_MEMBER = { fullName: 'Amina Otieno', email: 'amina.otieno@example.com', password: 'a-long-test-password', passwordConfirmation: 'a-long-test-password' };

// ---------------------------------------------------------------------------
// Stage 5: server basics, registration, sign-in, sign-out, sessions and CSRF
// ---------------------------------------------------------------------------

test('health route reports the app is running', async () => {
  const response = await createClient().get('/health');

  assert.strictEqual(response.status, 200);
  assert.strictEqual(response.text, 'ChamaLedger is running');
});

test('an unknown route returns 404 without technical detail', async () => {
  const response = await createClient().get('/no-such-page');

  assert.strictEqual(response.status, 404);
  assert.ok(!/stack|node_modules|\.js:\d+/i.test(response.text));
});

test('TC-FR-01: a member can register and then sign in', async () => {
  const client = createClient();
  const registered = await client.submitForm('/register', '/register', NEW_MEMBER);

  assert.strictEqual(registered.status, 303);
  assert.strictEqual(registered.location, '/sign-in?notice=registered');

  const row = getDatabase().prepare('SELECT * FROM users WHERE email = ?').get(NEW_MEMBER.email);
  assert.strictEqual(row.role, 'member');
  assert.strictEqual(row.full_name, NEW_MEMBER.fullName);

  const signedIn = await client.submitForm('/sign-in', '/sign-in', { email: NEW_MEMBER.email, password: NEW_MEMBER.password });
  assert.strictEqual(signedIn.status, 303);
  assert.strictEqual(signedIn.location, '/dashboard');
});

test('TC-FR-01: the same email with different capitals and spaces creates no second account', async () => {
  const client = createClient();
  await client.submitForm('/register', '/register', NEW_MEMBER);
  const usersBefore = countRows('users');

  const repeat = await client.submitForm('/register', '/register', { ...NEW_MEMBER, email: '  Amina.OTIENO@Example.com ' });

  assert.strictEqual(repeat.status, 422);
  assert.ok(repeat.text.includes('already registered'));
  assert.strictEqual(countRows('users'), usersBefore);
});

test('TC-FR-01: mismatched passwords create no account and keep the typed name and email', async () => {
  const usersBefore = countRows('users');
  const response = await createClient().submitForm('/register', '/register', { ...NEW_MEMBER, passwordConfirmation: 'something-else-entirely' });

  assert.strictEqual(response.status, 422);
  assert.ok(response.text.includes('The passwords do not match.'));
  assert.ok(response.text.includes(NEW_MEMBER.fullName));
  assert.strictEqual(countRows('users'), usersBefore);
});

test('TC-SR-01: an unexpected role field at registration is rejected', async () => {
  const usersBefore = countRows('users');
  const response = await createClient().submitForm('/register', '/register', { ...NEW_MEMBER, role: 'treasurer' });

  assert.strictEqual(response.status, 422);
  assert.strictEqual(countRows('users'), usersBefore);
});

test('TC-SR-02: two accounts with the same password get different stored hashes and no plain text', async () => {
  const first = createClient();
  const second = createClient();
  await first.submitForm('/register', '/register', NEW_MEMBER);
  await second.submitForm('/register', '/register', { ...NEW_MEMBER, email: 'second.person@example.com' });

  const rows = getDatabase().prepare('SELECT password_hash FROM users WHERE email IN (?, ?)').all(NEW_MEMBER.email, 'second.person@example.com');

  assert.strictEqual(rows.length, 2);
  assert.notStrictEqual(rows[0].password_hash, rows[1].password_hash);
  assert.ok(!rows[0].password_hash.includes(NEW_MEMBER.password));
});

test('TC-SR-02: a password of 14 characters is refused and 15 is accepted', async () => {
  const tooShort = await createClient().submitForm('/register', '/register', { ...NEW_MEMBER, password: 'a'.repeat(14), passwordConfirmation: 'a'.repeat(14) });
  assert.strictEqual(tooShort.status, 422);

  const longEnough = await createClient().submitForm('/register', '/register', { ...NEW_MEMBER, password: 'a'.repeat(15), passwordConfirmation: 'a'.repeat(15) });
  assert.strictEqual(longEnough.status, 303);
});

test('TC-FR-02: both roles can sign in and reach the dashboard', async () => {
  for (const account of [accounts.jane, accounts.treasurer]) {
    const client = await signInAs(account);
    const dashboard = await client.get('/dashboard');

    assert.strictEqual(dashboard.status, 200);
    assert.ok(dashboard.text.includes(account.fullName));
  }
});

test('TC-FR-02: an unknown email and a wrong password get the same message and stay signed out', async () => {
  const unknown = createClient();
  const unknownResponse = await unknown.submitForm('/sign-in', '/sign-in', { email: 'nobody@example.com', password: 'a-long-test-password' });

  const wrong = createClient();
  const wrongResponse = await wrong.submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: 'not-the-right-password' });

  assert.strictEqual(unknownResponse.status, 401);
  assert.strictEqual(wrongResponse.status, 401);
  assert.ok(unknownResponse.text.includes('The email or password is incorrect.'));
  assert.ok(wrongResponse.text.includes('The email or password is incorrect.'));

  assert.strictEqual((await unknown.get('/dashboard')).status, 302);
  assert.strictEqual((await wrong.get('/dashboard')).status, 302);
});

test('TC-FR-03: signing out ends the session and protects the dashboard', async () => {
  const client = await signInAs(accounts.jane);
  const csrfToken = await client.getCsrfToken('/dashboard');

  const signedOut = await client.post('/sign-out', { csrfToken });
  assert.strictEqual(signedOut.status, 303);
  assert.strictEqual(signedOut.location, '/sign-in?notice=signed-out');

  const dashboard = await client.get('/dashboard');
  assert.strictEqual(dashboard.status, 302);
  assert.strictEqual(dashboard.location, '/sign-in');
});

test('TC-SR-01: a guest is sent to the sign-in page for protected pages', async () => {
  const response = await createClient().get('/dashboard');

  assert.strictEqual(response.status, 302);
  assert.strictEqual(response.location, '/sign-in');
});

test('TC-SR-03: the sixth sign-in attempt is blocked for a known and an unknown email', async () => {
  for (const email of [accounts.jane.email, 'nobody@example.com']) {
    const client = createClient();

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const failed = await client.submitForm('/sign-in', '/sign-in', { email, password: 'not-the-right-password' });
      assert.strictEqual(failed.status, 401);
    }

    // Even the correct password is refused while the window is open.
    const blocked = await client.submitForm('/sign-in', '/sign-in', { email, password: accounts.jane.password });
    assert.strictEqual(blocked.status, 429);
    assert.ok(blocked.text.includes('Too many sign-in attempts'));
  }
});

test('TC-SR-04: signing in gives a new session ID and the cookie is HttpOnly and SameSite=Lax', async () => {
  const client = createClient();
  await client.get('/sign-in');
  const beforeSignIn = client.cookies.get('chamaledger_sid');

  const response = await client.submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: accounts.jane.password });
  const afterSignIn = client.cookies.get('chamaledger_sid');

  assert.ok(beforeSignIn);
  assert.ok(afterSignIn);
  assert.notStrictEqual(beforeSignIn, afterSignIn);

  const cookieText = response.setCookie.join(' ');
  assert.match(cookieText, /HttpOnly/i);
  assert.match(cookieText, /SameSite=Lax/i);
  assert.doesNotMatch(cookieText, /Secure/i, 'Secure is only added over HTTPS');
});

test('TC-SR-04: the database stores a digest of the session ID, not the ID itself', async () => {
  const client = await signInAs(accounts.jane);
  const cookieValue = client.cookies.get('chamaledger_sid');
  const digests = getDatabase().prepare('SELECT token_digest FROM sessions').all().map((row) => row.token_digest);

  assert.ok(!digests.includes(cookieValue));
});

test('TC-SR-04: an idle session is rejected, and so is one that was signed out', async () => {
  const client = await signInAs(accounts.jane);
  assert.strictEqual((await client.get('/dashboard')).status, 200);

  // Insecure branch only: MD5 is so fast that the session could be created and "expired" within
  // the same millisecond, which the database refuses (expires_at must be after created_at).
  // The secure version's slow scrypt hash hid this. A short pause keeps the test fair.
  await new Promise((resolve) => setTimeout(resolve, 5));

  // Pretend the 30 quiet minutes have passed.
  getDatabase().prepare('UPDATE sessions SET expires_at = ? WHERE user_id = ?').run(Date.now() - 1, accounts.jane.id);
  assert.strictEqual((await client.get('/dashboard')).status, 302);

  // A session ID that was signed out cannot be used again.
  const second = await signInAs(accounts.john);
  const oldCookie = second.cookies.get('chamaledger_sid');
  const csrfToken = await second.getCsrfToken('/dashboard');
  await second.post('/sign-out', { csrfToken });

  const replay = createClient();
  replay.cookies.set('chamaledger_sid', oldCookie);
  assert.strictEqual((await replay.get('/dashboard')).status, 302);
});

test('TC-SR-08: a form without a valid CSRF token is refused', async () => {
  const client = createClient();
  await client.get('/sign-in');

  const missing = await client.post('/sign-in', { email: accounts.jane.email, password: accounts.jane.password });
  assert.strictEqual(missing.status, 403);

  const invalid = await client.post('/sign-in', { csrfToken: 'not-the-token', email: accounts.jane.email, password: accounts.jane.password });
  assert.strictEqual(invalid.status, 403);

  assert.strictEqual((await client.get('/dashboard')).status, 302, 'still signed out');
});

test('TC-SR-08: signing out needs a valid token too, and a refused request keeps the session', async () => {
  const client = await signInAs(accounts.jane);

  const refused = await client.post('/sign-out', {});
  assert.strictEqual(refused.status, 403);
  assert.strictEqual((await client.get('/dashboard')).status, 200);
});

test('TC-SR-09: pages carry the security headers and no framework banner', async () => {
  const response = await createClient().get('/sign-in');

  assert.match(response.headers.get('content-security-policy'), /default-src 'self'/);
  assert.match(response.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.strictEqual(response.headers.get('x-content-type-options'), 'nosniff');
  assert.strictEqual(response.headers.get('x-frame-options'), 'DENY');
  assert.strictEqual(response.headers.get('cache-control'), 'no-store');
  assert.strictEqual(response.headers.get('x-powered-by'), null);
});

test('TC-SR-10: the database and secret files cannot be fetched through the web app', async () => {
  const client = createClient();

  for (const requestPath of ['/data/chamaledger.db', '/.env', '/package.json', '/src/db/schema.sql', '/../.env']) {
    const response = await client.get(requestPath);
    assert.notStrictEqual(response.status, 200, `${requestPath} must not be served`);
  }
});

test('TC-FR-11: sign-in outcomes and denied access are recorded without the email address', async () => {
  const client = createClient();
  await client.submitForm('/sign-in', '/sign-in', { email: 'nobody@example.com', password: 'a-long-test-password' });
  await client.submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: 'wrong-wrong-wrong-wrong' });
  await signInAs(accounts.jane);
  await createClient().get('/dashboard');

  assert.strictEqual(findAuditEvents('sign-in', 'failure').length, 2);
  assert.strictEqual(findAuditEvents('sign-in', 'success').length, 1);
  assert.ok(findAuditEvents('access', 'denied').length >= 1);

  const everything = JSON.stringify(getDatabase().prepare('SELECT * FROM audit_events').all());
  assert.ok(!everything.includes('nobody@example.com'));
  assert.ok(!everything.includes(accounts.jane.email));
  assert.ok(!everything.includes('wrong-wrong'));
});

// ---------------------------------------------------------------------------
// Stage 6: dashboards, the ledger and history
// ---------------------------------------------------------------------------

function findContributionIdFor(memberId) {
  return getDatabase().prepare('SELECT id FROM contributions WHERE member_id = ?').get(memberId).id;
}

test('TC-FR-02: each role gets its own dashboard cards', async () => {
  const memberPage = await (await signInAs(accounts.jane)).get('/dashboard');
  assert.ok(memberPage.text.includes('My contributions'));
  assert.ok(!memberPage.text.includes('Record a payment'));

  const treasurerPage = await (await signInAs(accounts.treasurer)).get('/dashboard');
  assert.ok(treasurerPage.text.includes('Record a payment'));
  assert.ok(treasurerPage.text.includes('Group contributions'));
});

test('TC-FR-04: Jane sees only her own contribution and total', async () => {
  const client = await signInAs(accounts.jane);
  const page = await client.get('/contributions');

  assert.strictEqual(page.status, 200);
  assert.ok(page.text.includes('KES 5,000.00'));
  assert.ok(!page.text.includes('John Mwangi'));
  assert.ok(!page.text.includes('KES 2,000.00'));
  assert.ok(!page.text.includes('KES 7,000.00'));
});

test('TC-FR-04: a member with no contributions sees KES 0.00 and nobody else records', async () => {
  const client = createClient();
  await client.submitForm('/register', '/register', NEW_MEMBER);
  await client.submitForm('/sign-in', '/sign-in', { email: NEW_MEMBER.email, password: NEW_MEMBER.password });

  const page = await client.get('/contributions');

  assert.strictEqual(page.status, 200);
  assert.ok(page.text.includes('KES 0.00'));
  assert.ok(!page.text.includes('Jane Kamau'));
  assert.ok(!page.text.includes('John Mwangi'));
});

test('TC-FR-05: the treasurer sees every record and the group total', async () => {
  const client = await signInAs(accounts.treasurer);
  const page = await client.get('/contributions');

  assert.strictEqual(page.status, 200);
  assert.ok(page.text.includes('Jane Kamau'));
  assert.ok(page.text.includes('John Mwangi'));
  assert.ok(page.text.includes('KES 7,000.00'));
});

test('TC-SR-01: guests are sent to sign in for the ledger and for history', async () => {
  const guest = createClient();
  const historyId = findContributionIdFor(accounts.jane.id);

  assert.strictEqual((await guest.get('/contributions')).status, 302);
  assert.strictEqual((await guest.get(`/contributions/${historyId}/history`)).status, 302);
});

test('TC-SR-01: a member gets the same not-found answer for someone else\'s record and for one that does not exist', async () => {
  const client = await signInAs(accounts.jane);
  const johnsId = findContributionIdFor(accounts.john.id);

  const unowned = await client.get(`/contributions/${johnsId}/history`);
  const missing = await client.get('/contributions/99999/history');
  const nonsense = await client.get('/contributions/abc/history');

  assert.strictEqual(unowned.status, 404);
  assert.strictEqual(missing.status, 404);
  assert.strictEqual(nonsense.status, 404);
  assert.strictEqual(unowned.text, missing.text);
  assert.ok(!unowned.text.includes('John Mwangi'));
});

test('TC-FR-09: a member can read their own history and the treasurer can read any', async () => {
  const janesId = findContributionIdFor(accounts.jane.id);

  const memberPage = await (await signInAs(accounts.jane)).get(`/contributions/${janesId}/history`);
  assert.strictEqual(memberPage.status, 200);
  assert.ok(memberPage.text.includes('Recorded'));
  assert.ok(memberPage.text.includes('Grace Achieng'));
  assert.ok(memberPage.text.includes('KES 5,000.00'));

  const treasurerPage = await (await signInAs(accounts.treasurer)).get(`/contributions/${janesId}/history`);
  assert.strictEqual(treasurerPage.status, 200);
});

test('TC-FR-10: one Read event for a list request and one with the ID for a history request', async () => {
  const client = await signInAs(accounts.jane);
  const janesId = findContributionIdFor(accounts.jane.id);

  await client.get('/contributions');
  await client.get(`/contributions/${janesId}/history`);

  const reads = findAuditEvents('contribution-read', 'success');
  assert.strictEqual(reads.length, 2);
  assert.strictEqual(reads[0].target, 'list');
  assert.strictEqual(reads[0].contribution_id, null);
  assert.strictEqual(reads[1].target, 'history');
  assert.strictEqual(reads[1].contribution_id, janesId);
  assert.strictEqual(reads[1].actor_user_id, accounts.jane.id);
});

test('TC-FR-11: a request for someone else\'s record is recorded as denied', async () => {
  const client = await signInAs(accounts.jane);
  const johnsId = findContributionIdFor(accounts.john.id);

  await client.get(`/contributions/${johnsId}/history`);

  const denied = findAuditEvents('contribution-read', 'denied');
  assert.strictEqual(denied.length, 1);
  assert.strictEqual(denied[0].actor_user_id, accounts.jane.id);
  assert.strictEqual(denied[0].contribution_id, johnsId);
});

test('TC-SR-09: protected pages are not stored by the browser', async () => {
  const page = await (await signInAs(accounts.jane)).get('/contributions');

  assert.strictEqual(page.headers.get('cache-control'), 'no-store');
});

// ---------------------------------------------------------------------------
// Stage 7: the treasurer adds, corrects and voids
// ---------------------------------------------------------------------------

function addFormFields(memberId, overrides = {}) {
  return { memberId: String(memberId), amount: '1,250.50', paymentDate: '2026-12-01', period: '2026-11', method: 'mobile_money', reference: 'MM1', note: 'Test', ...overrides };
}

function readVersion(contributionId) {
  return getDatabase().prepare('SELECT version FROM contributions WHERE id = ?').get(contributionId).version;
}

test('TC-FR-06: the treasurer records a payment and sees the notice and the new total', async () => {
  const client = await signInAs(accounts.treasurer);
  const eventsBefore = findAuditEvents('contribution-create', 'success').length; // the seed wrote two already
  const response = await client.submitForm('/contributions/new', '/contributions', addFormFields(accounts.jane.id));

  assert.strictEqual(response.status, 303);
  assert.strictEqual(response.location, '/contributions?notice=recorded');
  assert.strictEqual(countRows('contributions'), 3);

  const page = await client.get(response.location);
  assert.ok(page.text.includes('The payment was recorded.'));
  assert.ok(page.text.includes('KES 8,250.50'));
  assert.strictEqual(findAuditEvents('contribution-create', 'success').length, eventsBefore + 1);
});

test('TC-SR-05: bad input is rejected, nothing is saved and the typed values come back', async () => {
  const client = await signInAs(accounts.treasurer);
  const fields = addFormFields(accounts.jane.id, { amount: '-5', paymentDate: '2026-02-30', method: 'cheque', note: 'x'.repeat(501) });
  const response = await client.submitForm('/contributions/new', '/contributions', fields);

  assert.strictEqual(response.status, 422);
  assert.strictEqual(countRows('contributions'), 2);
  assert.ok(response.text.includes('Enter an amount'));
  assert.ok(response.text.includes('Enter a valid payment date.'));
  assert.ok(response.text.includes('Choose a payment method.'));
  assert.strictEqual(findAuditEvents('contribution-create', 'rejected').length, 1);
});

test('TC-SR-05: amounts with fractions of a cent or letters are refused', async () => {
  const client = await signInAs(accounts.treasurer);

  for (const amount of ['10.999', '1e3', 'abc', '', '0', '1000000.01']) {
    const response = await client.submitForm('/contributions/new', '/contributions', addFormFields(accounts.jane.id, { amount }));
    assert.strictEqual(response.status, 422, `amount "${amount}" should be refused`);
  }

  assert.strictEqual(countRows('contributions'), 2);
});

test('TC-SR-05: a missing, unknown or treasurer member is refused', async () => {
  const client = await signInAs(accounts.treasurer);

  const missing = await client.submitForm('/contributions/new', '/contributions', addFormFields('', {}));
  const unknown = await client.submitForm('/contributions/new', '/contributions', addFormFields(99999));
  const treasurerAsMember = await client.submitForm('/contributions/new', '/contributions', addFormFields(accounts.treasurer.id));

  assert.strictEqual(missing.status, 422);
  assert.strictEqual(unknown.status, 404);
  assert.strictEqual(treasurerAsMember.status, 404);
  assert.strictEqual(countRows('contributions'), 2);
});

test('TC-SR-05: a field the form never sends is rejected', async () => {
  const client = await signInAs(accounts.treasurer);
  const fields = addFormFields(accounts.jane.id, { status: 'voided', recorded_by: '1' });
  const response = await client.submitForm('/contributions/new', '/contributions', fields);

  assert.strictEqual(response.status, 400);
  assert.strictEqual(countRows('contributions'), 2);
});

test('TC-SR-01: a member gets 403 on every treasurer page and action, and nothing changes', async () => {
  const client = await signInAs(accounts.jane);
  const csrfToken = await client.getCsrfToken('/dashboard');
  const janesId = getDatabase().prepare('SELECT id FROM contributions WHERE member_id = ?').get(accounts.jane.id).id;

  assert.strictEqual((await client.get('/contributions/new')).status, 403);
  assert.strictEqual((await client.get(`/contributions/${janesId}/edit`)).status, 403);
  assert.strictEqual((await client.get(`/contributions/${janesId}/void`)).status, 403);
  assert.strictEqual((await client.post('/contributions', { csrfToken, ...addFormFields(accounts.jane.id) })).status, 403);
  assert.strictEqual((await client.post(`/contributions/${janesId}/edit`, { csrfToken, ...addFormFields(accounts.jane.id), version: '1', reason: 'x' })).status, 403);
  assert.strictEqual((await client.post(`/contributions/${janesId}/void`, { csrfToken, version: '1', reason: 'x' })).status, 403);

  assert.strictEqual(countRows('contributions'), 2);
  assert.strictEqual(getDatabase().prepare('SELECT status FROM contributions WHERE id = ?').get(janesId).status, 'active');
  assert.ok(findAuditEvents('access', 'denied').length >= 6);
});

test('TC-SR-01: guests are sent to sign in for treasurer pages', async () => {
  const guest = createClient();

  assert.strictEqual((await guest.get('/contributions/new')).status, 302);

  // A guest has a CSRF token too (from the sign-in page), so the request gets as far as the sign-in check.
  const csrfToken = await guest.getCsrfToken('/sign-in');
  assert.strictEqual((await guest.post('/contributions/1/void', { csrfToken, reason: 'x', version: '1' })).status, 303);
  assert.strictEqual(getDatabase().prepare('SELECT status FROM contributions WHERE id = 1').get().status, 'active');
});

test('TC-SR-08: a treasurer request without a CSRF token is refused', async () => {
  const client = await signInAs(accounts.treasurer);
  const response = await client.post('/contributions', addFormFields(accounts.jane.id));

  assert.strictEqual(response.status, 403);
  assert.strictEqual(countRows('contributions'), 2);
});

test('TC-FR-07: the treasurer corrects an entry and the history shows both versions', async () => {
  const client = await signInAs(accounts.treasurer);
  const fields = { amount: '4,500.00', paymentDate: '2026-11-25', period: '2026-11', method: 'bank_transfer', reference: 'BT9', note: 'fixed', reason: 'Wrong amount entered', version: '1' };
  const response = await client.submitForm('/contributions/1/edit', '/contributions/1/edit', fields);

  assert.strictEqual(response.status, 303);
  assert.strictEqual(response.location, '/contributions?notice=corrected');

  const history = await client.get('/contributions/1/history');
  assert.ok(history.text.includes('Corrected'));
  assert.ok(history.text.includes('Wrong amount entered'));
  assert.ok(history.text.includes('KES 5,000.00'));
  assert.ok(history.text.includes('KES 4,500.00'));
});

test('TC-FR-07: a correction needs a reason', async () => {
  const client = await signInAs(accounts.treasurer);
  const fields = { amount: '4,500.00', paymentDate: '2026-11-25', period: '2026-11', method: 'cash', reference: '', note: '', reason: '   ', version: '1' };
  const response = await client.submitForm('/contributions/1/edit', '/contributions/1/edit', fields);

  assert.strictEqual(response.status, 422);
  assert.ok(response.text.includes('Enter a reason for the correction.'));
  assert.strictEqual(getDatabase().prepare('SELECT amount_minor FROM contributions WHERE id = 1').get().amount_minor, 500000);
});

test('TC-FR-07: the member cannot be changed through the edit form', async () => {
  const client = await signInAs(accounts.treasurer);
  const fields = { memberId: String(accounts.john.id), amount: '4,500.00', paymentDate: '2026-11-25', period: '2026-11', method: 'cash', reference: '', note: '', reason: 'Switch member', version: '1' };
  const response = await client.submitForm('/contributions/1/edit', '/contributions/1/edit', fields);

  assert.strictEqual(response.status, 400);
  assert.strictEqual(getDatabase().prepare('SELECT member_id FROM contributions WHERE id = 1').get().member_id, accounts.jane.id);
});

test('NFR-05: an edit from a stale form is refused with 409 and the typed values are kept', async () => {
  const client = await signInAs(accounts.treasurer);
  const first = { amount: '4,500.00', paymentDate: '2026-11-25', period: '2026-11', method: 'cash', reference: '', note: '', reason: 'First', version: '1' };
  await client.submitForm('/contributions/1/edit', '/contributions/1/edit', first);

  const second = await client.submitForm('/contributions/1/edit', '/contributions/1/edit', { ...first, amount: '9,999.00', reason: 'Second', version: '1' });

  assert.strictEqual(second.status, 409);
  assert.ok(second.text.includes('changed by someone else'));
  assert.strictEqual(getDatabase().prepare('SELECT amount_minor FROM contributions WHERE id = 1').get().amount_minor, 450000);
});

test('NFR-05: a version that is not a number is treated as stale', async () => {
  const client = await signInAs(accounts.treasurer);
  const fields = { amount: '4,500.00', paymentDate: '2026-11-25', period: '2026-11', method: 'cash', reference: '', note: '', reason: 'x', version: 'abc' };
  const response = await client.submitForm('/contributions/1/edit', '/contributions/1/edit', fields);

  assert.strictEqual(response.status, 409);
});

test('TC-FR-08: voiding removes the entry from the total and the Edit and Void links disappear', async () => {
  const client = await signInAs(accounts.treasurer);
  const response = await client.submitForm('/contributions/1/void', '/contributions/1/void', { reason: 'Paid twice by mistake', version: '1' });

  assert.strictEqual(response.status, 303);
  assert.strictEqual(response.location, '/contributions?notice=voided');

  const page = await client.get('/contributions');
  assert.ok(page.text.includes('KES 2,000.00'));
  assert.ok(!page.text.includes('/contributions/1/edit'));
  assert.ok(!page.text.includes('/contributions/1/void'));
  assert.strictEqual(findAuditEvents('contribution-void', 'success').length, 1);
});

test('TC-FR-08: a voided entry cannot be edited or voided again, and its pages say so', async () => {
  const client = await signInAs(accounts.treasurer);
  await client.submitForm('/contributions/1/void', '/contributions/1/void', { reason: 'Paid twice', version: '1' });

  assert.strictEqual((await client.get('/contributions/1/edit')).status, 409);
  assert.strictEqual((await client.get('/contributions/1/void')).status, 409);

  const again = await client.submitForm('/contributions/2/void', '/contributions/1/void', { reason: 'Again', version: '2' });
  assert.strictEqual(again.status, 409);
});

test('TC-FR-08: a void needs a reason', async () => {
  const client = await signInAs(accounts.treasurer);
  const response = await client.submitForm('/contributions/1/void', '/contributions/1/void', { reason: '', version: '1' });

  assert.strictEqual(response.status, 422);
  assert.ok(response.text.includes('Enter a reason for voiding this entry.'));
  assert.strictEqual(getDatabase().prepare('SELECT status FROM contributions WHERE id = 1').get().status, 'active');
});

test('a member can read why their entry was voided in its history', async () => {
  const treasurerClient = await signInAs(accounts.treasurer);
  await treasurerClient.submitForm('/contributions/1/void', '/contributions/1/void', { reason: 'Paid twice by mistake', version: '1' });

  const history = await (await signInAs(accounts.jane)).get('/contributions/1/history');

  assert.strictEqual(history.status, 200);
  assert.ok(history.text.includes('Voided'));
  assert.ok(history.text.includes('Paid twice by mistake'));
});

test('unknown edit and void addresses give 404', async () => {
  const client = await signInAs(accounts.treasurer);

  assert.strictEqual((await client.get('/contributions/99999/edit')).status, 404);
  assert.strictEqual((await client.get('/contributions/abc/void')).status, 404);
});

test('NFR-04: if the audit write fails during an add, the payment is not saved', async () => {
  const client = await signInAs(accounts.treasurer);
  const csrfToken = await client.getCsrfToken('/contributions/new');
  const originalWriter = auditLog.writeAuditEvent;
  auditLog.writeAuditEvent = () => { throw new Error('forced audit failure'); };

  let response;
  try {
    response = await client.post('/contributions', { csrfToken, ...addFormFields(accounts.jane.id) });
  } finally {
    auditLog.writeAuditEvent = originalWriter;
  }

  assert.strictEqual(response.status, 500);
  assert.ok(!response.text.includes('forced audit failure'));
  assert.strictEqual(countRows('contributions'), 2);
});

// ---------------------------------------------------------------------------
// Stage 8: password recovery
// ---------------------------------------------------------------------------

const NEW_PASSWORD = 'a-brand-new-long-password';

function readOutboxFiles() {
  if (!fs.existsSync(process.env.OUTBOX_DIR)) {
    return [];
  }

  return fs.readdirSync(process.env.OUTBOX_DIR).map((fileName) => fs.readFileSync(path.join(process.env.OUTBOX_DIR, fileName), 'utf8'));
}

// The reset link is the only path in the message that starts with /reset-password/.
function readLatestResetPath() {
  const messages = readOutboxFiles();
  const match = /\/reset-password\/[A-Za-z0-9_-]{43}/.exec(messages[messages.length - 1] || '');
  return match ? match[0] : null;
}

// A page can differ between two requests only by its CSRF token, so that is removed before comparing.
function withoutTokens(text) {
  return text.replace(/name="csrfToken" value="[^"]*"/g, '').replace(/"csrfToken":"[^"]*"/g, '');
}

async function requestReset(client, email) {
  return client.submitForm('/forgot-password', '/forgot-password', { email });
}

test('TC-FR-12: a registered and an unknown email get exactly the same answer', async () => {
  const known = await requestReset(createClient(), accounts.jane.email);
  const unknown = await requestReset(createClient(), 'nobody.here@example.com');

  assert.strictEqual(known.status, 200);
  assert.strictEqual(unknown.status, 200);
  assert.strictEqual(withoutTokens(known.text), withoutTokens(unknown.text));
});

test('TC-FR-12: only a registered email gets a message, and only a digest of the link is stored', async () => {
  await requestReset(createClient(), 'nobody.here@example.com');
  assert.strictEqual(readOutboxFiles().length, 0);
  assert.strictEqual(countRows('reset_tokens'), 0);

  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();
  assert.ok(resetPath, 'the message should contain a reset link');
  assert.strictEqual(countRows('reset_tokens'), 1);

  const token = resetPath.split('/').pop();
  const stored = getDatabase().prepare('SELECT token_digest FROM reset_tokens').get().token_digest;
  assert.notStrictEqual(stored, token);
  assert.ok(!stored.includes(token));
});

test('TC-FR-12: a badly formed address is rejected without sending anything', async () => {
  const response = await requestReset(createClient(), 'not-an-email');

  assert.strictEqual(response.status, 422);
  assert.ok(response.text.includes('Enter a valid email address.'));
  assert.strictEqual(readOutboxFiles().length, 0);
});

test('TC-SR-11: after five requests the sixth gets the same answer but sends nothing', async () => {
  const client = createClient();
  const answers = [];

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const answer = await requestReset(client, accounts.jane.email);
    assert.strictEqual(answer.status, 200);
    answers.push(withoutTokens(answer.text));
  }

  // The sixth answer cannot be told apart from the first.
  assert.strictEqual(answers[5], answers[0]);

  assert.strictEqual(readOutboxFiles().length, 5);
  assert.strictEqual(findAuditEvents('password-reset-request', 'denied').length, 1);
});

test('TC-FR-13: the link opens a form, the new password works and the old one does not', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();

  const client = createClient();
  const formPage = await client.get(resetPath);
  assert.strictEqual(formPage.status, 200);
  assert.ok(formPage.text.includes('Set a new password'));

  const response = await client.submitForm(resetPath, resetPath, { password: NEW_PASSWORD, passwordConfirmation: NEW_PASSWORD });
  assert.strictEqual(response.status, 303);
  assert.strictEqual(response.location, '/sign-in?notice=password-reset');
  assert.strictEqual(findAuditEvents('password-reset', 'success').length, 1);

  const newSignIn = await createClient().submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: NEW_PASSWORD });
  const oldSignIn = await createClient().submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: accounts.jane.password });
  assert.strictEqual(newSignIn.status, 303);
  assert.strictEqual(oldSignIn.status, 401);
});

test('TC-FR-13: a link works only once', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();
  const fields = { password: NEW_PASSWORD, passwordConfirmation: NEW_PASSWORD };

  const first = await createClient().submitForm(resetPath, resetPath, fields);
  // The used link shows an error page with no form, so the CSRF token comes from another page.
  const second = await createClient().submitForm('/forgot-password', resetPath, { password: 'another-long-password-1', passwordConfirmation: 'another-long-password-1' });
  const opened = await createClient().get(resetPath);

  assert.strictEqual(first.status, 303);
  assert.strictEqual(second.status, 400);
  assert.strictEqual(opened.status, 400);

  const signIn = await createClient().submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: NEW_PASSWORD });
  assert.strictEqual(signIn.status, 303);
});

test('TC-FR-13: an expired link is refused', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();

  getDatabase().prepare('UPDATE reset_tokens SET created_at = created_at - 3600000, expires_at = expires_at - 3600000').run();

  const client = createClient();
  assert.strictEqual((await client.get(resetPath)).status, 400);

  const response = await client.submitForm('/forgot-password', resetPath, { password: NEW_PASSWORD, passwordConfirmation: NEW_PASSWORD });
  assert.strictEqual(response.status, 400);
  assert.strictEqual(findAuditEvents('password-reset', 'rejected').length, 1);
});

test('TC-FR-13: asking again cancels the earlier link', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const firstPath = readLatestResetPath();
  await requestReset(createClient(), accounts.jane.email);
  const secondPath = readLatestResetPath();

  assert.notStrictEqual(firstPath, secondPath);
  assert.strictEqual((await createClient().get(firstPath)).status, 400);
  assert.strictEqual((await createClient().get(secondPath)).status, 200);
});

test('TC-FR-13: a made-up or malformed link is refused', async () => {
  const client = createClient();

  assert.strictEqual((await client.get('/reset-password/' + 'a'.repeat(43))).status, 400);
  assert.strictEqual((await client.get('/reset-password/short')).status, 400);
  assert.strictEqual((await client.get("/reset-password/'%20OR%201=1--")).status, 400);
});

test('TC-FR-13: a weak or mismatched new password is refused and the link still works afterwards', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();
  const client = createClient();

  const tooShort = await client.submitForm(resetPath, resetPath, { password: 'short', passwordConfirmation: 'short' });
  const mismatch = await client.submitForm(resetPath, resetPath, { password: NEW_PASSWORD, passwordConfirmation: NEW_PASSWORD + 'x' });

  assert.strictEqual(tooShort.status, 422);
  assert.strictEqual(mismatch.status, 422);
  assert.strictEqual((await client.get(resetPath)).status, 200);
});

test('TC-FR-13: a field the form never sends is rejected', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();
  const response = await createClient().submitForm(resetPath, resetPath, { password: NEW_PASSWORD, passwordConfirmation: NEW_PASSWORD, role: 'treasurer' });

  assert.strictEqual(response.status, 400);
  assert.strictEqual(getDatabase().prepare('SELECT role FROM users WHERE id = ?').get(accounts.jane.id).role, 'member');
});

test('TC-FR-13: a reset signs the user out everywhere', async () => {
  const janesBrowser = await signInAs(accounts.jane);
  assert.strictEqual((await janesBrowser.get('/dashboard')).status, 200);

  await requestReset(createClient(), accounts.jane.email);
  const resetPath = readLatestResetPath();
  await createClient().submitForm(resetPath, resetPath, { password: NEW_PASSWORD, passwordConfirmation: NEW_PASSWORD });

  assert.strictEqual((await janesBrowser.get('/dashboard')).status, 302);
});

test('TC-SR-10: no token, link or email address ends up in the audit log', async () => {
  await requestReset(createClient(), accounts.jane.email);
  const token = readLatestResetPath().split('/').pop();

  const everything = JSON.stringify(getDatabase().prepare('SELECT * FROM audit_events').all());

  assert.ok(!everything.includes(token));
  assert.ok(!everything.includes(accounts.jane.email));
  assert.ok(!everything.includes('reset-password'));
});

test('TC-SR-08: the recovery forms need a CSRF token', async () => {
  const forgot = await createClient().post('/forgot-password', { email: accounts.jane.email });

  assert.strictEqual(forgot.status, 403);
  assert.strictEqual(readOutboxFiles().length, 0);
});
