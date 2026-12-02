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
