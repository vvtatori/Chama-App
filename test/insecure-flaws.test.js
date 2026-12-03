// Proof that each deliberate weakness on the INSECURE branch really exists.
//
// How to read this file: every test below ATTACKS the app the way a real attacker would, and
// the test passes when the attack WORKS. Run it on the insecure branch and everything passes.
// Run the same file on the secure branch and the attacks fail, which is the whole point of the
// comparison in the report. These tests belong on the insecure branch only.
//
// Note: pages are checked at the level of the data sent to the view, plus a look at the template
// tags, so the tests give the same answer whether or not the real page renderer is installed.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.SESSION_SECRET = 'test-secret-that-is-long-enough-for-the-digest-function-1234567890';
process.env.OUTBOX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'chamaledger-outbox-'));

const { openDatabase, getDatabase, closeDatabase, runInTransaction } = require('../src/db/database');
const { insertContribution } = require('../src/contributions');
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

test.beforeEach(async () => {
  accounts = await seedDatabase({ reset: true });
  signInLimiter.clearAll();
  recoveryLimiter.clearAll();
});

// A pretend browser that keeps cookies and never follows redirects.
function createClient() {
  const cookies = new Map();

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

    for (const setCookie of response.headers.getSetCookie()) {
      const pair = setCookie.split(';')[0];
      const separatorIndex = pair.indexOf('=');
      cookies.set(pair.slice(0, separatorIndex), pair.slice(separatorIndex + 1));
    }

    return {
      status: response.status,
      headers: response.headers,
      location: response.headers.get('location'),
      setCookie: response.headers.getSetCookie(),
      text: await response.text()
    };
  }

  return {
    get: (requestPath) => send('GET', requestPath),
    async getCsrfToken(pagePath) {
      const page = await send('GET', pagePath);
      const match = /name="csrfToken" value="([^"]*)"/.exec(page.text);
      return match ? match[1] : '';
    },
    async submitForm(formPath, postPath, fields) {
      const csrfToken = await this.getCsrfToken(formPath);
      return send('POST', postPath, { csrfToken, ...fields });
    }
  };
}

async function signInAs(account) {
  const client = createClient();
  const response = await client.submitForm('/sign-in', '/sign-in', { email: account.email, password: account.password });

  assert.strictEqual(response.status, 303, `sign-in for ${account.email} should succeed`);
  return client;
}

// ---------------------------------------------------------------------------
// Weakness 1: weak password storage (A02 Cryptographic Failures)
// ---------------------------------------------------------------------------
test('W1: passwords are stored as plain unsalted MD5, so anyone with the database can crack them', () => {
  const row = getDatabase().prepare('SELECT password_hash FROM users WHERE email = ?').get(accounts.jane.email);
  const md5OfPassword = crypto.createHash('md5').update(accounts.jane.password).digest('hex');

  // The stored value is just the MD5 of the password. A rainbow table or a quick guess matches it.
  assert.strictEqual(row.password_hash, md5OfPassword);
});

test('W1: two members with the same password end up with identical hashes (no salt)', async () => {
  const client = createClient();
  const samePassword = 'the-very-same-password';

  for (const email of ['first.person@example.com', 'second.person@example.com']) {
    await client.submitForm('/register', '/register', {
      fullName: 'Same Password',
      email,
      password: samePassword,
      passwordConfirmation: samePassword
    });
  }

  const rows = getDatabase().prepare('SELECT password_hash FROM users WHERE full_name = ?').all('Same Password');

  assert.strictEqual(rows.length, 2);
  assert.strictEqual(rows[0].password_hash, rows[1].password_hash);
});

// ---------------------------------------------------------------------------
// Weakness 2: secrets in the log (A09 Logging Failures)
// ---------------------------------------------------------------------------
test('W2: the typed password is written to the server log in plain text', async () => {
  const lines = [];
  const originalLog = console.log;
  console.log = (...parts) => lines.push(parts.join(' '));

  try {
    await createClient().submitForm('/sign-in', '/sign-in', { email: accounts.jane.email, password: 'my-secret-guess-123' });
  } finally {
    console.log = originalLog;
  }

  assert.ok(lines.some((line) => line.includes('my-secret-guess-123')));
});

// ---------------------------------------------------------------------------
// Weakness 3: verbose errors (A05 Security Misconfiguration)
// ---------------------------------------------------------------------------
test('W3: a database error shows technical detail to the visitor', async () => {
  const originalError = console.error;
  console.error = () => {}; // keep the test output quiet

  try {
    const response = await createClient().submitForm('/sign-in', '/sign-in', { email: "'", password: 'x' });

    assert.strictEqual(response.status, 500);
    assert.ok(/unrecognized token|syntax error|SELECT|\.js:\d+/i.test(response.text), 'the error page should leak SQL or file details');
  } finally {
    console.error = originalError;
  }
});

// ---------------------------------------------------------------------------
// Weakness 4 and 5: weak cookie and missing security headers (A05)
// ---------------------------------------------------------------------------
test('W4: the session cookie has no HttpOnly and no SameSite setting', async () => {
  const response = await createClient().get('/sign-in');
  const cookie = response.setCookie.find((value) => value.startsWith('chamaledger_sid='));

  assert.ok(cookie);
  assert.ok(!/HttpOnly/i.test(cookie), 'script on the page can read this cookie');
  assert.ok(!/SameSite/i.test(cookie));
});

test('W5: pages carry none of the security headers', async () => {
  const response = await createClient().get('/sign-in');

  assert.strictEqual(response.headers.get('content-security-policy'), null);
  assert.strictEqual(response.headers.get('x-frame-options'), null);
  assert.strictEqual(response.headers.get('x-content-type-options'), null);
  assert.strictEqual(response.headers.get('referrer-policy'), null);
});

// ---------------------------------------------------------------------------
// Weakness 6: SQL injection (A03 Injection)
// ---------------------------------------------------------------------------
test('W6: a comment in the email box signs in as the treasurer with the wrong password', async () => {
  const response = await createClient().submitForm('/sign-in', '/sign-in', {
    email: `${accounts.treasurer.email}' --`,
    password: 'not the real password'
  });

  assert.strictEqual(response.status, 303);
  assert.strictEqual(response.location, '/dashboard');
});

test('W6: OR 1=1 signs in as the first account in the table with no valid email at all', async () => {
  const client = createClient();
  const response = await client.submitForm('/sign-in', '/sign-in', { email: "' OR 1=1 --", password: 'anything' });

  assert.strictEqual(response.status, 303);

  const session = getDatabase()
    .prepare('SELECT users.role FROM sessions JOIN users ON users.id = sessions.user_id ORDER BY sessions.created_at DESC')
    .get();
  assert.strictEqual(session.role, 'treasurer');
});

// ---------------------------------------------------------------------------
// Weakness 7: reflected XSS (A03 Injection)
// ---------------------------------------------------------------------------
const PAYLOAD = '<img src=x onerror=alert(1)>';

test('W7: text in ?notice= is handed back to the page unchanged', async () => {
  const client = await signInAs(accounts.jane);
  const response = await client.get('/contributions?notice=' + encodeURIComponent(PAYLOAD));

  assert.ok(response.text.includes(PAYLOAD));
});

test('W7: the template prints the notice as raw HTML', () => {
  const view = fs.readFileSync(path.join(__dirname, '..', 'views', 'contributions.ejs'), 'utf8');

  assert.ok(view.includes('<%- successMessage %>'));
});

// ---------------------------------------------------------------------------
// Weakness 8: DOM-based XSS (A03 Injection)
// ---------------------------------------------------------------------------
test('W8: the page script writes the address-bar hash into the page with innerHTML', () => {
  const script = fs.readFileSync(path.join(__dirname, '..', 'public', 'ledger.js'), 'utf8');
  const view = fs.readFileSync(path.join(__dirname, '..', 'views', 'contributions.ejs'), 'utf8');

  assert.ok(script.includes('window.location.hash'));
  assert.ok(script.includes('banner.innerHTML'));
  assert.ok(view.includes('<script src="/ledger.js"'));
});

// ---------------------------------------------------------------------------
// Weakness 9: stored XSS (A03 Injection)
// ---------------------------------------------------------------------------
test('W9: a member name containing HTML is saved as typed and shown to the treasurer', async () => {
  const client = createClient();
  await client.submitForm('/register', '/register', {
    fullName: PAYLOAD,
    email: 'mallory@example.com',
    password: 'a-long-test-password',
    passwordConfirmation: 'a-long-test-password'
  });

  const mallory = getDatabase().prepare('SELECT id, full_name FROM users WHERE email = ?').get('mallory@example.com');
  assert.strictEqual(mallory.full_name, PAYLOAD);

  // The treasurer records a payment for Mallory, so the name appears in the group ledger.
  runInTransaction(() => {
    insertContribution(accounts.treasurer.id, {
      memberId: mallory.id,
      amountMinor: 100000,
      paymentDate: '2026-11-25',
      period: '2026-11',
      method: 'cash',
      reference: '',
      note: ''
    });
  });

  const treasurer = await signInAs(accounts.treasurer);
  const page = await treasurer.get('/contributions');

  assert.ok(page.text.includes(PAYLOAD));
});

test('W9: the templates print member names, reasons and changes as raw HTML', () => {
  const list = fs.readFileSync(path.join(__dirname, '..', 'views', 'contributions.ejs'), 'utf8');
  const history = fs.readFileSync(path.join(__dirname, '..', 'views', 'history.ejs'), 'utf8');

  assert.ok(list.includes('<%- contribution.memberName %>'));
  assert.ok(history.includes('<%- contribution.memberName %>'));
  assert.ok(history.includes('<%- entry.reason %>'));
});
