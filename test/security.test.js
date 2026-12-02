const test = require('node:test');
const assert = require('node:assert');

process.env.SESSION_SECRET = 'test-secret-that-is-long-enough-for-the-digest-function-1234567890';

const security = require('../src/security');

// ---- Password hashing (SR-02) ----

test('TC-SR-02: the same password hashes differently each time and never appears in the hash', async () => {
  const password = 'correct horse battery staple';
  const firstHash = await security.hashPassword(password);
  const secondHash = await security.hashPassword(password);

  assert.notStrictEqual(firstHash, secondHash);
  assert.ok(!firstHash.includes(password));
  assert.ok(firstHash.startsWith('scrypt$'));
});

test('TC-SR-02: verifyPassword accepts the right password and rejects a wrong one', async () => {
  const storedHash = await security.hashPassword('correct horse battery staple');

  assert.strictEqual(await security.verifyPassword('correct horse battery staple', storedHash), true);
  assert.strictEqual(await security.verifyPassword('correct horse battery stapl', storedHash), false);
});

test('TC-SR-02: verifyPassword returns false for a damaged or unknown hash', async () => {
  assert.strictEqual(await security.verifyPassword('anything', 'not-a-real-hash'), false);
  assert.strictEqual(await security.verifyPassword('anything', 'scrypt$x$8$1$AAAA$AAAA'), false);
  assert.strictEqual(await security.verifyPassword('anything', ''), false);
});

test('TC-SR-02: password length boundaries are 15 and 128 characters, and spaces count', () => {
  assert.ok(security.checkPassword('a'.repeat(14)));
  assert.strictEqual(security.checkPassword('a'.repeat(15)), null);
  assert.strictEqual(security.checkPassword('a'.repeat(128)), null);
  assert.ok(security.checkPassword('a'.repeat(129)));
  assert.strictEqual(security.checkPassword('a b c d e f g h i j'), null);
});

test('password pair: a mismatch is reported on the confirmation field', () => {
  const errors = security.checkPasswordPair('a'.repeat(15), 'b'.repeat(15));

  assert.ok(errors.passwordConfirmation);
  assert.strictEqual(errors.password, undefined);
  assert.deepStrictEqual(security.checkPasswordPair('a'.repeat(15), 'a'.repeat(15)), {});
});

// ---- Tokens (SR-04, SR-11) ----

test('TC-SR-11: tokens are random, long enough and different every time', () => {
  const first = security.generateToken();
  const second = security.generateToken();

  assert.notStrictEqual(first, second);
  assert.match(first, /^[A-Za-z0-9_-]{43}$/);
});

test('TC-SR-11: the digest is stable, differs from the token and is not reversible by inspection', () => {
  const token = security.generateToken();
  const digest = security.digestToken(token);

  assert.strictEqual(digest, security.digestToken(token));
  assert.notStrictEqual(digest, token);
  assert.match(digest, /^[0-9a-f]{64}$/);
});

test('tokensMatch compares tokens exactly', () => {
  assert.strictEqual(security.tokensMatch('abc', 'abc'), true);
  assert.strictEqual(security.tokensMatch('abc', 'abd'), false);
  assert.strictEqual(security.tokensMatch('abc', 'abcd'), false);
});

test('the app refuses to run without a proper session secret', () => {
  const original = process.env.SESSION_SECRET;

  try {
    process.env.SESSION_SECRET = 'too-short';
    assert.throws(() => security.requireSessionSecret(), /SESSION_SECRET/);

    process.env.SESSION_SECRET = 'replace-with-a-long-random-string';
    assert.throws(() => security.requireSessionSecret(), /SESSION_SECRET/);
  } finally {
    process.env.SESSION_SECRET = original;
  }
});

// ---- Reading input ----

test('readText turns anything that is not plain text into an empty string', () => {
  assert.strictEqual(security.readText('hello'), 'hello');
  assert.strictEqual(security.readText(['a', 'b']), '');
  assert.strictEqual(security.readText(undefined), '');
});

test('TC-FR-01: emails are trimmed and lowercased', () => {
  assert.strictEqual(security.normaliseEmail('  Jane.Kamau@Example.COM '), 'jane.kamau@example.com');
});

test('registration: an unexpected role field is rejected', () => {
  const result = security.validateRegistration({
    fullName: 'Test Person',
    email: 'test@example.com',
    password: 'a'.repeat(15),
    passwordConfirmation: 'a'.repeat(15),
    role: 'treasurer'
  });

  assert.ok(result.errors.form);
});

test('registration: a good form has no errors and gives cleaned values', () => {
  const result = security.validateRegistration({
    fullName: '  Test Person ',
    email: ' TEST@example.com ',
    password: 'a'.repeat(15),
    passwordConfirmation: 'a'.repeat(15)
  });

  assert.deepStrictEqual(result.errors, {});
  assert.strictEqual(result.cleaned.fullName, 'Test Person');
  assert.strictEqual(result.cleaned.email, 'test@example.com');
});

test('registration: each bad field gets its own message', () => {
  const result = security.validateRegistration({ fullName: '', email: 'nope', password: 'short', passwordConfirmation: '' });

  assert.ok(result.errors.fullName);
  assert.ok(result.errors.email);
  assert.ok(result.errors.password);
});

// ---- Contribution fields (SR-05) ----

test('TC-SR-05: amounts accept KES 0.01 to 1,000,000.00 with at most two decimals', () => {
  assert.strictEqual(security.parseAmountToMinor('0.01'), 1);
  assert.strictEqual(security.parseAmountToMinor('1250.50'), 125050);
  assert.strictEqual(security.parseAmountToMinor('1,250.50'), 125050);
  assert.strictEqual(security.parseAmountToMinor('1250.5'), 125050);
  assert.strictEqual(security.parseAmountToMinor('1000000.00'), 100000000);
});

test('TC-SR-05: zero, negative, too large, too precise and badly formed amounts are rejected', () => {
  for (const text of ['0', '0.00', '-5', '1000000.01', '12.345', '', 'abc', '1,2,3', '1e3', '5.']) {
    assert.strictEqual(security.parseAmountToMinor(text), null, `"${text}" should be rejected`);
  }
});

test('TC-SR-05: dates must be real calendar days and periods must be YYYY-MM', () => {
  assert.strictEqual(security.isRealDate('2026-12-01'), true);
  assert.strictEqual(security.isRealDate('2028-02-29'), true);
  assert.strictEqual(security.isRealDate('2026-02-30'), false);
  assert.strictEqual(security.isRealDate('2026-13-01'), false);
  assert.strictEqual(security.isRealDate('not-a-date'), false);

  assert.strictEqual(security.isValidPeriod('2026-11'), true);
  assert.strictEqual(security.isValidPeriod('2026-13'), false);
  assert.strictEqual(security.isValidPeriod('2026-1'), false);
});

test('TC-SR-05: a December payment can count towards November', () => {
  const result = security.validateContributionFields({
    amount: '100.00',
    paymentDate: '2026-12-01',
    period: '2026-11',
    method: 'cash'
  });

  assert.deepStrictEqual(result.errors, {});
});

test('TC-SR-05: reference and note length limits are 100 and 500 characters', () => {
  const base = { amount: '100.00', paymentDate: '2026-12-01', period: '2026-12', method: 'cash' };

  assert.deepStrictEqual(
    security.validateContributionFields({ ...base, reference: 'r'.repeat(100), note: 'n'.repeat(500) }).errors,
    {}
  );

  const tooLong = security.validateContributionFields({ ...base, reference: 'r'.repeat(101), note: 'n'.repeat(501) });
  assert.ok(tooLong.errors.reference);
  assert.ok(tooLong.errors.note);
});

test('TC-SR-05: an unlisted payment method is rejected', () => {
  const result = security.validateContributionFields({ amount: '1', paymentDate: '2026-12-01', period: '2026-12', method: 'cheque' });

  assert.ok(result.errors.method);
});

test('TC-SR-05: a reason must have real text and be 500 characters or fewer', () => {
  assert.ok(security.checkReason('', 'Reason needed.'));
  assert.ok(security.checkReason('     ', 'Reason needed.'));
  assert.strictEqual(security.checkReason('Typing mistake', 'Reason needed.'), null);
  assert.strictEqual(security.checkReason('r'.repeat(500), 'Reason needed.'), null);
  assert.ok(security.checkReason('r'.repeat(501), 'Reason needed.'));
});

test('ids from the address must be plain whole numbers above zero', () => {
  assert.strictEqual(security.parsePositiveInteger('42'), 42);
  for (const text of ['0', '-1', '4.2', 'abc', '', '1234567890', ['1']]) {
    assert.strictEqual(security.parsePositiveInteger(text), null);
  }
});
