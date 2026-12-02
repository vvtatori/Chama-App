const test = require('node:test');
const assert = require('node:assert');

const { createRateLimiter } = require('../src/rate-limit');

const FIFTEEN_MINUTES = 15 * 60 * 1000;
const START = 1000000;

test('TC-SR-03: the sixth attempt in the window is blocked', () => {
  const limiter = createRateLimiter(5, FIFTEEN_MINUTES);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.strictEqual(limiter.isBlocked('jane|127.0.0.1', START), false);
    limiter.recordAttempt('jane|127.0.0.1', START);
  }

  assert.strictEqual(limiter.isBlocked('jane|127.0.0.1', START + 1000), true);
});

test('TC-SR-03: other emails and addresses are not affected', () => {
  const limiter = createRateLimiter(5, FIFTEEN_MINUTES);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    limiter.recordAttempt('jane|127.0.0.1', START);
  }

  assert.strictEqual(limiter.isBlocked('john|127.0.0.1', START), false);
  assert.strictEqual(limiter.isBlocked('jane|10.0.0.9', START), false);
});

test('TC-SR-03: advancing the clock past the window lets the key try again', () => {
  const limiter = createRateLimiter(5, FIFTEEN_MINUTES);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    limiter.recordAttempt('jane|127.0.0.1', START);
  }

  assert.strictEqual(limiter.isBlocked('jane|127.0.0.1', START + FIFTEEN_MINUTES - 1), true);
  assert.strictEqual(limiter.isBlocked('jane|127.0.0.1', START + FIFTEEN_MINUTES), false);

  // The first attempt after the window starts a fresh count.
  limiter.recordAttempt('jane|127.0.0.1', START + FIFTEEN_MINUTES);
  assert.strictEqual(limiter.isBlocked('jane|127.0.0.1', START + FIFTEEN_MINUTES), false);
});

test('reset forgets a key, and sweep removes finished windows', () => {
  const limiter = createRateLimiter(2, FIFTEEN_MINUTES);

  limiter.recordAttempt('a', START);
  limiter.recordAttempt('a', START);
  assert.strictEqual(limiter.isBlocked('a', START), true);

  limiter.reset('a');
  assert.strictEqual(limiter.isBlocked('a', START), false);

  limiter.recordAttempt('b', START);
  limiter.recordAttempt('b', START);
  limiter.sweep(START + FIFTEEN_MINUTES + 1);
  assert.strictEqual(limiter.isBlocked('b', START + 1), false);
});
