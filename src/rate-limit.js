// A small in-memory limiter that slows down repeated attempts. It remembers attempts
// for a fixed window of time, then forgets them. It lives in memory on purpose: these
// counters are short-lived and are not worth keeping across restarts (SRS data classification).
//
// Every function takes an optional "now" so the tests can move the clock forward
// without waiting 15 minutes.
function createRateLimiter(maximumAttempts, windowMilliseconds) {
  // key -> { count, windowStart }
  const entries = new Map();

  // True once the key has used up its attempts and the window has not run out yet.
  function isBlocked(key, now = Date.now()) {
    const entry = entries.get(key);

    if (!entry || now - entry.windowStart >= windowMilliseconds) {
      return false;
    }

    return entry.count >= maximumAttempts;
  }

  // Counts one attempt. A new window starts with the first attempt after the old one ends.
  function recordAttempt(key, now = Date.now()) {
    const entry = entries.get(key);

    if (!entry || now - entry.windowStart >= windowMilliseconds) {
      entries.set(key, { count: 1, windowStart: now });
      return;
    }

    entry.count += 1;
  }

  // Forgets a key, for example after a successful sign-in.
  function reset(key) {
    entries.delete(key);
  }

  // Throws away keys whose window has ended, so the map cannot grow forever.
  function sweep(now = Date.now()) {
    for (const [key, entry] of entries) {
      if (now - entry.windowStart >= windowMilliseconds) {
        entries.delete(key);
      }
    }
  }

  function clearAll() {
    entries.clear();
  }

  return { isBlocked, recordAttempt, reset, sweep, clearAll };
}

const FIFTEEN_MINUTES = 15 * 60 * 1000;

// Five failed sign-ins per email and address in 15 minutes (SR-03).
const signInLimiter = createRateLimiter(5, FIFTEEN_MINUTES);

// Five password reset requests per email and address in 15 minutes (SR-11).
const recoveryLimiter = createRateLimiter(5, FIFTEEN_MINUTES);

module.exports = {
  createRateLimiter,
  signInLimiter,
  recoveryLimiter
};
