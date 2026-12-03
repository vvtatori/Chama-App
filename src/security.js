const crypto = require('node:crypto');

// ---------------------------------------------------------------------------
// Password hashing  (INSECURE VERSION)
// ---------------------------------------------------------------------------
// !! DELIBERATE WEAKNESS 1 of 9: sensitive data exposure through weak password storage !!
// OWASP Top 10 (2021): A02 Cryptographic Failures. CWE-327 (broken algorithm) and CWE-759
// (hash with no salt).
//
// What is wrong here:
//   * MD5 is a fast, old hash. A modern graphics card can try billions of guesses a second.
//   * There is no salt, so the same password always gives the same hash. Two users with the
//     same password can be spotted at a glance, and ready-made "rainbow tables" of common
//     passwords work straight away.
//   * If someone copies the database file, most passwords can be cracked within minutes.
//
// The secure branch fixes this with scrypt, a random salt for every user and a high work cost.
async function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

// Returns true when the MD5 of the typed password equals the stored value.
// (The secure version also compares in constant time. This one does not.)
async function verifyPassword(password, storedHash) {
  const typedHash = crypto.createHash('md5').update(password).digest('hex');
  return typedHash === String(storedHash);
}

// Kept so the rest of the code still has the same function names. The secure version uses
// this to make "unknown email" and "wrong password" take the same time. Here it does nothing useful.
function getDummyHash() {
  return hashPassword('a password that nobody uses');
}

// ---------------------------------------------------------------------------
// Tokens (sessions, CSRF and password reset links)
// ---------------------------------------------------------------------------
const PLACEHOLDER_SECRET = 'replace-with-a-long-random-string';

// The secret comes from .env. The app refuses to start without a proper one.
function requireSessionSecret() {
  const secret = process.env.SESSION_SECRET || '';

  if (secret.length < 32 || secret === PLACEHOLDER_SECRET) {
    throw new Error('SESSION_SECRET must be set in .env to a random value of at least 32 characters.');
  }

  return secret;
}

// A random token that cannot be guessed. 32 random bytes is 43 characters of base64url.
function generateToken() {
  return crypto.randomBytes(32).toString('base64url');
}

// The database stores only this digest, never the token itself. If someone copied the
// database file, the digests would not let them sign in or use a reset link.
function digestToken(token) {
  return crypto.createHmac('sha256', requireSessionSecret()).update(token).digest('hex');
}

// Compares two tokens in constant time.
function tokensMatch(firstToken, secondToken) {
  const firstBuffer = Buffer.from(String(firstToken));
  const secondBuffer = Buffer.from(String(secondToken));

  return firstBuffer.length === secondBuffer.length && crypto.timingSafeEqual(firstBuffer, secondBuffer);
}

// ---------------------------------------------------------------------------
// Reading form input
// ---------------------------------------------------------------------------
// A form field can arrive as an array if the same name is sent twice. We only ever
// want plain text, so anything else becomes an empty string.
function readText(value) {
  return typeof value === 'string' ? value : '';
}

function normaliseEmail(value) {
  return readText(value).trim().toLowerCase();
}

// Returns a whole number above zero, or null if the text is not one.
function parsePositiveInteger(value) {
  const text = readText(value);

  if (!/^\d{1,9}$/.test(text)) {
    return null;
  }

  const number = Number(text);
  return number > 0 ? number : null;
}

// The fields each form is allowed to send. Anything else is treated as tampering.
const REGISTER_FORM_FIELDS = ['csrfToken', 'fullName', 'email', 'password', 'passwordConfirmation'];
const FORGOT_FORM_FIELDS = ['csrfToken', 'email'];
const RESET_FORM_FIELDS = ['csrfToken', 'password', 'passwordConfirmation'];
const ADD_FORM_FIELDS = ['csrfToken', 'memberId', 'amount', 'paymentDate', 'period', 'method', 'reference', 'note'];
const EDIT_FORM_FIELDS = ['csrfToken', 'version', 'amount', 'paymentDate', 'period', 'method', 'reference', 'note', 'reason'];
const VOID_FORM_FIELDS = ['csrfToken', 'version', 'reason'];

function findUnexpectedFields(body, allowedFieldNames) {
  return Object.keys(body).filter((fieldName) => !allowedFieldNames.includes(fieldName));
}

const UNEXPECTED_FIELD_MESSAGE = 'The form contained a field that is not allowed.';

// ---------------------------------------------------------------------------
// Validation. Each check returns a message when something is wrong, or null when it is fine.
// The database has its own CHECK rules as a second layer (SR-05).
// ---------------------------------------------------------------------------
const PASSWORD_MINIMUM_LENGTH = 15;
const PASSWORD_MAXIMUM_LENGTH = 128;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PAYMENT_METHODS = ['cash', 'mobile_money', 'bank_transfer'];
const MINIMUM_AMOUNT_MINOR = 1; // KES 0.01
const MAXIMUM_AMOUNT_MINOR = 100000000; // KES 1,000,000.00
const MAXIMUM_REFERENCE_LENGTH = 100;
const MAXIMUM_NOTE_LENGTH = 500;
const MAXIMUM_REASON_LENGTH = 500;

// Counts characters the way people do, so an emoji counts as one.
function countCharacters(text) {
  return Array.from(text).length;
}

function checkFullName(fullName) {
  const length = countCharacters(fullName);

  if (length === 0) {
    return 'Enter your full name.';
  }

  if (length > 100) {
    return 'The name must be 100 characters or fewer.';
  }

  return null;
}

function checkEmail(email) {
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
    return 'Enter a valid email address.';
  }

  return null;
}

// Spaces are allowed and nothing is trimmed, so a passphrase works as typed.
function checkPassword(password) {
  const length = countCharacters(password);

  if (length < PASSWORD_MINIMUM_LENGTH) {
    return 'The password must be at least 15 characters.';
  }

  if (length > PASSWORD_MAXIMUM_LENGTH) {
    return 'The password must be no more than 128 characters.';
  }

  return null;
}

// Returns an object of messages. It is empty when the password and confirmation are fine.
function checkPasswordPair(password, passwordConfirmation) {
  const errors = {};
  const passwordProblem = checkPassword(password);

  if (passwordProblem) {
    errors.password = passwordProblem;
  } else if (password !== passwordConfirmation) {
    errors.passwordConfirmation = 'The passwords do not match.';
  }

  return errors;
}

function validateRegistration(body) {
  const errors = {};

  if (findUnexpectedFields(body, REGISTER_FORM_FIELDS).length > 0) {
    errors.form = UNEXPECTED_FIELD_MESSAGE;
  }

  const fullName = readText(body.fullName).trim();
  const email = normaliseEmail(body.email);
  const password = readText(body.password);
  const passwordConfirmation = readText(body.passwordConfirmation);

  const fullNameProblem = checkFullName(fullName);
  if (fullNameProblem) {
    errors.fullName = fullNameProblem;
  }

  const emailProblem = checkEmail(email);
  if (emailProblem) {
    errors.email = emailProblem;
  }

  Object.assign(errors, checkPasswordPair(password, passwordConfirmation));

  return {
    values: { fullName, email },
    errors,
    cleaned: { fullName, email, password }
  };
}

// Turns an amount typed in KES, such as "1,250.50", into whole cents (125050).
// Returns null if it is not a valid amount. Money is never stored as a decimal number,
// because decimals cannot add up exactly (NFR-06).
function parseAmountToMinor(text) {
  if (!/^(\d{1,3}(,\d{3})+|\d+)(\.\d{1,2})?$/.test(text)) {
    return null;
  }

  const [wholePart, fractionPart = ''] = text.replace(/,/g, '').split('.');
  const amountMinor = Number(wholePart) * 100 + Number(fractionPart.padEnd(2, '0'));

  if (amountMinor < MINIMUM_AMOUNT_MINOR || amountMinor > MAXIMUM_AMOUNT_MINOR) {
    return null;
  }

  return amountMinor;
}

// True for YYYY-MM-DD only when the day really exists, so 2026-02-30 is rejected.
function isRealDate(text) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);

  if (!match) {
    return false;
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));

  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function isValidPeriod(text) {
  return /^\d{4}-(0[1-9]|1[0-2])$/.test(text);
}

// Checks the payment fields shared by the add and edit forms.
// "values" is what the user typed (so the form can show it again),
// "errors" holds one message per bad field, and "data" holds the cleaned values.
function validateContributionFields(body) {
  const values = {
    amount: readText(body.amount).trim(),
    paymentDate: readText(body.paymentDate).trim(),
    period: readText(body.period).trim(),
    method: readText(body.method).trim(),
    reference: readText(body.reference).trim(),
    note: readText(body.note).trim()
  };
  const errors = {};

  const amountMinor = parseAmountToMinor(values.amount);
  if (amountMinor === null) {
    errors.amount = 'Enter an amount from KES 0.01 to KES 1,000,000.00.';
  }

  if (!isRealDate(values.paymentDate)) {
    errors.paymentDate = 'Enter a valid payment date.';
  }

  if (!isValidPeriod(values.period)) {
    errors.period = 'Choose a valid contribution period.';
  }

  if (!PAYMENT_METHODS.includes(values.method)) {
    errors.method = 'Choose a payment method.';
  }

  if (countCharacters(values.reference) > MAXIMUM_REFERENCE_LENGTH) {
    errors.reference = 'The reference must be 100 characters or fewer.';
  }

  if (countCharacters(values.note) > MAXIMUM_NOTE_LENGTH) {
    errors.note = 'The note must be 500 characters or fewer.';
  }

  return {
    values,
    errors,
    data: {
      amountMinor,
      paymentDate: values.paymentDate,
      period: values.period,
      method: values.method,
      reference: values.reference,
      note: values.note
    }
  };
}

// A correction or a void must always come with a reason. Spaces alone do not count.
function checkReason(reason, messageWhenMissing) {
  if (reason.trim().length === 0) {
    return messageWhenMissing;
  }

  if (countCharacters(reason.trim()) > MAXIMUM_REASON_LENGTH) {
    return 'The reason must be 500 characters or fewer.';
  }

  return null;
}

module.exports = {
  hashPassword,
  verifyPassword,
  getDummyHash,
  requireSessionSecret,
  generateToken,
  digestToken,
  tokensMatch,
  readText,
  normaliseEmail,
  parsePositiveInteger,
  findUnexpectedFields,
  UNEXPECTED_FIELD_MESSAGE,
  REGISTER_FORM_FIELDS,
  FORGOT_FORM_FIELDS,
  RESET_FORM_FIELDS,
  ADD_FORM_FIELDS,
  EDIT_FORM_FIELDS,
  VOID_FORM_FIELDS,
  PAYMENT_METHODS,
  checkFullName,
  checkEmail,
  checkPassword,
  checkPasswordPair,
  validateRegistration,
  parseAmountToMinor,
  isRealDate,
  isValidPeriod,
  validateContributionFields,
  checkReason
};
