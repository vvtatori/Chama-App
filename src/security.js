const crypto = require('node:crypto');
const { promisify } = require('node:util');

const scrypt = promisify(crypto.scrypt);

// ---------------------------------------------------------------------------
// Password hashing
// ---------------------------------------------------------------------------
// scrypt is built into Node, so there is nothing extra to install. These settings are
// one of the combinations in the OWASP Password Storage Cheat Sheet. A higher cost
// makes guessing slower for an attacker, but it also makes every sign-in slower and
// uses about 128 MB of memory for a moment. That is fine for a local prototype.
const SCRYPT_COST = 131072; // 2 to the power of 17
const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELISM = 1;
const SCRYPT_KEY_LENGTH = 64;
const SCRYPT_MAXIMUM_MEMORY = 256 * 1024 * 1024; // Node refuses to run scrypt above its default limit, so we raise it.

// Unicode normalisation makes sure the same typed password always produces the same bytes.
function normalisePassword(password) {
  return password.normalize('NFKC');
}

// Returns one text value: scrypt$cost$blockSize$parallelism$salt$hash.
// The settings are stored with the hash, so they can be changed later without
// breaking passwords that were saved with the old settings.
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derivedKey = await scrypt(normalisePassword(password), salt, SCRYPT_KEY_LENGTH, {
    N: SCRYPT_COST,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELISM,
    maxmem: SCRYPT_MAXIMUM_MEMORY
  });

  return [
    'scrypt',
    SCRYPT_COST,
    SCRYPT_BLOCK_SIZE,
    SCRYPT_PARALLELISM,
    salt.toString('base64'),
    derivedKey.toString('base64')
  ].join('$');
}

// Returns true only when the password matches the stored hash.
// Anything that looks wrong (a damaged hash, odd settings) simply returns false.
async function verifyPassword(password, storedHash) {
  const parts = String(storedHash).split('$');

  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }

  try {
    const cost = Number(parts[1]);
    const blockSize = Number(parts[2]);
    const parallelism = Number(parts[3]);
    const salt = Buffer.from(parts[4], 'base64');
    const expectedKey = Buffer.from(parts[5], 'base64');

    const actualKey = await scrypt(normalisePassword(password), salt, expectedKey.length, {
      N: cost,
      r: blockSize,
      p: parallelism,
      maxmem: SCRYPT_MAXIMUM_MEMORY
    });

    // timingSafeEqual takes the same time however many bytes match, so it does not leak how close a guess was.
    return crypto.timingSafeEqual(actualKey, expectedKey);
  } catch (error) {
    return false;
  }
}

// When someone signs in with an email that has no account, we still run one hash
// check against this made-up hash. That way a wrong email and a wrong password take
// about the same time, and the response time does not reveal which emails exist.
let dummyHashPromise = null;

function getDummyHash() {
  if (dummyHashPromise === null) {
    dummyHashPromise = hashPassword('a password that nobody uses');
  }

  return dummyHashPromise;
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
