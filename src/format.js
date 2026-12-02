// Turns stored values into the text people see on screen.
// The routes call these, so the views only ever print ready-made text.

const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const METHOD_LABELS = {
  cash: 'Cash',
  mobile_money: 'Mobile money',
  bank_transfer: 'Bank transfer'
};

const STATUS_LABELS = {
  active: 'Active',
  voided: 'Voided'
};

const ROLE_LABELS = {
  member: 'Member',
  treasurer: 'Treasurer'
};

// 500050 becomes "KES 5,000.50". Money is stored as whole cents, so this is exact.
function formatKes(amountMinor) {
  const wholePart = Math.floor(amountMinor / 100);
  const centsPart = String(amountMinor % 100).padStart(2, '0');

  return 'KES ' + wholePart.toLocaleString('en-US') + '.' + centsPart;
}

// 500050 becomes "5000.50", the plain form used to fill an input box again.
function formatAmountForInput(amountMinor) {
  const wholePart = Math.floor(amountMinor / 100);
  const centsPart = String(amountMinor % 100).padStart(2, '0');

  return wholePart + '.' + centsPart;
}

// "2026-11-24" becomes "24 Nov 2026".
function formatDate(dateText) {
  const [year, month, day] = dateText.split('-');
  return Number(day) + ' ' + MONTH_NAMES[Number(month) - 1] + ' ' + year;
}

// "2026-11" becomes "Nov 2026".
function formatPeriod(periodText) {
  const [year, month] = periodText.split('-');
  return MONTH_NAMES[Number(month) - 1] + ' ' + year;
}

// "2026-11-24T10:15:30.123Z" becomes "24 Nov 2026, 10:15 UTC".
function formatTimestamp(timestampText) {
  return formatDate(timestampText.slice(0, 10)) + ', ' + timestampText.slice(11, 16) + ' UTC';
}

// The record number people see, built from the database ID: 101 becomes "CL-0101".
function formatDisplayId(contributionId) {
  return 'CL-' + String(contributionId).padStart(4, '0');
}

function methodLabel(method) {
  return METHOD_LABELS[method] || method;
}

function statusLabel(status) {
  return STATUS_LABELS[status] || status;
}

function roleLabel(role) {
  return ROLE_LABELS[role] || role;
}

module.exports = {
  formatKes,
  formatAmountForInput,
  formatDate,
  formatPeriod,
  formatTimestamp,
  formatDisplayId,
  methodLabel,
  statusLabel,
  roleLabel
};
