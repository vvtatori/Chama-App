const test = require('node:test');
const assert = require('node:assert');

const format = require('../src/format');

test('TC-NFR-06: amounts are shown in KES with two decimal places', () => {
  assert.strictEqual(format.formatKes(500000), 'KES 5,000.00');
  assert.strictEqual(format.formatKes(125050), 'KES 1,250.50');
  assert.strictEqual(format.formatKes(0), 'KES 0.00');
  assert.strictEqual(format.formatKes(1), 'KES 0.01');
  assert.strictEqual(format.formatKes(100000000), 'KES 1,000,000.00');
});

test('TC-NFR-06: whole cents add up exactly, unlike decimals', () => {
  assert.notStrictEqual(0.1 + 0.2, 0.3);
  assert.strictEqual(format.formatKes(10 + 20), 'KES 0.30');
  assert.strictEqual(format.formatKes(20), 'KES 0.20');
});

test('input amounts have no thousands separator', () => {
  assert.strictEqual(format.formatAmountForInput(300000), '3000.00');
  assert.strictEqual(format.formatAmountForInput(5), '0.05');
});

test('dates, periods and timestamps are easy to read', () => {
  assert.strictEqual(format.formatDate('2026-11-24'), '24 Nov 2026');
  assert.strictEqual(format.formatDate('2026-12-01'), '1 Dec 2026');
  assert.strictEqual(format.formatPeriod('2026-11'), 'Nov 2026');
  assert.strictEqual(format.formatTimestamp('2026-11-24T10:15:30.123Z'), '24 Nov 2026, 10:15 UTC');
});

test('record numbers, labels and roles', () => {
  assert.strictEqual(format.formatDisplayId(101), 'CL-0101');
  assert.strictEqual(format.formatDisplayId(7), 'CL-0007');
  assert.strictEqual(format.methodLabel('mobile_money'), 'Mobile money');
  assert.strictEqual(format.statusLabel('voided'), 'Voided');
  assert.strictEqual(format.roleLabel('treasurer'), 'Treasurer');
});
