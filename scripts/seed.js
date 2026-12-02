const { openDatabase, getDatabase, runInTransaction } = require('../src/db/database');
const { hashPassword } = require('../src/security');
const { insertContribution } = require('../src/contributions');

// Fictional accounts for the demo and the tests. Every name, email and amount is made up.
// The passwords are long enough to meet the 15 character rule.
const demoAccounts = [
  { key: 'treasurer', fullName: 'Grace Achieng', email: 'grace.achieng@example.com', password: 'treasurer-demo-password', role: 'treasurer' },
  { key: 'jane', fullName: 'Jane Kamau', email: 'jane.kamau@example.com', password: 'jane-demo-password-1', role: 'member' },
  { key: 'john', fullName: 'John Mwangi', email: 'john.mwangi@example.com', password: 'john-demo-password-1', role: 'member' }
];

// Hashing is slow on purpose, so each demo password is hashed once and then reused.
// This keeps the test suite quick when it resets the database before every test.
const passwordHashCache = new Map();

async function getPasswordHash(account) {
  if (!passwordHashCache.has(account.email)) {
    passwordHashCache.set(account.email, await hashPassword(account.password));
  }

  return passwordHashCache.get(account.email);
}

// Removes every row from every table, children before parents so the foreign keys are happy.
function clearAllTables(database) {
  const tableNames = ['audit_events', 'contribution_history', 'contributions', 'sessions', 'reset_tokens', 'users'];

  for (const tableName of tableNames) {
    database.exec(`DELETE FROM ${tableName}`);
  }

  // Start the ID numbers from 1 again, so the fixtures always get the same IDs.
  database.exec('DELETE FROM sqlite_sequence');
}

// Creates the treasurer, Jane (KES 5,000.00) and John (KES 2,000.00).
// If the database already has users it does nothing, so running it twice is safe.
// Pass { reset: true } to wipe everything and start again.
// Returns the accounts with their IDs and demo passwords.
async function seedDatabase(options = {}) {
  const database = getDatabase();

  if (options.reset) {
    clearAllTables(database);
  }

  const existingUsers = database.prepare('SELECT COUNT(*) AS total FROM users').get().total;
  if (existingUsers > 0) {
    return { alreadySeeded: true };
  }

  const passwordHashes = [];
  for (const account of demoAccounts) {
    passwordHashes.push(await getPasswordHash(account));
  }

  const seeded = { alreadySeeded: false };

  // Users and the first two contributions go in together, so a half-finished seed cannot happen.
  runInTransaction(() => {
    const insertUser = database.prepare('INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)');

    demoAccounts.forEach((account, index) => {
      const result = insertUser.run(account.fullName, account.email, passwordHashes[index], account.role);
      seeded[account.key] = { ...account, id: Number(result.lastInsertRowid) };
    });

    insertContribution(seeded.treasurer.id, {
      memberId: seeded.jane.id,
      amountMinor: 500000,
      paymentDate: '2026-11-24',
      period: '2026-11',
      method: 'mobile_money',
      reference: 'MM100001',
      note: ''
    });

    insertContribution(seeded.treasurer.id, {
      memberId: seeded.john.id,
      amountMinor: 200000,
      paymentDate: '2026-11-24',
      period: '2026-11',
      method: 'cash',
      reference: '',
      note: ''
    });
  });

  return seeded;
}

async function main() {
  openDatabase(process.env.DB_PATH || './data/chamaledger.db');

  const result = await seedDatabase({ reset: process.argv.includes('--reset') });

  if (result.alreadySeeded) {
    console.log('The database already has accounts, so nothing was added. Use --reset to start again.');
    return;
  }

  console.log('Demo data created. These accounts are fictional:');
  for (const account of demoAccounts) {
    console.log(`  ${account.role.padEnd(9)} ${account.email}  password: ${account.password}`);
  }
}

// Only run when started from the command line. The tests import seedDatabase instead.
if (require.main === module) {
  main().catch((error) => {
    console.error('Seeding failed:', error.message);
    process.exit(1);
  });
}

module.exports = { seedDatabase };
