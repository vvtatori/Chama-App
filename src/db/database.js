const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const schemaFilePath = path.join(__dirname, 'schema.sql');

let database = null;
let openedDatabasePath = null;
let transactionIsOpen = false;

// Opens the SQLite file (creating the folder and file if needed), turns on foreign
// keys and applies the schema. Calling it again with the same path returns the same
// connection. Calling it with a different path is a mistake, so it throws.
function openDatabase(databasePath) {
  if (database !== null) {
    if (databasePath !== openedDatabasePath) {
      throw new Error(
        `The database is already open at ${openedDatabasePath}. Call closeDatabase first.`
      );
    }

    return database;
  }

  if (databasePath !== ':memory:') {
    fs.mkdirSync(path.dirname(databasePath), { recursive: true });
  }

  const newDatabase = new DatabaseSync(databasePath);

  try {
    // SQLite only enforces foreign keys when this is switched on for the connection.
    newDatabase.exec('PRAGMA foreign_keys = ON');
    applySchema(newDatabase);
  } catch (error) {
    // Do not keep a half-prepared connection. The next call starts again.
    newDatabase.close();
    throw error;
  }

  database = newDatabase;
  openedDatabasePath = databasePath;

  return database;
}

// Runs schema.sql inside one transaction. Every statement uses IF NOT EXISTS, so it is
// safe on every start. It does not migrate old tables: if schema.sql changes, delete
// data/chamaledger.db and start again.
function applySchema(databaseConnection) {
  const schemaSql = fs.readFileSync(schemaFilePath, 'utf8');

  databaseConnection.exec('BEGIN');

  try {
    databaseConnection.exec(schemaSql);
    databaseConnection.exec('COMMIT');
  } catch (error) {
    databaseConnection.exec('ROLLBACK');
    throw error;
  }
}

// Returns the open connection. Routes and services call this to run queries.
function getDatabase() {
  if (database === null) {
    throw new Error('The database has not been opened. Call openDatabase first.');
  }

  return database;
}

// Runs the given function inside one transaction.
// If the function finishes, everything is committed together.
// If the function throws, everything is rolled back and the error is passed on.
// The driver is synchronous, so the function must not be async.
function runInTransaction(work) {
  const databaseConnection = getDatabase();

  if (transactionIsOpen) {
    throw new Error('A transaction is already open.');
  }

  // BEGIN IMMEDIATE takes the write lock at the start, so the version check and the
  // update inside the work function cannot be interrupted by another writer.
  databaseConnection.exec('BEGIN IMMEDIATE');
  transactionIsOpen = true;

  try {
    const result = work();

    // An async function returns a promise straight away, before its work has finished.
    // Committing then would save half-finished work, so refuse it.
    if (result !== null && result !== undefined && typeof result.then === 'function') {
      throw new Error('runInTransaction cannot run async work. Remove async and await.');
    }

    databaseConnection.exec('COMMIT');
    return result;
  } catch (error) {
    databaseConnection.exec('ROLLBACK');
    throw error;
  } finally {
    transactionIsOpen = false;
  }
}

// Closes the connection. Used by tests so each test can start from a fresh database.
function closeDatabase() {
  if (database !== null) {
    database.close();
    database = null;
    openedDatabasePath = null;
    transactionIsOpen = false;
  }
}

module.exports = {
  openDatabase,
  getDatabase,
  runInTransaction,
  closeDatabase
};
