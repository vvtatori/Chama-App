const app = require('./app');
const { openDatabase } = require('./db/database');
const { requireSessionSecret } = require('./security');
const { removeExpiredRecords } = require('./maintenance');

const port = Number.parseInt(process.env.PORT || '3000', 10);
const databasePath = process.env.DB_PATH || './data/chamaledger.db';

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('PORT must be a whole number from 1 to 65535.');
  process.exit(1);
}

// Fail fast: without a proper secret the app must not start.
try {
  requireSessionSecret();
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

openDatabase(databasePath);

// Every ten minutes, remove expired sessions and reset links. unref() lets the program
// exit normally if nothing else is running.
const cleanupTimer = setInterval(removeExpiredRecords, 10 * 60 * 1000);
cleanupTimer.unref();

app.listen(port, '127.0.0.1', () => {
  console.log(`ChamaLedger listening on http://127.0.0.1:${port}`);
});
