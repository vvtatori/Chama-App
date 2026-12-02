const app = require('./app');
const { openDatabase } = require('./db/database');

const port = Number.parseInt(process.env.PORT || '3000', 10);
const databasePath = process.env.DB_PATH || './data/chamaledger.db';

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('PORT must be a whole number from 1 to 65535.');
  process.exit(1);
}

openDatabase(databasePath);

app.listen(port, '127.0.0.1', () => {
  console.log(`ChamaLedger listening on http://127.0.0.1:${port}`);
});
