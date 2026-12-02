const test = require('node:test');
const assert = require('node:assert');
const app = require('../src/app');

let server;
let baseUrl;

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => {
  server.close();
});

test('health route reports the app is running', async () => {
  const response = await fetch(`${baseUrl}/health`);
  const body = await response.text();

  assert.strictEqual(response.status, 200);
  assert.strictEqual(body, 'ChamaLedger is running');
});

test('an unknown route returns 404', async () => {
  const response = await fetch(`${baseUrl}/no-such-page`);

  assert.strictEqual(response.status, 404);
});
