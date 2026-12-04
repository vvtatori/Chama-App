// Performance test for TC-NFR-01.1.
//
// Builds a separate performance database (20 members, 500 contributions), starts the app
// on a free local port, signs in as a member and as the treasurer, warms up each dashboard
// once, then times 30 requests to each dashboard one after another.
// Pass: at least 29 of 30 requests per dashboard finish within 1000 ms.
//
// Run from the ChamaApp folder:   node --env-file-if-exists=.env scripts/perf.js
// It never touches your normal database. It uses data/chamaledger-perf.db and rebuilds
// it on every run. Every timing is also saved to data/perf-results.csv.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

const { openDatabase, getDatabase, runInTransaction } = require('../src/db/database');
const { hashPassword } = require('../src/security');
const { insertContribution } = require('../src/contributions');
const { seedDatabase } = require('./seed');

const PERF_DB_PATH = path.join(__dirname, '..', 'data', 'chamaledger-perf.db');
const RESULTS_PATH = path.join(__dirname, '..', 'data', 'perf-results.csv');
const TOTAL_MEMBERS = 20;
const TOTAL_CONTRIBUTIONS = 500;
const REQUESTS_PER_DASHBOARD = 30;
const LIMIT_MS = 1000;
const REQUIRED_WITHIN_LIMIT = 29;

const MEMBER = { email: 'jane.kamau@example.com', password: 'jane-demo-password-1' };
const TREASURER = { email: 'grace.achieng@example.com', password: 'treasurer-demo-password' };

async function buildDataset() {
  for (const suffix of ['', '-wal', '-shm']) {
    fs.rmSync(PERF_DB_PATH + suffix, { force: true });
  }

  openDatabase(PERF_DB_PATH);
  const seeded = await seedDatabase();
  const database = getDatabase();

  // The extra members never sign in, so they share one hash to keep the setup quick.
  const sharedHash = await hashPassword('performance-member-password');
  const methods = ['cash', 'mobile_money', 'bank_transfer'];

  runInTransaction(() => {
    const insertUser = database.prepare("INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, 'member')");
    let memberCount = database.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'member'").get().n;

    for (let number = 1; memberCount < TOTAL_MEMBERS; number += 1, memberCount += 1) {
      insertUser.run(`Test Member ${number}`, `member${number}@example.com`, sharedHash);
    }

    const memberIds = database.prepare("SELECT id FROM users WHERE role = 'member' ORDER BY id").all().map((row) => row.id);
    let contributionCount = database.prepare('SELECT COUNT(*) AS n FROM contributions').get().n;

    for (let index = 0; contributionCount < TOTAL_CONTRIBUTIONS; index += 1, contributionCount += 1) {
      const month = String((index % 12) + 1).padStart(2, '0');
      insertContribution(seeded.treasurer.id, {
        memberId: memberIds[index % memberIds.length],
        amountMinor: 100000 + (index % 50) * 1000,
        paymentDate: `2026-${month}-15`,
        period: `2026-${month}`,
        method: methods[index % methods.length],
        reference: `PERF-${index + 1}`,
        note: ''
      });
    }
  });

  const count = (sql) => database.prepare(sql).get().n;
  return {
    members: count("SELECT COUNT(*) AS n FROM users WHERE role = 'member'"),
    contributions: count('SELECT COUNT(*) AS n FROM contributions')
  };
}

function readSessionCookie(response) {
  const cookie = response.headers.getSetCookie().find((value) => value.startsWith('chamaledger_sid='));
  return cookie ? cookie.split(';')[0] : null;
}

async function signIn(baseUrl, account) {
  const page = await fetch(`${baseUrl}/sign-in`);
  const html = await page.text();
  const anonymousCookie = readSessionCookie(page);
  const csrfToken = html.match(/name="csrfToken" value="([^"]+)"/)[1];

  const response = await fetch(`${baseUrl}/sign-in`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: anonymousCookie },
    body: new URLSearchParams({ csrfToken, email: account.email, password: account.password })
  });

  if (response.status !== 303) {
    throw new Error(`Sign-in failed for ${account.email} (status ${response.status}).`);
  }

  return readSessionCookie(response);
}

async function timeRequest(baseUrl, cookie) {
  const start = performance.now();
  const response = await fetch(`${baseUrl}/dashboard`, { headers: { Cookie: cookie }, redirect: 'manual' });
  await response.text(); // include the time to receive the whole page
  const elapsed = performance.now() - start;

  if (response.status !== 200) {
    throw new Error(`Dashboard returned status ${response.status}.`);
  }

  return elapsed;
}

async function measureDashboard(baseUrl, label, account) {
  const cookie = await signIn(baseUrl, account);
  await timeRequest(baseUrl, cookie); // warm-up, not counted

  const timings = [];
  for (let run = 1; run <= REQUESTS_PER_DASHBOARD; run += 1) {
    timings.push(await timeRequest(baseUrl, cookie));
  }

  const sorted = [...timings].sort((a, b) => a - b);
  const withinLimit = timings.filter((ms) => ms <= LIMIT_MS).length;

  return {
    label,
    timings,
    withinLimit,
    median: sorted[Math.floor(sorted.length / 2)],
    max: sorted[sorted.length - 1],
    passed: withinLimit >= REQUIRED_WITHIN_LIMIT
  };
}

async function main() {
  console.log('Building the performance dataset...');
  const dataset = await buildDataset();
  console.log(`Dataset: ${dataset.members} members, ${dataset.contributions} contributions\n`);

  const app = require('../src/app');
  const server = await new Promise((resolve) => {
    const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const results = [
      await measureDashboard(baseUrl, 'Member dashboard (Jane)', MEMBER),
      await measureDashboard(baseUrl, 'Treasurer dashboard (Grace)', TREASURER)
    ];

    console.log('Machine:', os.cpus()[0].model, `| ${Math.round(os.totalmem() / 1024 ** 3)} GB RAM`, `| ${os.type()} ${os.release()}`, `| Node ${process.version}`);
    console.log('Client: Node fetch, one request at a time\n');

    for (const result of results) {
      console.log(result.label);
      console.table(result.timings.map((ms, index) => ({ request: index + 1, ms: Number(ms.toFixed(1)) })));
      console.log(
        `  Within ${LIMIT_MS} ms: ${result.withinLimit}/${REQUESTS_PER_DASHBOARD}` +
          ` | median ${result.median.toFixed(1)} ms | slowest ${result.max.toFixed(1)} ms` +
          ` | ${result.passed ? 'PASS' : 'FAIL'}\n`
      );
    }

    const csvLines = ['dashboard,request,ms'];
    for (const result of results) {
      result.timings.forEach((ms, index) => csvLines.push(`${result.label},${index + 1},${ms.toFixed(1)}`));
    }
    fs.writeFileSync(RESULTS_PATH, csvLines.join('\n') + '\n');
    console.log(`Every timing saved to ${path.relative(process.cwd(), RESULTS_PATH)}`);

    console.log(results.every((result) => result.passed) ? 'TC-NFR-01.1: PASS' : 'TC-NFR-01.1: FAIL');
  } finally {
    server.close();
  }
}

main().catch((error) => {
  console.error('Performance test failed:', error.message);
  process.exit(1);
});
