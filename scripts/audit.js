const { DatabaseSync } = require('node:sqlite');

// Reads the audit log and prints a short report with alerts (FR-11, SR-10).
//
//   node scripts/audit.js                       last 24 hours of data/chamaledger.db
//   node scripts/audit.js --hours 6             last 6 hours
//   node scripts/audit.js --db path/to/file.db  a different database file
//
// The database is opened read-only, so the report can never change the log.
// Every number comes from the audit_events table. Emails and passwords are never in it,
// so they cannot appear in the report either.

// When any of these numbers is reached inside the time window, an alert is raised.
const ALERT_LIMITS = {
  failedSignInsForOneAccount: 5, // the same account, a guess at its password
  failedSignInsForUnknownAccounts: 10, // many wrong emails, a guess at who has an account
  deniedActionsForOneUser: 3, // one signed-in user pushing at pages or records they may not use
  rejectedActionsForOneUser: 5 // one signed-in user sending a lot of bad forms
};

// Counts events for one action and outcome in the window.
function countEvents(database, sinceText, action, outcome) {
  return database
    .prepare('SELECT COUNT(*) AS total FROM audit_events WHERE occurred_at >= ? AND action = ? AND outcome = ?')
    .get(sinceText, action, outcome).total;
}

// Builds the report for every event from "sinceText" (an ISO time) until now.
function buildReport(database, sinceText) {
  const counts = database
    .prepare(
      `SELECT action, outcome, COUNT(*) AS total
       FROM audit_events WHERE occurred_at >= ?
       GROUP BY action, outcome ORDER BY action, outcome`
    )
    .all(sinceText);

  const alerts = [];

  // Many failed sign-ins for the same account.
  const failedByAccount = database
    .prepare(
      `SELECT affected_user_id AS userId, COUNT(*) AS total
       FROM audit_events
       WHERE occurred_at >= ? AND action = 'sign-in' AND outcome = 'failure' AND affected_user_id IS NOT NULL
       GROUP BY affected_user_id HAVING COUNT(*) >= ?`
    )
    .all(sinceText, ALERT_LIMITS.failedSignInsForOneAccount);

  for (const row of failedByAccount) {
    alerts.push(`${row.total} failed sign-ins for account #${row.userId}: possible password guessing.`);
  }

  // Many failed sign-ins for emails that have no account.
  const unknownFailures = database
    .prepare(
      `SELECT COUNT(*) AS total FROM audit_events
       WHERE occurred_at >= ? AND action = 'sign-in' AND outcome = 'failure' AND affected_user_id IS NULL`
    )
    .get(sinceText).total;

  if (unknownFailures >= ALERT_LIMITS.failedSignInsForUnknownAccounts) {
    alerts.push(`${unknownFailures} failed sign-ins for emails with no account: possible account hunting.`);
  }

  // Sign-in or reset requests that were stopped by the rate limit.
  const signInBlocks = countEvents(database, sinceText, 'sign-in', 'denied');
  if (signInBlocks > 0) {
    alerts.push(`${signInBlocks} sign-in attempt(s) were blocked by the rate limit.`);
  }

  const resetBlocks = countEvents(database, sinceText, 'password-reset-request', 'denied');
  if (resetBlocks > 0) {
    alerts.push(`${resetBlocks} password reset request(s) were blocked by the rate limit.`);
  }

  // One signed-in user hitting "denied" again and again: a member trying treasurer pages
  // or other members' records (SR-01).
  const deniedByUser = database
    .prepare(
      `SELECT actor_user_id AS userId, COUNT(*) AS total
       FROM audit_events
       WHERE occurred_at >= ? AND outcome = 'denied' AND actor_user_id IS NOT NULL
         AND action IN ('access', 'contribution-read')
       GROUP BY actor_user_id HAVING COUNT(*) >= ?`
    )
    .all(sinceText, ALERT_LIMITS.deniedActionsForOneUser);

  for (const row of deniedByUser) {
    alerts.push(`${row.total} denied requests from user #${row.userId}: possible probing of pages or records.`);
  }

  // One user sending many forms that were rejected, for example edited form fields.
  const rejectedByUser = database
    .prepare(
      `SELECT actor_user_id AS userId, COUNT(*) AS total
       FROM audit_events
       WHERE occurred_at >= ? AND outcome = 'rejected' AND actor_user_id IS NOT NULL
       GROUP BY actor_user_id HAVING COUNT(*) >= ?`
    )
    .all(sinceText, ALERT_LIMITS.rejectedActionsForOneUser);

  for (const row of rejectedByUser) {
    alerts.push(`${row.total} rejected forms from user #${row.userId}: possible tampering with form fields.`);
  }

  // The app itself recording a problem, for example it could not write a message.
  const failedOtherThanSignIn = database
    .prepare(
      `SELECT action, target, COUNT(*) AS total FROM audit_events
       WHERE occurred_at >= ? AND outcome = 'failure' AND action <> 'sign-in'
       GROUP BY action, target`
    )
    .all(sinceText);

  for (const row of failedOtherThanSignIn) {
    alerts.push(`${row.total} failure(s) of "${row.action}" (${row.target}): check the server log.`);
  }

  return { sinceText, counts, alerts };
}

// Turns the report into the text that is printed.
function formatReport(report) {
  const lines = [`ChamaLedger audit report, events since ${report.sinceText}`, ''];

  if (report.counts.length === 0) {
    lines.push('No events in this period.');
  } else {
    lines.push('Events by action and outcome');
    for (const row of report.counts) {
      lines.push(`  ${row.action.padEnd(24)} ${row.outcome.padEnd(9)} ${row.total}`);
    }
  }

  lines.push('', report.alerts.length === 0 ? 'Alerts: none' : `Alerts: ${report.alerts.length}`);
  for (const alert of report.alerts) {
    lines.push(`  ! ${alert}`);
  }

  return lines.join('\n');
}

// Reads the options typed after "node scripts/audit.js".
function readOptions(argumentList) {
  const options = { hours: 24, databasePath: process.env.DB_PATH || './data/chamaledger.db' };

  for (let index = 0; index < argumentList.length; index += 1) {
    const argument = argumentList[index];

    if (argument === '--hours') {
      options.hours = Number(argumentList[index + 1]);
      index += 1;
    } else if (argument === '--db') {
      options.databasePath = argumentList[index + 1];
      index += 1;
    } else {
      throw new Error(`Unknown option: ${argument}`);
    }
  }

  if (!Number.isFinite(options.hours) || options.hours <= 0 || options.hours > 24 * 365) {
    throw new Error('--hours must be a number above 0 and no more than 8760.');
  }

  if (!options.databasePath) {
    throw new Error('--db needs a file path.');
  }

  return options;
}

function main() {
  try {
    const options = readOptions(process.argv.slice(2));
    const sinceText = new Date(Date.now() - options.hours * 60 * 60 * 1000).toISOString();
    const database = new DatabaseSync(options.databasePath, { readOnly: true });

    console.log(formatReport(buildReport(database, sinceText)));
    database.close();
  } catch (error) {
    console.error('Could not build the report:', error.message);
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main();
}

module.exports = { ALERT_LIMITS, buildReport, formatReport, readOptions };
