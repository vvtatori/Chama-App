# ChamaApp

ChamaApp is a local contribution ledger for a Kenyan savings group (_chama_). Members can view their own contributions, active total and change history. The treasurer records payments received outside the app and can correct or void entries with a reason. The ledger preserves the history of each change.

## Branches

| Branch     | Purpose                                                                                   |
| ---------- | ----------------------------------------------------------------------------------------- |
| `main`     | Secure release branch                                                                     |
| `secure`   | Secure implementation and development history                                             |
| `insecure` | Local assessment comparison. Use fictional data and keep the server bound to `127.0.0.1`. |

Use the repository's **Issues** and **Projects** tabs for planning and progress.

## Run locally

Use **Node.js 22.14.0 or a newer Node.js 22 patch**, npm and Git. The app uses Express, EJS and Node's built-in SQLite module.

```bash
git clone https://github.com/vvtatori/Chama-App.git
cd Chama-App
git switch secure
npm ci
```

Choose the branch you want before installing dependencies. For the assessment comparison, select `insecure` and use a separate database and outbox as shown below.

1. Copy `.env.example` to `.env`. Use `cp .env.example .env` in Git Bash or `Copy-Item .env.example .env` in PowerShell. If you already have a local `.env`, edit that file directly.
2. Run the command below and paste the output as `SESSION_SECRET` in `.env`. Keep `.env`, database files and outbox messages out of Git.

   ```bash
   node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
   ```

3. Run `npm run seed`, then `npm start`. Open [http://127.0.0.1:3000](http://127.0.0.1:3000). Press **Ctrl+C** to stop the server.

### Configuration

| Variable         | Default                   | Purpose                                 |
| ---------------- | ------------------------- | --------------------------------------- |
| `SESSION_SECRET` | Required                  | Random secret of at least 32 characters |
| `PORT`           | `3000`                    | Local HTTP port                         |
| `DB_PATH`        | `./data/chamaledger.db`   | SQLite database file                    |
| `OUTBOX_DIR`     | `./outbox`                | Local password reset inbox              |
| `APP_BASE_URL`   | `http://127.0.0.1:<PORT>` | Base URL used in reset links            |

The schema is applied automatically. Use a fresh database path to reseed demo data if a database already contains users. For the `insecure` branch, stop the server, switch branches and set `DB_PATH=./data/chamaledger-insecure.db` and `OUTBOX_DIR=./outbox/insecure` in `.env` before seeding. Restore your secure paths when switching back. The two versions use different password formats.

## Demo accounts

All accounts and contributions are fictional.

| Role      | Email                       | Demo password             |
| --------- | --------------------------- | ------------------------- |
| Treasurer | `grace.achieng@example.com` | `treasurer-demo-password` |
| Member    | `jane.kamau@example.com`    | `jane-demo-password-1`    |
| Member    | `john.mwangi@example.com`   | `john-demo-password-1`    |

Sign in as Jane to review her records, then sign in as Grace to record, correct or void a contribution. Open its history to see the changes. Voided entries are excluded from active totals.

For password recovery, choose **Forgot password** and open the newest message in the configured outbox. The link expires after 15 minutes and can be used once. New passwords must be at least 15 characters.

## Tests and audit review

- Run `npm test` to execute the automated tests against a temporary database. The secure version is expected to pass its suite. The assessment branch can fail checks for protections that differ between the versions.
- Run `npm run audit` for a read-only audit report covering the last 24 hours. Use `npm run audit -- --hours 6` for a shorter window or `npm run audit -- --db path/to/file.db` to select a database.
- See the project report for the requirements, security discussion and test evidence.

## Source layout

| Path                | Contents                                                                     |
| ------------------- | ---------------------------------------------------------------------------- |
| `src/`              | Server, account and ledger routes, session and recovery logic, audit logging |
| `src/db/`           | SQLite schema, connection and transaction handling                           |
| `views/`, `public/` | EJS templates and browser assets                                             |
| `scripts/`, `test/` | Demo seed, audit command and automated tests                                 |
