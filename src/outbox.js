const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// ChamaLedger never sends real email. A "sent" message is a small text file in the outbox
// folder, which plays the part of a test inbox. The folder is listed in .gitignore because
// the files contain working reset links.

function getOutboxFolder() {
  return path.resolve(process.env.OUTBOX_DIR || './outbox');
}

// Saves one message and returns the file path. The file name is made only from the time
// and random letters, never from anything the visitor typed, so nobody can use it to
// write outside the folder. Only the owner can read the folder and the files.
function writeOutboxMessage({ to, subject, body }) {
  const folder = getOutboxFolder();
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });

  const fileName = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}.txt`;
  const filePath = path.join(folder, fileName);
  const text = `To: ${to}\nSubject: ${subject}\n\n${body}\n`;

  fs.writeFileSync(filePath, text, { mode: 0o600, flag: 'wx' });

  return filePath;
}

module.exports = { getOutboxFolder, writeOutboxMessage };
