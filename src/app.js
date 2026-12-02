const express = require('express');
const path = require('node:path');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, '..', 'public')));

app.get('/health', (request, response) => {
  response.type('text/plain').send('ChamaLedger is running');
});

//Temporary routes for the UI
// ---- Sample data. It is used only by these preview routes. ----
const previewMember = { fullName: 'Jane Kamau', role: 'member', roleLabel: 'Member' };
const previewTreasurer = { fullName: 'Grace Achieng', role: 'treasurer', roleLabel: 'Treasurer' };
 
const previewJaneActive = {
  id: 101, displayId: 'CL-0101', memberName: 'Jane Kamau', paymentDate: '24 Nov 2026',
  period: 'Nov 2026', methodLabel: 'Mobile money', amountText: 'KES 3,000.00',
  status: 'active', statusLabel: 'Active'
};
const previewJaneVoided = {
  id: 88, displayId: 'CL-0088', memberName: 'Jane Kamau', paymentDate: '15 Nov 2026',
  period: 'Nov 2026', methodLabel: 'Cash', amountText: 'KES 2,000.00',
  status: 'voided', statusLabel: 'Voided'
};
const previewJohnActive = {
  id: 102, displayId: 'CL-0102', memberName: 'John Mwangi', paymentDate: '24 Nov 2026',
  period: 'Nov 2026', methodLabel: 'Mobile money', amountText: 'KES 2,000.00',
  status: 'active', statusLabel: 'Active'
};
 
const previewMembersToChoose = [
  { id: 2, fullName: 'Jane Kamau' },
  { id: 3, fullName: 'John Mwangi' }
];
 
// ---- Index of the preview pages ----
app.get('/preview', (request, response) => {
  response.type('html').send(`
    <h1>ChamaLedger preview pages</h1>
    <ul>
      <li><a href="/preview/sign-in">Sign in</a> (<a href="/preview/sign-in?state=error">error</a>, <a href="/preview/sign-in?state=reset">after reset</a>)</li>
      <li><a href="/preview/register">Register</a> (<a href="/preview/register?state=errors">errors</a>)</li>
      <li><a href="/preview/forgot-password">Request password reset</a> (<a href="/preview/forgot-password?state=sent">sent</a>)</li>
      <li><a href="/preview/reset-password">Set new password</a> (<a href="/preview/reset-password?state=errors">errors</a>, <a href="/preview/reset-password?state=expired">expired link</a>)</li>
      <li><a href="/preview/dashboard/member">Member dashboard</a></li>
      <li><a href="/preview/dashboard/treasurer">Treasurer dashboard</a></li>
      <li><a href="/preview/contributions/member">Member ledger</a> (<a href="/preview/contributions/member?state=empty">empty</a>)</li>
      <li><a href="/preview/contributions/treasurer">Treasurer ledger</a></li>
      <li><a href="/preview/history">Contribution history</a></li>
      <li><a href="/preview/add">Add contribution</a> (<a href="/preview/add?state=errors">errors</a>)</li>
      <li><a href="/preview/edit">Edit contribution</a> (<a href="/preview/edit?state=errors">errors</a>)</li>
      <li><a href="/preview/void">Void contribution</a> (<a href="/preview/void?state=errors">errors</a>)</li>
      <li><a href="/preview/error">Error page</a></li>
    </ul>
  `);
});
 
// ---- Signed-out pages ----
app.get('/preview/sign-in', (request, response) => {
  const state = request.query.state;
 
  response.render('sign-in', {
    pageTitle: 'Sign in',
    errorMessage: state === 'error' ? 'Email or password is incorrect.' : undefined,
    successMessage: state === 'reset' ? 'Your password was changed. Please sign in.' : undefined,
    emailValue: state === 'error' ? 'jane@example.com' : ''
  });
});
 
app.get('/preview/register', (request, response) => {
  const showErrors = request.query.state === 'errors';
 
  response.render('register', {
    pageTitle: 'Create account',
    values: showErrors ? { fullName: '', email: 'jane@example' } : {},
    errors: showErrors
      ? {
          fullName: 'Enter your full name.',
          email: 'Enter a valid email address.',
          password: 'The password must be at least 15 characters.',
          passwordConfirmation: 'The passwords do not match.'
        }
      : {}
  });
});
 
app.get('/preview/forgot-password', (request, response) => {
  response.render('forgot-password', {
    pageTitle: 'Reset your password',
    acknowledged: request.query.state === 'sent'
  });
});
 
app.get('/preview/reset-password', (request, response) => {
  const state = request.query.state;
 
  response.render('reset-password', {
    pageTitle: 'Set a new password',
    linkIsValid: state !== 'expired',
    errors: state === 'errors'
      ? { password: 'The password must be at least 15 characters.', passwordConfirmation: 'The passwords do not match.' }
      : {}
  });
});
 
// ---- Signed-in pages ----
app.get('/preview/dashboard/:role', (request, response) => {
  const isTreasurer = request.params.role === 'treasurer';
 
  const cards = isTreasurer
    ? [
        { title: 'Record a payment', description: 'Add a contribution for a member after receiving their payment.', link: '/contributions/new' },
        { title: 'Group contributions', description: 'Find a member\'s entry, view its history, or correct or void it.', link: '/contributions' }
      ]
    : [
        { title: 'My contributions', description: 'See your payment dates, amounts and changes.', link: '/contributions' }
      ];
 
  response.render('dashboard', {
    pageTitle: 'Dashboard',
    activePage: 'dashboard',
    currentUser: isTreasurer ? previewTreasurer : previewMember,
    cards
  });
});
 
app.get('/preview/contributions/:role', (request, response) => {
  const isTreasurer = request.params.role === 'treasurer';
  const isEmpty = request.query.state === 'empty';
 
  let rows = isTreasurer ? [previewJaneActive, previewJohnActive] : [previewJaneActive, previewJaneVoided];
  let activeTotalText = isTreasurer ? 'KES 5,000.00' : 'KES 3,000.00';
 
  if (isEmpty) {
    rows = [];
    activeTotalText = 'KES 0.00';
  }
 
  response.render('contributions', {
    pageTitle: 'Contributions',
    activePage: 'history',
    currentUser: isTreasurer ? previewTreasurer : previewMember,
    contributions: rows,
    activeTotalText
  });
});
 
app.get('/preview/history', (request, response) => {
  response.render('history', {
    pageTitle: 'Contribution history',
    activePage: 'history',
    currentUser: previewTreasurer,
    contribution: { displayId: 'CL-0101', memberName: 'Jane Kamau', status: 'active', statusLabel: 'Active' },
    entries: [
      {
        actionLabel: 'Recorded', occurredAt: '24 Nov 2026, 10:15', changedByName: 'Grace Achieng', reason: '',
        changes: [
          { label: 'Amount', before: '-', after: 'KES 5,000.00' },
          { label: 'Payment date', before: '-', after: '24 Nov 2026' },
          { label: 'Period', before: '-', after: 'Nov 2026' },
          { label: 'Method', before: '-', after: 'Mobile money' }
        ]
      },
      {
        actionLabel: 'Corrected', occurredAt: '25 Nov 2026, 09:02', changedByName: 'Grace Achieng',
        reason: 'The amount was keyed in wrongly.',
        changes: [{ label: 'Amount', before: 'KES 5,000.00', after: 'KES 3,000.00' }]
      }
    ]
  });
});
 
app.get('/preview/add', (request, response) => {
  const showErrors = request.query.state === 'errors';
 
  response.render('contribution-form', {
    pageTitle: 'Add contribution',
    activePage: 'add',
    currentUser: previewTreasurer,
    mode: 'add',
    formAction: '/contributions',
    members: previewMembersToChoose,
    values: showErrors ? { memberId: '2', amount: '0', paymentDate: '2026-11-24', period: '2026-11', method: 'mobile_money' } : {},
    errors: showErrors ? { amount: 'Enter an amount from KES 0.01 to KES 1,000,000.00.' } : {}
  });
});
 
app.get('/preview/edit', (request, response) => {
  const showErrors = request.query.state === 'errors';
 
  response.render('contribution-form', {
    pageTitle: 'Edit contribution',
    activePage: 'history',
    currentUser: previewTreasurer,
    mode: 'edit',
    formAction: '/contributions/101/edit',
    displayId: 'CL-0101',
    memberName: 'Jane Kamau',
    version: 2,
    values: { amount: '3000.00', paymentDate: '2026-11-24', period: '2026-11', method: 'mobile_money', reference: 'MM123456789', note: '', reason: '' },
    errors: showErrors ? { reason: 'Enter a reason for the correction.' } : {}
  });
});
 
app.get('/preview/void', (request, response) => {
  const showErrors = request.query.state === 'errors';
 
  response.render('void', {
    pageTitle: 'Void contribution',
    activePage: 'history',
    currentUser: previewTreasurer,
    contribution: previewJaneActive,
    version: 2,
    formAction: '/contributions/101/void',
    values: {},
    errors: showErrors ? { reason: 'Enter a reason for voiding this entry.' } : {}
  });
});
 
app.get('/preview/error', (request, response) => {
  response.status(404).render('error', {
    pageTitle: 'Page not found',
    statusCode: 404,
    heading: 'Page not found',
    message: 'The page you asked for does not exist.'
  });
});

module.exports = app;
