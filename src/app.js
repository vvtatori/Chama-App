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
app.get('/preview/sign-in', (request, response) => {
  response.render('sign-in', { pageTitle: 'Sign in' });
});
 
app.get('/preview/dashboard/:role', (request, response) => {
  const isTreasurer = request.params.role === 'treasurer';
 
  const currentUser = {
    fullName: isTreasurer ? 'Test Treasurer' : 'Jane Wanjiru',
    role: isTreasurer ? 'treasurer' : 'member',
    roleLabel: isTreasurer ? 'Treasurer' : 'Member'
  };
 
  const cards = isTreasurer
    ? [
        { title: 'Record a payment', description: 'Add a contribution for a member.', link: '/contributions/new' },
        { title: 'Group contributions', description: 'Review every contribution and the group total.', link: '/contributions' }
      ]
    : [
        { title: 'My contributions', description: 'See your contributions and active total.', link: '/contributions' }
      ];
 
  response.render('dashboard', { pageTitle: 'Dashboard', activePage: 'dashboard', currentUser, cards });
});

module.exports = app;
