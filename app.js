const express = require('express');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');

const app = express();
const isVulnerable = process.env.VULNERABLE === '1';

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.set('view engine', 'ejs');

let user = {
  id: 1,
  email: 'user@example.com'
};

const refererOriginCheck = (req, res, next) => {
  if (req.method !== 'POST' && req.method !== 'PUT' && req.method !== 'PATCH' && req.method !== 'DELETE') return next();
  const referer = req.get('Referer');
  const origin = req.get('Origin');
  const allowed = `http://localhost:3000`;
  const ok = (referer && referer.startsWith(allowed)) || (origin && origin === allowed);
  if (!ok) return res.status(403).send('Invalid Referer/Origin');
  next();
};

if (!isVulnerable) {
  const csrfProtection = csrf({ cookie: true });
  app.use(csrfProtection);
  app.use(refererOriginCheck);
}

app.get('/', (req, res) => {
  const data = { email: user.email };
  if (!isVulnerable) data.csrfToken = req.csrfToken();
  res.render('profile', data);
});

app.post('/update-email', (req, res) => {
  user.email = req.body.email;
  res.redirect('/');
});

app.listen(3000, () => console.log('Сервер запущен на http://localhost:3000'));
