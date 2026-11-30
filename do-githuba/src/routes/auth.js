// Logowanie i wylogowanie
// Moduł 2: konto-pułapka, limit prób z IP, pole-pułapka, CAPTCHA (wariant 7), blokada konta
const express = require('express');
const crypto = require('crypto');
const { findUserByLogin } = require('../services/users');
const { hashPassword, verifyPassword } = require('../services/passwords');
const { getNumberSetting } = require('../services/settings');
const { logEvent } = require('../services/audit');
const memoryCaptcha = require('../services/memoryCaptcha');
const protection = require('../services/loginProtection');
const { triggerHoneytoken } = require('../services/honeytoken');

const router = express.Router();

// Jeden wspólny komunikat – nie zdradza, czy login istnieje
const LOGIN_ERROR = 'Login lub hasło niepoprawne';

// Nazwa ukrytego pola-pułapki. Człowiek go nie widzi, więc zostawia puste;
// prosty bot wypełnia wszystkie pola formularza.
const HONEYPOT_FIELD = 'contact_me_by_fax_only';

// "Udawany" hash: sprawdzamy go, gdy login nie istnieje, żeby odpowiedź
// trwała tyle samo czasu (atakujący nie pozna po czasie, czy konto istnieje)
const dummyHashPromise = hashPassword(crypto.randomBytes(16).toString('hex'));

const CAPTCHA_BUTTONS = memoryCaptcha.symbolButtons();

// Formularz logowania – za każdym razem z NOWYM wyzwaniem CAPTCHA
function renderLogin(req, res, { status = 200, error = null, info = null, login = '', lock = null } = {}) {
  const captchaId = memoryCaptcha.createChallenge(req.session);
  res.set('Cache-Control', 'no-store');
  res.status(status).render('login', {
    title: 'Logowanie',
    error, info, login, lock,
    honeypotField: HONEYPOT_FIELD,
    captcha: {
      id: captchaId,
      buttons: CAPTCHA_BUTTONS,
      length: memoryCaptcha.SEQUENCE_LENGTH,
      displayMs: memoryCaptcha.DISPLAY_MS,
    },
  });
}

// Nieudana próba liczy się do limitu adresu IP (zadanie dodatkowe)
function countIpFailure(req, login) {
  const result = protection.registerIpFailure(req.ip);
  if (result.blocked) {
    logEvent(req, 'IP_BLOCKED', {
      login,
      details: `adres ${req.ip} zablokowany na 15 min po ${getNumberSetting('ip_max_failed_attempts', 20)} nieudanych próbach`,
    });
  }
}

function lockInfo(until, who) {
  return {
    until,
    text: who === 'ip'
      ? 'Zbyt wiele nieudanych prób logowania z Twojego adresu IP.'
      : 'Konto zostało czasowo zablokowane po zbyt wielu nieudanych próbach logowania.',
    remaining: protection.formatRemaining(until - Date.now()),
  };
}

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');

  let info = null;
  if (req.query.expired) info = 'Sesja wygasła z powodu bezczynności. Zaloguj się ponownie.';
  if (req.query.loggedOut) info = 'Wylogowano poprawnie.';

  renderLogin(req, res, { info });
});

// --- CAPTCHA (wariant 7): obrazek wydawany tylko raz ---
router.get('/captcha/image', (req, res) => {
  const svg = memoryCaptcha.takeChallengeImage(req.session, String(req.query.id || ''));
  res.set({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  if (!svg) return res.status(410).type('text/plain').send('Wyzwanie wygasło lub zostało już wyświetlone.');
  res.type('image/svg+xml').send(svg);
});

// Nowe wyzwanie bez przeładowania strony (przycisk "Nowy ciąg")
router.get('/captcha/new', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ id: memoryCaptcha.createChallenge(req.session) });
});

router.post('/login', async (req, res, next) => {
  try {
    const login = String(req.body.login || '').trim().slice(0, 64);
    const password = String(req.body.password || '');
    const now = Date.now();

    const user = login ? findUserByLogin(login) : undefined;

    // 1. Konto-pułapka (honeytoken) – każda próba to incydent, niezależnie od reszty
    if (user && user.is_honeytoken) {
      await verifyPassword(user.password_hash, password); // ten sam czas odpowiedzi co zwykle
      triggerHoneytoken(req, user);
      countIpFailure(req, login);
      return renderLogin(req, res, { status: 401, error: LOGIN_ERROR, login });
    }

    // 2. Blokada adresu IP (limit prób niezależny od loginu)
    const ipRemaining = protection.getIpBlockRemaining(req.ip, now);
    if (ipRemaining > 0) {
      logEvent(req, 'LOGIN_BLOCKED_IP', { login, details: `próba z zablokowanego adresu ${req.ip}` });
      return renderLogin(req, res, { status: 429, login, lock: lockInfo(now + ipRemaining, 'ip') });
    }

    // 3. Pole-pułapka (honeypot) wypełnione => bot
    if (String(req.body[HONEYPOT_FIELD] || '') !== '') {
      logEvent(req, 'BOT_HONEYPOT', {
        userId: user ? user.id : null,
        login,
        details: 'wypełnione ukryte pole formularza',
      });
      countIpFailure(req, login);
      return renderLogin(req, res, { status: 401, error: LOGIN_ERROR, login }); // botowi nie zdradzamy powodu
    }

    // 4. CAPTCHA – test pamięci (jednorazowa, z limitem czasu)
    const captcha = memoryCaptcha.verifyChallenge(req.session, String(req.body.captcha_id || ''), req.body.captcha_answer);
    if (!captcha.ok) {
      logEvent(req, 'CAPTCHA_FAILED', { userId: user ? user.id : null, login, details: captcha.reason });
      countIpFailure(req, login);
      return renderLogin(req, res, {
        status: 400,
        error: 'Ciąg symboli (CAPTCHA) nie został poprawnie odtworzony. Spróbuj ponownie z nowym ciągiem.',
        login,
      });
    }

    // 5. Konto zablokowane czasowo – hasła w ogóle nie sprawdzamy
    const lockRemaining = protection.getAccountLockRemaining(user, now);
    if (lockRemaining > 0) {
      logEvent(req, 'LOGIN_BLOCKED_ACCOUNT', { userId: user.id, login, details: 'próba w czasie blokady konta' });
      countIpFailure(req, login);
      return renderLogin(req, res, { status: 429, login, lock: lockInfo(now + lockRemaining, 'account') });
    }

    // 6. Hasło
    const hashToCheck = user ? user.password_hash : await dummyHashPromise;
    const passwordOk = await verifyPassword(hashToCheck, password);
    const otpExpired = user && user.password_is_otp && user.otp_expires_at < now;

    // Każdy rodzaj błędu -> ten sam komunikat dla użytkownika
    if (!user || !passwordOk || user.is_blocked || otpExpired) {
      let reason = 'nieistniejący login';
      if (user && !passwordOk) reason = 'błędne hasło';
      else if (user && user.is_blocked) reason = 'konto zablokowane';
      else if (user && otpExpired) reason = 'hasło jednorazowe wygasło';

      logEvent(req, 'LOGIN_FAILED', { userId: user ? user.id : null, login, details: reason });
      countIpFailure(req, login);

      // Do limitu konta liczy się tylko błędne hasło do istniejącego konta
      if (user && !passwordOk) {
        const result = protection.registerAccountFailure(user, now);
        if (result.locked) {
          logEvent(req, 'ACCOUNT_LOCKED', {
            userId: user.id,
            login: user.login,
            details: `blokada na 15 min po ${getNumberSetting('max_failed_attempts', 5)} błędnych próbach`,
          });
          return renderLogin(req, res, { status: 429, login, lock: lockInfo(result.until, 'account') });
        }
      }

      return renderLogin(req, res, { status: 401, error: LOGIN_ERROR, login });
    }

    // Udane logowanie zeruje licznik błędów konta
    protection.resetAccountFailures(user.id);

    // Czy użytkownik musi od razu zmienić hasło?
    const expiryDays = getNumberSetting('password_expiry_days', 90);
    const passwordExpired = expiryDays > 0 && now - user.password_changed_at > expiryDays * 24 * 60 * 60 * 1000;

    let mustChangeReason = null;
    if (user.password_is_otp) mustChangeReason = 'otp';
    else if (user.must_change_password) mustChangeReason = 'forced';
    else if (passwordExpired) mustChangeReason = 'expired';

    // Nowy identyfikator sesji po zalogowaniu (ochrona przed "session fixation")
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.userId = user.id;
      req.session.login = user.login;
      req.session.lastActivity = now;
      req.session.mustChangeReason = mustChangeReason;

      logEvent(req, 'LOGIN_SUCCESS', { userId: user.id, login: user.login });
      req.session.save(() => res.redirect(mustChangeReason ? '/change-password' : '/'));
    });
  } catch (err) {
    next(err);
  }
});

// Wylogowanie ręczne – sesja jest niszczona po stronie serwera
router.post('/logout', (req, res) => {
  if (req.session.userId) {
    logEvent(req, 'LOGOUT', { userId: req.session.userId, login: req.session.login });
  }
  req.session.destroy(() => {
    res.clearCookie('sid');
    res.redirect('/login?loggedOut=1');
  });
});

module.exports = router;
