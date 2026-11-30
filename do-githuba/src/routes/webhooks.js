// Moduł 3, zadanie dodatkowe: przyjmowanie alertów Canarytokens przez webhook.
// Canarytokens po wyzwoleniu tokenu wysyła zapytanie POST (JSON) na podany adres.
// Adres zawiera tajny klucz z pliku .env (CANARY_WEBHOOK_SECRET) – bez niego
// każdy mógłby wysyłać fałszywe alerty. Ta trasa działa bez sesji i bez CSRF,
// bo wywołuje ją serwer Canarytokens, a nie przeglądarka użytkownika.
const express = require('express');
const crypto = require('crypto');
const { canaryWebhookSecret } = require('../config');
const { logEvent } = require('../services/audit');
const alerts = require('../services/alerts');

const router = express.Router();

function secretMatches(given) {
  if (!canaryWebhookSecret) return false;
  const a = Buffer.from(String(given || ''));
  const b = Buffer.from(canaryWebhookSecret);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const pick = (obj, key) => (obj && obj[key] !== undefined && obj[key] !== null ? String(obj[key]).slice(0, 200) : '-');

router.post('/webhooks/canarytoken/:secret',
  express.json({ limit: '50kb' }),
  express.urlencoded({ extended: false, limit: '50kb' }),
  (req, res) => {
    if (!secretMatches(req.params.secret)) {
      logEvent(req, 'ACCESS_DENIED', { login: 'webhook', details: 'webhook Canarytokens: nieprawidłowy klucz w adresie' });
      return res.status(404).send('Not found');
    }

    const body = req.body || {};
    const extra = body.additional_data && typeof body.additional_data === 'object' ? body.additional_data : {};
    // manage_url celowo pomijamy – zawiera klucz do zarządzania tokenem
    const details = [
      `token: ${pick(body, 'memo')}`,
      `typ: ${pick(body, 'token_type')}`,
      `kanał: ${pick(body, 'channel')}`,
      `IP źródłowe: ${pick(body, 'src_ip')}`,
      `czas: ${pick(body, 'time')}`,
      extra.useragent ? `User-Agent: ${pick(extra, 'useragent')}` : null,
    ].filter(Boolean).join('; ');

    logEvent(req, 'CANARYTOKEN_ALERT', { login: 'canarytokens', details });
    alerts.createAlert('CANARYTOKEN', null, `Canarytokens: wyzwolono token. ${details}`);
    res.status(200).send('OK');
  });

module.exports = router;
