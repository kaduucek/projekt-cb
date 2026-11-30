// Konfiguracja zewnętrznych usług (klucze reCAPTCHA, adres Canarytokens).
// Wartości czytamy ze zmiennych środowiskowych albo z pliku .env w głównym
// folderze projektu (format KLUCZ=wartość). Plik .env NIE trafia do repozytorium.
const fs = require('fs');
const path = require('path');

const ENV_FILE = path.join(__dirname, '..', '.env');
if (fs.existsSync(ENV_FILE)) {
  for (const line of fs.readFileSync(ENV_FILE, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (!m || line.trim().startsWith('#')) continue;
    const value = m[2].replace(/^(['"])(.*)\1$/, '$2'); // zdejmij cudzysłowy
    if (process.env[m[1]] === undefined) process.env[m[1]] = value;
  }
}

// Publiczne klucze testowe Google (zawsze przechodzą, widżet pokazuje ostrzeżenie).
// https://developers.google.com/recaptcha/docs/faq
const RECAPTCHA_TEST_SITE_KEY = '6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI';
const RECAPTCHA_TEST_SECRET = '6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe';

const provider = (process.env.HUMAN_CHECK_PROVIDER || 'recaptcha').toLowerCase();
const siteKey = process.env.HUMAN_CHECK_SITE_KEY || (provider === 'recaptcha' ? RECAPTCHA_TEST_SITE_KEY : '');
const secretKey = process.env.HUMAN_CHECK_SECRET_KEY || (provider === 'recaptcha' ? RECAPTCHA_TEST_SECRET : '');

const config = {
  humanCheck: {
    provider,                                  // 'recaptcha' albo 'turnstile'
    siteKey,
    secretKey,
    isTestKey: siteKey === RECAPTCHA_TEST_SITE_KEY,
  },
  // Adres tokenu "Web bug / URL token" z canarytokens.org – wywoływany,
  // gdy ktoś spróbuje zalogować się na konto-pułapkę.
  canaryLoginUrl: process.env.CANARY_LOGIN_URL || '',
  // Moduł 3 (zadanie dodatkowe): tajny klucz w adresie webhooka Canarytokens
  canaryWebhookSecret: process.env.CANARY_WEBHOOK_SECRET || '',
};

if (!['recaptcha', 'turnstile'].includes(provider)) {
  throw new Error(`HUMAN_CHECK_PROVIDER musi mieć wartość "recaptcha" lub "turnstile" (jest: ${provider})`);
}
if (!siteKey || !secretKey) {
  console.warn('UWAGA: brak kluczy HUMAN_CHECK_SITE_KEY / HUMAN_CHECK_SECRET_KEY – zmiana hasła nie zadziała.');
}
if (config.humanCheck.isTestKey) {
  console.warn('UWAGA: reCAPTCHA działa na kluczach TESTOWYCH Google (każdy token przechodzi). Ustaw własne klucze w .env.');
}
if (!config.canaryLoginUrl) {
  console.warn('UWAGA: brak CANARY_LOGIN_URL – konto-pułapka zapisze zdarzenie w dzienniku, ale nie wyśle alertu e-mail.');
}

module.exports = config;
