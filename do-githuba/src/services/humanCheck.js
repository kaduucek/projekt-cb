// Moduł 2: weryfikacja tokenu Google reCAPTCHA v2 (lub Cloudflare Turnstile)
// przy zmianie hasła. Przeglądarka dostaje token od Google po zaznaczeniu
// "Nie jestem robotem"; serwer sprawdza go, wysyłając zapytanie do Google
// razem z tajnym kluczem. Token jest jednorazowy i ważny ok. 2 minuty –
// pilnuje tego Google (kod błędu "timeout-or-duplicate").
const { humanCheck } = require('../config');

const PROVIDERS = {
  recaptcha: {
    name: 'Google reCAPTCHA v2',
    scriptUrl: 'https://www.google.com/recaptcha/api.js?hl=pl',
    widgetClass: 'g-recaptcha',
    responseField: 'g-recaptcha-response',
    verifyUrl: 'https://www.google.com/recaptcha/api/siteverify',
  },
  turnstile: {
    name: 'Cloudflare Turnstile',
    scriptUrl: 'https://challenges.cloudflare.com/turnstile/v0/api.js',
    widgetClass: 'cf-turnstile',
    responseField: 'cf-turnstile-response',
    verifyUrl: 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
  },
};

const provider = PROVIDERS[humanCheck.provider];

// Dane do szablonu (skrypt i widżet)
function widgetInfo() {
  return {
    name: provider.name,
    scriptUrl: provider.scriptUrl,
    widgetClass: provider.widgetClass,
    siteKey: humanCheck.siteKey,
    isTestKey: humanCheck.isTestKey,
  };
}

// Zwraca { ok: true } albo { ok: false, reason }
async function verifyHumanToken(req) {
  const token = String((req.body && req.body[provider.responseField]) || '');
  if (!token) return { ok: false, reason: 'brak tokenu' };
  if (token.length > 4096) return { ok: false, reason: 'nieprawidłowy token' };

  try {
    const response = await fetch(provider.verifyUrl, {
      method: 'POST',
      body: new URLSearchParams({ secret: humanCheck.secretKey, response: token, remoteip: req.ip }),
      signal: AbortSignal.timeout(8000),
    });
    const data = await response.json();
    if (data.success === true) return { ok: true };
    return { ok: false, reason: `odrzucony przez ${provider.name}: ${(data['error-codes'] || []).join(', ') || 'brak kodu'}` };
  } catch (err) {
    // Brak połączenia z Google = odrzucamy (fail closed), a nie przepuszczamy
    return { ok: false, reason: `błąd połączenia z ${provider.name}: ${err.message}` };
  }
}

module.exports = { widgetInfo, verifyHumanToken };
