// Moduł 2: konto-pułapka (honeytoken).
// Nikt uprawniony nie loguje się na to konto, więc każda próba = incydent.
// Zapisujemy zdarzenie w dzienniku i wywołujemy adres tokenu z canarytokens.org,
// który wysyła alert e-mailem.
const { canaryLoginUrl } = require('../config');
const { logEvent } = require('./audit');

// Bot może próbować tysiące razy – alert e-mail wysyłamy najwyżej raz na 10 minut
// z jednego adresu IP (w dzienniku zapisujemy każdą próbę).
const ALERT_THROTTLE_MS = 10 * 60 * 1000;
const lastAlert = new Map(); // ip -> czas ostatniego alertu

function triggerHoneytoken(req, user) {
  const ip = req.ip;
  const userAgent = String(req.get('user-agent') || '-').slice(0, 200);

  logEvent(req, 'HONEYTOKEN_TRIGGERED', {
    userId: user.id,
    login: user.login,
    details: `próba logowania na konto-pułapkę, User-Agent: ${userAgent}`,
  });

  const now = Date.now();
  if (now - (lastAlert.get(ip) || 0) < ALERT_THROTTLE_MS) return;
  lastAlert.set(ip, now);

  if (!canaryLoginUrl) {
    console.warn(`[HONEYTOKEN] Próba logowania na "${user.login}" z ${ip} – brak CANARY_LOGIN_URL, alert nie wysłany.`);
    return;
  }

  // Canarytokens pokazuje w alercie nagłówek User-Agent – przekazujemy w nim
  // dane atakującego (adres IP widziany przez nasz serwer i użyty login).
  fetch(canaryLoginUrl, {
    headers: { 'User-Agent': `SystemCB-honeytoken login=${user.login} attacker_ip=${ip} ua=${userAgent}` },
    signal: AbortSignal.timeout(5000),
  })
    .then(() => console.warn(`[HONEYTOKEN] Alert Canarytokens wysłany (login "${user.login}", IP ${ip}).`))
    .catch((err) => console.error('[HONEYTOKEN] Nie udało się wywołać Canarytokens:', err.message));
}

module.exports = { triggerHoneytoken };
