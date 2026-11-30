// Dziennik zdarzeń bezpieczeństwa (moduł 3).
// Każdy wpis odpowiada na pytania: KTO (login, user_id), CO (event, details),
// KIEDY (ts_utc – czas UTC), SKĄD (ip) i Z JAKIM SKUTKIEM (result: SUKCES / BŁĄD).
//
// Zasady:
//  - rejestrowania nie da się wyłączyć (brak takiego ustawienia), a aplikacja
//    nie ma żadnej funkcji edycji ani usuwania wpisów,
//  - do dziennika NIGDY nie trafiają hasła (także błędne), tokeny sesji ani klucze,
//  - dane od użytkownika są oczyszczane (ochrona przed log injection),
//  - po każdym wpisie aktualizowany jest dzienny skrót SHA-256 (integralność)
//    i sprawdzane są reguły detekcji (alerty).
const { db } = require('../db/database');
const { defaultResult, SUCCESS, FAILURE } = require('./auditEvents');

const LIMITS = { login: 64, details: 500, ip: 64 };

// Ochrona przed log injection: znaki sterujące (np. nowa linia \r\n, tabulator,
// znaki ANSI) zamieniamy na widoczny zapis \n, \x1b..., żeby dane od użytkownika
// nie mogły "dopisać" fałszywego wpisu ani zmienić wyglądu dziennika.
function sanitize(value, maxLength) {
  if (value === null || value === undefined) return null;
  let text = String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (ch) => {
    if (ch === '\n') return '\\n';
    if (ch === '\r') return '\\r';
    if (ch === '\t') return '\\t';
    const code = ch.charCodeAt(0);
    return code > 0xff ? `\\u${code.toString(16).padStart(4, '0')}` : `\\x${code.toString(16).padStart(2, '0')}`;
  });
  if (text.length > maxLength) text = `${text.slice(0, maxLength)}…`;
  return text;
}

const insertStmt = db.prepare(`
  INSERT INTO audit_log (user_id, login, event, details, ip, created_at, ts_utc, result)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?)
`);

function logEvent(req, event, { userId = null, login = null, details = null, result = null } = {}) {
  const now = Date.now();
  const entry = {
    userId: userId === undefined ? null : userId,
    login: sanitize(login, LIMITS.login),
    event: sanitize(event, 64),
    details: sanitize(details, LIMITS.details),
    ip: sanitize(req ? req.ip : null, LIMITS.ip),
    createdAt: now,
    tsUtc: new Date(now).toISOString(), // czas zawsze w UTC
    result: result === FAILURE || result === SUCCESS ? result : defaultResult(event),
  };

  const info = insertStmt.run(entry.userId, entry.login, entry.event, entry.details, entry.ip,
    entry.createdAt, entry.tsUtc, entry.result);
  entry.id = Number(info.lastInsertRowid);

  // Integralność i alerty nie mogą zatrzymać zapisu do dziennika – błędy tylko wypisujemy
  try {
    require('./auditIntegrity').afterInsert(entry);
  } catch (err) {
    console.error('[DZIENNIK] Błąd aktualizacji skrótu:', err.message);
  }
  try {
    require('./alerts').checkRules(req, entry);
  } catch (err) {
    console.error('[DZIENNIK] Błąd reguł detekcji:', err.message);
  }
  return entry.id;
}

module.exports = { logEvent, sanitize };
