// Moduł 3: reguły detekcji i alerty.
// Kanał alertu (wariant 7): komunikat w panelu administratora – czerwony pasek
// na każdej stronie administratora + lista alertów z przyciskiem "Potwierdź".
// Każdy alert trafia też do dziennika zdarzeń.
const { db } = require('../db/database');

const MINUTE = 60 * 1000;

const RULES = {
  // Reguła z treści zadania: co najmniej 5 nieudanych logowań na jedno konto w 5 minut
  FAILED_LOGINS: {
    name: '≥ 5 nieudanych logowań na jedno konto w ciągu 5 minut',
    events: ['LOGIN_FAILED', 'LOGIN_BLOCKED_ACCOUNT'],
    threshold: 5,
    windowMs: 5 * MINUTE,
    logEvent: 'ALERT_FAILED_LOGINS',
  },
  // Reguła z wariantu 7: co najmniej 3 nieudane zmiany hasła w 10 minut
  PASSWORD_CHANGES: {
    name: '≥ 3 nieudane zmiany hasła w ciągu 10 minut',
    events: ['PASSWORD_CHANGE_FAILED', 'RECAPTCHA_FAILED'],
    threshold: 3,
    windowMs: 10 * MINUTE,
    logEvent: 'ALERT_PASSWORD_CHANGES',
  },
};

const RULE_NAMES = {
  FAILED_LOGINS: RULES.FAILED_LOGINS.name,
  PASSWORD_CHANGES: RULES.PASSWORD_CHANGES.name,
  INTEGRITY: 'Ingerencja w dziennik zdarzeń',
  CANARYTOKEN: 'Alert Canarytokens (webhook)',
};

function createAlert(rule, login, message) {
  const now = Date.now();
  const info = db.prepare(`
    INSERT INTO security_alerts (rule, login, message, created_at, ts_utc) VALUES (?, ?, ?, ?, ?)
  `).run(rule, login, message, now, new Date(now).toISOString());
  console.warn(`[ALERT] ${message}`);
  return Number(info.lastInsertRowid);
}

// Czy w tym oknie czasowym był już alert z tej reguły dla tego konta (bez powtórzeń)
function recentlyAlerted(rule, login, windowMs) {
  return Boolean(db.prepare(`
    SELECT 1 FROM security_alerts WHERE rule = ? AND login = ? COLLATE NOCASE AND created_at >= ?
  `).get(rule, login, Date.now() - windowMs));
}

function countEvents(rule, column, value) {
  const placeholders = rule.events.map(() => '?').join(', ');
  const collate = column === 'login' ? 'COLLATE NOCASE' : '';
  return db.prepare(`
    SELECT COUNT(*) AS n FROM audit_log
    WHERE event IN (${placeholders}) AND ${column} = ? ${collate} AND created_at >= ?
  `).get(...rule.events, value, Date.now() - rule.windowMs).n;
}

// Wywoływane przez logEvent po każdym wpisie
function checkRules(req, entry) {
  const { logEvent } = require('./audit');

  const loginRule = RULES.FAILED_LOGINS;
  if (loginRule.events.includes(entry.event) && entry.login) {
    const n = countEvents(loginRule, 'login', entry.login);
    if (n >= loginRule.threshold && !recentlyAlerted('FAILED_LOGINS', entry.login, loginRule.windowMs)) {
      const message = `${n} nieudanych logowań na konto „${entry.login}” w ciągu 5 minut (ostatnie z IP ${entry.ip}).`;
      createAlert('FAILED_LOGINS', entry.login, message);
      logEvent(req, loginRule.logEvent, { login: entry.login, details: message });
    }
  }

  const passwordRule = RULES.PASSWORD_CHANGES;
  if (passwordRule.events.includes(entry.event) && entry.userId) {
    const n = countEvents(passwordRule, 'user_id', entry.userId);
    if (n >= passwordRule.threshold && !recentlyAlerted('PASSWORD_CHANGES', entry.login, passwordRule.windowMs)) {
      const message = `${n} nieudane próby zmiany hasła przez konto „${entry.login}” w ciągu 10 minut (ostatnia z IP ${entry.ip}).`;
      createAlert('PASSWORD_CHANGES', entry.login, message);
      logEvent(req, passwordRule.logEvent, { userId: entry.userId, login: entry.login, details: message });
    }
  }
}

function listOpen() {
  return db.prepare('SELECT * FROM security_alerts WHERE acknowledged_at IS NULL ORDER BY id DESC').all();
}

function listAll(limit = 200) {
  return db.prepare('SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?').all(limit);
}

function acknowledge(id, by) {
  const alert = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(id);
  if (!alert || alert.acknowledged_at) return null;
  db.prepare('UPDATE security_alerts SET acknowledged_by = ?, acknowledged_at = ? WHERE id = ?')
    .run(by, new Date().toISOString(), id);
  return alert;
}

module.exports = { RULES, RULE_NAMES, createAlert, checkRules, listOpen, listAll, acknowledge };
