// Moduł 2: limit błędnych logowań
//  - na konto: po N błędach (ustawienie administratora) konto blokuje się na 15 minut,
//  - na adres IP (zadanie dodatkowe): po M błędach z jednego IP, niezależnie od loginu,
//    adres jest blokowany na 15 minut – to chroni przed password spraying.
const { db } = require('../db/database');
const { getNumberSetting } = require('./settings');

const LOCK_MS = 15 * 60 * 1000;      // czas blokady konta i IP
const IP_WINDOW_MS = 15 * 60 * 1000; // okno, w którym liczymy błędy z jednego IP

// ===================== KONTO =====================

// Ile milisekund blokady zostało (0 = konto nie jest zablokowane czasowo)
function getAccountLockRemaining(user, now = Date.now()) {
  return user && user.locked_until && user.locked_until > now ? user.locked_until - now : 0;
}

// Zapisuje błędne logowanie. Zwraca { locked: true, until } gdy właśnie założono blokadę.
function registerAccountFailure(user, now = Date.now()) {
  const max = getNumberSetting('max_failed_attempts', 5);
  const failures = (user.failed_attempts || 0) + 1;

  if (failures >= max) {
    const until = now + LOCK_MS;
    db.prepare('UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?').run(until, user.id);
    return { locked: true, until };
  }
  db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(failures, user.id);
  return { locked: false, attemptsLeft: max - failures };
}

// Udane logowanie zeruje licznik
function resetAccountFailures(userId) {
  db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(userId);
}

// Administrator zdejmuje blokadę czasową
function unlockAccount(userId) {
  resetAccountFailures(userId);
}

// ===================== ADRES IP =====================

function getIpBlockRemaining(ip, now = Date.now()) {
  const row = db.prepare('SELECT blocked_until FROM ip_login_failures WHERE ip = ?').get(ip);
  return row && row.blocked_until && row.blocked_until > now ? row.blocked_until - now : 0;
}

// Zapisuje nieudaną próbę z danego IP. Zwraca { blocked: true, until } gdy właśnie zablokowano IP.
// Ustawienie 0 wyłącza limit IP.
function registerIpFailure(ip, now = Date.now()) {
  const max = getNumberSetting('ip_max_failed_attempts', 20);
  if (max <= 0 || !ip) return { blocked: false };

  const row = db.prepare('SELECT * FROM ip_login_failures WHERE ip = ?').get(ip);
  let failures = 1;
  let windowStart = now;
  if (row && now - row.window_start <= IP_WINDOW_MS) {
    failures = row.failures + 1;
    windowStart = row.window_start;
  }

  if (failures >= max) {
    const until = now + LOCK_MS;
    db.prepare(`
      INSERT INTO ip_login_failures (ip, failures, window_start, blocked_until) VALUES (?, 0, ?, ?)
      ON CONFLICT(ip) DO UPDATE SET failures = 0, window_start = excluded.window_start,
                                    blocked_until = excluded.blocked_until
    `).run(ip, now, until);
    return { blocked: true, until };
  }

  db.prepare(`
    INSERT INTO ip_login_failures (ip, failures, window_start, blocked_until) VALUES (?, ?, ?, NULL)
    ON CONFLICT(ip) DO UPDATE SET failures = excluded.failures, window_start = excluded.window_start
  `).run(ip, failures, windowStart);
  return { blocked: false };
}

function listIpBlocks(now = Date.now()) {
  return db.prepare('SELECT ip, blocked_until FROM ip_login_failures WHERE blocked_until > ? ORDER BY blocked_until DESC')
    .all(now);
}

function clearIpBlock(ip) {
  db.prepare('DELETE FROM ip_login_failures WHERE ip = ?').run(ip);
}

// "14 min 32 s" – do komunikatów na stronie logowania
function formatRemaining(ms) {
  const total = Math.ceil(ms / 1000);
  const m = Math.floor(total / 60);
  const s = total % 60;
  return m > 0 ? `${m} min ${s} s` : `${s} s`;
}

module.exports = {
  LOCK_MS,
  getAccountLockRemaining, registerAccountFailure, resetAccountFailures, unlockAccount,
  getIpBlockRemaining, registerIpFailure, listIpBlocks, clearIpBlock,
  formatRemaining,
};
