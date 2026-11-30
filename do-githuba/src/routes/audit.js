// Moduł 3: przeglądarka dziennika zdarzeń, eksport, weryfikacja integralności, alerty.
// Dostęp: uprawnienie reports.view – tylko Administrator (wariant 7 nie ma roli Audytor).
// W aplikacji NIE MA funkcji edycji ani usuwania wpisów. Każda operacja na
// dzienniku (przeglądanie, eksport, weryfikacja) również trafia do dziennika.
const express = require('express');
const { db } = require('../db/database');
const { requirePermission } = require('../middleware/auth');
const { logEvent } = require('../services/audit');
const { EVENTS, SUCCESS, FAILURE, describe } = require('../services/auditEvents');
const integrity = require('../services/auditIntegrity');
const alerts = require('../services/alerts');

const router = express.Router();
const canViewAudit = requirePermission('reports.view');

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const VIEW_LIMIT = 500;

// Filtry z adresu strony -> warunki SQL (zawsze z parametrami "?", bez sklejania tekstu)
function readFilters(query) {
  const f = {
    login: String(query.login || '').trim().slice(0, 64),
    from: DATE_RE.test(String(query.from || '')) ? String(query.from) : '',
    to: DATE_RE.test(String(query.to || '')) ? String(query.to) : '',
    event: EVENTS[query.event] ? String(query.event) : '',
    result: [SUCCESS, FAILURE].includes(query.result) ? String(query.result) : '',
  };
  const where = [];
  const params = [];
  if (f.login) { where.push('login = ? COLLATE NOCASE'); params.push(f.login); }
  if (f.from) { where.push('ts_utc >= ?'); params.push(`${f.from}T00:00:00.000Z`); }
  if (f.to) {
    const next = new Date(`${f.to}T00:00:00.000Z`);
    next.setUTCDate(next.getUTCDate() + 1);
    where.push('ts_utc < ?');
    params.push(next.toISOString());
  }
  if (f.event) { where.push('event = ?'); params.push(f.event); }
  if (f.result) { where.push('result = ?'); params.push(f.result); }
  return { filters: f, sql: where.length ? `WHERE ${where.join(' AND ')}` : '', params };
}

function describeFilters(f) {
  const parts = [];
  if (f.login) parts.push(`użytkownik=${f.login}`);
  if (f.from) parts.push(`od=${f.from}`);
  if (f.to) parts.push(`do=${f.to}`);
  if (f.event) parts.push(`typ=${f.event}`);
  if (f.result) parts.push(`wynik=${f.result}`);
  return parts.length ? parts.join(', ') : 'bez filtrów';
}

function eventGroups() {
  const groups = {};
  for (const [code, info] of Object.entries(EVENTS)) {
    (groups[info.category] = groups[info.category] || []).push({ code, label: info.label });
  }
  return groups;
}

// --- Lista zdarzeń z filtrami ---
router.get('/audit', canViewAudit, (req, res) => {
  const { filters, sql, params } = readFilters(req.query);

  logEvent(req, 'AUDIT_VIEWED', { userId: req.user.id, login: req.user.login, details: describeFilters(filters) });

  const total = db.prepare(`SELECT COUNT(*) AS n FROM audit_log ${sql}`).get(...params).n;
  const entries = db.prepare(`SELECT * FROM audit_log ${sql} ORDER BY id DESC LIMIT ${VIEW_LIMIT}`).all(...params)
    .map((e) => ({ ...e, label: describe(e.event).label }));
  const logins = db.prepare("SELECT DISTINCT login FROM audit_log WHERE login IS NOT NULL AND login <> '' ORDER BY login COLLATE NOCASE")
    .all().map((r) => r.login);

  res.render('audit', {
    title: 'Dziennik zdarzeń',
    entries, total, limit: VIEW_LIMIT, filters, logins,
    groups: eventGroups(),
    queryString: new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString(),
  });
});

// --- Eksport do pliku (CSV albo JSON) z tymi samymi filtrami ---

// Ochrona przed "CSV injection": komórka zaczynająca się od = + - @ mogłaby
// zostać wykonana przez Excela jako formuła – poprzedzamy ją apostrofem.
function csvCell(value) {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

router.get('/audit/export', canViewAudit, (req, res) => {
  const { filters, sql, params } = readFilters(req.query);
  const format = req.query.format === 'json' ? 'json' : 'csv';
  const rows = db.prepare(`SELECT id, ts_utc, login, user_id, event, result, details, ip FROM audit_log ${sql} ORDER BY id`)
    .all(...params);

  logEvent(req, 'AUDIT_EXPORTED', {
    userId: req.user.id,
    login: req.user.login,
    details: `format ${format.toUpperCase()}, wpisów: ${rows.length}, ${describeFilters(filters)}`,
  });

  const stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15);
  const fileName = `dziennik-zdarzen-${stamp}Z.${format}`;
  res.set('Cache-Control', 'no-store');
  res.attachment(fileName);

  if (format === 'json') {
    return res.type('application/json').send(JSON.stringify({
      wyeksportowano_utc: new Date().toISOString(),
      wyeksportowal: req.user.login,
      filtry: filters,
      liczba_wpisow: rows.length,
      wpisy: rows.map((r) => ({ ...r, opis_zdarzenia: describe(r.event).label })),
    }, null, 2));
  }

  const header = ['Nr', 'Czas (UTC)', 'Użytkownik', 'ID użytkownika', 'Zdarzenie', 'Opis zdarzenia', 'Wynik', 'Szczegóły', 'Adres IP'];
  const lines = rows.map((r) => [r.id, r.ts_utc, r.login, r.user_id, r.event, describe(r.event).label, r.result, r.details, r.ip]
    .map(csvCell).join(';'));
  // BOM na początku – Excel poprawnie odczyta polskie znaki
  res.type('text/csv; charset=utf-8').send(`﻿${[header.map(csvCell).join(';'), ...lines].join('\r\n')}\r\n`);
});

// --- Weryfikacja integralności (dzienny SHA-256) ---
router.get('/audit/verify', canViewAudit, (req, res) => {
  res.render('audit-verify', { title: 'Integralność dziennika', report: null, hashDir: 'data/audit-hashes' });
});

router.post('/audit/verify', canViewAudit, (req, res) => {
  const report = integrity.verifyAll();
  const bad = report.days.filter((d) => !d.ok);
  logEvent(req, 'INTEGRITY_VERIFIED', {
    userId: req.user.id,
    login: req.user.login,
    result: report.ok ? SUCCESS : FAILURE,
    details: report.ok
      ? `dziennik nienaruszony (sprawdzone dni: ${report.days.length})`
      : `WYKRYTO INGERENCJĘ – ${bad.map((d) => `${d.day}: ${d.problems.join('; ')}`).join(' | ')}`,
  });
  res.render('audit-verify', { title: 'Integralność dziennika', report, hashDir: 'data/audit-hashes' });
});

// --- Alerty (kanał z wariantu 7: komunikat w panelu administratora) ---
router.get('/admin/alerts', canViewAudit, (req, res) => {
  res.render('alerts', { title: 'Alerty bezpieczeństwa', list: alerts.listAll(), ruleNames: alerts.RULE_NAMES });
});

router.post('/admin/alerts/:id/ack', canViewAudit, (req, res) => {
  const alert = alerts.acknowledge(Number(req.params.id), req.user.login);
  if (alert) {
    logEvent(req, 'ALERT_ACKNOWLEDGED', {
      userId: req.user.id,
      login: req.user.login,
      details: `alert nr ${alert.id} (${alerts.RULE_NAMES[alert.rule] || alert.rule})`,
    });
    req.session.flash = { type: 'success', message: `Potwierdzono alert nr ${alert.id}.` };
  }
  res.redirect('/admin/alerts');
});

module.exports = router;
