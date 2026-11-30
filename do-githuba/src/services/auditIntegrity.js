// Moduł 3, wariant 7: integralność dziennika.
// Dla każdego dnia (wg czasu UTC) liczymy skrót SHA-256 ze WSZYSTKICH wpisów
// z tego dnia i zapisujemy go w OSOBNYM pliku: data/audit-hashes/RRRR-MM-DD.json.
//
// Plik dnia zawiera: skrót, liczbę wpisów i listę ich numerów (id).
//  - zmiana treści wpisu    -> ponownie policzony skrót się nie zgadza,
//  - usunięcie wpisu        -> brakuje numeru z listy (wiemy, którego wpisu dotyczy),
//  - dopisanie "z boku"     -> pojawia się numer, którego nie ma na liście.
// Dzienny skrót nie wskazuje, KTÓRY wpis zmieniono – tylko dzień (ograniczenie wariantu).
//
// Skrót jest aktualizowany po każdym nowym wpisie. Zanim to nastąpi, sprawdzamy,
// czy dotychczasowe wpisy dnia nadal pasują do zapisanego skrótu – inaczej
// ingerencja zostałaby "zatwierdzona" przy następnym wpisie.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { db } = require('../db/database');

const HASH_DIR = path.join(__dirname, '..', '..', 'data', 'audit-hashes');
const MARKER_KEY = 'audit_integrity_initialized_at';

const COLUMNS = 'id, ts_utc, user_id, login, event, result, details, ip';
const rowsOfDayStmt = db.prepare(`SELECT ${COLUMNS} FROM audit_log WHERE substr(ts_utc, 1, 10) = ? ORDER BY id`);
const daysStmt = db.prepare('SELECT DISTINCT substr(ts_utc, 1, 10) AS day FROM audit_log ORDER BY day');

// Dni oznaczone już jako naruszone (żeby nie zgłaszać tego samego wiele razy)
const flaggedDays = new Set();

const dayOf = (tsUtc) => String(tsUtc).slice(0, 10);
const fileFor = (day) => path.join(HASH_DIR, `${day}.json`);

// Każdy wpis zamieniamy na jedną linię JSON (jednoznacznie, w stałej kolejności pól)
function canonical(rows) {
  return rows
    .map((r) => JSON.stringify([r.id, r.ts_utc, r.user_id, r.login, r.event, r.result, r.details, r.ip]))
    .join('\n');
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function readRecord(day) {
  const file = fileFor(day);
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return { corrupted: true };
  }
}

function writeRecord(day, rows) {
  fs.mkdirSync(HASH_DIR, { recursive: true });
  const record = {
    dzien_utc: day,
    algorytm: 'SHA-256',
    sha256: sha256(canonical(rows)),
    liczba_wpisow: rows.length,
    id_wpisow: rows.map((r) => r.id),
    zaktualizowano_utc: new Date().toISOString(),
  };
  // Zapis przez plik tymczasowy + zmiana nazwy, żeby nie zostawić połowy pliku
  const tmp = `${fileFor(day)}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`);
  fs.renameSync(tmp, fileFor(day));
  return record;
}

// Porównuje wpisy dnia z zapisanym plikiem. Zwraca listę problemów (pusta = OK).
function compare(day, record, rows) {
  if (!record) return rows.length ? ['brak pliku ze skrótem dla tego dnia'] : [];
  if (record.corrupted || !Array.isArray(record.id_wpisow) || !record.sha256) {
    return ['plik ze skrótem jest uszkodzony lub został zmieniony'];
  }

  const problems = [];
  const lastId = record.id_wpisow.length ? Math.max(...record.id_wpisow) : 0;
  const sealed = rows.filter((r) => r.id <= lastId);
  const presentIds = new Set(sealed.map((r) => r.id));
  const expectedIds = new Set(record.id_wpisow);

  const deleted = record.id_wpisow.filter((id) => !presentIds.has(id));
  const added = sealed.filter((r) => !expectedIds.has(r.id)).map((r) => r.id);

  if (deleted.length) problems.push(`usunięto wpisy nr: ${deleted.join(', ')}`);
  if (added.length) problems.push(`dopisano wpisy spoza aplikacji, nr: ${added.join(', ')}`);
  if (sha256(canonical(sealed)) !== record.sha256 && !deleted.length && !added.length) {
    problems.push('zmieniono treść co najmniej jednego wpisu z tego dnia (dzienny skrót nie wskazuje którego)');
  } else if (sha256(canonical(sealed)) !== record.sha256 && (deleted.length || added.length)) {
    problems.push('skrót SHA-256 dnia nie zgadza się z zapisanym');
  }
  return problems;
}

function reportViolation(day, problems) {
  if (flaggedDays.has(day)) return;
  flaggedDays.add(day);
  const message = `Dziennik z dnia ${day} (UTC): ${problems.join('; ')}`;
  console.warn(`[INTEGRALNOŚĆ] ${message}`);
  require('./audit').logEvent(null, 'INTEGRITY_VIOLATION', { login: 'system', details: message });
  require('./alerts').createAlert('INTEGRITY', null, `Wykryto ingerencję w dziennik zdarzeń. ${message}`);
}

// Wywoływane przez logEvent po każdym nowym wpisie
function afterInsert(entry) {
  const day = dayOf(entry.tsUtc);
  if (flaggedDays.has(day)) return; // dzień już naruszony – zostawiamy plik jako dowód
  const rows = rowsOfDayStmt.all(day);
  const record = readRecord(day);

  // Najpierw sprawdzamy dotychczasowe wpisy (bez właśnie dodanego)
  const previous = rows.filter((r) => r.id !== entry.id);
  const problems = compare(day, record, previous);
  if (problems.length) return reportViolation(day, problems);

  writeRecord(day, rows);
}

// Pełna weryfikacja całego dziennika (uruchamiana przez administratora)
function verifyAll() {
  const days = new Set(daysStmt.all().map((r) => r.day));
  if (fs.existsSync(HASH_DIR)) {
    for (const f of fs.readdirSync(HASH_DIR)) {
      if (/^\d{4}-\d{2}-\d{2}\.json$/.test(f)) days.add(f.slice(0, 10));
    }
  }

  const results = [...days].sort().map((day) => {
    const rows = rowsOfDayStmt.all(day);
    const record = readRecord(day);
    const problems = compare(day, record, rows);
    if (record && !record.corrupted && rows.length === 0) problems.splice(0, problems.length, 'usunięto WSZYSTKIE wpisy z tego dnia');
    const lastId = record && Array.isArray(record.id_wpisow) && record.id_wpisow.length ? Math.max(...record.id_wpisow) : 0;
    const unsealed = record ? rows.filter((r) => r.id > lastId).length : 0;
    return {
      day,
      ok: problems.length === 0,
      count: rows.length,
      storedCount: record && !record.corrupted ? record.liczba_wpisow : null,
      storedHash: record && !record.corrupted ? record.sha256 : null,
      currentHash: rows.length ? sha256(canonical(record && lastId ? rows.filter((r) => r.id <= lastId) : rows)) : null,
      unsealed,
      problems,
    };
  });

  return { ok: results.every((r) => r.ok), days: results, checkedAtUtc: new Date().toISOString() };
}

// Przy starcie aplikacji: pierwsze uruchomienie modułu 3 tworzy pliki skrótów dla
// istniejących wpisów. Jeśli katalog zniknął PO inicjalizacji – to ingerencja.
function initialize() {
  const marker = db.prepare('SELECT value FROM settings WHERE key = ?').get(MARKER_KEY);
  if (fs.existsSync(HASH_DIR) && marker) return;

  if (marker && !fs.existsSync(HASH_DIR)) {
    fs.mkdirSync(HASH_DIR, { recursive: true });
    for (const { day } of daysStmt.all()) flaggedDays.add(day);
    const message = 'katalog z plikami skrótów (data/audit-hashes) został usunięty – nie da się potwierdzić integralności wcześniejszych wpisów';
    console.warn(`[INTEGRALNOŚĆ] ${message}`);
    require('./audit').logEvent(null, 'INTEGRITY_VIOLATION', { login: 'system', details: message });
    require('./alerts').createAlert('INTEGRITY', null, `Wykryto ingerencję w dziennik zdarzeń: ${message}.`);
    return;
  }

  for (const { day } of daysStmt.all()) writeRecord(day, rowsOfDayStmt.all(day));
  db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(MARKER_KEY, new Date().toISOString());
  require('./audit').logEvent(null, 'INTEGRITY_INITIALIZED', {
    login: 'system',
    details: `utworzono pliki dziennych skrótów SHA-256 w data/audit-hashes (dni: ${daysStmt.all().length})`,
  });
}

// Seed tworzy bazę od nowa – stare pliki skrótów trzeba wtedy usunąć
function resetStore() {
  fs.rmSync(HASH_DIR, { recursive: true, force: true });
  flaggedDays.clear();
}

module.exports = { afterInsert, verifyAll, initialize, resetStore, HASH_DIR, sha256, canonical };
