#!/usr/bin/env node
// Moduł 3 – DEMONSTRACJA: symuluje atakującego, który ma bezpośredni dostęp do pliku
// bazy (data/app.db) i próbuje zatrzeć ślady w dzienniku zdarzeń.
// Aplikacja nie pozwala zmieniać ani usuwać wpisów, a baza ma triggery, które to
// blokują – atakujący z dostępem do pliku może je jednak usunąć. Ten skrypt robi
// dokładnie to, a potem przywraca triggery, żeby ingerencja była "niewidoczna".
// Wykryje ją dopiero weryfikacja dziennych skrótów SHA-256.
//
// Użycie:
//   npm run tamper -- lista                 ostatnie 15 wpisów (numer, czas, użytkownik, zdarzenie)
//   npm run tamper -- zmien <nr> [tekst]    zmienia opis wpisu o podanym numerze
//   npm run tamper -- usun <nr>             usuwa wpis o podanym numerze
const path = require('path');
const Database = require('../src/db/sqlite');

const db = new Database(path.join(__dirname, '..', 'data', 'app.db'));
const [command, idArg, ...textParts] = process.argv.slice(2);
const id = Number(idArg);

const TRIGGERS = `
  CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'Dziennik zdarzeń jest tylko do dopisywania – zmiana wpisu jest zabroniona'); END;
  CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'Dziennik zdarzeń jest tylko do dopisywania – usuwanie wpisów jest zabronione'); END;
`;

function show(row) {
  console.log(`  nr ${row.id} | ${row.ts_utc} | ${row.login || '—'} | ${row.event} | ${row.result} | ${row.details || ''}`);
}

function getRow() {
  const row = db.prepare('SELECT * FROM audit_log WHERE id = ?').get(id);
  if (!row) {
    console.error(`Nie ma wpisu nr ${idArg}. Sprawdź numery poleceniem: npm run tamper -- lista`);
    process.exit(1);
  }
  return row;
}

function tryWithTriggers(sql, params) {
  try {
    db.prepare(sql).run(...params);
    return true;
  } catch (err) {
    console.log(`1) Próba bez wyłączania zabezpieczeń: ODRZUCONA przez bazę – "${err.message}"`);
    return false;
  }
}

function forceWithoutTriggers(sql, params) {
  db.exec('DROP TRIGGER IF EXISTS audit_log_no_update; DROP TRIGGER IF EXISTS audit_log_no_delete;');
  db.prepare(sql).run(...params);
  db.exec(TRIGGERS);
  console.log('2) Atakujący z dostępem do pliku bazy usuwa triggery, zmienia dane i przywraca triggery: UDANE');
}

if (command === 'lista') {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 15').all().reverse();
  console.log('Ostatnie wpisy dziennika:');
  rows.forEach(show);
} else if (command === 'zmien' && id) {
  const row = getRow();
  const text = textParts.join(' ') || 'zwykłe logowanie – nic podejrzanego';
  console.log('Wpis PRZED zmianą:');
  show(row);
  const sql = 'UPDATE audit_log SET details = ? WHERE id = ?';
  if (!tryWithTriggers(sql, [text, id])) forceWithoutTriggers(sql, [text, id]);
  console.log('Wpis PO zmianie:');
  show(getRow());
  console.log('\nTeraz w aplikacji: Dziennik → Weryfikacja integralności → Uruchom weryfikację.');
} else if (command === 'usun' && id) {
  const row = getRow();
  console.log('Usuwany wpis:');
  show(row);
  const sql = 'DELETE FROM audit_log WHERE id = ?';
  if (!tryWithTriggers(sql, [id])) forceWithoutTriggers(sql, [id]);
  console.log(`Wpis nr ${id} usunięty z bazy.`);
  console.log('\nTeraz w aplikacji: Dziennik → Weryfikacja integralności → Uruchom weryfikację.');
} else {
  console.log('Użycie:');
  console.log('  npm run tamper -- lista');
  console.log('  npm run tamper -- zmien <nr> [nowy opis]');
  console.log('  npm run tamper -- usun <nr>');
}
