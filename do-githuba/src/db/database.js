// Połączenie z bazą danych SQLite oraz definicja wszystkich tabel.
const path = require('path');
const fs = require('fs');
const Database = require('./sqlite'); // wbudowane SQLite z Node (zamiast better-sqlite3)

// Baza będzie w pliku data/app.db w głównym folderze projektu
const DATA_DIR = path.join(__dirname, '..', '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, 'app.db'));
db.pragma('foreign_keys = ON'); // pilnowanie powiązań między tabelami

const SCHEMA = `
-- Użytkownicy
CREATE TABLE IF NOT EXISTS users (
  id                   INTEGER PRIMARY KEY AUTOINCREMENT,
  login                TEXT NOT NULL UNIQUE COLLATE NOCASE,
  full_name            TEXT NOT NULL DEFAULT '',
  password_hash        TEXT NOT NULL,              -- hash Argon2id (z solą)
  password_is_otp      INTEGER NOT NULL DEFAULT 0, -- 1 = obecne hasło jest jednorazowe
  otp_expires_at       INTEGER,                    -- kiedy wygasa hasło jednorazowe
  must_change_password INTEGER NOT NULL DEFAULT 0, -- 1 = wymuś zmianę przy logowaniu
  password_changed_at  INTEGER NOT NULL,           -- do liczenia ważności hasła
  is_blocked           INTEGER NOT NULL DEFAULT 0,
  is_protected         INTEGER NOT NULL DEFAULT 0, -- 1 = konto ADMIN (nie można usunąć)
  totp_secret          TEXT,                       -- sekret do 2FA
  totp_enabled         INTEGER NOT NULL DEFAULT 0,
  failed_attempts      INTEGER NOT NULL DEFAULT 0, -- kolejne błędne logowania (moduł 2)
  locked_until         INTEGER,                    -- blokada czasowa po N błędach (moduł 2)
  is_honeytoken        INTEGER NOT NULL DEFAULT 0, -- 1 = konto-pułapka (moduł 2)
  created_at           INTEGER NOT NULL
);

-- Moduł 2: nieudane logowania z jednego adresu IP (ochrona przed password spraying)
CREATE TABLE IF NOT EXISTS ip_login_failures (
  ip            TEXT PRIMARY KEY,
  failures      INTEGER NOT NULL DEFAULT 0,
  window_start  INTEGER NOT NULL,
  blocked_until INTEGER
);

-- RBAC: role, uprawnienia i powiązania
CREATE TABLE IF NOT EXISTS roles (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS permissions (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  code        TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id       INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, role_id)
);

-- Historia haseł (żeby nowe hasło różniło się od poprzednich)
CREATE TABLE IF NOT EXISTS password_history (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

-- Ustawienia zmieniane przez administratora
CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Dziennik zdarzeń (logowania, zmiany haseł itd.)
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER,
  login      TEXT,              -- kto
  event      TEXT NOT NULL,     -- co (typ zdarzenia)
  details    TEXT,              -- opis
  ip         TEXT,              -- skąd
  created_at INTEGER NOT NULL,  -- kiedy (milisekundy od 1970, UTC)
  ts_utc     TEXT,              -- kiedy, czytelnie: 2026-11-30T13:05:12.345Z (moduł 3)
  result     TEXT               -- z jakim skutkiem: SUKCES / BŁĄD (moduł 3)
);

-- Moduł 3: alerty z reguł detekcji, pokazywane w panelu administratora
CREATE TABLE IF NOT EXISTS security_alerts (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  rule             TEXT NOT NULL,
  login            TEXT,
  message          TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  ts_utc           TEXT NOT NULL,
  acknowledged_by  TEXT,
  acknowledged_at  TEXT
);

-- Dokumenty, na których pokażemy działanie ról
CREATE TABLE IF NOT EXISTS articles (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  title      TEXT NOT NULL,
  content    TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published')),
  author_id  INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
`;

function createSchema() {
  db.exec(SCHEMA);
}

// Usuwa wszystkie tabele (używane przy tworzeniu bazy od nowa)
function dropSchema() {
  db.exec(`
    DROP TABLE IF EXISTS role_permissions;
    DROP TABLE IF EXISTS user_roles;
    DROP TABLE IF EXISTS password_history;
    DROP TABLE IF EXISTS articles;
    DROP TABLE IF EXISTS audit_log;
    DROP TABLE IF EXISTS settings;
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS roles;
    DROP TABLE IF EXISTS permissions;
    DROP TABLE IF EXISTS ip_login_failures;
    DROP TABLE IF EXISTS security_alerts;
  `);
}

// Baza z modułu 1 nie ma nowych kolumn – dodajemy je, jeśli ich brakuje
// (dzięki temu aplikacja działa także bez ponownego "npm run seed").
function migrate() {
  const columns = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (!columns.includes('locked_until')) db.exec('ALTER TABLE users ADD COLUMN locked_until INTEGER');
  if (!columns.includes('is_honeytoken')) {
    db.exec('ALTER TABLE users ADD COLUMN is_honeytoken INTEGER NOT NULL DEFAULT 0');
  }

  // --- Moduł 3: dziennik zdarzeń ---
  const auditColumns = db.prepare('PRAGMA table_info(audit_log)').all().map((c) => c.name);
  const needsBackfill = !auditColumns.includes('ts_utc') || !auditColumns.includes('result');
  if (needsBackfill) {
    db.exec('DROP TRIGGER IF EXISTS audit_log_no_update');
    if (!auditColumns.includes('ts_utc')) db.exec('ALTER TABLE audit_log ADD COLUMN ts_utc TEXT');
    if (!auditColumns.includes('result')) db.exec('ALTER TABLE audit_log ADD COLUMN result TEXT');
    // Starsze wpisy: czas UTC wyliczamy z created_at, wynik z typu zdarzenia
    const { defaultResult } = require('../services/auditEvents');
    const rows = db.prepare('SELECT id, event, created_at FROM audit_log').all();
    const update = db.prepare('UPDATE audit_log SET ts_utc = ?, result = ? WHERE id = ?');
    for (const r of rows) update.run(new Date(r.created_at).toISOString(), defaultResult(r.event), r.id);
  }

  // Ochrona dziennika w samej bazie: wpisów nie da się zmienić ani usunąć
  // (aplikacja i tak nie ma takiej funkcji – to dodatkowa warstwa)
  db.exec(`
    CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'Dziennik zdarzeń jest tylko do dopisywania – zmiana wpisu jest zabroniona'); END;
    CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'Dziennik zdarzeń jest tylko do dopisywania – usuwanie wpisów jest zabronione'); END;
  `);

  // Przeglądanie dziennika (reports.view) tylko dla Administratora – wariant 7 nie ma roli Audytor
  db.exec(`
    DELETE FROM role_permissions
    WHERE permission_id = (SELECT id FROM permissions WHERE code = 'reports.view')
      AND role_id <> (SELECT id FROM roles WHERE name = 'Administrator')
  `);
  db.prepare("UPDATE permissions SET description = ? WHERE code = 'reports.view'")
    .run('Przeglądanie, eksport i weryfikacja dziennika zdarzeń');
}

createSchema();
migrate();

module.exports = { db, createSchema, dropSchema, migrate };