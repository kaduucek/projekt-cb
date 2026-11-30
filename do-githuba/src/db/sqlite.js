// Cienka nakładka na wbudowany w Node moduł node:sqlite (Node 22.13+).
// Udostępnia te same metody, których projekt używał z biblioteki better-sqlite3
// (prepare/get/all/run, exec, pragma, transaction), więc reszta kodu się nie zmienia.
// Dzięki temu instalacja nie wymaga kompilowania kodu C++ (Python, Visual Studio Build Tools).

// node:sqlite wypisuje ostrzeżenie "ExperimentalWarning" – wyciszamy tylko to jedno
const originalEmit = process.emitWarning;
process.emitWarning = function (warning, ...args) {
  const text = typeof warning === 'string' ? warning : warning && warning.message;
  if (text && text.includes('SQLite')) return;
  return originalEmit.call(process, warning, ...args);
};
const { DatabaseSync } = require('node:sqlite');
process.emitWarning = originalEmit;

class Database {
  constructor(file) {
    this.db = new DatabaseSync(file);
  }

  prepare(sql) {
    return this.db.prepare(sql);
  }

  exec(sql) {
    this.db.exec(sql);
  }

  pragma(statement) {
    this.db.exec(`PRAGMA ${statement}`);
  }

  // Jak w better-sqlite3: zwraca funkcję, która wykonuje fn w transakcji
  // (wszystko albo nic – przy błędzie zmiany są wycofywane)
  transaction(fn) {
    return (...args) => {
      this.db.exec('BEGIN');
      try {
        const result = fn(...args);
        this.db.exec('COMMIT');
        return result;
      } catch (err) {
        this.db.exec('ROLLBACK');
        throw err;
      }
    };
  }

  close() {
    this.db.close();
  }
}

module.exports = Database;
