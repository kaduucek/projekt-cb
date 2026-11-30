// Moduł 3: katalog zdarzeń bezpieczeństwa zapisywanych w dzienniku.
// Dla każdego typu: opis po polsku, kategoria (do filtrowania) i domyślny wynik.
const SUCCESS = 'SUKCES';
const FAILURE = 'BŁĄD';

const EVENTS = {
  // Uwierzytelnianie
  LOGIN_SUCCESS:         { label: 'Udane logowanie', category: 'Logowanie', result: SUCCESS },
  LOGIN_FAILED:          { label: 'Nieudane logowanie', category: 'Logowanie', result: FAILURE },
  LOGOUT:                { label: 'Wylogowanie', category: 'Logowanie', result: SUCCESS },
  SESSION_EXPIRED:       { label: 'Wylogowanie po bezczynności', category: 'Logowanie', result: SUCCESS },
  CAPTCHA_FAILED:        { label: 'Błędna CAPTCHA przy logowaniu', category: 'Logowanie', result: FAILURE },
  LOGIN_BLOCKED_ACCOUNT: { label: 'Logowanie na zablokowane konto', category: 'Logowanie', result: FAILURE },
  LOGIN_BLOCKED_IP:      { label: 'Logowanie z zablokowanego IP', category: 'Logowanie', result: FAILURE },

  // Blokady i ochrona przed botami
  ACCOUNT_LOCKED:        { label: 'Blokada konta (zbyt wiele prób)', category: 'Blokady', result: FAILURE },
  ACCOUNT_UNLOCKED:      { label: 'Zdjęcie blokady konta', category: 'Blokady', result: SUCCESS },
  IP_BLOCKED:            { label: 'Blokada adresu IP', category: 'Blokady', result: FAILURE },
  IP_UNBLOCKED:          { label: 'Zdjęcie blokady IP', category: 'Blokady', result: SUCCESS },
  BOT_HONEYPOT:          { label: 'Bot – wypełnione pole-pułapka', category: 'Pułapki', result: FAILURE },
  HONEYTOKEN_TRIGGERED:  { label: 'Użycie konta-pułapki', category: 'Pułapki', result: FAILURE },
  CANARYTOKEN_ALERT:     { label: 'Alert Canarytokens (webhook)', category: 'Pułapki', result: FAILURE },

  // Hasła
  PASSWORD_CHANGED:      { label: 'Zmiana hasła', category: 'Hasła', result: SUCCESS },
  PASSWORD_CHANGE_FAILED:{ label: 'Nieudana zmiana hasła', category: 'Hasła', result: FAILURE },
  RECAPTCHA_FAILED:      { label: 'Odrzucona reCAPTCHA (zmiana hasła)', category: 'Hasła', result: FAILURE },
  PASSWORD_RESET:        { label: 'Reset hasła przez administratora', category: 'Hasła', result: SUCCESS },

  // Zarządzanie kontami
  USER_CREATED:          { label: 'Utworzenie użytkownika', category: 'Konta', result: SUCCESS },
  USER_UPDATED:          { label: 'Zmiana danych użytkownika', category: 'Konta', result: SUCCESS },
  ROLE_CHANGED:          { label: 'Zmiana roli', category: 'Konta', result: SUCCESS },
  USER_BLOCKED:          { label: 'Zablokowanie użytkownika', category: 'Konta', result: SUCCESS },
  USER_UNBLOCKED:        { label: 'Odblokowanie użytkownika', category: 'Konta', result: SUCCESS },
  USER_DELETED:          { label: 'Usunięcie użytkownika', category: 'Konta', result: SUCCESS },

  // Ustawienia i uprawnienia
  SETTINGS_CHANGED:      { label: 'Zmiana ustawień', category: 'Ustawienia', result: SUCCESS },
  ACCESS_DENIED:         { label: 'Odmowa dostępu', category: 'Uprawnienia', result: FAILURE },
  CSRF_REJECTED:         { label: 'Odrzucony formularz (CSRF)', category: 'Uprawnienia', result: FAILURE },

  // Dokumenty
  ARTICLE_CREATED:       { label: 'Utworzenie dokumentu', category: 'Dokumenty', result: SUCCESS },
  ARTICLE_UPDATED:       { label: 'Zmiana dokumentu', category: 'Dokumenty', result: SUCCESS },
  ARTICLE_DELETED:       { label: 'Usunięcie dokumentu', category: 'Dokumenty', result: SUCCESS },

  // Operacje na samym dzienniku
  AUDIT_VIEWED:          { label: 'Przeglądanie dziennika', category: 'Dziennik', result: SUCCESS },
  AUDIT_EXPORTED:        { label: 'Eksport dziennika', category: 'Dziennik', result: SUCCESS },
  INTEGRITY_VERIFIED:    { label: 'Weryfikacja integralności', category: 'Dziennik', result: SUCCESS },
  INTEGRITY_VIOLATION:   { label: 'Wykryto ingerencję w dziennik', category: 'Dziennik', result: FAILURE },
  INTEGRITY_INITIALIZED: { label: 'Utworzenie plików skrótów', category: 'Dziennik', result: SUCCESS },

  // Alerty z reguł detekcji
  ALERT_FAILED_LOGINS:   { label: 'ALERT: wiele nieudanych logowań', category: 'Alerty', result: FAILURE },
  ALERT_PASSWORD_CHANGES:{ label: 'ALERT: wiele nieudanych zmian hasła', category: 'Alerty', result: FAILURE },
  ALERT_ACKNOWLEDGED:    { label: 'Potwierdzenie alertu', category: 'Alerty', result: SUCCESS },
};

function describe(event) {
  return EVENTS[event] || { label: event, category: 'Inne', result: SUCCESS };
}

function defaultResult(event) {
  return describe(event).result;
}

module.exports = { EVENTS, SUCCESS, FAILURE, describe, defaultResult };
