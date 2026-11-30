#!/usr/bin/env node
// Moduł 2 – skrypt symulujący bota, który próbuje zalogować się do WŁASNEJ aplikacji.
// Uruchom serwer (npm run dev), a w drugim terminalu: npm run bot-test
//
// Opcje:
//   --url=http://localhost:3000   adres aplikacji (domyślnie localhost:3000)
//   --sid=<wartość ciasteczka sid> sesja zalogowanego użytkownika (skopiuj z narzędzi
//                                  deweloperskich przeglądarki) – włącza testy reCAPTCHA
//                                  przy zmianie hasła
//   --keep-block                   nie zdejmuj blokady IP po teście (np. do zrzutu ekranu)
//
// UWAGA: testy wykonujemy wyłącznie na własnej aplikacji.
const path = require('path');
const fs = require('fs');
const Database = require('../src/db/sqlite');
const { SEQUENCE_LENGTH, DISPLAY_MS } = require('../src/services/memoryCaptcha');

const args = Object.fromEntries(process.argv.slice(2).map((a) => {
  const [k, ...v] = a.replace(/^--/, '').split('=');
  return [k, v.length ? v.join('=') : true];
}));
const BASE = String(args.url || 'http://localhost:3000').replace(/\/$/, '');
const DB_FILE = path.join(__dirname, '..', 'data', 'app.db');
const LOOPBACK = ['::1', '127.0.0.1', '::ffff:127.0.0.1'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- prosty "przeglądarkowy" klient HTTP z ciasteczkami ----------
class Bot {
  constructor(name, cookies = {}) {
    this.name = name;
    this.cookies = { ...cookies };
    this.headers = { 'User-Agent': `bot-test.js (${name})` };
  }

  cookieHeader() {
    return Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  }

  async request(method, url, { form, headers = {} } = {}) {
    const res = await fetch(BASE + url, {
      method,
      redirect: 'manual',
      headers: {
        ...this.headers,
        ...headers,
        ...(this.cookieHeader() ? { Cookie: this.cookieHeader() } : {}),
        ...(form ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
      },
      body: form ? new URLSearchParams(form).toString() : undefined,
    });
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      this.cookies[pair.slice(0, i)] = pair.slice(i + 1);
    }
    const text = await res.text();
    return { status: res.status, text, location: res.headers.get('location') };
  }

  get(url, opts) { return this.request('GET', url, opts); }
  post(url, form, opts = {}) { return this.request('POST', url, { ...opts, form }); }
}

const pick = (re, text) => (text.match(re) || [])[1] || '';
const csrfOf = (html) => pick(/name="_csrf" value="([^"]+)"/, html);
const captchaIdOf = (html) => pick(/name="captcha_id" id="captcha_id" value="([^"]+)"/, html);
const messageOf = (html) => {
  const m = html.match(/class="alert error">([\s\S]*?)<\/(p|div)>/);
  return m ? m[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : '';
};
const SYMBOLS = ['kolo', 'kwadrat', 'trojkat', 'gwiazda', 'krzyz', 'szesciokat', 'romb', 'ksiezyc'];
const randomAnswer = () => Array.from({ length: SEQUENCE_LENGTH }, () => SYMBOLS[Math.floor(Math.random() * SYMBOLS.length)]).join(',');

// ---------- dziennik zdarzeń aplikacji (do zestawienia) ----------
if (!fs.existsSync(DB_FILE)) {
  console.error(`Brak bazy ${DB_FILE} – uruchom najpierw "npm run seed" i serwer.`);
  process.exit(1);
}
const db = new Database(DB_FILE);
const maxId = () => db.prepare('SELECT COALESCE(MAX(id), 0) AS id FROM audit_log').get().id;
const eventsSince = (id) => db.prepare('SELECT event, login, details FROM audit_log WHERE id > ? ORDER BY id').all(id);
const clearLoopbackBlocks = () =>
  db.prepare(`DELETE FROM ip_login_failures WHERE ip IN (${LOOPBACK.map(() => '?').join(',')})`).run(...LOOPBACK).changes;

// ---------- scenariusze ----------
const results = [];

async function scenario(nr, title, defense, expectedEvent, fn) {
  const before = maxId();
  let note = '';
  let status = '';
  try {
    ({ status, note } = await fn());
  } catch (err) {
    note = `błąd skryptu: ${err.message}`;
  }
  await sleep(100);
  const events = eventsSince(before);
  const counts = {};
  events.forEach((e) => { counts[e.event] = (counts[e.event] || 0) + 1; });
  const eventsText = Object.entries(counts).map(([e, n]) => (n > 1 ? `${e}×${n}` : e)).join(', ') || '—';
  const worked = typeof expectedEvent === 'function' ? expectedEvent({ status, counts }) : Boolean(counts[expectedEvent]);
  results.push({ nr, title, defense, status, eventsText, worked, note });
  console.log(`\n[${nr}] ${title}`);
  console.log(`    HTTP: ${status}   zdarzenia: ${eventsText}`);
  if (note) console.log(`    ${note}`);
  console.log(`    => ${defense}: ${worked ? 'ZADZIAŁAŁO ✔' : 'NIE ZADZIAŁAŁO ✘'}`);
}

// Pobiera formularz logowania jak przeglądarka
async function openLogin(bot) {
  const page = await bot.get('/login');
  return { csrf: csrfOf(page.text), captchaId: captchaIdOf(page.text) };
}

async function main() {
  console.log(`Symulacja bota – cel: ${BASE} (własna aplikacja)`);
  try {
    await fetch(BASE + '/login');
  } catch {
    console.error('Serwer nie odpowiada – uruchom najpierw "npm run dev".');
    process.exit(1);
  }
  const cleared = clearLoopbackBlocks();
  if (cleared) console.log('(zdjęto blokadę adresu lokalnego z poprzedniego testu)');

  // 1. Najprostszy bot: wysyła POST bez wejścia na stronę (brak tokenu CSRF)
  await scenario(1, 'Bot wysyła formularz bez tokenu CSRF', 'Ochrona CSRF',
    ({ status }) => status === 403,
    async () => {
      const r = await new Bot('csrf').post('/login', { login: 'czytelnik1', password: 'haslo123' });
      return { status: r.status, note: 'żądanie odrzucone przed sprawdzeniem loginu' };
    });

  // 2. Bot wypełnia wszystkie pola formularza – także ukryte pole-pułapkę
  await scenario(2, 'Bot wypełnia wszystkie pola formularza (w tym ukryte)', 'Pole-pułapka (honeypot)', 'BOT_HONEYPOT',
    async () => {
      const bot = new Bot('honeypot');
      const { csrf, captchaId } = await openLogin(bot);
      const r = await bot.post('/login', {
        _csrf: csrf, login: 'czytelnik1', password: 'Czytelnik1-Haslo-Testowe',
        contact_me_by_fax_only: '+48 123 456 789', captcha_id: captchaId, captcha_answer: randomAnswer(),
      });
      return { status: r.status, note: `komunikat dla bota: "${messageOf(r.text)}" (prawdziwy powód tylko w dzienniku)` };
    });

  // 3. Brute force na jedno konto bez rozwiązywania CAPTCHA
  await scenario(3, 'Brute force: 3 hasła na konto czytelnik1, bez rozwiązania CAPTCHA', 'CAPTCHA (test pamięci)',
    ({ counts }) => counts.CAPTCHA_FAILED === 3 && !counts.LOGIN_FAILED,
    async () => {
      const bot = new Bot('bruteforce');
      let last;
      for (const password of ['123456', 'qwerty123', 'Czytelnik1-Haslo-Testowe']) {
        const { csrf, captchaId } = await openLogin(bot);
        last = await bot.post('/login', { _csrf: csrf, login: 'czytelnik1', password, captcha_id: captchaId, captcha_answer: '' });
      }
      return { status: last.status, note: 'hasło nawet nie zostało sprawdzone (brak LOGIN_FAILED), także to poprawne' };
    });

  // 4. Bot pobiera obrazek i odpowiada od razu (zgadując)
  await scenario(4, 'Bot pobiera obrazek CAPTCHA i od razu wysyła zgadniętą odpowiedź', 'CAPTCHA – minimalny czas odpowiedzi',
    'CAPTCHA_FAILED',
    async () => {
      const bot = new Bot('fast');
      const { csrf, captchaId } = await openLogin(bot);
      const img = await bot.get(`/captcha/image?id=${captchaId}`);
      const again = await bot.get(`/captcha/image?id=${captchaId}`);
      const r = await bot.post('/login', {
        _csrf: csrf, login: 'redaktor', password: 'Redaktor-Haslo-Testowe', captcha_id: captchaId, captcha_answer: randomAnswer(),
      });
      return { status: r.status, note: `obrazek: HTTP ${img.status}, ponowne pobranie: HTTP ${again.status} (tylko raz)` };
    });

  // 5. Ponowne użycie tego samego wyzwania (replay)
  await scenario(5, 'Ponowne wysłanie tego samego wyzwania CAPTCHA (replay)', 'CAPTCHA – jednorazowość',
    ({ counts }) => counts.CAPTCHA_FAILED === 2,
    async () => {
      const bot = new Bot('replay');
      const { csrf, captchaId } = await openLogin(bot);
      await bot.get(`/captcha/image?id=${captchaId}`);
      await sleep(DISPLAY_MS + 200); // "udaje człowieka" – czeka, aż ciąg zniknie
      const form = { _csrf: csrf, login: 'pracownik1', password: 'x', captcha_id: captchaId, captcha_answer: randomAnswer() };
      await bot.post('/login', form);
      const r = await bot.post('/login', form);
      return { status: r.status, note: 'drugie użycie tego samego captcha_id: „brak lub nieaktualne wyzwanie” (szczegóły w dzienniku)' };
    });

  // 6. Konto-pułapka
  await scenario(6, 'Bot zgaduje typową nazwę konta: administrator / admin123', 'Konto-pułapka (honeytoken + Canarytokens)',
    'HONEYTOKEN_TRIGGERED',
    async () => {
      const bot = new Bot('honeytoken');
      const { csrf, captchaId } = await openLogin(bot);
      const r = await bot.post('/login', { _csrf: csrf, login: 'administrator', password: 'admin123', captcha_id: captchaId, captcha_answer: '' });
      return { status: r.status, note: 'jeśli ustawiono CANARY_LOGIN_URL – sprawdź skrzynkę e-mail (alert Canarytokens)' };
    });

  // 7. Password spraying: jedno popularne hasło na wielu kontach z jednego IP
  await scenario(7, 'Password spraying: hasło "Haslo123!" na kolejnych kontach z jednego IP', 'Limit prób z jednego adresu IP',
    'IP_BLOCKED',
    async () => {
      const bot = new Bot('spraying');
      const logins = ['kierownik', 'redaktor', 'pracownik1', 'pracownik2', 'czytelnik1', 'czytelnik2', 'jan', 'anna', 'test', 'user'];
      let r;
      let i = 0;
      for (; i < 200; i++) {
        const { csrf, captchaId } = await openLogin(bot);
        r = await bot.post('/login', {
          _csrf: csrf, login: logins[i % logins.length], password: 'Haslo123!', captcha_id: captchaId, captcha_answer: randomAnswer(),
        });
        if (r.status === 429) break;
      }
      return { status: r.status, note: `IP zablokowane po ${i + 1}. próbie tego bota (licznik obejmuje też wcześniejsze scenariusze); komunikat: "${messageOf(r.text)}"` };
    });

  // 8. Próba obejścia blokady IP fałszywym nagłówkiem X-Forwarded-For
  await scenario(8, 'Obejście blokady IP fałszywym nagłówkiem X-Forwarded-For', 'Limit IP – odporność na podszycie',
    'LOGIN_BLOCKED_IP',
    async () => {
      const bot = new Bot('xff');
      bot.headers['X-Forwarded-For'] = '203.0.113.77';
      const { csrf, captchaId } = await openLogin(bot);
      const r = await bot.post('/login', { _csrf: csrf, login: 'czytelnik2', password: 'Haslo123!', captcha_id: captchaId, captcha_answer: randomAnswer() });
      return { status: r.status, note: 'serwer nie ufa nagłówkowi (brak "trust proxy"), liczy prawdziwy adres połączenia' };
    });

  // 9–10. reCAPTCHA przy zmianie hasła (wymaga sesji zalogowanego użytkownika)
  if (args.sid) {
    const changeForm = async (bot, extra) => {
      const page = await bot.get('/change-password');
      if (page.status !== 200) throw new Error(`sesja nieprawidłowa (GET /change-password: HTTP ${page.status}${page.location ? ' → ' + page.location : ''})`);
      return bot.post('/change-password', {
        _csrf: csrfOf(page.text), current_password: 'zle-haslo-' + Date.now(),
        new_password: 'Bardzo-Dlugie-Nowe-Haslo-123', new_password_confirm: 'Bardzo-Dlugie-Nowe-Haslo-123', ...extra,
      });
    };

    await scenario(9, 'Bot z przejętą sesją zmienia hasło BEZ tokenu reCAPTCHA', 'reCAPTCHA przy zmianie hasła', 'RECAPTCHA_FAILED',
      async () => {
        const r = await changeForm(new Bot('no-token', { sid: args.sid }), {});
        return { status: r.status, note: `komunikat: "${messageOf(r.text)}"` };
      });

    await scenario(10, 'Bot z przejętą sesją wysyła FAŁSZYWY token reCAPTCHA', 'reCAPTCHA – weryfikacja tokenu u Google', 'RECAPTCHA_FAILED',
      async () => {
        const r = await changeForm(new Bot('fake-token', { sid: args.sid }), {
          'g-recaptcha-response': 'falszywy-token-bota', 'cf-turnstile-response': 'falszywy-token-bota',
        });
        return { status: r.status, note: 'przy kluczach TESTOWYCH Google każdy token przechodzi – ten test ma sens z własnymi kluczami' };
      });
  } else {
    console.log('\n(pominięto testy reCAPTCHA – uruchom z --sid=<ciasteczko sid zalogowanego użytkownika>)');
  }

  // ---------- zestawienie ----------
  const lockEvents = db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE event = 'ACCOUNT_LOCKED' AND id > ?").get(0).n;
  console.log('\n================ ZESTAWIENIE ================');
  console.table(results.map((r) => ({
    Nr: r.nr, Scenariusz: r.title, Zabezpieczenie: r.defense, HTTP: r.status, Dziennik: r.eventsText, Wynik: r.worked ? '✔' : '✘',
  })));
  console.log('Blokada konta po N błędnych hasłach: bot do niej nie dotarł, bo odpadł wcześniej na CAPTCHA'
    + ' (blokadę pokazujemy ręcznie w przeglądarce).');

  const md = [
    `# Wynik skryptu bot-test.js – ${new Date().toLocaleString('pl-PL')}`,
    '',
    `Cel: ${BASE} (własna aplikacja)`,
    '',
    '| Nr | Scenariusz | Zabezpieczenie | HTTP | Zdarzenia w dzienniku | Wynik |',
    '|----|------------|----------------|------|-----------------------|-------|',
    ...results.map((r) => `| ${r.nr} | ${r.title} | ${r.defense} | ${r.status} | ${r.eventsText} | ${r.worked ? '✔ zadziałało' : '✘ nie zadziałało'} |`),
    '',
    'Uwagi:',
    ...results.filter((r) => r.note).map((r) => `- [${r.nr}] ${r.note}`),
    `- Blokada konta po N błędnych hasłach: bot nie dotarł do sprawdzenia hasła (zatrzymała go CAPTCHA). Zdarzeń ACCOUNT_LOCKED w bazie: ${lockEvents}.`,
  ].join('\n');
  const out = path.join(__dirname, '..', 'bot-test-wynik.md');
  fs.writeFileSync(out, md + '\n');
  console.log(`\nZestawienie zapisano w pliku ${path.relative(process.cwd(), out)}`);

  if (args['keep-block']) {
    console.log('Blokada adresu lokalnego pozostawiona (--keep-block). Zdejmiesz ją w Ustawieniach albo poczekasz 15 min.');
  } else if (clearLoopbackBlocks()) {
    console.log('Zdjęto blokadę adresu lokalnego, żeby można było normalnie zalogować się w przeglądarce.');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
