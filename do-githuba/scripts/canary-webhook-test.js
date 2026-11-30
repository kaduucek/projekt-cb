#!/usr/bin/env node
// Moduł 3 – test webhooka Canarytokens bez wystawiania aplikacji do internetu.
// Wysyła do działającej aplikacji takie samo zapytanie, jakie wysłałby serwer
// Canarytokens po wyzwoleniu tokenu (przykładowe dane).
// Użycie: npm run webhook-test
const { canaryWebhookSecret } = require('../src/config');

const BASE = 'http://localhost:3000';

async function main() {
  if (!canaryWebhookSecret) {
    console.error('Brak CANARY_WEBHOOK_SECRET w pliku .env – dopisz np. CANARY_WEBHOOK_SECRET=dowolny-dlugi-losowy-tekst');
    process.exit(1);
  }
  const payload = {
    manage_url: 'https://canarytokens.org/nest/manage/PRZYKLAD',
    memo: 'Fałszywy adres bazy w kopii zapasowej System CB',
    channel: 'DNS',
    token_type: 'dns',
    src_ip: '198.51.100.23',
    time: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' (UTC)',
    additional_data: { src_data: null, useragent: 'nslookup (test)' },
  };

  const ok = await fetch(`${BASE}/webhooks/canarytoken/${encodeURIComponent(canaryWebhookSecret)}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
  });
  console.log(`1) Webhook z poprawnym kluczem:      HTTP ${ok.status} ${await ok.text()}`);

  const bad = await fetch(`${BASE}/webhooks/canarytoken/zly-klucz`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
  });
  console.log(`2) Webhook z fałszywym kluczem:      HTTP ${bad.status} (odrzucony, zapisany jako ACCESS_DENIED)`);
  console.log('\nSprawdź w aplikacji: czerwony pasek alertu, zakładka Alerty i wpis CANARYTOKEN_ALERT w Dzienniku.');
}

main().catch((err) => {
  console.error('Serwer nie odpowiada – uruchom najpierw "npm run dev".', err.message);
  process.exit(1);
});
