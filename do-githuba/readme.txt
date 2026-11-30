System CB – Identyfikacja, uwierzytelnianie i autoryzacja

Webówka: Node.js + Express + EJS + SQLite.

Uruchomienie
npm install      # instalacja bibliotek (tylko za pierwszym razem)
npm run seed     # utworzenie bazy, ról, konta ADMIN i 6 kont testowych
npm run dev      # uruchomienie serwera

Aplikacja: http://localhost:3000

Hasło jednorazowe konta ADMIN jest wypisywane w terminalu po `npm run seed`
(ważne 4 godziny, wymagana zmiana przy pierwszym logowaniu).

Konta testowe

| Login        | Rola          | Hasło                      |
|--------------|---------------|----------------------------|
| ADMIN        | Administrator | jednorazowe – z terminala  |
| kierownik    | Kierownik     | Kierownik-Haslo-Testowe    |
| redaktor     | Redaktor      | Redaktor-Haslo-Testowe     |
| pracownik1   | Pracownik     | Pracownik1-Haslo-Testowe   |
| pracownik2   | Pracownik     | Pracownik2-Haslo-Testowe   |
| czytelnik1   | Czytelnik     | Czytelnik1-Haslo-Testowe   |
| czytelnik2   | Czytelnik     | Czytelnik2-Haslo-Testowe   |

Wariant 7
- minimalna długość hasła: 14 znaków
- nowe hasło musi różnić się od poprzedniego o co najmniej 4 znaki
- role: Administrator, Kierownik, Redaktor, Pracownik, Czytelnik
- hasło jednorazowe: 16 znaków alfanumerycznych, ważne 4 h
- 6 użytkowników testowych
======================================================================
Moduł 2 – Zabezpieczenia przed botami (wariant 7: test pamięci)
======================================================================

Konfiguracja
  1. Skopiuj .env.example jako .env i wpisz klucze reCAPTCHA oraz adres Canarytokens.
  2. npm run seed   (nowa baza: kolumny blokad, ustawienia, konto-pułapka "administrator")
  3. npm run dev

Co zostało dodane
- Limit błędnych logowań na konto: liczba prób ustawiana przez administratora
  (Ustawienia, domyślnie 5), po jej przekroczeniu blokada na 15 min. Strona logowania
  pokazuje pozostały czas. Administrator może zdjąć blokadę (Użytkownicy).
- Limit prób z jednego adresu IP (zadanie dodatkowe): domyślnie 20 nieudanych prób
  w 15 min, niezależnie od loginu -> blokada IP na 15 min (ochrona przed password spraying).
- CAPTCHA przy logowaniu – własna, wariant 7 "test pamięci": ciąg 4 symboli widoczny
  przez 5 s, użytkownik odtwarza go klikając symbole. Wyzwanie jednorazowe, obrazek
  wydawany tylko raz, 2 min na odpowiedź, odpowiedź szybsza niż 5 s odrzucana.
- reCAPTCHA v2 przy zmianie hasła: token weryfikowany na serwerze (siteverify);
  formularz bez poprawnego tokenu jest odrzucany.
- Pole-pułapka (honeypot) w formularzu logowania: ukryte pole, wypełnione = bot.
- Konto-pułapka "administrator" (honeytoken): każda próba logowania zapisuje
  HONEYTOKEN_TRIGGERED w dzienniku i wywołuje token Canarytokens (alert e-mail).

Test bota
  npm run bot-test                    (serwer musi działać)
  npm run bot-test -- --sid=WARTOSC   (dodatkowo test reCAPTCHA przy zmianie hasła;
                                       WARTOSC = ciasteczko "sid" zalogowanego użytkownika)
  npm run bot-test -- --keep-block    (zostawia blokadę IP do zrzutu ekranu)
  Zestawienie trafia do konsoli i do pliku bot-test-wynik.md.

======================================================================
Moduł 3 – Monitorowanie i rejestrowanie zdarzeń (wariant 7)
======================================================================

Wariant 7: zapis w tabeli bazy (audit_log), dzienny SHA-256 wszystkich wpisów
z danego dnia w osobnym pliku (data/audit-hashes/RRRR-MM-DD.json), reguła
"≥ 3 nieudane zmiany hasła w 10 min", alert jako komunikat w panelu admina.

Po aktualizacji: npm run seed (zalecane), potem npm run dev.

Co zostało dodane
- Każdy wpis: kto (login, id), co (typ + opis), kiedy (czas UTC), skąd (IP),
  wynik (SUKCES/BŁĄD). Dane od użytkownika są oczyszczane (log injection),
  hasła, tokeny i klucze nigdy nie trafiają do dziennika.
- Dziennik (menu "Dziennik", tylko Administrator): filtry użytkownik / data /
  typ zdarzenia / wynik, eksport CSV i JSON. Przeglądanie, eksport i weryfikacja
  też są rejestrowane.
- Ochrona: brak funkcji edycji/usuwania wpisów i brak wyłącznika; triggery w bazie
  blokują UPDATE i DELETE na tabeli audit_log.
- Integralność: po każdym wpisie aktualizowany jest dzienny skrót SHA-256;
  weryfikacja całego dziennika: Dziennik -> Weryfikacja integralności.
- Alerty (menu "Alerty" + czerwony pasek w panelu): ≥ 5 nieudanych logowań na
  jedno konto w 5 min, ≥ 3 nieudane zmiany hasła w 10 min, ingerencja w dziennik,
  alert Canarytokens z webhooka.

Demonstracja ingerencji (symulacja atakującego z dostępem do pliku bazy)
  npm run tamper -- lista               ostatnie wpisy
  npm run tamper -- zmien NR "tekst"    zmiana opisu wpisu
  npm run tamper -- usun NR             usunięcie wpisu

Webhook Canarytokens (zadanie dodatkowe)
  npm run webhook-test                  test lokalny (wymaga CANARY_WEBHOOK_SECRET w .env)
