// Moduł 2, wariant 7: własna CAPTCHA „test pamięci”.
// Serwer losuje ciąg symboli i rysuje go jako obrazek SVG. Obrazek można pobrać
// tylko raz, przeglądarka pokazuje go przez DISPLAY_MS (5 s), a potem użytkownik
// odtwarza ciąg z pamięci, klikając symbole w tej samej kolejności.
//
// Zabezpieczenia samego mechanizmu:
//  - wyzwanie jest jednorazowe: po każdej próbie odpowiedzi jest usuwane z sesji,
//  - obrazek wydawany jest tylko raz (ponowne pobranie => 410),
//  - ograniczony czas ważności: 5 min na wyświetlenie, 2 min na odpowiedź,
//  - odpowiedź szybsza niż czas wyświetlania (5 s) jest odrzucana – człowiek
//    nie może odpowiedzieć, zanim ciąg zniknie,
//  - symbole są rysowane jako ścieżki SVG (bez tekstu), z losowym kolorem,
//    obrotem, przesunięciem i szumem, w losowej kolejności elementów.
const crypto = require('crypto');

const SEQUENCE_LENGTH = 4;   // ile symboli trzeba zapamiętać
const DISPLAY_MS = 5000;      // jak długo ciąg jest widoczny (wariant 7 podaje 3000 = 3 s)
const IMAGE_TTL_MS = 5 * 60 * 1000;
const ANSWER_TTL_MS = 2 * 60 * 1000;
const CLOCK_TOLERANCE_MS = 200;

// Kody symboli (wysyłane w odpowiedzi) i nazwy do przycisków
const SYMBOLS = [
  { code: 'kolo', label: 'koło' },
  { code: 'kwadrat', label: 'kwadrat' },
  { code: 'trojkat', label: 'trójkąt' },
  { code: 'gwiazda', label: 'gwiazda' },
  { code: 'krzyz', label: 'krzyżyk' },
  { code: 'szesciokat', label: 'sześciokąt' },
  { code: 'romb', label: 'romb' },
  { code: 'ksiezyc', label: 'księżyc' },
];
const CODES = SYMBOLS.map((s) => s.code);
const COLORS = ['#dc2626', '#2563eb', '#16a34a', '#ea580c', '#7c3aed', '#0891b2', '#db2777', '#4b5563'];

// ---------- rysowanie kształtów ----------

const rand = (min, max) => min + (crypto.randomInt(0, 10001) / 10000) * (max - min);
const fmt = (n) => n.toFixed(1);

// Obraca punkt (x, y) wokół środka (cx, cy) o kąt rot (radiany)
function rotate(cx, cy, x, y, rot) {
  const dx = x - cx;
  const dy = y - cy;
  return [cx + dx * Math.cos(rot) - dy * Math.sin(rot), cy + dx * Math.sin(rot) + dy * Math.cos(rot)];
}

function polygonPath(cx, cy, points, rot) {
  return points
    .map(([x, y], i) => {
      const [px, py] = rotate(cx, cy, cx + x, cy + y, rot);
      return `${i === 0 ? 'M' : 'L'}${fmt(px)} ${fmt(py)}`;
    })
    .join(' ') + ' Z';
}

function regular(n, r, startDeg, scaleX = 1) {
  return Array.from({ length: n }, (_, i) => {
    const a = ((startDeg + (360 / n) * i) * Math.PI) / 180;
    return [r * Math.cos(a) * scaleX, r * Math.sin(a)];
  });
}

// Zwraca atrybut "d" ścieżki SVG dla danego kształtu
function shapePath(code, cx, cy, r, rot) {
  switch (code) {
    case 'trojkat': return polygonPath(cx, cy, regular(3, r, -90), rot);
    case 'kwadrat': return polygonPath(cx, cy, regular(4, r, -45), rot);
    case 'romb': return polygonPath(cx, cy, regular(4, r * 1.05, -90, 0.7), rot);
    case 'szesciokat': return polygonPath(cx, cy, regular(6, r, 0), rot);
    case 'gwiazda': {
      const pts = Array.from({ length: 10 }, (_, i) => {
        const a = ((-90 + 36 * i) * Math.PI) / 180;
        const rr = i % 2 === 0 ? r * 1.05 : r * 0.45;
        return [rr * Math.cos(a), rr * Math.sin(a)];
      });
      return polygonPath(cx, cy, pts, rot);
    }
    case 'krzyz': {
      const w = r * 0.34;
      const pts = [[-w, -r], [w, -r], [w, -w], [r, -w], [r, w], [w, w], [w, r], [-w, r], [-w, w], [-r, w], [-r, -w], [-w, -w]];
      return polygonPath(cx, cy, pts, rot);
    }
    case 'kolo':
      return `M${fmt(cx - r)} ${fmt(cy)} A${fmt(r)} ${fmt(r)} 0 1 0 ${fmt(cx + r)} ${fmt(cy)} `
        + `A${fmt(r)} ${fmt(r)} 0 1 0 ${fmt(cx - r)} ${fmt(cy)} Z`;
    case 'ksiezyc': {
      // dwa łuki: zewnętrzny (pełny okrąg) i wewnętrzny (wycięcie)
      const [x1, y1] = rotate(cx, cy, cx + r * 0.2, cy - r * 0.98, rot);
      const [x2, y2] = rotate(cx, cy, cx + r * 0.2, cy + r * 0.98, rot);
      return `M${fmt(x1)} ${fmt(y1)} A${fmt(r)} ${fmt(r)} 0 1 0 ${fmt(x2)} ${fmt(y2)} `
        + `A${fmt(r * 0.78)} ${fmt(r * 0.78)} 0 1 1 ${fmt(x1)} ${fmt(y1)} Z`;
    }
    default: throw new Error(`Nieznany symbol: ${code}`);
  }
}

// Ikony do przycisków na stronie logowania (stały, neutralny wygląd)
function symbolButtons() {
  return SYMBOLS.map((s) => ({
    ...s,
    svg: `<svg viewBox="0 0 40 40" width="32" height="32" aria-hidden="true">`
      + `<path d="${shapePath(s.code, 20, 20, 15, 0)}" fill="currentColor"/></svg>`,
  }));
}

function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function renderSequenceSvg(sequence) {
  const cell = 84;
  const width = cell * sequence.length + 20;
  const height = 110;
  const elements = [];

  // szum: linie i kropki
  for (let i = 0; i < 7; i++) {
    elements.push(`<path d="M${fmt(rand(0, width))} ${fmt(rand(0, height))} L${fmt(rand(0, width))} ${fmt(rand(0, height))}" `
      + `stroke="#94a3b8" stroke-width="${fmt(rand(0.8, 2))}" opacity="0.5"/>`);
  }
  for (let i = 0; i < 25; i++) {
    const cx = rand(0, width);
    const cy = rand(0, height);
    const r = rand(1, 2.5);
    elements.push(`<path d="${shapePath('kolo', cx, cy, r, 0)}" fill="#94a3b8" opacity="0.5"/>`);
  }

  // symbole
  sequence.forEach((code, i) => {
    const cx = 10 + cell * i + cell / 2 + rand(-6, 6);
    const cy = height / 2 + rand(-8, 8);
    const r = rand(25, 31);
    const rot = (rand(-12, 12) * Math.PI) / 180;
    const color = COLORS[crypto.randomInt(0, COLORS.length)];
    elements.push(`<path d="${shapePath(code, cx, cy, r, rot)}" fill="${color}"/>`);
  });

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}">`
    + `<rect width="100%" height="100%" fill="#f8fafc"/>${shuffle(elements).join('')}</svg>`;
}

// ---------- cykl życia wyzwania ----------

// Nowe wyzwanie (poprzednie, jeśli było, przestaje być ważne)
function createChallenge(session) {
  const challenge = {
    id: crypto.randomBytes(16).toString('hex'),
    sequence: Array.from({ length: SEQUENCE_LENGTH }, () => CODES[crypto.randomInt(0, CODES.length)]),
    createdAt: Date.now(),
    shownAt: null,
  };
  session.memoryCaptcha = challenge;
  return challenge.id;
}

// Obrazek wydawany tylko raz; zapamiętujemy chwilę wyświetlenia
function takeChallengeImage(session, id) {
  const c = session.memoryCaptcha;
  const now = Date.now();
  if (!c || c.id !== id || c.shownAt !== null || now - c.createdAt > IMAGE_TTL_MS) return null;
  c.shownAt = now;
  return renderSequenceSvg(c.sequence);
}

// Sprawdza odpowiedź. Wyzwanie jest usuwane ZAWSZE – drugi raz użyć go nie można.
function verifyChallenge(session, id, answer) {
  const c = session.memoryCaptcha;
  delete session.memoryCaptcha;
  const now = Date.now();

  if (!c || !id || c.id !== id) return { ok: false, reason: 'brak lub nieaktualne wyzwanie' };
  if (c.shownAt === null) return { ok: false, reason: 'obrazek nie został wyświetlony' };
  if (now - c.shownAt < DISPLAY_MS - CLOCK_TOLERANCE_MS) return { ok: false, reason: 'odpowiedź szybsza niż czas wyświetlania' };
  if (now - c.shownAt > ANSWER_TTL_MS) return { ok: false, reason: 'wyzwanie wygasło' };

  const given = String(answer || '').split(',').map((s) => s.trim()).filter(Boolean);
  const ok = given.length === c.sequence.length && given.every((code, i) => code === c.sequence[i]);
  return ok ? { ok: true } : { ok: false, reason: 'błędna odpowiedź' };
}

module.exports = {
  SEQUENCE_LENGTH, DISPLAY_MS,
  symbolButtons, createChallenge, takeChallengeImage, verifyChallenge,
  renderSequenceSvg, // eksport do podglądu/testów
};
