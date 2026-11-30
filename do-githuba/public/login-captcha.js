// Moduł 2, wariant 7: obsługa CAPTCHA „test pamięci” na stronie logowania.
// Uwaga: to tylko interfejs. O tym, czy odpowiedź jest poprawna, czy nie minął
// czas i czy wyzwanie nie zostało użyte drugi raz, decyduje SERWER.
(function () {
  // --- odliczanie blokady konta / IP ---
  document.querySelectorAll('[data-countdown-until]').forEach((el) => {
    const until = Number(el.dataset.countdownUntil);
    (function tick() {
      const left = Math.max(0, until - Date.now());
      const total = Math.ceil(left / 1000);
      const m = Math.floor(total / 60);
      const s = total % 60;
      el.textContent = left > 0 ? (m > 0 ? `${m} min ${s} s` : `${s} s`) : 'chwilę – blokada minęła';
      if (left > 0) setTimeout(tick, 1000);
    })();
  });

  const box = document.getElementById('captcha');
  if (!box) return;

  const length = Number(box.dataset.length);
  const displayMs = Number(box.dataset.displayMs);
  const idInput = document.getElementById('captcha_id');
  const answerInput = document.getElementById('captcha_answer');
  const stage = document.getElementById('captcha-stage');
  const showBtn = document.getElementById('captcha-show');
  const answerView = document.getElementById('captcha-answer-view');
  const symbolBtns = [...document.querySelectorAll('.captcha-symbol')];
  const undoBtn = document.getElementById('captcha-undo');
  const newBtn = document.getElementById('captcha-new');
  const form = document.getElementById('login-form');

  let answer = [];

  function setSymbolsEnabled(enabled) {
    symbolBtns.forEach((b) => { b.disabled = !enabled || answer.length >= length; });
    undoBtn.disabled = !enabled || answer.length === 0;
  }

  function renderAnswer() {
    answerInput.value = answer.join(',');
    answerView.innerHTML = '';
    for (let i = 0; i < length; i++) {
      const slot = document.createElement('span');
      slot.className = 'captcha-slot';
      const code = answer[i];
      if (code) {
        const src = symbolBtns.find((b) => b.dataset.code === code);
        slot.innerHTML = src.innerHTML;
        slot.title = src.title;
      }
      answerView.appendChild(slot);
    }
  }

  function resetStage() {
    answer = [];
    renderAnswer();
    setSymbolsEnabled(false);
    stage.innerHTML = '';
    stage.appendChild(showBtn);
    showBtn.disabled = false;
  }

  showBtn.addEventListener('click', () => {
    showBtn.disabled = true;
    const img = new Image();
    img.alt = 'Ciąg symboli do zapamiętania';
    img.className = 'captcha-image';
    img.onload = () => {
      stage.innerHTML = '';
      stage.appendChild(img);
      const counter = document.createElement('div');
      counter.className = 'captcha-counter';
      stage.appendChild(counter);
      const start = Date.now();
      (function countdown() {
        const left = displayMs - (Date.now() - start);
        if (left > 0) {
          counter.textContent = `Zapamiętaj… ${Math.ceil(left / 1000)} s`;
          setTimeout(countdown, 100);
        } else {
          stage.innerHTML = '<p class="captcha-hidden">Ciąg zniknął – odtwórz go poniżej.</p>';
          setSymbolsEnabled(true);
          symbolBtns[0].focus();
        }
      })();
    };
    img.onerror = () => {
      stage.innerHTML = '<p class="alert error small">Wyzwanie wygasło. Kliknij „Nowy ciąg”.</p>';
    };
    img.src = `/captcha/image?id=${encodeURIComponent(idInput.value)}`;
  });

  symbolBtns.forEach((b) => b.addEventListener('click', () => {
    if (answer.length >= length) return;
    answer.push(b.dataset.code);
    renderAnswer();
    setSymbolsEnabled(true);
  }));

  undoBtn.addEventListener('click', () => {
    answer.pop();
    renderAnswer();
    setSymbolsEnabled(true);
  });

  newBtn.addEventListener('click', async () => {
    newBtn.disabled = true;
    try {
      const res = await fetch('/captcha/new', { credentials: 'same-origin', cache: 'no-store' });
      const data = await res.json();
      idInput.value = data.id;
      resetStage();
    } finally {
      newBtn.disabled = false;
    }
  });

  form.addEventListener('submit', (e) => {
    if (answer.length !== length) {
      e.preventDefault();
      answerView.classList.add('captcha-missing');
      setTimeout(() => answerView.classList.remove('captcha-missing'), 1200);
    }
  });

  renderAnswer();
})();
