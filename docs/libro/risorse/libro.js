{
  const $ = (s) => document.querySelector(s), root = document.documentElement;

  /* Tema */
  const bt = $('#tema'), scuro = () => root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme:dark)').matches;
  const nome = () => { bt.textContent = scuro() ? 'Tema chiaro' : 'Tema scuro'; };
  bt.onclick = () => { root.dataset.theme = scuro() ? 'light' : 'dark'; try { localStorage.setItem('tema', root.dataset.theme); } catch (e) {} nome(); };
  nome();

  /* Indice su schermi piccoli */
  const menu = $('#menu'), apri = $('#apri');
  const mostra = (v) => { menu.classList.toggle('aperto', v); apri.setAttribute('aria-expanded', v); };
  apri.onclick = () => mostra(!menu.classList.contains('aperto'));
  menu.addEventListener('click', (e) => { if (e.target.closest('a')) mostra(false); });

  /* Sezione corrente nell'indice */
  const voci = [...document.querySelectorAll('#menu .sez a')];
  const titoli = voci.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1))));
  if (titoli.length) {
    const segna = () => {
      let k = -1;
      titoli.forEach((h, i) => { if (h.getBoundingClientRect().top < 140) k = i; });
      voci.forEach((a, i) => a.classList.toggle('qui', i === k));
    };
    let attesa = 0;
    addEventListener('scroll', () => { if (!attesa) attesa = requestAnimationFrame(() => { attesa = 0; segna(); }); }, { passive: true });
    segna();
  }

  /* Ricerca: ogni parola deve comparire; i titoli valgono di più */
  const campo = $('#cerca'), esiti = $('#esiti');
  const piatto = (s) => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const dati = (typeof RICERCA === 'undefined' ? [] : RICERCA).map((v) => [...v, piatto(v[1]), piatto(v[2])]);
  campo.addEventListener('input', () => {
    const parole = piatto(campo.value).split(/\s+/).filter((p) => p.length > 1);
    esiti.replaceChildren();
    esiti.hidden = !parole.length;
    if (!parole.length) return;
    const trovati = dati.map((v) => {
      let p = 0;
      for (const w of parole) {
        const n = v[4].split(w).length - 1;
        if (!n && !v[3].includes(w)) return null;
        p += n + (v[3].includes(w) ? 50 : 0);
      }
      return [p, v];
    }).filter(Boolean).sort((a, b) => b[0] - a[0]).slice(0, 8);
    const riga = (figlio) => { const li = document.createElement('li'); li.append(figlio); esiti.append(li); };
    if (!trovati.length) return riga('Nessun risultato');
    for (const [, v] of trovati) {
      const a = document.createElement('a'), s = document.createElement('small'), i = Math.max(0, v[4].indexOf(parole[0]));
      a.href = v[0];
      s.textContent = '…' + v[2].slice(Math.max(0, i - 30), i + 60) + '…';
      a.append(v[1], s);
      riga(a);
    }
  });
}
