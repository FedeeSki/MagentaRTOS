/* Capitolo 10: due incrementi intrecciati a mano, con e senza sezione critica */
{
  const box = document.getElementById('sim-sim10');
  const PASSI = ['Legge', 'Somma 1', 'Scrive'];
  let mem, f, storia, protetto = false;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-f="0"></button><button type="button" class="pri" data-f="1"></button>
    <button type="button" data-r>Ricomincia</button><label><input type="checkbox">Sezione critica</label></div>
    <div class="passo" aria-live="polite"></div>
    <div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const bt = [...box.querySelectorAll('[data-f]')];

  function passo(i) {
    const x = f[i];
    if (x.p === 0) x.r = mem;
    else if (x.p === 1) x.r++;
    else mem = x.r;
    storia.push([i, [`legge ${x.r}`, `registro = ${x.r}`, `scrive ${x.r}`][x.p], mem]);
    x.p++;
    disegna();
  }
  function disegna() {
    const dentro = (i) => f[i].p > 0 && f[i].p < 3, fine = f[0].p === 3 && f[1].p === 3;
    bt.forEach((b, i) => {
      const chiuso = protetto && dentro(1 - i) && f[i].p === 0;
      b.disabled = f[i].p === 3 || chiuso;
      b.textContent = `Flusso ${'AB'[i]}: ${f[i].p === 3 ? 'terminato' : chiuso ? 'attende' : PASSI[f[i].p].toLowerCase()}`;
    });
    const msg = !storia.length ? ['Memoria: 5', 'Scegliere quale flusso esegue il prossimo passo.']
      : !fine ? [`Memoria: ${mem}`, `Registro di A: ${f[0].r ?? '–'}. Registro di B: ${f[1].r ?? '–'}.`]
      : mem === 7 ? ['Risultato 7: corretto', 'Un flusso ha terminato prima che l’altro leggesse.']
      : ['Risultato 6: un incremento è perduto', 'Entrambi hanno letto 5, prima che l’altro scrivesse.'];
    box.querySelector('.passo').innerHTML = `<b>${msg[0]}</b><p>${msg[1]}</p>`;
    const col = Array.from({ length: 6 }, (_, k) => storia[k]);
    const riga = (n, g) => `<tr><th scope="row">${n}</th>${col.map(g).join('')}</tr>`;
    box.querySelector('table').innerHTML = `<thead><tr><th>Passo</th>${col.map((_, k) => `<th>${k + 1}</th>`).join('')}</tr></thead><tbody>`
      + [0, 1].map((i) => riga('AB'[i], (s) => (s && s[0] === i ? `<td class="${i ? 'hw' : 'kr'}">${s[1]}</td>` : '<td></td>'))).join('')
      + riga('Memoria', (s) => `<td>${s ? s[2] : ''}</td>`) + '</tbody>';
  }
  function via() { mem = 5; f = [{ p: 0, r: null }, { p: 0, r: null }]; storia = []; disegna(); }
  bt.forEach((b, i) => { b.onclick = () => passo(i); });
  box.querySelector('[data-r]').onclick = via;
  box.querySelector('input').onchange = (e) => { protetto = e.target.checked; via(); };
  via();
}
