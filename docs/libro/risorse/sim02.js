/* Capitolo 2: cache a due vie con 8 insiemi, linee di 8 byte, sostituzione LRU o casuale */
{
  const box = document.getElementById('sim-sim02');
  const INS = 8, VIE = 2, LINEA = 8;
  let passo = 4, n = 8, k = 0, caso = false;

  function esegui(fino) {
    const c = Array.from({ length: INS }, () => []);   // ogni insieme: linee, dalla più recente
    let hit = 0, ult = null, seme = 7;                 // seme fisso: «Indietro» ripercorre la stessa storia
    for (let i = 0; i < fino; i++) {
      const ind = (i % n) * passo, lin = Math.floor(ind / LINEA), s = lin % INS;
      const j = c[s].indexOf(lin), trovato = j >= 0;
      let espulsa = null;
      if (trovato) { c[s].splice(j, 1); hit++; } else if (c[s].length === VIE) {
        seme = (seme * 1103515245 + 12345) % 2147483648;
        espulsa = c[s].splice(caso ? (seme >> 16) % VIE : VIE - 1, 1)[0];
      }
      c[s].unshift(lin);
      ult = { ind, lin, s, trovato, espulsa, giro: Math.floor(i / n) + 1 };
    }
    return { c, hit, ult };
  }

  box.innerHTML = `<div class="com"><button type="button">Indietro</button><button type="button" class="pri">Avanti</button><button type="button">Un giro</button><span></span>
    <label>Passo <select>${[4, 8, 16, 32, 64].map((p) => `<option value="${p}">${p} byte</option>`).join('')}</select></label>
    <label>Letture per giro <select>${[4, 8, 16, 24].map((p) => `<option${p === 8 ? ' selected' : ''}>${p}</option>`).join('')}</select></label>
    <label>Sostituzione <select><option>LRU</option><option>casuale</option></select></label></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const [ind, av, giro] = box.querySelectorAll('button'), [sp, sn, sc] = box.querySelectorAll('select');
  function disegna() {
    const { c, hit, ult } = esegui(k);
    box.querySelector('.com span').textContent = `${k} letture, ${hit} hit, ${k - hit} miss`;
    box.querySelector('.passo').innerHTML = ult
      ? `<span class="chi ${ult.trovato ? 'hw' : 'kr'}">${ult.trovato ? 'Hit' : 'Miss'}</span><b>Giro ${ult.giro}: indirizzo ${ult.ind}</b>
         <p>Linea ${ult.lin}, insieme ${ult.lin} mod ${INS} = ${ult.s}. ${ult.trovato ? 'La linea è già presente.' : ult.espulsa !== null ? `L’insieme è pieno: viene espulsa la linea ${ult.espulsa}.` : 'La linea viene caricata in una via libera.'}</p>`
      : '<b>Cache vuota</b><p>Il programma legge una sequenza di indirizzi a distanza costante, poi ricomincia da capo.</p>';
    const riga = (v) => `<tr><th scope="row">Via ${v}</th>${c.map((s, i) => {
      const l = s.slice().sort((a, b) => a - b)[v];
      return `<td class="${l === undefined ? '' : ult && ult.s === i && ult.lin === l ? (ult.trovato ? 'hw' : 'kr') : 'us'}">${l === undefined ? '–' : 'linea ' + l}</td>`;
    }).join('')}</tr>`;
    box.querySelector('table').innerHTML = `<thead><tr><th>Insieme</th>${c.map((_, i) => `<th scope="col">${i}</th>`).join('')}</tr></thead><tbody>${riga(0)}${riga(1)}</tbody>`;
    ind.disabled = k === 0;
  }
  ind.onclick = () => { k--; disegna(); };
  av.onclick = () => { k++; disegna(); };
  giro.onclick = () => { k += n - (k % n); disegna(); };
  sp.onchange = () => { passo = +sp.value; k = 0; disegna(); };
  sn.onchange = () => { n = +sn.value; k = 0; disegna(); };
  sc.onchange = () => { caso = sc.selectedIndex === 1; k = 0; disegna(); };
  disegna();
}
