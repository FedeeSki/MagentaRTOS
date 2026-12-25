/* Capitolo 21: scambio Diffie-Hellman con numeri piccoli, estraneo nel mezzo, firma del server */
{
  const box = document.getElementById('sim-sim21');
  const P = 2039, G = 7;          /* p primo; 7 genera l'intero gruppo */
  const pot = (b, e) => { let r = 1; for (let i = 0; i < e; i++) r = (r * b) % P; return r; };
  const caso = () => 2 + Math.floor(Math.random() * (P - 4));
  let estraneo = false, firma = false, fase, v;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-p>Passo</button><button type="button" data-e></button>
    <button type="button" data-f></button><button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = (s) => box.querySelector(s);

  function disegna(titolo, testo) {
    b('[data-e]').textContent = `Estraneo: ${estraneo ? 'nel mezzo' : 'assente'}`;
    b('[data-f]').textContent = `Firma: ${firma ? 'verificata' : 'ignorata'}`;
    b('[data-p]').disabled = fase >= 4;
    b('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    const c = (x, k) => (x === undefined ? '<td>—</td>' : `<td class="${k}">${x}</td>`);
    const righe = [
      ['Segreto', c(fase > 0 ? v.a : undefined, 'us'), c(fase > 0 && estraneo ? v.m : undefined, 'hw'), c(fase > 0 ? v.b : undefined, 'kr')],
      ['Valore inviato', c(fase > 0 ? v.A : undefined, 'us'), c(fase > 0 && estraneo ? v.M : undefined, 'hw'), c(fase > 1 ? v.B : undefined, 'kr')],
      ['Valore ricevuto', c(fase > 1 ? v.versoC : undefined, 'us'), c(fase > 1 && estraneo ? `${v.A} e ${v.B}` : undefined, 'hw'), c(fase > 0 ? v.versoS : undefined, 'kr')],
      ['Chiave calcolata', c(v.kc, 'us'), c(v.km, 'hw'), c(v.ks, 'kr')],
    ];
    b('table').innerHTML = `<thead><tr><td></td><th scope="col">Client</th><th scope="col">Estraneo</th><th scope="col">Server</th></tr></thead><tbody>${
      righe.map(([n, ...t]) => `<tr><th scope="row">${n}</th>${t.join('')}</tr>`).join('')}</tbody>`;
  }
  function passo() {
    fase++;
    if (fase === 1) {
      v.versoS = estraneo ? v.M : v.A;
      disegna('Il client invia A', estraneo ? `Il client invia ${v.A}. L’estraneo lo trattiene e consegna al server il proprio, ${v.M}.` : `A = ${G}<sup>${v.a}</sup> mod ${P} = ${v.A}. Il segreto resta nel client.`);
    } else if (fase === 2) {
      v.versoC = estraneo ? v.M : v.B;
      disegna('Il server risponde con B e la firma', estraneo ? `La firma copre i valori visti dal server: ${v.versoS} e ${v.B}. L’estraneo consegna al client ${v.M}, con la stessa firma.` : `B = ${v.B}. La firma copre i due valori, ${v.A} e ${v.B}.`);
    } else if (fase === 3 && firma && estraneo) {
      fase = 4;
      disegna('Il client chiude la connessione', `Ha inviato ${v.A} e ricevuto ${v.versoC}, ma la firma riguarda ${v.versoS} e ${v.B}. Non corrisponde, e l’estraneo non sa produrne un’altra.`);
    } else if (fase === 3) {
      v.kc = pot(v.versoC, v.a); v.ks = pot(v.versoS, v.b);
      if (estraneo) v.km = `${pot(v.A, v.m)} e ${pot(v.B, v.m)}`;
      disegna('Ciascuno calcola la chiave', firma ? 'La firma corrisponde ai valori visti dal client: si può proseguire.' : 'Il client non ha controllato la firma.');
    } else {
      disegna(estraneo ? 'Due canali cifrati, con l’estraneo in mezzo' : 'Una chiave in comune', estraneo
        ? 'L’estraneo ha una chiave con ciascuno: decifra, legge, cifra di nuovo. Nessuno dei due nota nulla.'
        : `Chi ha ascoltato conosce ${v.A} e ${v.B}, non ${v.kc}. Con numeri così piccoli lo troverebbe per tentativi; con quelli veri no.`);
    }
  }
  function via() {
    fase = 0;
    v = { a: caso(), b: caso(), m: caso() };
    while (v.m === v.a || v.m === v.b) v.m = caso();
    v.A = pot(G, v.a); v.B = pot(G, v.b); v.M = pot(G, v.m);
    disegna('Pronti a scambiare le chiavi', `Tutti conoscono p = ${P} e g = ${G}.`);
  }
  b('[data-p]').onclick = passo; b('[data-v]').onclick = via;
  b('[data-e]').onclick = () => { estraneo = !estraneo; via(); };
  b('[data-f]').onclick = () => { firma = !firma; via(); };
  via();
}
