/* Capitolo 6: controllo di un intervallo di indirizzi con aritmetica a 32 bit */
{
  const box = document.getElementById('sim-sim06');
  const A = 0x20010000, B = 0x20011000, W = 2 ** 32;
  const hex = (v) => '0x' + v.toString(16).toUpperCase().padStart(8, '0');
  const casi = [
    ['Area interna', 0x20010100, 256], ['Fino all’ultimo byte', 0x20010F00, 256], ['Un byte di troppo', 0x20010F00, 257],
    ['Inizio prima della zona', 0x2000FFF0, 32], ['Lunghezza enorme', 0x20010010, 0xFFFFFFF8], ['Area vuota alla fine', B, 0],
  ];
  box.innerHTML = `<div class="com"><label>Caso <select>${casi.map((c) => `<option>${c[0]}</option>`).join('')}</select></label>
    <label>p <input size="11" spellcheck="false"></label><label>n <input size="11" spellcheck="false"></label></div>
    <div class="scorri" tabindex="0"><table class="cache"></table></div><div class="passo" aria-live="polite"></div>`;
  const s = box.querySelector('select'), [ip, ino] = box.querySelectorAll('input');
  const si = (v) => `<td class="${v ? 'hw' : 'us'}">${v ? 'vero' : 'falso'}</td>`;
  function calcola() {
    const leggi = (e) => (e.value.trim() === '' ? NaN : Number(e.value)), p = leggi(ip), n = leggi(ino);
    if (![p, n].every((v) => Number.isInteger(v) && v >= 0 && v < W)) {
      box.querySelector('.passo').innerHTML = '<b>Valore non valido</b><p>Inserire interi tra 0 e 0xFFFFFFFF.</p>';
      return;
    }
    const somma = (p + n) % W, reale = p + n;
    const errato = p >= A && somma <= B, c2 = p <= B, c3 = c2 && n <= B - p, giusto = p >= A && c2 && c3;
    box.querySelector('table').innerHTML = `<thead><tr><th>Controllo</th><th>Prima</th><th>Seconda</th><th>Terza</th><th>Esito</th></tr></thead><tbody>
      <tr><th scope="row">p ≥ a, p + n ≤ b</th>${si(p >= A)}${si(somma <= B)}<td>–</td><td class="${errato ? 'kr' : 'us'}">${errato ? 'accetta' : 'rifiuta'}</td></tr>
      <tr><th scope="row">p ≥ a, p ≤ b, n ≤ b − p</th>${si(p >= A)}${si(c2)}${c2 ? si(c3) : '<td>–</td>'}<td class="${giusto ? 'kr' : 'us'}">${giusto ? 'accetta' : 'rifiuta'}</td></tr></tbody>`;
    box.querySelector('.passo').innerHTML = `<b>Zona consentita: da ${hex(A)} a ${hex(B)}, estremo escluso</b><p>p + n vale ${hex(somma)} a 32 bit${
      reale >= W ? ', perché la somma supera il massimo e riparte da zero' : ''}. ${errato === giusto ? 'I due controlli concordano.' : 'Il primo controllo accetta un’area non consentita.'}</p>`;
  }
  function carica() { ip.value = hex(casi[s.selectedIndex][1]); ino.value = String(casi[s.selectedIndex][2]); calcola(); }
  s.onchange = carica;
  ip.oninput = ino.oninput = calcola;
  carica();
}
