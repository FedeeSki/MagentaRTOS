/* Capitolo 5: cambio di contesto da A a B dopo OS_Yield() */
{
  const box = document.getElementById('sim-sim05');
  const hex = (n) => '0x' + n.toString(16).toUpperCase().padStart(8, '0');
  let fpu = false, k = 0;

  function passi() {
    const HW = fpu ? 104 : 32, A0 = 0x200013C0, Bs = 0x20002378, er = fpu ? 0xFFFFFFED : 0xFFFFFFFD;
    const s = { modo: 'Thread, non privilegiato', stack: 'PSP', task: 'Task A', psp: A0, lim: 0x20001068, lr: 'indirizzo di ritorno', bp: '0x00',
                a: [], asp: null, b: ['hw', 'sw'], bsp: Bs };
    const out = [];
    const p = (chi, tit, testo, cambi = {}) => { Object.assign(s, cambi); out.push({ ...s, a: [...s.a], b: [...s.b], chi, tit, testo }); };
    p('us', 'Il task A è in esecuzione', 'Il task B è sospeso: tutto il suo contesto si trova già nel suo stack, dove era stato salvato in precedenza.');
    p('hw', 'A esegue SVC: salvataggio hardware', `Il processore scrive ${HW} byte sullo stack di A${fpu ? ' (lo spazio per S0–S15 è solo riservato)' : ''}, passa in Handler mode e carica EXC_RETURN in LR.`,
      { a: ['hw'], psp: A0 - HW, modo: 'Handler (SVCall)', stack: 'MSP', lr: hex(er) });
    p('kr', 'Il kernel chiede il cambio', 'Il gestore della system call riconosce OS_Yield e imposta PENDSVSET. Non scambia nulla: PendSV ha priorità minima e deve attendere.');
    p('hw', 'Tail-chaining verso PendSV', 'SVCall termina. PendSV è in attesa, quindi il processore vi passa direttamente, senza ripristinare e risalvare il frame.', { modo: 'Handler (PendSV)' });
    p('kr', 'Sezione critica e controlli', 'PendSV alza BASEPRI a 0xA0 e verifica che PSP sia allineato e che i frame rientrino nello stack di A.', { bp: '0xA0' });
    if (fpu) p('kr', 'Salvataggio di S16–S31', 'Il bit 4 di EXC_RETURN vale 0: A ha usato la FPU. VSTMDB scrive 64 byte e costringe l’hardware a completare anche S0–S15.', { a: ['hw', 'fp'] });
    const sw = A0 - HW - (fpu ? 64 : 0) - 40;
    p('kr', 'Salvataggio della seconda metà', `STMDB scrive R4–R11, R12 e LR: 40 byte. L’indirizzo finale, ${hex(sw)}, è conservato nel TCB di A.`, { a: fpu ? ['hw', 'fp', 'sw'] : ['hw', 'sw'], asp: sw });
    p('kr', 'Lo scheduler sceglie B', 'OS_Scheduler aggiorna currentTCB. Da questo istante il kernel lavora per B.', { task: 'Task B' });
    p('kr', 'La MPU cambia finestra', 'OS_MPU_Switch disattiva le regioni di A e programma quelle di B. Lo stack di A non è più accessibile al codice utente.');
    p('kr', 'Ripristino di R4–R11 e LR di B', 'LDMIA legge 40 byte dallo stack di B. Il kernel controlla che EXC_RETURN sia uno dei due valori ammessi.', { b: ['hw'], bsp: null, lr: '0xFFFFFFFD' });
    if (fpu) p('kr', 'Pulizia della FPU', 'B non è privilegiato e non usa la FPU, ma i registri contengono ancora i valori di A. Il kernel azzera S0–S31 e FPSCR.');
    p('kr', 'PSP passa a B', 'Si aggiornano PSP, PSPLIM e CONTROL, poi si ripristina BASEPRI. È il punto in cui cambia il flusso di esecuzione.', { psp: Bs + 40, lim: 0x20002068, bp: '0x00' });
    p('hw', 'BX LR: ripristino hardware', 'Il processore riconosce EXC_RETURN, legge il frame dallo stack di B e torna in Thread mode. B prosegue dall’istruzione a cui si era fermato.',
      { b: [], psp: Bs + 72, modo: 'Thread, non privilegiato', stack: 'PSP', lr: 'indirizzo di ritorno' });
    return out;
  }

  const CHI = { us: 'Codice utente', hw: 'Hardware', kr: 'Kernel' };
  const pezzi = { hw: () => ['hw', 'frame hardware', fpu ? 70 : 42], fp: () => ['kr', 'S16–S31', 40], sw: () => ['kr', 'R4–R11, R12, LR', 38] };
  function pila(nome, parti, sp, isB) {
    const r = parti.map((x) => { const [c, t, h] = isB && x === 'hw' ? ['hw', 'frame hardware', 42] : pezzi[x](); return `<div class="${c}" style="height:${h}px">${t}</div>`; });
    return `<section><h4>Stack di ${nome}</h4><div class="pila"><div class="us" style="height:34px">dati del task</div>${r.join('')}<div class="ris" style="height:30px">riserva, 104 byte</div></div>
      <p class="psp">TCB: ${sp ? hex(sp) : '—'}</p></section>`;
  }

  box.innerHTML = `<div class="com"><button type="button" data-d="-1">Indietro</button><button type="button" class="pri" data-d="1">Avanti</button><span></span>
    <label><input type="checkbox" id="sim05-fpu">Il task A usa la FPU</label></div><div class="passo" aria-live="polite"></div><div class="viste"></div>`;
  const [ind, av] = box.querySelectorAll('button');
  function disegna() {
    const pp = passi();
    k = Math.min(k, pp.length - 1);
    const s = pp[k], v = pp[k - 1] || s;
    const voci = [['Modo', 'modo'], ['Stack attivo', 'stack'], ['currentTCB', 'task'], ['PSP', 'psp'], ['PSPLIM', 'lim'], ['LR', 'lr'], ['BASEPRI', 'bp']];
    const val = (x) => typeof x === 'number' ? hex(x) : x;
    box.querySelector('.com span').textContent = `Passo ${k + 1} di ${pp.length}`;
    box.querySelector('.passo').innerHTML = `<span class="chi ${s.chi}">${CHI[s.chi]}</span><b>${s.tit}</b><p>${s.testo}</p>`;
    box.querySelector('.viste').innerHTML = `<section><h4>Processore</h4><dl>${voci.map(([n, c]) => `<dt>${n}</dt><dd${s[c] !== v[c] ? ' class="nuovo"' : ''}>${val(s[c])}</dd>`).join('')}</dl></section>`
      + pila('A', s.a, s.asp) + pila('B', s.b, s.bsp, true);
    ind.disabled = k === 0;
    av.disabled = k === pp.length - 1;
  }
  ind.onclick = () => { k--; disegna(); };
  av.onclick = () => { k++; disegna(); };
  box.querySelector('input').onchange = (e) => { fpu = e.target.checked; k = 0; disegna(); };
  disegna();
}
