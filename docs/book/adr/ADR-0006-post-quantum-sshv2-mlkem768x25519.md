# ADR-0006 — Scambio Chiavi SSHv2 Post-Quantum Ibrido `mlkem768x25519-sha256`

- **Data**: 2026-12-23
- **Stato**: Accettata (estende [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md))
- **Autore**: Federico
- **Dipendenze**: [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md), [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md)

---

## Contesto

A partire da `OpenSSH 10+`, lo scambio chiavi predefinito per proteggere le sessioni SSH contro attacchi *harvest-now, decrypt-later* (registrazione del traffico cifrato oggi per decifrarlo in futuro con un computer quantistico) è lo schema ibrido **`mlkem768x25519-sha256`** (`draft-ietf-sshm-mlkem-hybrid-kex`), che combina l'algoritmo di incapsulamento di chiavi su reticoli **ML-KEM-768** (definito in **NIST FIPS 203**) con **X25519** (RFC 7748) e **SHA-256**.

Con la sola offerta `curve25519-sha256` di Fase 3, `OpenSSH_10.2p1` emetteva un avviso esplicito a ogni login. Inoltre, **Mbed TLS 3.6.6** incluso nel `pico-sdk` non espone né le funzioni XOF **SHAKE128/SHAKE256** (FIPS 202) né **ML-KEM-768**, rendendo necessaria una decisione architetturale compatibile con i vincoli di MagentaRTOS su RP2350 (zero `malloc`, single-context SHA-256 hardware, budget SRAM/stack controllato e zero byte extra su `L1`/`L2`/`L4`).

---

## Decisioni Architetturali

### 1. Modulo C99 Puro `mlkem768.h/.c` (FIPS 202 + Algoritmo ML-KEM-768 secondo FIPS 203)

- **Implementazione autonoma senza dipendenze esterne** (`Magenta/net/ssh/mlkem768.h`, `Magenta/net/ssh/mlkem768.c`, compilata esclusivamente per `TEST=L3` e suite host):
  - **FIPS 202**: permutazione `Keccak-f[1600]` (24 round, costanti in Flash) per `SHA3-256` ($H$), `SHA3-512` ($G$), `SHAKE128` (XOF streaming a blocchi da `168 B` per `SampleNTT`) e `SHAKE256` ($\text{PRF}_2$ e $J$).
  - **Algoritmo ML-KEM-768 secondo FIPS 203** ($n = 256$, $q = 3329$, $k = 3$, $\eta_1 = \eta_2 = 2$, $d_u = 10$, $d_v = 4$; `ek = 1184 B`, `dk = 2400 B`, `ct = 1088 B`, `ss = 32 B`):
    - Domain separation FIPS 203 Algorithm 13: $G(d \mathbin{\|} 0\text{x}03)$ (`33 B`).
    - **Streaming della matrice $\hat{A}$**: ogni polinomio $\hat{A}_{i,j}$ (`512 B`) viene generato on-the-fly da `SHAKE128(rho || j || i)` e accumulato direttamente in `t_hat[i]` / `u[i]`, risparmiando `4096 B` di SRAM rispetto alla materializzazione di $\hat{A}[3][3]$.
    - **Controlli normativi**: FIPS 203 §7.2 (`mlkem768_ek_is_valid`: verifica che tutti i 768 coefficienti a 12 bit di `ek` siano strettamente `< 3329`) e §7.3 (`SHA3-256(ek) == dk[2336..2367]` + validità `ek` in `Decaps`).
    - **Implicit rejection constant-time**: confronto `ct == ct'` tramite `mlkem_ct_neq_mask()` che restituisce una maschera intera `uint8_t` (`0x00`/`0xFF`, mai `bool`) protetta da value barrier (`__asm__ volatile`), seguita da selezione branchless `mlkem_cmov_ct()` tra la chiave valida $K'$ e la chiave di rifiuto $\bar{K} = J(z \mathbin{\|} ct)$ (notazione FIPS 203 Algorithm 18; nel codice i due buffer corrispondono ai campi `k_bar` e `k_rej` di `mlkem768_work_t`).
    - **Aritmetica divisionless & audit strutturale ARM `-O3`**: `montgomery_reduce`, `barrett_reduce`, `canon_mod_q` e `Compress_d`/`Decompress_d` ($d \in \{1, 4, 10\}$) non utilizzano mai `/` né `%`. Tutte le 18 funzioni che elaborano dati segreti sono marcate `__attribute__((noinline, noclone))` (`MLKEM_NOINLINE`) e verificate automaticamente dal gate `[ARM-CT-DISASM]` (con test negativo `[ARM-CT-NEG-TEST]`) su `mlkem768.o` compilato con i flag reali `-mcpu=cortex-m33 -mthumb -O3`: `0` istruzioni `sdiv`/`udiv`, `0` `it`/`cbz`/`cbnz`, e limiti esatti `(tot, fwd)` sui branch (0 branch in avanti su 15 funzioni su 18).
  - **Workspace esplicito `mlkem768_work_t`** (`7280 B`, vincolato da `_Static_assert(sizeof(mlkem768_work_t) <= 7424U)`): zero `malloc`, zero variabili globali mutabili; contiene tutti i buffer polinomiali, lo stato Keccak e tutti i buffer segreti con nome (`m`, `k_bar`, `k_rej`, `kr`, `coins`), azzerati da `mlkem768_zeroize()` su ogni uscita.
  - **Provenienza dei KAT**: i vettori deterministici `KeyGen`/`Encaps`/`Decaps`/implicit rejection sono stati generati e cross-verificati byte-per-byte contro il provider nativo `ML-KEM-768` di **OpenSSL 3.5.5** (`OSSL_PKEY_PARAM_ML_KEM_SEED` / `OSSL_KEM_PARAM_IKME`).

### 2. Integrazione in `magenta_sshd`, Negoziazione Simmetrica e Budget SRAM

- **Negoziazione RFC 4253 §7.1 simmetrica**: separati `parse_kexinit_lists()` e la funzione pura `select_kex_alg(client_kex, client_len, server_kex, server_len, &alg)` che itera sempre la lista del **client** cercando in quella del **server**, con `build_kexinit(kex_list, ...)` parametrizzata per ruolo.
  - Il server pubblicizza `"mlkem768x25519-sha256,curve25519-sha256"` (preferenza PQ, fallback automatico per client legacy).
  - Il loopback client (`ssh_loopback_client_exec_kex(..., bool use_pq)`) pubblicizza **esclusivamente** l'algoritmo richiesto (`use_pq = true` → `"mlkem768x25519-sha256"`; `use_pq = false` → `"curve25519-sha256"`) e rifiuta qualsiasi mismatch, impedendo downgrade silenziosi.
- **Formato filo `mlkem768x25519-sha256`** (`draft-ietf-sshm-mlkem-hybrid-kex`):
  - `SSH_MSG_KEX_HYBRID_INIT (30)`: `string C_INIT` (`1216 B` = `ek[1184]` || `x25519_client_pub[32]`).
  - `SSH_MSG_KEX_HYBRID_REPLY (31)`: `string K_S`, `string S_REPLY` (`1120 B` = `ct[1088]` || `x25519_server_pub[32]`), `string sig_H`.
  - **Combinazione e codifica di $K$**: $K_{\text{comb}} = \text{SHA-256}(K_{\text{PQ}} \mathbin{\|} K_{\text{CL}})$ (`32 B`), codificato come **SSH `string`** (`00 00 00 20 || K_comb[32]`, `36 B`, **non `mpint`**) sia nell'exchange hash $H$ sia nella derivazione delle 6 chiavi RFC 4253 `'A'..'F'`. Il fallback `curve25519-sha256` mantiene la codifica `mpint`.
  - Tutti i passaggi SHA-256 (`K_comb`, `H`, derivazione chiavi) usano `ssh_crypto_sha256_chunks()` rispettando l'invariante single-context hardware `0x400F8000` di [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md).
- **Layout `ssh_session_work_t` & riuso scratch per il KAT on-silicon**:
  - La sotto-struct `work->kex` contiene `c_init_pkt[1221]`, `s_reply[1120]`, `union { uint8_t mlkem_dk[2400]; uint8_t reply_buf[1536]; } role` (risparmiando `1536 B` per sessione), `mlkem768_work_t mlkem`, `s_priv`, `k_pq`, `k_cl`, `k_comb`. `sizeof(ssh_session_work_t) = 26,816 B` (`_Static_assert <= 27,648 B`), zeroizzata subito dopo `NEWKEYS` (`zeroize_kex_scratch`) e su ogni exit path (`cleanup`).
  - `ssh_crypto_selftest_with_scratch(ek_buf, dk_buf, ct_buf, mw)` riusa i campi di `g_srv_work.kex` prima dell'apertura del listener (**0 B** di BSS permanente extra, **0 B** di stack extra, nessuna dipendenza circolare tra `ssh_crypto.h` e `ssh_server.h`, nessun lock ricorsivo) e confronta i digest SHA-256 attesi (`160 B` in Flash).
- **Self-test on-silicon dual-KEX**: Fase 1 (`exec "uptime"`) esercita **`mlkem768x25519-sha256`**, Fase 2 (chiave temporanea revocata → `SSH_CLI_ERR_AUTH_DENIED`) esercita **`curve25519-sha256`**, verificando entrambi gli scambi chiavi a ogni boot prima di aprire la porta `22`.
- **Telemetria `net` con zero impatto su `L1`/`L2`/`L4`**: i campi `ssh_last_kex`, `ssh_kex_pq`, `ssh_kex_classic` in `os_net_info_t` e la riga `KEX` di `cmd_net()` sono protetti da `#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)`, preservando `text/data/bss` di `L1`, `L2` e `L4` identici al byte alla baseline.

---

## Limiti Noti Accettati

1. **Qualità RBG (`pico_rand`) rispetto a FIPS 203 §3.3**: l'implementazione esegue l'algoritmo ML-KEM-768 secondo FIPS 203 (verificato tramite KAT), ma non costituisce un modulo certificato FIPS 203/ACVP. Su RP2350, `CTR_DRBG` (AES-256) è seminato da `pico_rand::get_rand_64()`, il cui stato `rng_128_t` (128 bit) mescolato con campioni TRNG/ROSC grezzi non raggiunge formalmente i 192 bit di sicurezza RBG richiesti da FIPS 203 §3.3; il seeding diretto condizionato dal TRNG hardware `0x400F0000` resta lavoro futuro.
2. **Autenticazione classica**: host key e user authentication restano `ecdsa-sha2-nistp256`. La protezione post-quantum di `mlkem768x25519-sha256` copre la **confidenzialità** del traffico contro attacchi *harvest-now, decrypt-later*, non l'autenticazione contro un avversario quantistico attivo in tempo reale.
3. **Perimetro delle garanzie constant-time e residui di stack**: il vincolo "nessun buffer segreto con nome sullo stack" riguarda le variabili applicative (`m`, `k_bar`, `k_rej`, `kr`, `coins`, `s_priv`, `k_pq`, `k_cl`, `k_comb`); gli spill temporanei nei registri/frame di `Keccak`/NTT generati dal compilatore non sono completamente azzerabili da C standard. Il gate `[ARM-CT-DISASM]` verifica l'assenza di `sdiv`/`udiv` e la struttura dei branch sulle 18 funzioni elencate per la versione di ARM GCC installata, non costituisce una dimostrazione formale di assenza di ogni canale laterale.
4. **Rekey post-auth non supportato**: limite preesistente di `magenta_sshd` (`SSH_MSG_KEXINIT` dopo l'autenticazione chiude con `DISCONNECT`), invariato rispetto a [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md).

---

## Conseguenze

- **Pro**: connessione nativa da `OpenSSH_10.2p1` con negoziazione automatica di `mlkem768x25519-sha256` e **zero warning post-quantum**, fallback automatico a `curve25519-sha256`, **0 byte extra** su `L1`/`L2`/`L4`, e riduzione effettiva dello stack HWM su `Task_NetSsh` (`3128 → 2608 B`) e `Task_SshSelfTest` (`3328 → 3216 B`) grazie allo spostamento dei buffer KEX in `ssh_session_work_t`.
- **Contro / Trade-off**: su `TEST=L3`, `+11,176 B` di Flash (`.text` `467,276 → 478,452 B`, di cui `8,960 B` per `mlkem768.o`) e `+24,316 B` di `.bss` (`180,360 → 204,676 B`, lasciando `~315 KB` di SRAM libera su `520 KB`); dipendenza del gate `[ARM-CT-DISASM]` dalla toolchain ARM installata (un aggiornamento del compilatore che cambi la forma dei branch richiede un nuovo audit manuale).
