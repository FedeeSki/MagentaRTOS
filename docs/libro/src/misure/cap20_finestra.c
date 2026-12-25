/* Capitolo 20: quanto trasporta TCP, al variare di ritardo e perdite. Il codice e' quello di lwIP,
 * con la configurazione di MagentaRTOS; il collegamento e il tempo sono simulati. Dalla radice,
 * con PICO_SDK_PATH impostato:
 *   L=$PICO_SDK_PATH/lib/lwip
 *   gcc -O2 -w -DMAGENTA_HOST_TEST -Idocs/libro/src/misure/cap20 -I$L/src/include \
 *       -I$L/contrib/ports/unix/port/include docs/libro/src/misure/cap20_finestra.c \
 *       $L/src/core/[!s]*.c $L/src/core/s[!y]*.c $L/src/core/ipv4/i*.c -o /tmp/finestra && /tmp/finestra
 * Con -DFINESTRA=16 la finestra passa da 4 a 16 segmenti.
 * I due estremi sono nella stessa pila: ogni pacchetto esce, aspetta, e rientra. Nessun limite di
 * velocita' del mezzo: resta solo quello del protocollo. */
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { VOLO = 512, TOTALE = 1000000 };
static struct { struct pbuf *p; u32_t arrivo; } volo[VOLO];
static u32_t adesso, ritardo;
static unsigned testa, coda, inviati, persi;
static double perdita;
static u32_t ricevuti, accodati;
static struct netif rete;

u32_t sys_now(void) { return adesso; }
unsigned int lwip_port_rand(void) { return (unsigned)lrand48(); }

static err_t esce(struct netif *n, struct pbuf *p, const ip4_addr_t *a) {
    (void)n; (void)a;
    inviati++;
    if (drand48() < perdita) { persi++; return ERR_OK; }
    struct pbuf *c = pbuf_clone(PBUF_RAW, PBUF_RAM, p);
    if (c == NULL || testa - coda >= VOLO) { if (c) pbuf_free(c); persi++; return ERR_OK; }
    volo[testa % VOLO].p = c;
    volo[testa++ % VOLO].arrivo = adesso + ritardo;
    return ERR_OK;
}
static err_t prepara(struct netif *n) { n->output = esce; n->mtu = 1500; n->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP; return ERR_OK; }

static void riempi(struct tcp_pcb *c) {
    static const char dati[TCP_MSS];
    while (accodati < TOTALE && tcp_sndbuf(c) >= TCP_MSS && tcp_write(c, dati, TCP_MSS, TCP_WRITE_FLAG_COPY) == ERR_OK) accodati += TCP_MSS;
    tcp_output(c);
}
static err_t confermato(void *u, struct tcp_pcb *c, u16_t n) { (void)u; (void)n; riempi(c); return ERR_OK; }
static err_t connesso(void *u, struct tcp_pcb *c, err_t e) { (void)u; (void)e; riempi(c); return ERR_OK; }
static err_t riceve(void *u, struct tcp_pcb *c, struct pbuf *p, err_t e) {
    (void)u; (void)e;
    if (p == NULL) return ERR_OK;
    ricevuti += p->tot_len;
    tcp_recved(c, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}
static err_t accetta(void *u, struct tcp_pcb *c, err_t e) { (void)u; (void)e; tcp_recv(c, riceve); return ERR_OK; }

static double prova(u32_t rtt, double p) {       /* KB/s */
    ip4_addr_t ip;
    IP4_ADDR(&ip, 10, 0, 0, 1);
    ritardo = rtt / 2; perdita = p; ricevuti = accodati = 0; inviati = persi = 0;
    struct tcp_pcb *c = tcp_new();
    tcp_sent(c, confermato);
    u32_t inizio = adesso;
    if (tcp_connect(c, &ip, 22, connesso) != ERR_OK) return 0;
    tcp_output(c);
    while (ricevuti < TOTALE && adesso - inizio < 3600000) {
        while (coda != testa && (s32_t)(volo[coda % VOLO].arrivo - adesso) <= 0) ip4_input(volo[coda++ % VOLO].p, &rete);
        sys_check_timeouts();
        adesso++;
    }
    double s = (adesso - inizio) / 1000.0, kb = ricevuti / s / 1000;
    tcp_abort(c);
    perdita = 0;
    for (int i = 0; i < 2000; i++, adesso++) {
        while (coda != testa && (s32_t)(volo[coda % VOLO].arrivo - adesso) <= 0) ip4_input(volo[coda++ % VOLO].p, &rete);
        sys_check_timeouts();
    }
    return kb;
}

int main(void) {
    ip4_addr_t ip, m, g;
    srand48(1);
    lwip_init();
    IP4_ADDR(&ip, 10, 0, 0, 1); IP4_ADDR(&m, 255, 255, 255, 0); IP4_ADDR(&g, 0, 0, 0, 0);
    netif_add(&rete, &ip, &m, &g, NULL, prepara, ip4_input);
    netif_set_default(&rete);
    struct tcp_pcb *s = tcp_new();
    if (tcp_bind(s, IP4_ADDR_ANY, 22) != ERR_OK) return 1;
    s = tcp_listen(s);
    tcp_accept(s, accetta);
    static const u32_t rtt[] = { 2, 10, 50, 200 };
    static const double pp[] = { 0.001, 0.01, 0.05 };
    printf("finestra %u byte, segmento %u\n", (unsigned)TCP_WND, (unsigned)TCP_MSS);
    for (int i = 0; i < 4; i++)
        printf("RTT %3u ms, nessuna perdita: %8.1f KB/s   (finestra/RTT = %8.1f)\n", (unsigned)rtt[i], prova(rtt[i], 0), (double)TCP_WND / rtt[i]);
    for (int i = 0; i < 3; i++) {
        double somma = 0;
        for (int k = 0; k < 30; k++) somma += prova(10, pp[i]);
        printf("RTT  10 ms, perdita %4.1f%%: %8.1f KB/s, media di 30 prove\n", pp[i] * 100, somma / 30);
    }
    return 0;
}
