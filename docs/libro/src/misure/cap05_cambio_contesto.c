/*
 * Misure del capitolo 5: costo di interruzioni, system call e cambio di contesto.
 * Si compila in una copia del repository, al posto di Magenta/tests/main.c, con TEST=core.
 * Nella copia va tolto da Magenta/CMakeLists.txt il comando check_elf_user_isolation.py,
 * che pretende i task del sistema completo. Risultati sulla console USB, una volta per avvio.
 *
 * Modalità dei task A e B:
 *   0 OS_Yield senza FPU    1 PendSV senza FPU
 *   2 OS_Yield con FPU      3 PendSV con FPU
 *   4 fine                 99 pausa durante l'ordinamento dei campioni
 *
 * Le prove senza FPU vengono prima: dopo la prima istruzione in virgola mobile un task
 * conserva CONTROL.FPCA = 1, e da quel momento ogni suo cambio di contesto include la FPU.
 * Per ripetere le misure si riavvia la scheda.
 */
#include "pico/stdlib.h"
#include "hardware/irq.h"
#include "hardware/clocks.h"
#include "magenta.h"
#include "os_port.h"
#include <stdio.h>
#define CYC   (*(volatile uint32_t *)0xE0001004U)
#define DWTC  (*(volatile uint32_t *)0xE0001000U)
#define DEMCR (*(volatile uint32_t *)0xE000EDFCU)
#define ISPR1 (*(volatile uint32_t *)0xE000E204U)
#define N 4000U
#define IRQN 46U /* SPAREIRQ_0 */
static uint16_t smp[N]; static volatile uint32_t t0, n, mode, armed, tirq;
static void rec(uint32_t d){ if(n<N) smp[n++]=(uint16_t)(d>65535U?65535U:d); }
static void sortp(const char*name){
  for(uint32_t g=N/2;g;g/=2) for(uint32_t i=g;i<N;i++){uint16_t v=smp[i];uint32_t j=i;for(;j>=g&&smp[j-g]>v;j-=g)smp[j]=smp[j-g];smp[j]=v;}
  OS_SafePrintf("BENCH %s min=%u med=%u p99=%u max=%u\r\n",name,(unsigned)smp[0],(unsigned)smp[N/2],(unsigned)smp[N*99/100],(unsigned)smp[N-1]); }
static void h(void){ tirq=CYC; }
/* Attiva il contesto FPU. S16 è callee-saved e viene alterato di proposito: nessun chiamante lo usa. */
__attribute__((noinline)) static void usa_fpu(void){ __asm volatile("vmov.f32 s16,#1.0\n vmov.f32 s0,#2.0":::"s0"); }
/* Senza "general-regs-only" il compilatore può salvare un registro FPU nel prologo e falsare le prove 0 e 1. */
__attribute__((target("general-regs-only"))) static void body(uint32_t id){
  for(;;){
    uint32_t now=CYC;
    if(armed!=id+1U && armed) rec(now-t0);
    if(mode==99U){ armed=0; OS_Delay(5U); continue; }
    if(mode==4U){ armed=0; OS_Delay(20000U); continue; }
    if(n>=N){ static const char*nm[]={"yield_nofpu","pendsv_nofpu","yield_fpu","pendsv_fpu"}; armed=0; uint32_t m=mode; mode=99; sortp(nm[m]); OS_Delay(50U); n=0; mode=m+1U; continue; }
    if(mode>=2U) usa_fpu();
    armed=id+1U;
    if(mode&1U){ t0=CYC; scb_hw->icsr=M33_ICSR_PENDSVSET_BITS; __asm volatile("dsb\n isb"); }
    else { t0=CYC; OS_Yield(); }
  } }
OS_TASK_STACK_DEFINE(TaskA,512); OS_TASK_TCB_DEFINE(TaskA); void TaskA_Func(void){ body(0); }
OS_TASK_STACK_DEFINE(TaskB,512); OS_TASK_TCB_DEFINE(TaskB); void TaskB_Func(void){ body(1); }
OS_TASK_STACK_DEFINE(TaskI,512); OS_TASK_TCB_DEFINE(TaskI);
void TaskI_Func(void){
  OS_Delay(3000U);
  DEMCR|=1UL<<24; DWTC|=1U; CYC=0;
  irq_set_exclusive_handler(IRQN,h); irq_set_priority(IRQN,0x80); irq_set_enabled(IRQN,true);
  {
    OS_SafePrintf("BENCH clk=%lu\r\n",(unsigned long)clock_get_hz(clk_sys));
    n=0; while(n<N){ uint32_t a=CYC; uint32_t b=CYC; rec(b-a);} sortp("lettura_contatore"); OS_Delay(50);
    n=0; while(n<N){ uint32_t a=CYC; (void)OS_GetTicks(); uint32_t b=CYC; rec(b-a);} sortp("svc_getticks"); OS_Delay(50);
    n=0; while(n<N){ uint32_t a=CYC; ISPR1=1UL<<(IRQN-32U); __asm volatile("dsb\n isb"); rec(tirq-a);} sortp("irq_ingresso"); OS_Delay(50);
    n=0; armed=0; mode=0;
  }
  for(;;) OS_Delay(60000U); }
int main(void){
  stdio_init_all(); sleep_ms(2000); OS_Init(); mode=99;
  (void)OS_TASK_CREATE_STATIC_PRIVILEGED(TaskI,TaskI_Func,512,20);
  (void)OS_TASK_CREATE_STATIC_PRIVILEGED(TaskA,TaskA_Func,512,10);
  (void)OS_TASK_CREATE_STATIC_PRIVILEGED(TaskB,TaskB_Func,512,10);
  OS_Start(); return 0; }
