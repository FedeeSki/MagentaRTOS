/* Capitolo 23: il bytecode prodotto da mcc e la sua velocita', confrontata con il codice macchina. Dalla radice:
 * gcc -O2 -DMAGENTA_HOST_TEST -DMAGENTA_FS_ENABLED=1 -IMagenta/rtos/inc -IMagenta/fs -IMagenta/user \
 *     docs/libro/src/misure/cap23_bytecode.c Magenta/rtos/src/os_fmt.c -o /tmp/bytecode && /tmp/bytecode
 * mcc.c e' incluso per leggere i nomi delle istruzioni, che sono privati. */
#include "../../../../Magenta/user/mcc.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *const NOMI[OP_COUNT] = {
    "HALT", "PUSH", "CONST", "POP", "DUP", "DUP2", "LDG", "STG", "LDL", "STL", "LDX", "STX", "REFG", "REFL", "REFS",
    "ADD", "SUB", "MUL", "DIV", "MOD", "SHL", "SHR", "AND", "OR", "XOR", "EQ", "NE", "LT", "LE", "GT", "GE",
    "NEG", "NOT", "BNOT", "BOOL", "BYTE", "JMP", "JZ", "JNZ", "JZK", "JNZK", "ENTER", "CALL", "RET", "BUILTIN"
};
static os_userapp_mem_t mem;

static os_status_t scrivi(void *c, const char *b, size_t n) { (void)c; (void)fwrite(b, 1, n, stdout); return OS_OK; }
static bool ferma(void *c) { (void)c; return false; }
static void cedi(void *c) { (void)c; }
static const mcc_host_io_t io = { .write_all = scrivi, .check_stop = ferma, .yield = cedi };

static void compila(const char *s) {
    size_t n = strlen(s);
    memcpy(mem.src.src, s, n);
    if (MCC_Compile(&mem, (uint32_t)n) != MCC_OK) { printf("errore: %s\n", MCC_ErrorText(mem.vm.f.error)); exit(1); }
}
static void elenca(const char *s) {
    compila(s);
    printf("%s\n", s);
    for (uint32_t i = 1; i < mem.vm.f.code_len; i++) {
        uint32_t x = mem.vm.f.code[i];
        printf("  %3u  %-6s %d\n", (unsigned)i, NOMI[INS_OP(x)], INS_OP(x) == OP_PUSH ? (int)sext24(INS_ARG(x)) : (int)INS_ARG(x));
    }
}
static double ora(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

__attribute__((noinline, optimize("O0"))) static int fib0(int n) { return n < 2 ? n : fib0(n - 1) + fib0(n - 2); }
__attribute__((noinline, optimize("O2"))) static int fib2(int n) { return n < 2 ? n : fib2(n - 1) + fib2(n - 2); }

int main(void) {
    static volatile int esito, trenta = 30;
    elenca("int main() { int y = 5; return 2 * 3 + y * 4; }");
    elenca("int main() { int i; for (i = 0; i < 3; i++) print(\"a\"); return i; }");
    compila("int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); } int main() { return fib(30); }");
    double min[3] = { 1e9, 1e9, 1e9 };
    for (int k = 0; k < 7; k++) {
        double t = ora();
        if (MCC_Run(&mem, &io) != MCC_OK || mem.vm.f.exit_code != 832040) return 1;
        double a = ora();
        esito = fib0(trenta);
        double b = ora();
        esito = fib2(trenta);
        double c = ora();
        if (a - t < min[0]) min[0] = a - t;
        if (b - a < min[1]) min[1] = b - a;
        if (c - b < min[2]) min[2] = c - b;
    }
    printf("fib(30), minimo di 7 prove:  mcc %.1f ms   gcc -O0 %.1f ms   gcc -O2 %.1f ms\n", min[0], min[1], min[2]);
    return esito != 832040;
}
