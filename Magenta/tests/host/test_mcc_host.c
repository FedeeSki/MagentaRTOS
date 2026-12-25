/* mcc compiler + VM: language semantics, limits, diagnostics and deterministic fuzzing (sources, bytecode) */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcc.h"

static os_userapp_mem_t g_m __attribute__((aligned(4096)));

typedef struct {
    char        out[8192];
    size_t      out_len;
    uint32_t    now_ms;
    uint32_t    yields;
    uint32_t    checks;
    uint32_t    stop_after;     /* check_stop() returns true from this call on (0 = never) */
    os_status_t write_status;
    const char *keys;
    uint32_t    gpio_calls;
    /* One-file store */
    char        path[128];
    char        data[5000];
    uint32_t    data_len;
    char        pend[5000];
    uint32_t    pend_len;
    uint32_t    pos;
    bool        writing;
    bool        fd_open;
    int32_t     write_err_after;  /* Fail once this many bytes were written (-1 = never) */
    uint32_t    aborts;
} mock_t;
static mock_t g_k;

static os_status_t k_write(void *c, const char *b, size_t n) {
    mock_t *k = (mock_t *)c;
    if (k->write_status != OS_OK) return k->write_status;
    if (k->out_len + n < sizeof(k->out)) {
        memcpy(k->out + k->out_len, b, n);
        k->out_len += n;
        k->out[k->out_len] = '\0';
    }
    return OS_OK;
}
static int32_t k_key(void *c) { mock_t *k = (mock_t *)c; return (k->keys != NULL && *k->keys != '\0') ? (int32_t)*k->keys++ : -1; }
static void k_delay(void *c, uint32_t ms) { assert(ms >= 1U && ms <= 20U); ((mock_t *)c)->now_ms += ms; }
static uint32_t k_ticks(void *c) { return ((mock_t *)c)->now_ms; }
static void k_yield(void *c) { ((mock_t *)c)->yields++; }
static bool k_stop(void *c) { mock_t *k = (mock_t *)c; k->checks++; return k->stop_after != 0U && k->checks >= k->stop_after; }
static os_status_t k_gpio(void *c, uint32_t p, uint32_t v) { (void)v; ((mock_t *)c)->gpio_calls++; return (p == 15U) ? OS_OK : OS_ERR_PERM; }
static int32_t k_open(void *c, const char *p, uint32_t fl) {
    mock_t *k = (mock_t *)c;
    assert(!k->fd_open);
    if ((fl & OS_FS_O_WRONLY) != 0U) {
        assert(strlen(p) < sizeof(k->path));
        k->writing = true;
        k->pend_len = 0U;
        if ((fl & OS_FS_O_APPEND) != 0U && strcmp(p, k->path) == 0) {
            memcpy(k->pend, k->data, k->data_len);
            k->pend_len = k->data_len;
        }
        strcpy(k->path, p);
    } else {
        if (strcmp(p, k->path) != 0) return (int32_t)OS_ERR_NOT_FOUND;
        k->writing = false;
        k->pos = 0U;
    }
    k->fd_open = true;
    return 3;
}
static int32_t k_read(void *c, int32_t fd, void *b, uint32_t n) {
    mock_t *k = (mock_t *)c;
    assert(fd == 3 && k->fd_open && !k->writing);
    uint32_t r = k->data_len - k->pos;
    if (r > n) r = n;
    memcpy(b, k->data + k->pos, r);
    k->pos += r;
    return (int32_t)r;
}
static int32_t k_fwrite(void *c, int32_t fd, const void *b, uint32_t n) {
    mock_t *k = (mock_t *)c;
    assert(fd == 3 && k->fd_open && k->writing);
    if (k->write_err_after >= 0 && k->pend_len + n > (uint32_t)k->write_err_after) return (int32_t)OS_ERR_IO;
    if (k->pend_len + n > sizeof(k->pend)) return (int32_t)OS_ERR_IO;
    memcpy(k->pend + k->pend_len, b, n);
    k->pend_len += n;
    return (int32_t)n;
}
static os_status_t k_close(void *c, int32_t fd, bool abort_wr) {
    mock_t *k = (mock_t *)c;
    assert(fd == 3 && k->fd_open);
    k->fd_open = false;
    if (abort_wr) {
        k->aborts++;
    } else if (k->writing) {
        memcpy(k->data, k->pend, k->pend_len);
        k->data_len = k->pend_len;
    }
    return OS_OK;
}
static const mcc_host_io_t g_io = {
    .ctx = &g_k, .write_all = k_write, .get_key = k_key, .delay_ms = k_delay, .ticks = k_ticks,
    .yield = k_yield, .check_stop = k_stop, .gpio_set = k_gpio,
    .fs_open = k_open, .fs_read = k_read, .fs_write = k_fwrite, .fs_close = k_close,
};

static void mock_reset(void) {
    memset(&g_k, 0, sizeof(g_k));
    g_k.write_err_after = -1;
}

static int32_t compile(const char *src) {
    size_t n = strlen(src);
    assert(n <= MCC_SRC_MAX);
    memcpy(g_m.src.src, src, n);
    return MCC_Compile(&g_m, (uint32_t)n);
}

static void ok(int line, const char *src, int32_t want, const char *out) {
    mock_reset();
    int32_t e = compile(src);
    if (e == MCC_OK) e = MCC_Run(&g_m, &g_io);
    if (e != MCC_OK || g_m.vm.f.exit_code != want || (out != NULL && strcmp(g_k.out, out) != 0)) {
        fprintf(stderr, "line %d: err=%d (%s) at %u:%u exit=%d (want %d)\nout: %s\nsrc: %s\n", line, (int)e,
                MCC_ErrorText(e), (unsigned)g_m.vm.f.err_line, (unsigned)g_m.vm.f.err_col,
                (int)g_m.vm.f.exit_code, (int)want, g_k.out, src);
        abort();
    }
    assert(!g_k.fd_open);
}
static void bad(int line, const char *src, int32_t want, uint32_t at_line, bool runtime) {
    mock_reset();
    int32_t e = compile(src);
    if (runtime && e == MCC_OK) {
        e = MCC_Run(&g_m, &g_io);
    } else if (runtime) {
        e = -1;
    }
    if (e != want || (at_line != 0U && g_m.vm.f.err_line != at_line)) {
        fprintf(stderr, "line %d: err=%d at line %u, expected %d at %u\nsrc: %s\n", line, (int)e,
                (unsigned)g_m.vm.f.err_line, (int)want, (unsigned)at_line, src);
        abort();
    }
    assert(!g_k.fd_open);
}
#define OK(src, rc)            ok(__LINE__, src, rc, NULL)
#define OUT(src, rc, o)        ok(__LINE__, src, rc, o)
#define CERR(src, e, l)        bad(__LINE__, src, e, l, false)
#define RERR(src, e, l)        bad(__LINE__, src, e, l, true)
#define EXPR(x, v)             OK("int main(){return " x ";}", v)

static void test_expressions(void) {
    EXPR("1+2*3-4/2%3", 5);          EXPR("(1+2)*3", 9);           EXPR("-7/2", -3);  EXPR("-7%3", -1);
    EXPR("1<<4|3&6^1", 19);          EXPR("-16>>2", -4);           EXPR("~0", -1);    EXPR("!5+!0", 1);
    EXPR("3<4&&4<=4&&5>4&&5>=5&&1==1&&1!=2", 1);                   EXPR("0||2", 1);   EXPR("2&&0", 0);
    EXPR("1?2:0?3:4", 2);            EXPR("0?1:0?3:4", 4);         EXPR("10-3-2", 5); EXPR("'A'+'\\n'", 75);
    EXPR("0x7fffffff", INT32_MAX);   EXPR("0x80000000", INT32_MIN); EXPR("-2147483648", INT32_MIN);
    EXPR("2147483647+1", INT32_MIN); EXPR("65536*65536", 0);       EXPR("'\\x41'", 65);
    /* The same operators on run-time values (no constant folding) */
    OK("int main(){int a=2147483647;int b=1;return a+b==0x80000000;}", 1);
    OK("int main(){int a=-16;int b=2;return (a>>b)+(a<<b)+(a^b)+(a|b)+(a&b);}", (-4) + (-64) + (-16 ^ 2) + (-16 | 2) + (-16 & 2));
    OK("int main(){int a=5;a+=3;a-=1;a*=6;a/=4;a%=7;a<<=3;a>>=1;a|=1;a&=13;a^=6;return a;}", ((((((((5+3-1)*6)/4)%7)<<3)>>1)|1)&13)^6);
    OK("int g;int f(){g++;return 1;}int main(){0&&f();1||f();1&&f();0||f();return g;}", 2);
    OK("int main(){int a=5;int b=a++;int c=++a;int d=a--;int e=--a;return b*1000+c*100+d*10+e;}", 5775);
    OK("int main(){int a[3]={1,2,3};int i=0;a[i++]+=10;a[i]++;--a[2];return a[0]*100+a[1]*10+a[2]+i*1000;}", 2132);
    OK("int main(){int a;int b;a=b=7;return a+b;}", 14);
    OK("int main(){char c=255;c++;return c;}", 0);
    OK("int main(){char c=0;int o=c--;return o*1000+c;}", 255);
    RERR("int main(){\nint z=0;\nreturn 5/z;}", MCC_ERR_DIV_ZERO, 3);
    RERR("int main(){return 5%0;}", MCC_ERR_DIV_ZERO, 1);
    RERR("int main(){int a=-2147483648;int b=-1;return a/b;}", MCC_ERR_ARITH_OVERFLOW, 0);
    RERR("int main(){int a=-2147483648;int b=-1;return a%b;}", MCC_ERR_ARITH_OVERFLOW, 0);
    RERR("int main(){int s=32;return 1<<s;}", MCC_ERR_SHIFT_RANGE, 0);
    RERR("int main(){int s=-1;return 1>>s;}", MCC_ERR_SHIFT_RANGE, 0);
    RERR("int main(){return 1<<32;}", MCC_ERR_SHIFT_RANGE, 0);
    printf("[PASS] test_expressions\n");
}

static void test_statements(void) {
    OK("int fib(int n){if(n<2)return n;return fib(n-1)+fib(n-2);}int main(){return fib(15);}", 610);
    OK("int odd(int n);int even(int n){if(n==0)return 1;return odd(n-1);}int odd(int n){if(n==0)return 0;return even(n-1);}int main(){return even(20);}", 1);
    OK("int main(){int s=0;int i;for(i=0;i<10;i++){if(i==3)continue;if(i==8)break;s+=i;}return s;}", 25);
    OK("int main(){int s=0;for(int i=0,j=9;i<j;i++,j--)s+=j-i;return s;}", 25);
    OUT("int main(){int i;for(i=0;;i++){print(\"%d \",i);if(i==4)return i;}}", 4, "0 1 2 3 4 ");
    OK("int main(){int i=0;int n=0;while(1){i++;if(i%2)continue;n+=i;if(i>=10)break;}return n;}", 30);
    OK("int main(){int i=0;do{i++;if(i==2)continue;}while(i<5);return i;}", 5);
    OK("int main(){int n=0;int i;int j;for(i=0;i<5;i++)for(j=0;j<5;j++){if(j>i)break;n++;}return n;}", 15);
    OK("int main(){int a=1;{int a=2;{int a=3;}a++;}return a;}", 1);
    OK("int main(){int a=2;if(a==1)return 1;else if(a==2)return 22;else return 3;}", 22);
    OK("int g=5;int a[3]={1,2,3};char s[6]=\"hey\";char *m=\"msg\";int main(){return g+a[2]+s[1]+strlen(s)+m[0]+a[0];}", 5 + 3 + 'e' + 3 + 'm' + 1);
    OK("void set(int a[],int i,int v){a[i]=v;}int sum(int a[4],int n){int s=0;while(n--)s+=a[n];return s;}int main(){int b[4];int i;for(i=0;i<4;i++)set(b,i,i*i);return sum(b,4);}", 14);
    OK("int len(char *s){int n=0;while(s[n])n++;return n;}int main(){return len(\"hello\" \" you\")+*\"A\";}", 9 + 65);
    OK("int main(){int t=0;int i;for(i=0;i<3;i++){int a[3]={7};t+=a[0]+a[1]+a[2];a[1]=5;}return t;}", 21);
    OK("#include <stdio.h>\n#define N 4 // size\n#define M (N*2)\n#define S \"a//b\"\nint a[M];int main(){/* c\n */return M+N+strlen(S);}", 16);
    OK("int f(){}int main(){return f();}", 0);
    OK("void f(){return;}int main(){f();exit(42);return 1;}", 42);
    OK("const int k=3;static int j=4;int main(void){const char *p=\"x\";p=\"yz\";return k*j+strlen(p);}", 14);
    printf("[PASS] test_statements\n");
}

static void test_builtins(void) {
    OUT("int main(){char b[4]=\"xy\";print(\"[%d|%5d|%-4d|%04x|%c|%s|%s|%%]\\n\",-7,42,3,255,'Q',\"str\",b);return 0;}", 0,
        "[-7|   42|3   |00ff|Q|str|xy|%]\r\n");
    OUT("int main(){puts(\"a\");putchar('b');printf(\"%u\\n\",7);return 0;}", 0, "a\r\nb7\r\n");
    OK("int main(){int t=ticks();delay(105);return millis()-t;}", 105);
    OK("int main(){return gpio(15,1)==0&&gpio_set(23,1)<0;}", 1);
    assert(g_k.gpio_calls == 2U);
    OK("int main(){srand(7);int a=rand();srand(7);return a==rand()&&a>=0&&rand()!=a;}", 1);
    OK("int main(){return getchar();}", -1);
    OUT("char b[150];int main(){int i;for(i=0;i<149;i++)b[i]='z';print(\"%d %d %d \",write_file(\"/home/f\",b),append_file(\"/home/f\",\"END\"),read_file(\"/home/f\",b));return b[148]*1000+b[149];}", 'z' * 1000, "149 3 149 ");
    assert(g_k.data_len == 152U);
    {   /* Longer than one I/O chunk */
        static char src[600], lit[301];
        memset(lit, 'L', 300U);
        (void)snprintf(src, sizeof(src), "int main(){return write_file(\"/home/f\",\"%s\");}", lit);
        OK(src, 300);
        assert(g_k.data_len == 300U && memcmp(g_k.data, lit, 300U) == 0);
    }
    OK("char b[4];int main(){return read_file(\"/none\",b);}", OS_ERR_NOT_FOUND);
    RERR("int main(){print(\"%d\");return 0;}", MCC_ERR_FORMAT, 0);
    RERR("int main(){print(\"%q\",1);return 0;}", MCC_ERR_FORMAT, 0);
    RERR("int main(){print(\"%s\",5);return 0;}", MCC_ERR_BAD_REF, 0);
    RERR("int main(){print(\"x%\");return 0;}", MCC_ERR_FORMAT, 0);

    /* A failed write keeps the previous file */
    mock_reset();
    strcpy(g_k.path, "/home/f"); strcpy(g_k.data, "old"); g_k.data_len = 3U; g_k.write_err_after = 100;
    assert(compile("char b[150];int main(){int i;for(i=0;i<149;i++)b[i]='n';return write_file(\"/home/f\",b);}") == MCC_OK);
    assert(MCC_Run(&g_m, &g_io) == MCC_OK && g_m.vm.f.exit_code == OS_ERR_IO);
    assert(g_k.aborts == 1U && g_k.data_len == 3U && memcmp(g_k.data, "old", 3U) == 0);
    printf("[PASS] test_builtins\n");
}

static void nested(char *out, size_t cap, const char *pre, const char *open, const char *mid,
                   const char *close, const char *post, int n) {
    size_t l = (size_t)snprintf(out, cap, "%s", pre);
    for (int i = 0; i < n; i++) l += (size_t)snprintf(out + l, cap - l, "%s", open);
    l += (size_t)snprintf(out + l, cap - l, "%s", mid);
    for (int i = 0; i < n; i++) l += (size_t)snprintf(out + l, cap - l, "%s", close);
    (void)snprintf(out + l, cap - l, "%s", post);
}

static void test_limits_and_diagnostics(void) {
    static char s[MCC_SRC_MAX + 1U];
    nested(s, sizeof(s), "int main(){return ", "(", "7", ")", ";}", 12);
    OK(s, 7);
    nested(s, sizeof(s), "int main(){return ", "(", "7", ")", ";}", 13);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){return ", "(", "7", ")", ";}", 1500);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){return ", "-", "7", "", ";}", 1500);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){", "{", ";", "}", "return 0;}", 1500);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){int a;", "if(1)", "a=1;", "", "return 0;}", 700);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){int a;", "a=", "1", "", ";return 0;}", 1500);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){return ", "1?1:", "0", "", ";}", 900);
    CERR(s, MCC_ERR_TOO_DEEP, 1);
    nested(s, sizeof(s), "int main(){int a=1;", "a=a+1;", "", "", "return 0;}", 600);
    CERR(s, MCC_ERR_CODE_FULL, 0);

    /* 64 distinct 32-bit constants fit, 65 do not; duplicates are shared */
    for (int n = 64; n <= 65; n++) {
        size_t l = (size_t)snprintf(s, sizeof(s), "int main(){int a=0;");
        for (int i = 0; i < n; i++) l += (size_t)snprintf(s + l, sizeof(s) - l, "a^=%d;a^=%d;", 100000000 + i, 100000000 + i);
        (void)snprintf(s + l, sizeof(s) - l, "return a;}");
        if (n == 64) OK(s, 0); else CERR(s, MCC_ERR_CONST_FULL, 1);
    }

    CERR("int main(){\n  int x = 1\n  return x;\n}", MCC_ERR_EXPECTED, 3);
    CERR("int main(){return y;}", MCC_ERR_UNDECLARED, 1);
    CERR("int f(int a);int main(){return f(1);}", MCC_ERR_UNDECLARED, 0);
    CERR("int main(){int a;int a;return 0;}", MCC_ERR_REDEFINED, 1);
    CERR("int a;int a;int main(){return 0;}", MCC_ERR_REDEFINED, 1);
    CERR("int f(){return 0;}int f(){return 1;}int main(){return 0;}", MCC_ERR_REDEFINED, 1);
    CERR("int f(int a);int f(char *a){return 0;}int main(){return 0;}", MCC_ERR_REDEFINED, 1);
    CERR("int print(){return 0;}int main(){return 0;}", MCC_ERR_REDEFINED, 1);
    CERR("int f(int a){return a;}int main(){return f();}", MCC_ERR_ARGC, 1);
    CERR("int f(int a){return a;}int main(){return f(1,2);}", MCC_ERR_ARGC, 1);
    CERR("int main(){return ticks(1);}", MCC_ERR_ARGC, 1);
    CERR("int f(int a[]){return a[0];}int main(){return f(3);}", MCC_ERR_TYPE, 1);
    CERR("int f(int a[]){return a[0];}int main(){return f(\"s\");}", MCC_ERR_TYPE, 1);
    CERR("int main(){int a[2];return a+1;}", MCC_ERR_TYPE, 1);
    CERR("void f(){}int main(){return f();}", MCC_ERR_TYPE, 1);
    CERR("int main(){int a;return a[0];}", MCC_ERR_TYPE, 1);
    CERR("int main(){1=2;return 0;}", MCC_ERR_LVALUE, 1);
    CERR("int main(){int a[2];a=0;return 0;}", MCC_ERR_LVALUE, 1);
    CERR("int main(){(5)++;return 0;}", MCC_ERR_LVALUE, 1);
    CERR("int n=3;int a[n];int main(){return 0;}", MCC_ERR_NOT_CONST, 1);
    CERR("int a[2]={1,2,3};int main(){return 0;}", MCC_ERR_BOUNDS, 1);
    CERR("int a[200];int main(){return 0;}", MCC_ERR_GLOBALS_FULL, 1);
    CERR("int main(){break;}", MCC_ERR_SYNTAX, 1);
    CERR("int main(){switch(1){}}", MCC_ERR_UNSUPPORTED, 1);
    CERR("int main(){int a;return &a;}", MCC_ERR_UNSUPPORTED, 1);
    CERR("#pragma x\nint main(){return 0;}", MCC_ERR_UNSUPPORTED, 0);
    CERR("#define F(x) x\nint main(){return 0;}", MCC_ERR_MACRO, 0);
    CERR("#define A A\nint main(){return A;}", MCC_ERR_MACRO, 0);
    CERR("int main(){return 99999999999;}", MCC_ERR_LITERAL, 1);
    CERR("int main(){return 1.5;}", MCC_ERR_LITERAL, 1);
    CERR("int main(){print(\"open);}", MCC_ERR_LITERAL, 1);
    CERR("int main(){return ''+'ab';}", MCC_ERR_LITERAL, 1);
    CERR("int main(){/* never closed", MCC_ERR_SYNTAX, 1);
    CERR("int main(){", MCC_ERR_EXPECTED, 1);
    CERR("", MCC_ERR_NO_MAIN, 0);
    CERR("int x;", MCC_ERR_NO_MAIN, 0);

    RERR("int main(){int a[3];\nint i=3;\na[i]=1;return 0;}", MCC_ERR_BOUNDS, 3);
    RERR("int main(){int a[3];int i=-1;return a[i];}", MCC_ERR_BOUNDS, 0);
    RERR("int main(){char *s=\"ab\";return s[3];}", MCC_ERR_BOUNDS, 0);
    RERR("int main(){char *s=\"ab\";s[0]='x';return 0;}", MCC_ERR_BAD_REF, 0);
    RERR("int f(int n){return f(n+1);}int main(){return f(0);}", MCC_ERR_STACK, 0);

    /* Source of exactly 4095 bytes loads, 4096 is rejected */
    mock_reset();
    strcpy(g_k.path, "/home/x.c");
    memset(g_k.data, ' ', sizeof(g_k.data));
    memcpy(g_k.data, "int main(){return 3;}", 21U);
    g_k.data_len = 4095U;
    assert(MCC_Load(&g_m, &g_io, "/home/x.c") == 4095 && MCC_Compile(&g_m, 4095U) == MCC_OK);
    assert(MCC_Run(&g_m, &g_io) == MCC_OK && g_m.vm.f.exit_code == 3);
    g_k.data_len = 4096U;
    assert(MCC_Load(&g_m, &g_io, "/home/x.c") == -MCC_ERR_TOO_BIG && !g_k.fd_open);
    assert(MCC_Load(&g_m, &g_io, "/home/none") == -MCC_ERR_FILE);
    assert(MCC_Compile(&g_m, MCC_SRC_MAX + 1U) == MCC_ERR_TOO_BIG && MCC_Run(&g_m, &g_io) == MCC_ERR_TOO_BIG);
    for (int32_t e = 0; e <= MCC_ERR_STOPPED; e++) assert(strlen(MCC_ErrorText(e)) < OS_USERAPP_MSG_MAX);

    /* Nested empty macros cannot blow up compile time */
    size_t l = (size_t)snprintf(s, sizeof(s), "#define D\n#define C ");
    for (int i = 0; i < 500; i++) l += (size_t)snprintf(s + l, sizeof(s) - l, "D ");
    l += (size_t)snprintf(s + l, sizeof(s) - l, "\n#define B ");
    for (int i = 0; i < 500; i++) l += (size_t)snprintf(s + l, sizeof(s) - l, "C ");
    (void)snprintf(s + l, sizeof(s) - l, "\nint main(){B B B return 0;}");
    CERR(s, MCC_ERR_MACRO, 0);
    printf("[PASS] test_limits_and_diagnostics\n");
}

/* Runtime errors must name the faulty line, or none at all */
static void test_runtime_error_lines(void) {
    RERR("int main(){\nint x = 0;\nint y = 10 / x;\nreturn y;}", MCC_ERR_DIV_ZERO, 3);
    RERR("int f(){\nreturn 1;\n}\nint main(){\nint x = 0;\nint y = 10 / x;\nreturn y;}", MCC_ERR_DIV_ZERO, 6);
    RERR("int main(){\nint a = 1,\nb = a / 0;\nreturn b;}", MCC_ERR_DIV_ZERO, 3);
    RERR("int main(){\nint x = 1;\ndo {\nx--;\n} while (10 / x);\nreturn 0;}", MCC_ERR_DIV_ZERO, 5);
    RERR("int f(int n){\nreturn f(n);\n}\nint main(){\nreturn f(1);}", MCC_ERR_STACK, 1);

    static char s[MCC_SRC_MAX + 1U];
    for (int extra = 150; extra <= 250; extra += 100) {
        size_t l = (size_t)snprintf(s, sizeof(s), "int main(){\nint x = 0;\n");
        for (int i = 0; i < extra; i++) l += (size_t)snprintf(s + l, sizeof(s) - l, "x=1;\n");
        (void)snprintf(s + l, sizeof(s) - l, "return 1 / (x - x);}");
        mock_reset();
        assert(compile(s) == MCC_OK && MCC_Run(&g_m, &g_io) == MCC_ERR_DIV_ZERO);
        /* 150 lines fit in the table; 250 do not */
        assert(g_m.vm.f.err_line == ((extra == 150) ? 153U : 0U));
    }
    printf("[PASS] test_runtime_error_lines\n");
}

static void test_stop_and_pacing(void) {
    mock_reset();
    g_k.stop_after = 10U;
    assert(compile("int main(){while(1){}}") == MCC_OK && MCC_Run(&g_m, &g_io) == MCC_ERR_STOPPED);
    assert(g_k.yields == 9U);
    mock_reset();
    g_k.stop_after = 5U;
    assert(compile("int main(){delay(1000000);return 0;}") == MCC_OK && MCC_Run(&g_m, &g_io) == MCC_ERR_STOPPED);
    assert(g_k.now_ms == 80U);
    mock_reset();
    g_k.write_status = OS_ERR_DESTROYED;
    assert(compile("int main(){while(1)print(\"x\");}") == MCC_OK && MCC_Run(&g_m, &g_io) == MCC_ERR_STOPPED);
    mock_reset();
    g_k.write_status = OS_ERR_TIMEOUT; /* A stalled terminal loses output, not the program */
    assert(compile("int main(){print(\"x\");return 9;}") == MCC_OK && MCC_Run(&g_m, &g_io) == MCC_OK && g_m.vm.f.exit_code == 9);
    printf("[PASS] test_stop_and_pacing\n");
}

static uint32_t rnd(uint32_t *s) { uint32_t x = *s; x ^= x << 13; x ^= x >> 17; x ^= x << 5; *s = x; return x; }

static const char *const k_seeds[] = {
    "#define N 8\nint a[N];char s[9]=\"abc\";int f(int x,char *p){return x+p[0];}\nint main(){int i;for(i=0;i<N;i++){a[i]=f(i,s);if(a[i]>99)break;else continue;}print(\"%d %s\\n\",a[1],s);return a[0];}",
    "int g=3;void w(int b[],int n){while(n-->0)b[n]^=n<<1;}int main(){int b[5]={1,2};w(b,5);do{g--;}while(g>0);write_file(\"/home/z\",\"q\");return b[4]?b[3]:~b[2];}",
    "int r(int n){return n<1?0:r(n-1)+n%3;}int main(){delay(3);putchar('a');srand(ticks());return r(9)||rand();}",
};

static void test_fuzz(void) {
    uint32_t seed = 0x5EED1234UL;
    uint32_t compiled = 0U, ran = 0U;
    static const char alph[] = "(){}[];,=+-*/%<>!&|^~?:#\"'\\ \n0189axifint";
    for (uint32_t it = 0U; it < 60000U; it++) {
        const char *src = k_seeds[rnd(&seed) % 3U];
        uint32_t n = (uint32_t)strlen(src);
        memcpy(g_m.src.src, src, n);
        uint32_t muts = 1U + rnd(&seed) % 4U;
        for (uint32_t k = 0U; k < muts && n > 1U; k++) {
            uint32_t p = rnd(&seed) % n;
            switch (rnd(&seed) % 4U) {
                case 0:  g_m.src.src[p] = alph[rnd(&seed) % (sizeof(alph) - 1U)]; break;
                case 1:  memmove(&g_m.src.src[p], &g_m.src.src[p + 1U], n - p - 1U); n--; break;
                case 2:  n = p + 1U; break;
                default: g_m.src.src[p] = (char)rnd(&seed); break;
            }
        }
        mock_reset();
        g_k.stop_after = 50U;
        if (MCC_Compile(&g_m, n) == MCC_OK) {
            compiled++;
            (void)MCC_Run(&g_m, &g_io);
            assert(!g_k.fd_open);
        } else {
            assert(g_m.vm.f.err_line >= 1U);
        }
    }
    /* Mutated bytecode, constants and stack-map entries: every outcome must be a clean error or exit */
    for (uint32_t it = 0U; it < 60000U; it++) {
        const char *src = k_seeds[rnd(&seed) % 3U];
        assert(compile(src) == MCC_OK);
        uint32_t muts = 1U + rnd(&seed) % 6U;
        for (uint32_t k = 0U; k < muts; k++) {
            uint32_t p = rnd(&seed) % g_m.vm.f.code_len;
            switch (rnd(&seed) % 4U) {
                case 0:  g_m.vm.f.code[p] = rnd(&seed); break;
                case 1:  g_m.vm.f.code[p] ^= 1UL << (rnd(&seed) % 32U); break;
                case 2:  g_m.vm.f.code[p] = ((rnd(&seed) % 48U) << 24) | (rnd(&seed) & 0xFFFU); break;
                default: g_m.vm.f.code_len = (uint16_t)rnd(&seed); g_m.vm.f.entry = (uint16_t)(rnd(&seed) % 900U); break;
            }
            if (g_m.vm.f.code_len == 0U) g_m.vm.f.code_len = 1U;
            if (g_m.vm.f.code_len > MCC_CODE_MAX && k + 1U < muts) break;
        }
        mock_reset();
        g_k.stop_after = 50U;
        if (MCC_Run(&g_m, &g_io) == MCC_OK) ran++;
        assert(!g_k.fd_open);
    }
    printf("[PASS] test_fuzz (60000 sources: %u compiled; 60000 bytecode images: %u ran to exit)\n", compiled, ran);
}

int main(void) {
    test_expressions();
    test_statements();
    test_builtins();
    test_limits_and_diagnostics();
    test_runtime_error_lines();
    test_stop_and_pacing();
    test_fuzz();
    printf("ALL test_mcc_host TESTS PASSED!\n");
    return 0;
}
