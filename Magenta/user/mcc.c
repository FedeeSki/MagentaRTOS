#include "mcc.h"

#if defined(MAGENTA_FS_ENABLED)

#include "os_fmt.h"

/* Everything here runs in User Mode: no libc, no mutable globals, no recursion beyond
 * MCC_MAX_NEST_DEPTH (audited with -fstack-usage against the Task_UserApp stack). */
#define MCC_NOINLINE __attribute__((noinline))

/* =========================================================================
 * Bytecode: opcode in bits 31..24, operand in bits 23..0
 * ========================================================================= */
enum {
    OP_HALT = 0, OP_PUSH, OP_CONST, OP_POP, OP_DUP, OP_DUP2,
    OP_LDG, OP_STG, OP_LDL, OP_STL, OP_LDX, OP_STX,
    OP_REFG, OP_REFL, OP_REFS,
    OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_SHL, OP_SHR,
    OP_AND, OP_OR, OP_XOR,
    OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE,
    OP_NEG, OP_NOT, OP_BNOT, OP_BOOL, OP_BYTE,
    OP_JMP, OP_JZ, OP_JNZ, OP_JZK, OP_JNZK,
    OP_ENTER, OP_CALL, OP_RET, OP_BUILTIN,
    OP_COUNT
};
#define INS(op, arg)  (((uint32_t)(op) << 24) | ((uint32_t)(arg) & 0x00FFFFFFUL))
#define INS_OP(i)     ((i) >> 24)
#define INS_ARG(i)    ((i) & 0x00FFFFFFUL)

/* Array/string references are bounds-carrying values: tag(2) kind(2) base(14) len(14).
 * They are re-validated on every access, so a forged integer cannot escape the VM data. */
#define REF_TAG       0x40000000UL
#define REF_INT       0U
#define REF_CHAR      1U
#define REF_STR       2U
#define REF_MAKE(kind, base, len) \
    (REF_TAG | ((uint32_t)(kind) << 28) | (((uint32_t)(base) & 0x3FFFUL) << 14) | ((uint32_t)(len) & 0x3FFFUL))
#define REF_KIND(r)   (((r) >> 28) & 3UL)
#define REF_BASE(r)   (((r) >> 14) & 0x3FFFUL)
#define REF_LEN(r)    ((r) & 0x3FFFUL)

enum { T_INT = 0, T_CHAR = 1, T_RINT = 2, T_RCHAR = 3, T_VOID = 4 };
enum { K_GLOBAL = 0, K_LOCAL = 1 };

enum {
    BI_PRINT = 0, BI_PUTS, BI_PUTCHAR, BI_GETKEY, BI_DELAY, BI_TICKS, BI_GPIO,
    BI_RAND, BI_SRAND, BI_EXIT, BI_STRLEN, BI_WRITE_FILE, BI_APPEND_FILE, BI_READ_FILE
};

/* ptypes: 'i' = integer, 's' = char array or string */
typedef struct {
    char    name[12];
    uint8_t id;
    uint8_t argc;
    char    ptypes[2];
} mcc_builtin_t;

static const mcc_builtin_t k_builtins[] = {
    { "print",       BI_PRINT,       1U, { 's', 0 } },
    { "printf",      BI_PRINT,       1U, { 's', 0 } },
    { "puts",        BI_PUTS,        1U, { 's', 0 } },
    { "putchar",     BI_PUTCHAR,     1U, { 'i', 0 } },
    { "getchar",     BI_GETKEY,      0U, { 0, 0 } },
    { "getkey",      BI_GETKEY,      0U, { 0, 0 } },
    { "delay",       BI_DELAY,       1U, { 'i', 0 } },
    { "ticks",       BI_TICKS,       0U, { 0, 0 } },
    { "millis",      BI_TICKS,       0U, { 0, 0 } },
    { "gpio",        BI_GPIO,        2U, { 'i', 'i' } },
    { "gpio_set",    BI_GPIO,        2U, { 'i', 'i' } },
    { "rand",        BI_RAND,        0U, { 0, 0 } },
    { "srand",       BI_SRAND,       1U, { 'i', 0 } },
    { "exit",        BI_EXIT,        1U, { 'i', 0 } },
    { "strlen",      BI_STRLEN,      1U, { 's', 0 } },
    { "write_file",  BI_WRITE_FILE,  2U, { 's', 's' } },
    { "append_file", BI_APPEND_FILE, 2U, { 's', 's' } },
    { "read_file",   BI_READ_FILE,   2U, { 's', 's' } },
};
#define BUILTIN_COUNT (sizeof(k_builtins) / sizeof(k_builtins[0]))

const char *MCC_ErrorText(int32_t err) {
    switch (err) {
        case MCC_OK:                 return "ok";
        case MCC_ERR_SYNTAX:         return "syntax error";
        case MCC_ERR_EXPECTED:       return "unexpected token";
        case MCC_ERR_UNDECLARED:     return "undeclared or undefined name";
        case MCC_ERR_REDEFINED:      return "name already defined";
        case MCC_ERR_TYPE:           return "type mismatch (int vs array/string)";
        case MCC_ERR_LVALUE:         return "expression is not assignable";
        case MCC_ERR_ARGC:           return "wrong number of arguments";
        case MCC_ERR_TOO_DEEP:       return "code nested too deeply (max 12)";
        case MCC_ERR_CODE_FULL:      return "program too large";
        case MCC_ERR_CONST_FULL:     return "too many large constants";
        case MCC_ERR_STR_FULL:       return "string pool full (512 B)";
        case MCC_ERR_SYM_FULL:       return "too many names";
        case MCC_ERR_GLOBALS_FULL:   return "too much variable storage";
        case MCC_ERR_NOT_CONST:      return "constant expression required";
        case MCC_ERR_LITERAL:        return "invalid literal";
        case MCC_ERR_UNSUPPORTED:    return "unsupported C feature";
        case MCC_ERR_NO_MAIN:        return "main() not found";
        case MCC_ERR_MACRO:          return "invalid or recursive #define";
        case MCC_ERR_FILE:           return "cannot read source file";
        case MCC_ERR_TOO_BIG:        return "source file too large (max 4095 B)";
        case MCC_ERR_DIV_ZERO:       return "division by zero";
        case MCC_ERR_ARITH_OVERFLOW: return "division overflow (INT_MIN / -1)";
        case MCC_ERR_SHIFT_RANGE:    return "shift count outside 0..31";
        case MCC_ERR_BOUNDS:         return "array index out of bounds";
        case MCC_ERR_STACK:          return "stack overflow (recursion too deep?)";
        case MCC_ERR_BAD_REF:        return "invalid array or string value";
        case MCC_ERR_FORMAT:         return "print: format does not match arguments";
        case MCC_ERR_BYTECODE:       return "internal bytecode error";
        case MCC_ERR_STOPPED:        return "stopped";
        default:                     return "unknown error";
    }
}

/* =========================================================================
 * Lexer
 * ========================================================================= */
enum {
    TK_EOF = 0, TK_NUM, TK_STR, TK_ID,
    TK_INT, TK_CHAR, TK_VOID, TK_IF, TK_ELSE, TK_WHILE, TK_DO, TK_FOR,
    TK_BREAK, TK_CONTINUE, TK_RETURN, TK_CONST, TK_UNSUPPORTED,
    /* Single characters use their ASCII code (33..126); compound operators follow */
    TK_EQ = 128, TK_NE, TK_LE, TK_GE, TK_SHL, TK_SHR, TK_ANDAND, TK_OROR, TK_INC, TK_DEC,
    TK_ADDA, TK_SUBA, TK_MULA, TK_DIVA, TK_MODA, TK_ANDA, TK_ORA, TK_XORA, TK_SHLA, TK_SHRA
};
_Static_assert(TK_UNSUPPORTED < 33, "keyword tokens must not collide with ASCII operators");

typedef struct {
    char    text[10];
    uint8_t tok;
} mcc_kw_t;

static const mcc_kw_t k_keywords[] = {
    { "int", TK_INT }, { "char", TK_CHAR }, { "void", TK_VOID }, { "if", TK_IF },
    { "else", TK_ELSE }, { "while", TK_WHILE }, { "do", TK_DO }, { "for", TK_FOR },
    { "break", TK_BREAK }, { "continue", TK_CONTINUE }, { "return", TK_RETURN },
    { "const", TK_CONST }, { "static", TK_CONST },
    { "switch", TK_UNSUPPORTED }, { "goto", TK_UNSUPPORTED }, { "struct", TK_UNSUPPORTED },
    { "union", TK_UNSUPPORTED }, { "enum", TK_UNSUPPORTED }, { "typedef", TK_UNSUPPORTED },
    { "float", TK_UNSUPPORTED }, { "double", TK_UNSUPPORTED }, { "unsigned", TK_UNSUPPORTED },
    { "long", TK_UNSUPPORTED }, { "short", TK_UNSUPPORTED }, { "sizeof", TK_UNSUPPORTED },
};
#define KEYWORD_COUNT (sizeof(k_keywords) / sizeof(k_keywords[0]))

typedef struct {
    char    a;
    char    b;
    uint8_t tok;
} mcc_op2_t;

static const mcc_op2_t k_op2[] = {
    { '=', '=', TK_EQ }, { '!', '=', TK_NE }, { '<', '=', TK_LE }, { '>', '=', TK_GE },
    { '<', '<', TK_SHL }, { '>', '>', TK_SHR }, { '&', '&', TK_ANDAND }, { '|', '|', TK_OROR },
    { '+', '+', TK_INC }, { '-', '-', TK_DEC }, { '+', '=', TK_ADDA }, { '-', '=', TK_SUBA },
    { '*', '=', TK_MULA }, { '/', '=', TK_DIVA }, { '%', '=', TK_MODA }, { '&', '=', TK_ANDA },
    { '|', '=', TK_ORA }, { '^', '=', TK_XORA },
};
#define OP2_COUNT (sizeof(k_op2) / sizeof(k_op2[0]))

static bool is_alpha(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_';
}
static bool is_digit(char ch) {
    return ch >= '0' && ch <= '9';
}
static int32_t hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Record only the first error, then turn every following token into EOF so the parser unwinds */
static MCC_NOINLINE void fail(os_userapp_mem_t *m, int32_t err) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (m->vm.f.error == MCC_OK) {
        m->vm.f.error    = err;
        m->vm.f.err_line = c->tok_line;
        m->vm.f.err_col  = c->tok_col;
    }
    c->tok = TK_EOF;
}

static bool failed(const os_userapp_mem_t *m) {
    return m->vm.f.error != MCC_OK;
}

static bool name_eq(const os_userapp_mem_t *m, uint16_t a, uint8_t alen, uint16_t b, uint16_t blen) {
    if (alen != blen) {
        return false;
    }
    for (uint32_t i = 0U; i < alen; i++) {
        if (m->src.src[a + i] != m->src.src[b + i]) {
            return false;
        }
    }
    return true;
}

static bool lit_eq(const os_userapp_mem_t *m, uint16_t off, uint16_t len, const char *lit) {
    for (uint32_t i = 0U; i < len; i++) {
        if (lit[i] == '\0' || m->src.src[off + i] != lit[i]) {
            return false;
        }
    }
    return lit[len] == '\0';
}

/* Character at pos + ahead inside the current lexing window ('\0' at its end) */
static char peek_ch(const os_userapp_mem_t *m, uint32_t ahead) {
    const mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t p = (uint32_t)c->pos + ahead;
    return (p < c->end) ? m->src.src[p] : '\0';
}

/* Parse one escape or plain character of a literal starting at *p; returns -1 if malformed */
static int32_t lit_char(const os_userapp_mem_t *m, uint32_t *p, uint32_t end) {
    char ch = m->src.src[(*p)++];
    if (ch != '\\') {
        return (int32_t)(uint8_t)ch;
    }
    if (*p >= end) {
        return -1;
    }
    ch = m->src.src[(*p)++];
    switch (ch) {
        case 'n':  return '\n';
        case 'r':  return '\r';
        case 't':  return '\t';
        case 'b':  return '\b';
        case 'e':  return 0x1B;
        case '0':  return 0;
        case '\\': return '\\';
        case '\'': return '\'';
        case '"':  return '"';
        case 'x': {
            int32_t v = 0;
            uint32_t n = 0U;
            while (n < 2U && *p < end && hex_digit(m->src.src[*p]) >= 0) {
                v = (v * 16) + hex_digit(m->src.src[*p]);
                (*p)++;
                n++;
            }
            return (n > 0U) ? v : -1;
        }
        default:
            return -1;
    }
}

static MCC_NOINLINE void lex_directive(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    const char *s = m->src.src;
    uint32_t p = (uint32_t)c->pos + 1U;
    uint32_t eol = c->pos;
    while (eol < c->end && s[eol] != '\n') {
        eol++;
    }
    while (p < eol && (s[p] == ' ' || s[p] == '\t')) p++;
    uint32_t w = p;
    while (p < eol && is_alpha(s[p])) p++;
    if (lit_eq(m, (uint16_t)w, (uint16_t)(p - w), "include")) {
        c->pos = (uint16_t)eol;
        return;
    }
    if (!lit_eq(m, (uint16_t)w, (uint16_t)(p - w), "define")) {
        fail(m, MCC_ERR_UNSUPPORTED);
        return;
    }
    while (p < eol && (s[p] == ' ' || s[p] == '\t')) p++;
    w = p;
    if (p < eol && is_alpha(s[p])) {
        while (p < eol && (is_alpha(s[p]) || is_digit(s[p]))) p++;
    }
    uint32_t nlen = p - w;
    if (nlen == 0U || nlen > 255U || (p < eol && s[p] == '(')) {
        fail(m, MCC_ERR_MACRO);
        return;
    }
    if (c->macro_count >= MCC_MAX_MACROS) {
        fail(m, MCC_ERR_SYM_FULL);
        return;
    }
    /* The body ends at a // comment (outside string literals) or at the end of the line */
    uint32_t e = p;
    bool in_str = false;
    while (e < eol) {
        if (s[e] == '\\' && in_str) {
            e++;
        } else if (s[e] == '"') {
            in_str = !in_str;
        } else if (!in_str && s[e] == '/' && e + 1U < eol && s[e + 1U] == '/') {
            break;
        }
        e++;
    }
    if (e > eol) {
        e = eol;
    }
    mcc_macro_t *mac = &c->macros[c->macro_count++];
    mac->name     = (uint16_t)w;
    mac->name_len = (uint8_t)nlen;
    mac->body     = (uint16_t)p;
    mac->body_len = (uint16_t)(e - p);
    c->pos = (uint16_t)eol;
}

static MCC_NOINLINE void lex_number(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t v = 0U;
    bool ok = true;
    if (peek_ch(m, 0U) == '0' && (peek_ch(m, 1U) == 'x' || peek_ch(m, 1U) == 'X')) {
        c->pos = (uint16_t)(c->pos + 2U);
        ok = hex_digit(peek_ch(m, 0U)) >= 0;
        while (hex_digit(peek_ch(m, 0U)) >= 0) {
            if (v > 0x0FFFFFFFUL) ok = false;
            v = (v << 4) | (uint32_t)hex_digit(peek_ch(m, 0U));
            c->pos++;
        }
    } else {
        /* 2147483648 is accepted so that -2147483648 can be written */
        while (is_digit(peek_ch(m, 0U))) {
            uint32_t d = (uint32_t)(peek_ch(m, 0U) - '0');
            if (v > (0x80000000UL - d) / 10U) ok = false;
            v = (v * 10U) + d;
            c->pos++;
        }
    }
    if (is_alpha(peek_ch(m, 0U)) || is_digit(peek_ch(m, 0U)) || peek_ch(m, 0U) == '.') {
        ok = false;
    }
    if (!ok) {
        fail(m, MCC_ERR_LITERAL);
        return;
    }
    c->tok     = TK_NUM;
    c->tok_val = (int32_t)v;
}

static MCC_NOINLINE void lex_quoted(os_userapp_mem_t *m, char q) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t p = (uint32_t)c->pos + 1U;
    uint32_t start = p;
    while (p < c->end && m->src.src[p] != q && m->src.src[p] != '\n') {
        p += (m->src.src[p] == '\\') ? 2U : 1U;
    }
    if (p >= c->end || m->src.src[p] != q) {
        fail(m, MCC_ERR_LITERAL);
        return;
    }
    c->tok_off = (uint16_t)start;
    c->tok_len = (uint16_t)(p - start);
    c->pos     = (uint16_t)(p + 1U);
    if (q == '"') {
        c->tok = TK_STR;
        return;
    }
    int32_t v = (p > start) ? lit_char(m, &start, p) : -1;
    if (v < 0 || start != p) {
        fail(m, MCC_ERR_LITERAL);
        return;
    }
    c->tok     = TK_NUM;
    c->tok_val = v;
}

/* Returns false if the identifier was a macro (lexing must restart inside its body) */
static MCC_NOINLINE bool lex_ident(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t start = c->pos;
    while (is_alpha(peek_ch(m, 0U)) || is_digit(peek_ch(m, 0U))) {
        c->pos++;
    }
    c->tok_off = (uint16_t)start;
    c->tok_len = (uint16_t)(c->pos - start);
    if (c->tok_len > 255U) {
        fail(m, MCC_ERR_LITERAL);
        return true;
    }
    for (uint32_t i = 0U; i < c->macro_count; i++) {
        const mcc_macro_t *mac = &c->macros[i];
        if (name_eq(m, mac->name, mac->name_len, c->tok_off, c->tok_len)) {
            if (c->mac_depth >= MCC_MACRO_DEPTH || ++c->expansions > MCC_MAX_EXPANSIONS) {
                fail(m, MCC_ERR_MACRO);
                return true;
            }
            c->mac_stack[c->mac_depth].pos = c->pos;
            c->mac_stack[c->mac_depth].end = c->end;
            c->mac_depth++;
            c->pos = mac->body;
            c->end = (uint16_t)(mac->body + mac->body_len);
            return false;
        }
    }
    c->tok = TK_ID;
    for (uint32_t i = 0U; i < KEYWORD_COUNT; i++) {
        if (lit_eq(m, c->tok_off, c->tok_len, k_keywords[i].text)) {
            c->tok = k_keywords[i].tok;
            if (c->tok == TK_UNSUPPORTED) {
                fail(m, MCC_ERR_UNSUPPORTED);
            }
            break;
        }
    }
    return true;
}

static MCC_NOINLINE void next(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (failed(m)) {
        c->tok = TK_EOF;
        return;
    }
    for (;;) {
        char ch = peek_ch(m, 0U);
        if (c->pos >= c->end) {
            if (c->mac_depth > 0U) {
                c->mac_depth--;
                c->pos = c->mac_stack[c->mac_depth].pos;
                c->end = c->mac_stack[c->mac_depth].end;
                continue;
            }
            c->tok      = TK_EOF;
            c->tok_line = c->line;
            c->tok_col  = (uint16_t)(c->pos - c->line_start + 1U);
            return;
        }
        if (ch == '\n') {
            c->pos++;
            c->line++;
            c->line_start = c->pos;
            continue;
        }
        if (ch == ' ' || ch == '\t' || ch == '\r') {
            c->pos++;
            continue;
        }
        if (c->mac_depth == 0U) { /* Inside a macro keep reporting the position of its use */
            c->tok_line = c->line;
            c->tok_col  = (uint16_t)(c->pos - c->line_start + 1U);
        }
        if (ch == '/' && peek_ch(m, 1U) == '/') {
            while (c->pos < c->end && peek_ch(m, 0U) != '\n') {
                c->pos++;
            }
            continue;
        }
        if (ch == '/' && peek_ch(m, 1U) == '*') {
            c->pos = (uint16_t)(c->pos + 2U);
            while (c->pos < c->end && !(peek_ch(m, 0U) == '*' && peek_ch(m, 1U) == '/')) {
                if (peek_ch(m, 0U) == '\n') {
                    c->line++;
                    c->line_start = (uint16_t)(c->pos + 1U);
                }
                c->pos++;
            }
            if (c->pos >= c->end) {
                fail(m, MCC_ERR_SYNTAX);
                return;
            }
            c->pos = (uint16_t)(c->pos + 2U);
            continue;
        }
        if (ch == '#' && c->mac_depth == 0U) {
            lex_directive(m);
            if (failed(m)) {
                return;
            }
            continue;
        }
        if (is_digit(ch)) {
            lex_number(m);
            return;
        }
        if (is_alpha(ch)) {
            if (lex_ident(m)) {
                return;
            }
            continue;
        }
        if (ch == '"' || ch == '\'') {
            lex_quoted(m, ch);
            return;
        }
        char nx = peek_ch(m, 1U);
        if ((ch == '<' || ch == '>') && nx == ch && peek_ch(m, 2U) == '=') {
            c->pos = (uint16_t)(c->pos + 3U);
            c->tok = (ch == '<') ? TK_SHLA : TK_SHRA;
            return;
        }
        for (uint32_t i = 0U; i < OP2_COUNT; i++) {
            if (k_op2[i].a == ch && k_op2[i].b == nx) {
                c->pos = (uint16_t)(c->pos + 2U);
                c->tok = k_op2[i].tok;
                return;
            }
        }
        if (ch < '!' || ch > '~') {
            fail(m, MCC_ERR_SYNTAX);
            return;
        }
        c->pos++;
        c->tok = (uint8_t)ch;
        return;
    }
}

static bool accept(os_userapp_mem_t *m, uint8_t tok) {
    if (m->run.f.u.c.tok != tok) {
        return false;
    }
    next(m);
    return true;
}

static void expect(os_userapp_mem_t *m, uint8_t tok) {
    if (!accept(m, tok)) {
        fail(m, MCC_ERR_EXPECTED);
    }
}

/* =========================================================================
 * Code generation helpers
 * ========================================================================= */
static uint16_t emit(os_userapp_mem_t *m, uint32_t op, uint32_t arg) {
    if (m->vm.f.code_len >= MCC_CODE_MAX) {
        fail(m, MCC_ERR_CODE_FULL);
        return 0U;
    }
    m->vm.f.code[m->vm.f.code_len] = INS(op, arg);
    return m->vm.f.code_len++;
}

static uint16_t here(os_userapp_mem_t *m) {
    m->run.f.u.c.last_label = m->vm.f.code_len; /* Blocks constant folding across jump targets */
    return m->vm.f.code_len;
}

static void patch(os_userapp_mem_t *m, uint16_t at) {
    uint16_t target = here(m);
    if (!failed(m)) {
        m->vm.f.code[at] = INS(INS_OP(m->vm.f.code[at]), target);
    }
}

static MCC_NOINLINE void emit_int(os_userapp_mem_t *m, int32_t v) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (v >= -8388608 && v <= 8388607) {
        (void)emit(m, OP_PUSH, (uint32_t)v);
        return;
    }
    uint32_t i = 0U;
    while (i < c->const_count && m->vm.f.consts[i] != v) {
        i++;
    }
    if (i == c->const_count) {
        if (i >= MCC_CONST_MAX) {
            fail(m, MCC_ERR_CONST_FULL);
            return;
        }
        m->vm.f.consts[i] = v;
        c->const_count++;
    }
    (void)emit(m, OP_CONST, i);
}

static int32_t sext24(uint32_t v) {
    return (int32_t)((v & 0x00800000UL) ? (v | 0xFF000000UL) : v);
}

/* If the last `back`-th instruction is a constant load emitted after any label, get its value */
static bool const_at(const os_userapp_mem_t *m, uint32_t back, int32_t *out) {
    uint32_t len = m->vm.f.code_len;
    if (len < back || m->run.f.u.c.last_label > len - back) {
        return false;
    }
    uint32_t ins = m->vm.f.code[len - back];
    if (INS_OP(ins) == OP_PUSH) {
        *out = sext24(INS_ARG(ins));
        return true;
    }
    if (INS_OP(ins) == OP_CONST && INS_ARG(ins) < MCC_CONST_MAX) {
        *out = m->vm.f.consts[INS_ARG(ins)];
        return true;
    }
    return false;
}

/* Fully defined 32-bit arithmetic shared by the constant folder and the VM */
static int32_t alu(uint32_t op, int32_t a, int32_t b, int32_t *out) {
    uint32_t ua = (uint32_t)a;
    uint32_t ub = (uint32_t)b;
    switch (op) {
        case OP_ADD: *out = (int32_t)(ua + ub); return MCC_OK;
        case OP_SUB: *out = (int32_t)(ua - ub); return MCC_OK;
        case OP_MUL: *out = (int32_t)(ua * ub); return MCC_OK;
        case OP_DIV:
        case OP_MOD:
            if (b == 0) return MCC_ERR_DIV_ZERO;
            if (a == INT32_MIN && b == -1) return MCC_ERR_ARITH_OVERFLOW;
            *out = (op == OP_DIV) ? (a / b) : (a % b);
            return MCC_OK;
        case OP_SHL:
            if (ub > 31U) return MCC_ERR_SHIFT_RANGE;
            *out = (int32_t)(ua << ub);
            return MCC_OK;
        case OP_SHR: /* Arithmetic shift */
            if (ub > 31U) return MCC_ERR_SHIFT_RANGE;
            *out = (int32_t)((a < 0 && ub > 0U) ? ((ua >> ub) | ~(0xFFFFFFFFUL >> ub)) : (ua >> ub));
            return MCC_OK;
        case OP_AND: *out = (int32_t)(ua & ub); return MCC_OK;
        case OP_OR:  *out = (int32_t)(ua | ub); return MCC_OK;
        case OP_XOR: *out = (int32_t)(ua ^ ub); return MCC_OK;
        case OP_EQ:  *out = (a == b) ? 1 : 0; return MCC_OK;
        case OP_NE:  *out = (a != b) ? 1 : 0; return MCC_OK;
        case OP_LT:  *out = (a <  b) ? 1 : 0; return MCC_OK;
        case OP_LE:  *out = (a <= b) ? 1 : 0; return MCC_OK;
        case OP_GT:  *out = (a >  b) ? 1 : 0; return MCC_OK;
        case OP_GE:  *out = (a >= b) ? 1 : 0; return MCC_OK;
        default:     return MCC_ERR_BYTECODE;
    }
}

static MCC_NOINLINE void emit_bin(os_userapp_mem_t *m, uint32_t op) {
    int32_t a = 0, b = 0, r = 0;
    if (const_at(m, 1U, &b) && const_at(m, 2U, &a) && alu(op, a, b, &r) == MCC_OK) {
        m->vm.f.code_len = (uint16_t)(m->vm.f.code_len - 2U);
        emit_int(m, r);
        return;
    }
    (void)emit(m, op, 0U); /* Faulting constants such as 1/0 are reported at run time */
}

static MCC_NOINLINE void emit_unary(os_userapp_mem_t *m, uint32_t op) {
    int32_t a = 0;
    if (const_at(m, 1U, &a)) {
        m->vm.f.code_len--;
        uint32_t ua = (uint32_t)a;
        if (op == OP_NEG) {
            a = (int32_t)(0U - ua);
        } else if (op == OP_BNOT) {
            a = (int32_t)~ua;
        } else if (op == OP_NOT) {
            a = (a == 0) ? 1 : 0;
        } else {
            a = (int32_t)(ua & 0xFFU);
        }
        emit_int(m, a);
        return;
    }
    (void)emit(m, op, 0U);
}

/* =========================================================================
 * Symbols
 * ========================================================================= */
static int32_t find_sym(const os_userapp_mem_t *m, uint16_t off, uint16_t len) {
    const mcc_compiler_t *c = &m->run.f.u.c;
    for (int32_t i = (int32_t)c->sym_count - 1; i >= 0; i--) {
        if (name_eq(m, c->syms[i].name, c->syms[i].name_len, off, len)) {
            return i;
        }
    }
    return -1;
}

static int32_t find_func(const os_userapp_mem_t *m, uint16_t off, uint16_t len) {
    const mcc_compiler_t *c = &m->run.f.u.c;
    for (int32_t i = 0; i < (int32_t)c->func_count; i++) {
        if (name_eq(m, c->funcs[i].name, c->funcs[i].name_len, off, len)) {
            return i;
        }
    }
    return -1;
}

static int32_t find_builtin(const os_userapp_mem_t *m, uint16_t off, uint16_t len) {
    if (len >= sizeof(k_builtins[0].name)) {
        return -1;
    }
    for (int32_t i = 0; i < (int32_t)BUILTIN_COUNT; i++) {
        if (lit_eq(m, off, len, k_builtins[i].name)) {
            return i;
        }
    }
    return -1;
}

static MCC_NOINLINE mcc_sym_t *add_sym(os_userapp_mem_t *m, uint16_t off, uint16_t nlen,
                                       uint8_t kind, uint8_t type, uint16_t arr_len, uint8_t scope_base) {
    mcc_compiler_t *c = &m->run.f.u.c;
    int32_t dup = find_sym(m, off, nlen);
    if (dup >= (int32_t)scope_base ||
        (kind == K_GLOBAL && (find_func(m, off, nlen) >= 0 || find_builtin(m, off, nlen) >= 0))) {
        fail(m, MCC_ERR_REDEFINED);
        return NULL;
    }
    if (c->sym_count >= MCC_MAX_SYMS) {
        fail(m, MCC_ERR_SYM_FULL);
        return NULL;
    }
    uint32_t words = (arr_len > 0U) ? arr_len : 1U;
    uint16_t *count = (kind == K_GLOBAL) ? &c->global_count : &c->local_count;
    uint32_t cap = (kind == K_GLOBAL) ? MCC_GLOBALS_MAX : (MCC_STACK_MAX / 2U);
    if ((uint32_t)*count + words > cap) {
        fail(m, MCC_ERR_GLOBALS_FULL);
        return NULL;
    }
    mcc_sym_t *s = &c->syms[c->sym_count++];
    s->name     = off;
    s->name_len = (uint8_t)nlen;
    s->kind     = kind;
    s->type     = type;
    s->idx      = *count;
    s->len      = arr_len;
    *count = (uint16_t)(*count + words);
    if (kind == K_LOCAL && c->local_count > c->max_locals) {
        c->max_locals = c->local_count;
    }
    return s;
}

/* Append adjacent string literals to the pool; returns offset, sets *out_len (without NUL) */
static MCC_NOINLINE uint16_t pool_string(os_userapp_mem_t *m, uint16_t *out_len) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint16_t start = c->str_len;
    while (c->tok == TK_STR) {
        uint32_t p = c->tok_off;
        uint32_t end = p + c->tok_len;
        while (p < end) {
            int32_t ch = lit_char(m, &p, end);
            if (ch < 0) {
                fail(m, MCC_ERR_LITERAL);
                return 0U;
            }
            if (c->str_len + 1U >= MCC_STR_MAX) {
                fail(m, MCC_ERR_STR_FULL);
                return 0U;
            }
            m->vm.f.strpool[c->str_len++] = (char)ch;
        }
        next(m);
    }
    if (c->str_len >= MCC_STR_MAX) { /* No room left for the terminator */
        fail(m, MCC_ERR_STR_FULL);
        return 0U;
    }
    *out_len = (uint16_t)(c->str_len - start);
    m->vm.f.strpool[c->str_len++] = '\0';
    return start;
}

/* =========================================================================
 * Expressions (precedence climbing). A value descriptor packs class | type | index.
 * ========================================================================= */
enum { V_RVALUE = 0, V_LOCAL = 1, V_GLOBAL = 2, V_INDEX = 3 };
#define EV(cls, type, idx)  (((uint32_t)(cls) << 24) | ((uint32_t)(type) << 16) | (uint32_t)(idx))
#define EV_CLASS(v)         ((v) >> 24)
#define EV_TYPE(v)          (((v) >> 16) & 0xFFU)
#define EV_IDX(v)           ((v) & 0xFFFFU)
#define IS_REF(t)           ((t) == T_RINT || (t) == T_RCHAR)

enum { PREC_ASSIGN = 1, PREC_COND = 2, PREC_LOR = 3, PREC_LAND = 4 };

static uint32_t parse_expr(os_userapp_mem_t *m, uint32_t min_prec);

static bool nest_enter(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (c->nest >= MCC_MAX_NEST_DEPTH + 2U) { /* + the statement and its outermost expression */
        fail(m, MCC_ERR_TOO_DEEP);
        return false;
    }
    c->nest++;
    return true;
}
static void nest_leave(os_userapp_mem_t *m) {
    m->run.f.u.c.nest--;
}

/* Turn a pending lvalue into a value on the VM stack; returns its type */
static MCC_NOINLINE uint32_t load(os_userapp_mem_t *m, uint32_t v) {
    switch (EV_CLASS(v)) {
        case V_LOCAL:  (void)emit(m, OP_LDL, EV_IDX(v)); break;
        case V_GLOBAL: (void)emit(m, OP_LDG, EV_IDX(v)); break;
        case V_INDEX:  (void)emit(m, OP_LDX, 0U); break;
        default: break;
    }
    return EV_TYPE(v);
}

static void need_int(os_userapp_mem_t *m, uint32_t type) {
    if (type != T_INT && type != T_CHAR) {
        fail(m, MCC_ERR_TYPE);
    }
}

/* Store top of stack into the lvalue, leaving the stored value on the stack */
static MCC_NOINLINE void store(os_userapp_mem_t *m, uint32_t v) {
    if (EV_CLASS(v) != V_INDEX && EV_TYPE(v) == T_CHAR) {
        emit_unary(m, OP_BYTE);
    }
    switch (EV_CLASS(v)) {
        case V_LOCAL:  (void)emit(m, OP_STL, EV_IDX(v)); break;
        case V_GLOBAL: (void)emit(m, OP_STG, EV_IDX(v)); break;
        case V_INDEX:  (void)emit(m, OP_STX, 0U); break;
        default:       fail(m, MCC_ERR_LVALUE); break;
    }
}

static bool is_int_lvalue(os_userapp_mem_t *m, uint32_t v) {
    if (EV_CLASS(v) == V_RVALUE) {
        fail(m, MCC_ERR_LVALUE);
        return false;
    }
    need_int(m, EV_TYPE(v));
    return !failed(m);
}

static MCC_NOINLINE uint32_t incdec(os_userapp_mem_t *m, uint32_t v, bool inc, bool postfix) {
    if (!is_int_lvalue(m, v)) {
        return EV(V_RVALUE, T_INT, 0U);
    }
    if (EV_CLASS(v) == V_INDEX) {
        (void)emit(m, OP_DUP2, 0U);
    }
    (void)load(m, v);
    (void)emit(m, OP_PUSH, 1U);
    (void)emit(m, inc ? OP_ADD : OP_SUB, 0U);
    store(m, v);
    if (postfix) { /* Recover the old value from the stored one */
        (void)emit(m, OP_PUSH, 1U);
        (void)emit(m, inc ? OP_SUB : OP_ADD, 0U);
        if (EV_TYPE(v) == T_CHAR) {
            (void)emit(m, OP_BYTE, 0U);
        }
    }
    return EV(V_RVALUE, T_INT, 0U);
}

/* An array parameter accepts an array or string of the same element type */
static void check_arg(os_userapp_mem_t *m, uint32_t want, uint32_t got) {
    if (IS_REF(want)) {
        if (got != want) {
            fail(m, MCC_ERR_TYPE);
        }
    } else {
        need_int(m, got);
    }
}

/* Name followed by '(': current token is the first one after '(' */
static MCC_NOINLINE uint32_t parse_call(os_userapp_mem_t *m, uint16_t off, uint16_t len) {
    mcc_compiler_t *c = &m->run.f.u.c;
    int32_t fi = find_func(m, off, len);
    int32_t bi = (fi < 0) ? find_builtin(m, off, len) : -1;
    if (fi < 0 && bi < 0) {
        fail(m, MCC_ERR_UNDECLARED);
        return 0U;
    }
    uint32_t argc = 0U;
    if (c->tok != ')') {
        do {
            uint32_t t = load(m, parse_expr(m, PREC_ASSIGN));
            if (fi >= 0) {
                if (argc >= c->funcs[fi].nparams) {
                    fail(m, MCC_ERR_ARGC);
                } else {
                    check_arg(m, (c->funcs[fi].ptypes >> (argc * 2U)) & 3U, t);
                }
            } else if (argc < k_builtins[bi].argc) {
                check_arg(m, (k_builtins[bi].ptypes[argc] == 's') ? T_RCHAR : T_INT, t);
            } else if (k_builtins[bi].id != BI_PRINT || t == T_VOID || argc >= 16U) {
                fail(m, (t == T_VOID) ? MCC_ERR_TYPE : MCC_ERR_ARGC);
            }
            argc++;
        } while (!failed(m) && accept(m, ','));
    }
    if (!failed(m) && argc < ((fi >= 0) ? c->funcs[fi].nparams : k_builtins[bi].argc)) {
        fail(m, MCC_ERR_ARGC);
    }
    expect(m, ')');
    if (fi >= 0) {
        (void)emit(m, OP_CALL, (uint32_t)fi); /* Rewritten to addr|nparams by link_calls() */
        return EV(V_RVALUE, (c->funcs[fi].returns_void != 0U) ? T_VOID : T_INT, 0U);
    }
    (void)emit(m, OP_BUILTIN, ((uint32_t)k_builtins[bi].id << 8) | argc);
    return EV(V_RVALUE, T_INT, 0U);
}

static MCC_NOINLINE uint32_t sym_value(os_userapp_mem_t *m, int32_t si) {
    const mcc_sym_t *s = &m->run.f.u.c.syms[si];
    if (s->len > 0U) {
        /* idx and len both fit 12 bits: operand = char flag | idx | len */
        uint32_t arg = ((s->type == T_CHAR) ? 0x00800000UL : 0UL) | ((uint32_t)s->idx << 10) | s->len;
        (void)emit(m, (s->kind == K_GLOBAL) ? OP_REFG : OP_REFL, arg);
        return EV(V_RVALUE, (s->type == T_CHAR) ? T_RCHAR : T_RINT, 0U);
    }
    return EV((s->kind == K_GLOBAL) ? V_GLOBAL : V_LOCAL, s->type, s->idx);
}

static uint32_t parse_primary(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t v = EV(V_RVALUE, T_INT, 0U);

    if (c->tok == TK_NUM) {
        emit_int(m, c->tok_val);
        next(m);
        return v;
    }
    if (c->tok == TK_STR) {
        uint16_t len = 0U;
        uint16_t off = pool_string(m, &len);
        (void)emit(m, OP_REFS, ((uint32_t)off << 10) | len);
        v = EV(V_RVALUE, T_RCHAR, 0U);
    } else if (accept(m, '(')) {
        v = parse_expr(m, PREC_ASSIGN);
        expect(m, ')');
    } else if (c->tok == TK_ID) {
        uint16_t off = c->tok_off;
        uint16_t len = c->tok_len;
        int32_t si = find_sym(m, off, len);
        if (si < 0 && find_func(m, off, len) < 0 && find_builtin(m, off, len) < 0) {
            fail(m, MCC_ERR_UNDECLARED);
            return v;
        }
        next(m);
        if (si >= 0) {
            v = sym_value(m, si);
        } else if (accept(m, '(')) {
            v = parse_call(m, off, len);
        } else {
            fail(m, MCC_ERR_EXPECTED);
        }
    } else {
        fail(m, MCC_ERR_SYNTAX);
        return v;
    }

    while (!failed(m)) {
        if (accept(m, '[')) {
            uint32_t rt = load(m, v);
            if (!IS_REF(rt)) {
                fail(m, MCC_ERR_TYPE);
            }
            need_int(m, load(m, parse_expr(m, PREC_ASSIGN)));
            expect(m, ']');
            v = EV(V_INDEX, (rt == T_RCHAR) ? T_CHAR : T_INT, 0U);
        } else if (c->tok == TK_INC || c->tok == TK_DEC) {
            bool inc = (c->tok == TK_INC);
            next(m);
            v = incdec(m, v, inc, true);
        } else {
            break;
        }
    }
    return v;
}

static uint32_t parse_unary(os_userapp_mem_t *m) {
    uint8_t op = m->run.f.u.c.tok;
    if (op != '-' && op != '!' && op != '~' && op != '+' && op != '*' && op != '&' &&
        op != TK_INC && op != TK_DEC) {
        return parse_primary(m);
    }
    if (op == '&') {
        fail(m, MCC_ERR_UNSUPPORTED);
        return 0U;
    }
    if (!nest_enter(m)) {
        return 0U;
    }
    next(m);
    uint32_t v = parse_unary(m);
    if (op == TK_INC || op == TK_DEC) {
        v = incdec(m, v, op == TK_INC, false);
    } else {
        uint32_t t = load(m, v);
        if (op == '*') { /* *s is s[0] */
            if (!IS_REF(t)) {
                fail(m, MCC_ERR_TYPE);
            }
            (void)emit(m, OP_PUSH, 0U);
            v = EV(V_INDEX, (t == T_RCHAR) ? T_CHAR : T_INT, 0U);
        } else {
            need_int(m, t);
            if (op != '+') {
                emit_unary(m, (op == '-') ? OP_NEG : (op == '!') ? OP_NOT : OP_BNOT);
            }
            v = EV(V_RVALUE, T_INT, 0U);
        }
    }
    nest_leave(m);
    return v;
}

/* Binary operator precedence and opcode: returns 0 if tok is not a binary operator */
static uint32_t bin_prec(uint8_t tok, uint32_t *op) {
    switch (tok) {
        case '?':       *op = OP_COUNT; return PREC_COND;
        case TK_OROR:   *op = OP_JNZK;  return PREC_LOR;
        case TK_ANDAND: *op = OP_JZK;   return PREC_LAND;
        case '|':       *op = OP_OR;    return 5U;
        case '^':       *op = OP_XOR;   return 6U;
        case '&':       *op = OP_AND;   return 7U;
        case TK_EQ:     *op = OP_EQ;    return 8U;
        case TK_NE:     *op = OP_NE;    return 8U;
        case '<':       *op = OP_LT;    return 9U;
        case TK_LE:     *op = OP_LE;    return 9U;
        case '>':       *op = OP_GT;    return 9U;
        case TK_GE:     *op = OP_GE;    return 9U;
        case TK_SHL:    *op = OP_SHL;   return 10U;
        case TK_SHR:    *op = OP_SHR;   return 10U;
        case '+':       *op = OP_ADD;   return 11U;
        case '-':       *op = OP_SUB;   return 11U;
        case '*':       *op = OP_MUL;   return 12U;
        case '/':       *op = OP_DIV;   return 12U;
        case '%':       *op = OP_MOD;   return 12U;
        default:        *op = 0U;       return 0U;
    }
}

/* Opcode of a compound assignment; OP_COUNT for '='; 0 if not an assignment operator */
static uint32_t assign_op(uint8_t tok) {
    switch (tok) {
        case '=':     return OP_COUNT;
        case TK_ADDA: return OP_ADD;
        case TK_SUBA: return OP_SUB;
        case TK_MULA: return OP_MUL;
        case TK_DIVA: return OP_DIV;
        case TK_MODA: return OP_MOD;
        case TK_ANDA: return OP_AND;
        case TK_ORA:  return OP_OR;
        case TK_XORA: return OP_XOR;
        case TK_SHLA: return OP_SHL;
        case TK_SHRA: return OP_SHR;
        default:      return 0U;
    }
}

static MCC_NOINLINE uint32_t parse_expr(os_userapp_mem_t *m, uint32_t min_prec) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (!nest_enter(m)) {
        return 0U;
    }
    uint32_t v = parse_unary(m);
    uint32_t op = assign_op(c->tok);

    if (op != 0U && min_prec <= PREC_ASSIGN && !failed(m)) {
        if (EV_CLASS(v) == V_RVALUE) {
            fail(m, MCC_ERR_LVALUE);
        }
        next(m);
        if (op != OP_COUNT) {
            need_int(m, EV_TYPE(v));
            if (EV_CLASS(v) == V_INDEX) {
                (void)emit(m, OP_DUP2, 0U);
            }
            (void)load(m, v);
        }
        check_arg(m, EV_TYPE(v), load(m, parse_expr(m, PREC_ASSIGN)));
        if (op != OP_COUNT) {
            emit_bin(m, op);
        }
        store(m, v);
        nest_leave(m);
        return EV(V_RVALUE, EV_TYPE(v), 0U);
    }

    for (;;) {
        uint32_t prec = bin_prec(c->tok, &op);
        if (prec == 0U || prec < min_prec || failed(m)) {
            break;
        }
        need_int(m, load(m, v));
        next(m);
        if (prec == PREC_COND) {
            uint16_t to_else = emit(m, OP_JZ, 0U);
            need_int(m, load(m, parse_expr(m, PREC_ASSIGN)));
            expect(m, ':');
            uint16_t to_end = emit(m, OP_JMP, 0U);
            patch(m, to_else);
            need_int(m, load(m, parse_expr(m, PREC_COND)));
            patch(m, to_end);
        } else if (prec <= PREC_LAND) {
            uint16_t skip = emit(m, op, 0U);
            need_int(m, load(m, parse_expr(m, prec + 1U)));
            (void)emit(m, OP_BOOL, 0U);
            patch(m, skip);
        } else {
            need_int(m, load(m, parse_expr(m, prec + 1U)));
            emit_bin(m, op);
        }
        v = EV(V_RVALUE, T_INT, 0U);
    }
    nest_leave(m);
    return v;
}

/* Expression whose value must be a compile-time constant (array sizes, global initializers) */
static MCC_NOINLINE int32_t parse_const(os_userapp_mem_t *m) {
    int32_t v = 0;
    uint16_t before = here(m);
    need_int(m, load(m, parse_expr(m, PREC_COND)));
    if (failed(m)) {
        return 0;
    }
    if (m->vm.f.code_len != before + 1U || !const_at(m, 1U, &v)) {
        fail(m, MCC_ERR_NOT_CONST);
        return 0;
    }
    m->vm.f.code_len = before;
    return v;
}

/* =========================================================================
 * Declarations and statements
 * ========================================================================= */
static bool is_type(uint8_t tok) {
    return tok == TK_INT || tok == TK_CHAR || tok == TK_VOID || tok == TK_CONST;
}

static uint8_t parse_type(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    while (accept(m, TK_CONST)) {
    }
    uint8_t t = (c->tok == TK_INT) ? T_INT : (c->tok == TK_CHAR) ? T_CHAR : T_VOID;
    if (c->tok != TK_INT && c->tok != TK_CHAR && c->tok != TK_VOID) {
        fail(m, MCC_ERR_EXPECTED);
        return T_INT;
    }
    next(m);
    while (accept(m, TK_CONST)) {
    }
    return t;
}

/* Store element `i` of an array initializer: `v` if `have`, otherwise the next expression */
static MCC_NOINLINE void init_elem(os_userapp_mem_t *m, const mcc_sym_t *s, uint32_t i, bool have, int32_t v) {
    if (i >= s->len) {
        fail(m, MCC_ERR_BOUNDS);
        return;
    }
    if (s->kind == K_GLOBAL) {
        if (!have) {
            v = parse_const(m);
        }
        if (!failed(m)) {
            m->run.f.globals[s->idx + i] = (s->type == T_CHAR) ? (int32_t)((uint32_t)v & 0xFFU) : v;
        }
        return;
    }
    uint32_t arg = ((s->type == T_CHAR) ? 0x00800000UL : 0UL) | ((uint32_t)s->idx << 10) | s->len;
    (void)emit(m, OP_REFL, arg);
    (void)emit(m, OP_PUSH, i);
    if (have) {
        emit_int(m, v);
    } else {
        need_int(m, load(m, parse_expr(m, PREC_ASSIGN)));
    }
    (void)emit(m, OP_STX, 0U);
    (void)emit(m, OP_POP, 0U);
}

static MCC_NOINLINE void parse_array_init(os_userapp_mem_t *m, const mcc_sym_t *s) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t i = 0U;
    if (c->tok == TK_STR && s->type == T_CHAR) {
        uint16_t len = 0U;
        uint16_t off = pool_string(m, &len);
        for (i = 0U; i <= len && !failed(m); i++) {
            init_elem(m, s, i, true, (int32_t)(uint8_t)m->vm.f.strpool[off + i]);
        }
        c->str_len = off; /* Contents were copied: give the pool space back */
        return;
    }
    expect(m, '{');
    while (!failed(m) && c->tok != '}') {
        init_elem(m, s, i, false, 0);
        i++;
        if (!accept(m, ',')) {
            break;
        }
    }
    expect(m, '}');
    /* Locals are zeroed only on function entry: finish the array on every execution */
    for (; s->kind == K_LOCAL && i < s->len && !failed(m); i++) {
        init_elem(m, s, i, true, 0);
    }
}

/* One declarator after its base type and name; `off`/`nlen` identify the name */
static MCC_NOINLINE void parse_var(os_userapp_mem_t *m, uint8_t kind, uint8_t base, bool ptr,
                                   uint16_t off, uint16_t nlen, uint8_t scope_base) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint32_t arr = 0U;
    if (base == T_VOID) {
        fail(m, MCC_ERR_TYPE);
        return;
    }
    if (!ptr && accept(m, '[')) {
        if (c->tok == ']') {
            fail(m, MCC_ERR_UNSUPPORTED); /* Size must be explicit */
            return;
        }
        int32_t n = parse_const(m);
        expect(m, ']');
        if (!failed(m) && (n < 1 || n > (int32_t)(MCC_STACK_MAX / 2U))) {
            fail(m, MCC_ERR_GLOBALS_FULL);
        }
        arr = (uint32_t)n;
    }
    if (failed(m)) {
        return;
    }
    uint8_t type = ptr ? ((base == T_CHAR) ? T_RCHAR : T_RINT) : base;
    mcc_sym_t *s = add_sym(m, off, nlen, kind, type, (uint16_t)arr, scope_base);
    if (s == NULL || !accept(m, '=')) {
        return;
    }
    if (arr > 0U) {
        parse_array_init(m, s);
    } else if (kind == K_GLOBAL) {
        if (ptr) {
            if (c->tok != TK_STR || type != T_RCHAR) {
                fail(m, MCC_ERR_NOT_CONST);
                return;
            }
            uint16_t len = 0U;
            uint16_t so = pool_string(m, &len);
            m->run.f.globals[s->idx] = (int32_t)REF_MAKE(REF_STR, so, len);
        } else {
            int32_t v = parse_const(m);
            m->run.f.globals[s->idx] = (type == T_CHAR) ? (int32_t)((uint32_t)v & 0xFFU) : v;
        }
    } else {
        check_arg(m, type, load(m, parse_expr(m, PREC_ASSIGN)));
        store(m, EV(V_LOCAL, type, s->idx));
        (void)emit(m, OP_POP, 0U);
    }
}

static bool take_name(os_userapp_mem_t *m, uint16_t *off, uint16_t *len) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (c->tok != TK_ID) {
        fail(m, MCC_ERR_EXPECTED);
        return false;
    }
    *off = c->tok_off;
    *len = c->tok_len;
    next(m);
    return true;
}

/* Records where the code of a new source line starts, so runtime errors can map their pc back to it.
 * The last slot is kept for line 0: past a full table the line is unknown, never a wrong one. */
static void map_stmt(os_userapp_mem_t *m) {
    mcc_vm_fields_t *vm = &m->vm.f;
    mcc_stmt_map_t *map = m->run.f.stmt_map;
    uint16_t n = vm->stmt_count;
    uint16_t line = m->run.f.u.c.tok_line;

    if (n > 0U && map[n - 1U].pc == vm->code_len) {
        n--; /* The previous entry got no code */
    }
    if (n < MCC_STMT_MAP_MAX && (n == 0U || map[n - 1U].line != line)) {
        map[n].pc   = vm->code_len;
        map[n].line = (n == MCC_STMT_MAP_MAX - 1U) ? 0U : line;
        n++;
    }
    vm->stmt_count = n;
}

static MCC_NOINLINE void parse_local_decl(os_userapp_mem_t *m, uint8_t scope_base) {
    uint8_t base = parse_type(m);
    do {
        uint16_t off = 0U, len = 0U;
        map_stmt(m);
        bool ptr = accept(m, '*');
        if (!take_name(m, &off, &len)) {
            return;
        }
        parse_var(m, K_LOCAL, base, ptr, off, len, scope_base);
    } while (!failed(m) && accept(m, ','));
    expect(m, ';');
}

static MCC_NOINLINE void parse_discard(os_userapp_mem_t *m) { /* expr {, expr} with values dropped */
    do {
        (void)load(m, parse_expr(m, PREC_ASSIGN));
        (void)emit(m, OP_POP, 0U);
    } while (!failed(m) && accept(m, ','));
}

/* break/continue jumps are chained through their operands until the target is known */
static void resolve_chain(os_userapp_mem_t *m, uint16_t chain, uint16_t target) {
    while (chain != 0U && !failed(m)) {
        uint16_t nxt = (uint16_t)INS_ARG(m->vm.f.code[chain]);
        m->vm.f.code[chain] = INS(OP_JMP, target);
        chain = nxt;
    }
}

static void parse_stmt(os_userapp_mem_t *m);

static MCC_NOINLINE uint16_t parse_condition(os_userapp_mem_t *m) {
    need_int(m, load(m, parse_expr(m, PREC_ASSIGN)));
    return emit(m, OP_JZ, 0U);
}

static MCC_NOINLINE void parse_loop(os_userapp_mem_t *m, uint8_t kind) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint16_t save_brk = c->brk_chain, save_cont = c->cont_chain;
    uint16_t top = 0U, cont = 0U, exit_jz = 0U;
    uint16_t save_locals = c->local_count;
    uint8_t  save_syms = c->sym_count;
    c->brk_chain = 0U;
    c->cont_chain = 0U;
    c->in_loop++;

    if (kind == TK_DO) {
        top = here(m);
        parse_stmt(m);
        cont = here(m);
        map_stmt(m);
        expect(m, TK_WHILE);
        expect(m, '(');
        exit_jz = parse_condition(m);
        expect(m, ')');
        expect(m, ';');
    } else {
        expect(m, '(');
        if (kind == TK_FOR) {
            if (is_type(c->tok)) {
                parse_local_decl(m, c->sym_count);
            } else {
                if (c->tok != ';') {
                    parse_discard(m);
                }
                expect(m, ';');
            }
        }
        top = here(m);
        cont = top;
        if (kind == TK_WHILE || c->tok != ';') {
            exit_jz = parse_condition(m);
        }
        if (kind == TK_FOR) {
            expect(m, ';');
            if (c->tok != ')') {
                uint16_t to_body = emit(m, OP_JMP, 0U);
                cont = here(m);
                parse_discard(m);
                (void)emit(m, OP_JMP, top);
                patch(m, to_body);
            }
        }
        expect(m, ')');
        parse_stmt(m);
        top = cont;
    }
    (void)emit(m, OP_JMP, top);
    resolve_chain(m, c->cont_chain, cont);
    if (exit_jz != 0U) {
        patch(m, exit_jz);
    }
    resolve_chain(m, c->brk_chain, here(m));
    c->brk_chain   = save_brk;
    c->cont_chain  = save_cont;
    c->local_count = save_locals;
    c->sym_count   = save_syms;
    c->in_loop--;
}

static MCC_NOINLINE void parse_jump(os_userapp_mem_t *m, uint8_t kind) {
    mcc_compiler_t *c = &m->run.f.u.c;
    if (kind == TK_RETURN) {
        bool is_void = c->funcs[c->cur_func].returns_void != 0U;
        if (c->tok == ';') {
            if (!is_void) {
                fail(m, MCC_ERR_TYPE);
            }
            (void)emit(m, OP_PUSH, 0U);
        } else {
            need_int(m, load(m, parse_expr(m, PREC_ASSIGN)));
            if (is_void) {
                fail(m, MCC_ERR_TYPE);
            }
        }
        (void)emit(m, OP_RET, c->funcs[c->cur_func].nparams);
    } else if (c->in_loop == 0U) {
        fail(m, MCC_ERR_SYNTAX);
    } else {
        uint16_t *chain = (kind == TK_BREAK) ? &c->brk_chain : &c->cont_chain;
        *chain = emit(m, OP_JMP, *chain);
    }
    expect(m, ';');
}

static void parse_block(os_userapp_mem_t *m) { /* '{' already consumed */
    mcc_compiler_t *c = &m->run.f.u.c;
    uint16_t save_locals = c->local_count;
    uint8_t  base = c->sym_count;
    while (!failed(m) && c->tok != '}' && c->tok != TK_EOF) {
        if (is_type(c->tok)) {
            parse_local_decl(m, base);
        } else {
            parse_stmt(m);
        }
    }
    expect(m, '}');
    c->local_count = save_locals; /* Block scope: storage is reused by the next block */
    c->sym_count   = base;
}

static MCC_NOINLINE void parse_stmt(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint8_t kind = c->tok;
    if (kind == ';') {
        next(m);
        return;
    }
    if (!nest_enter(m)) {
        return;
    }
    map_stmt(m);
    if (kind == '{') {
        next(m);
        parse_block(m);
    } else if (kind == TK_IF) {
        next(m);
        expect(m, '(');
        uint16_t to_else = parse_condition(m);
        expect(m, ')');
        parse_stmt(m);
        if (accept(m, TK_ELSE)) {
            uint16_t to_end = emit(m, OP_JMP, 0U);
            patch(m, to_else);
            parse_stmt(m);
            patch(m, to_end);
        } else {
            patch(m, to_else);
        }
    } else if (kind == TK_WHILE || kind == TK_DO || kind == TK_FOR) {
        next(m);
        parse_loop(m, kind);
    } else if (kind == TK_RETURN || kind == TK_BREAK || kind == TK_CONTINUE) {
        next(m);
        parse_jump(m, kind);
    } else {
        parse_discard(m);
        expect(m, ';');
    }
    nest_leave(m);
}

/* Function after its name and '(' */
static MCC_NOINLINE void parse_function(os_userapp_mem_t *m, uint8_t ret, uint16_t off, uint16_t nlen) {
    mcc_compiler_t *c = &m->run.f.u.c;
    uint8_t save_syms = c->sym_count;
    uint32_t np = 0U, ptypes = 0U;
    c->local_count = 0U;
    c->max_locals  = 0U;

    if (c->tok != ')') {
        do {
            uint8_t t = parse_type(m);
            uint16_t po = 0U, pl = 0U;
            if (t == T_VOID && np == 0U && c->tok == ')') {
                break; /* (void) */
            }
            bool ref = accept(m, '*');
            if (t == T_VOID || !take_name(m, &po, &pl)) {
                fail(m, MCC_ERR_EXPECTED);
                break;
            }
            if (!ref && accept(m, '[')) {
                if (c->tok != ']') {
                    (void)parse_const(m); /* Size is documentation only, as in C */
                }
                expect(m, ']');
                ref = true;
            }
            if (np >= MCC_MAX_PARAMS) {
                fail(m, MCC_ERR_ARGC);
                break;
            }
            uint8_t pt = ref ? ((t == T_CHAR) ? T_RCHAR : T_RINT) : t;
            (void)add_sym(m, po, pl, K_LOCAL, pt, 0U, save_syms);
            ptypes |= (uint32_t)pt << (np * 2U);
            np++;
        } while (!failed(m) && accept(m, ','));
    }
    expect(m, ')');
    if (failed(m)) {
        return;
    }

    int32_t fi = find_func(m, off, nlen);
    if (fi < 0) {
        int32_t clash = -1;
        for (int32_t i = 0; i < (int32_t)save_syms; i++) {
            if (name_eq(m, c->syms[i].name, c->syms[i].name_len, off, nlen)) {
                clash = i;
            }
        }
        if (clash >= 0 || find_builtin(m, off, nlen) >= 0) {
            fail(m, MCC_ERR_REDEFINED);
            return;
        }
        if (c->func_count >= MCC_MAX_FUNCS) {
            fail(m, MCC_ERR_SYM_FULL);
            return;
        }
        fi = c->func_count++;
        mcc_func_t *nf = &c->funcs[fi];
        nf->name         = off;
        nf->name_len     = (uint8_t)nlen;
        nf->nparams      = (uint8_t)np;
        nf->ptypes       = (uint16_t)ptypes;
        nf->returns_void = (ret == T_VOID) ? 1U : 0U;
        nf->addr         = 0xFFFFU;
    }
    mcc_func_t *f = &c->funcs[fi];
    if (f->nparams != np || f->ptypes != (uint16_t)ptypes ||
        (f->returns_void != 0U) != (ret == T_VOID)) {
        fail(m, MCC_ERR_REDEFINED);
        return;
    }
    if (accept(m, ';')) { /* Prototype */
        c->sym_count = save_syms;
        return;
    }
    if (f->addr != 0xFFFFU) {
        fail(m, MCC_ERR_REDEFINED);
        return;
    }
    map_stmt(m); /* Stack exhaustion in ENTER belongs to this function */
    expect(m, '{');
    c->cur_func = (uint8_t)fi;
    f->addr     = here(m);
    c->local_count = (uint16_t)(np + 1U); /* The return link sits right after the parameters */
    c->max_locals  = c->local_count;
    uint16_t enter = emit(m, OP_ENTER, 0U);
    parse_block(m);
    if (!failed(m)) {
        m->vm.f.code[enter] = INS(OP_ENTER, (uint32_t)c->max_locals - np - 1U);
    }
    (void)emit(m, OP_PUSH, 0U); /* Falling off the end returns 0 */
    (void)emit(m, OP_RET, np);
    c->sym_count = save_syms;
}

/* Replace function indexes with entry | nparams, so the tables are not needed at run time */
static MCC_NOINLINE void link_calls(os_userapp_mem_t *m) {
    mcc_compiler_t *c = &m->run.f.u.c;
    for (uint32_t i = 0U; i < m->vm.f.code_len; i++) {
        if (INS_OP(m->vm.f.code[i]) == OP_CALL) {
            const mcc_func_t *f = &c->funcs[INS_ARG(m->vm.f.code[i])];
            if (f->addr == 0xFFFFU) {
                fail(m, MCC_ERR_UNDECLARED);
                return;
            }
            m->vm.f.code[i] = INS(OP_CALL, ((uint32_t)f->addr << 8) | f->nparams);
        }
    }
    for (uint32_t i = 0U; i < c->func_count; i++) {
        if (lit_eq(m, c->funcs[i].name, c->funcs[i].name_len, "main") && c->funcs[i].addr != 0xFFFFU) {
            if (c->funcs[i].nparams != 0U) {
                fail(m, MCC_ERR_ARGC);
            }
            m->vm.f.entry = c->funcs[i].addr;
            return;
        }
    }
    fail(m, MCC_ERR_NO_MAIN);
}

static void clear_words(void *p, uint32_t bytes) {
    volatile uint32_t *w = (volatile uint32_t *)p;
    for (uint32_t i = 0U; i < bytes / 4U; i++) {
        w[i] = 0U;
    }
}

int32_t MCC_Compile(os_userapp_mem_t *m, uint32_t len) {
    if (m == NULL) {
        return MCC_ERR_FILE;
    }
    clear_words(&m->vm, sizeof(m->vm));
    clear_words(&m->run.f.globals, sizeof(m->run.f.globals));
    clear_words(&m->run.f.stmt_map, sizeof(m->run.f.stmt_map));
    clear_words(&m->run.f.u, sizeof(m->run.f.u));
    mcc_compiler_t *c = &m->run.f.u.c;
    c->line     = 1U;
    c->tok_line = 1U;
    c->tok_col  = 1U;
    if (len > MCC_SRC_MAX) {
        fail(m, MCC_ERR_TOO_BIG);
        return m->vm.f.error;
    }
    c->src_len = (uint16_t)len;
    c->end     = (uint16_t)len;
    (void)emit(m, OP_HALT, 0U); /* Address 0 is never a valid jump target: chains end on 0 */

    next(m);
    while (!failed(m) && c->tok != TK_EOF) {
        uint8_t base = parse_type(m);
        bool ptr = accept(m, '*');
        uint16_t off = 0U, nlen = 0U;
        if (!take_name(m, &off, &nlen)) {
            break;
        }
        if (!ptr && accept(m, '(')) {
            parse_function(m, base, off, nlen);
            continue;
        }
        parse_var(m, K_GLOBAL, base, ptr, off, nlen, 0U);
        while (!failed(m) && accept(m, ',')) {
            ptr = accept(m, '*');
            if (!take_name(m, &off, &nlen)) {
                break;
            }
            parse_var(m, K_GLOBAL, base, ptr, off, nlen, 0U);
        }
        expect(m, ';');
    }
    if (!failed(m)) {
        link_calls(m);
    }
    m->vm.f.str_used = c->str_len;
    return m->vm.f.error;
}

/* =========================================================================
 * Source loading
 * ========================================================================= */
int32_t MCC_Load(os_userapp_mem_t *m, const mcc_host_io_t *io, const char *path) {
    uint32_t total = 0U;
    int32_t err = MCC_OK;
    int32_t fd = io->fs_open(io->ctx, path, OS_FS_O_RDONLY);
    if (fd < 0) {
        return -MCC_ERR_FILE;
    }
    for (;;) {
        uint32_t want = (MCC_SRC_MAX + 1U) - total;
        if (want == 0U) {
            err = MCC_ERR_TOO_BIG;
            break;
        }
        if (want > OS_FS_MAX_RW_CHUNK) {
            want = OS_FS_MAX_RW_CHUNK;
        }
        int32_t n = io->fs_read(io->ctx, fd, &m->src.src[total], want);
        if (n < 0) {
            err = MCC_ERR_FILE;
            break;
        }
        if (n == 0) {
            break;
        }
        total += (uint32_t)n;
    }
    (void)io->fs_close(io->ctx, fd, false);
    return (err != MCC_OK) ? -err : (int32_t)total;
}

/* =========================================================================
 * Virtual machine. Every access is checked, so it is safe on arbitrary bytecode.
 * ========================================================================= */
#define VM_DATA_WORDS (MCC_GLOBALS_MAX + MCC_STACK_MAX)

/* Read or write one element of a reference */
static MCC_NOINLINE int32_t ref_access(os_userapp_mem_t *m, uint32_t ref, uint32_t i,
                                       int32_t *val, bool write) {
    if ((ref & 0xC0000000UL) != REF_TAG) {
        return MCC_ERR_BAD_REF;
    }
    uint32_t kind = REF_KIND(ref);
    uint32_t base = REF_BASE(ref);
    if (kind == REF_STR) {
        if (write) {
            return MCC_ERR_BAD_REF; /* String literals are read-only */
        }
        if (i > REF_LEN(ref) || base + i >= MCC_STR_MAX) {
            return MCC_ERR_BOUNDS;
        }
        *val = (int32_t)(uint8_t)m->vm.f.strpool[base + i];
        return MCC_OK;
    }
    if (kind > REF_STR) {
        return MCC_ERR_BAD_REF;
    }
    if (i >= REF_LEN(ref) || base + i >= VM_DATA_WORDS) {
        return MCC_ERR_BOUNDS;
    }
    uint32_t a = base + i;
    int32_t *slot = (a < MCC_GLOBALS_MAX) ? &m->run.f.globals[a]
                                          : &m->run.f.u.stack[a - MCC_GLOBALS_MAX];
    if (write) {
        if (kind == REF_CHAR) {
            *val = (int32_t)((uint32_t)*val & 0xFFU);
        }
        *slot = *val;
    } else {
        *val = *slot;
    }
    return MCC_OK;
}

static int32_t flush_out(os_userapp_mem_t *m, const mcc_host_io_t *io) {
    uint16_t n = m->vm.f.out_len;
    m->vm.f.out_len = 0U;
    if (n > 0U && io->write_all(io->ctx, m->run.f.io_buf, n) == OS_ERR_DESTROYED) {
        return MCC_ERR_STOPPED;
    }
    return MCC_OK; /* A stalled terminal loses output but does not kill the program */
}

static MCC_NOINLINE int32_t out_ch(os_userapp_mem_t *m, const mcc_host_io_t *io, char ch) {
    int32_t e = MCC_OK;
    if (m->vm.f.out_len >= MCC_IO_BUF - 1U) {
        e = flush_out(m, io);
    }
    if (ch == '\n') {
        m->run.f.io_buf[m->vm.f.out_len++] = '\r';
    }
    m->run.f.io_buf[m->vm.f.out_len++] = ch;
    return e;
}

static MCC_NOINLINE int32_t out_ref(os_userapp_mem_t *m, const mcc_host_io_t *io, uint32_t ref) {
    for (uint32_t i = 0U; i < REF_LEN(ref); i++) {
        int32_t ch = 0;
        int32_t e = ref_access(m, ref, i, &ch, false);
        if (e == MCC_OK && ch != 0) {
            e = out_ch(m, io, (char)ch);
        }
        if (e != MCC_OK || ch == 0) {
            return e;
        }
    }
    return ((ref & 0xC0000000UL) == REF_TAG) ? MCC_OK : MCC_ERR_BAD_REF;
}

/* print(fmt, ...): %d %i %u %x %X %c %s %% with optional '-', '0' and width */
static MCC_NOINLINE int32_t vm_print(os_userapp_mem_t *m, const mcc_host_io_t *io,
                                     const int32_t *args, uint32_t argc) {
    uint32_t fmt = (uint32_t)args[0];
    uint32_t used = 1U;
    if ((fmt & 0xC0000000UL) != REF_TAG) {
        return MCC_ERR_BAD_REF;
    }
    for (uint32_t i = 0U; i < REF_LEN(fmt); i++) {
        int32_t ch = 0;
        int32_t e = ref_access(m, fmt, i, &ch, false);
        if (e != MCC_OK) {
            return e;
        }
        if (ch == 0) {
            break;
        }
        if (ch != '%') {
            e = out_ch(m, io, (char)ch);
            if (e != MCC_OK) {
                return e;
            }
            continue;
        }
        char spec[8];
        uint32_t sn = 0U;
        spec[sn++] = '%';
        do {
            i++;
            ch = 0;
            if (i < REF_LEN(fmt)) {
                e = ref_access(m, fmt, i, &ch, false);
                if (e != MCC_OK) {
                    return e;
                }
            }
            if (sn >= sizeof(spec) - 1U || ch < 0x20 || ch > 0x7E) {
                return MCC_ERR_FORMAT;
            }
            spec[sn++] = (char)ch;
        } while (ch == '-' || is_digit((char)ch));
        spec[sn] = '\0';
        if (ch == '%') {
            e = out_ch(m, io, '%');
        } else if (used >= argc) {
            return MCC_ERR_FORMAT;
        } else if (ch == 's') {
            e = out_ref(m, io, (uint32_t)args[used++]);
        } else if (ch == 'c') {
            e = out_ch(m, io, (char)args[used++]);
        } else if (ch == 'd' || ch == 'i' || ch == 'u' || ch == 'x' || ch == 'X') {
            char num[40];
            size_t n = os_snprintf(num, sizeof(num), spec, (int)args[used++]);
            if (n > sizeof(num) - 1U) {
                n = sizeof(num) - 1U;
            }
            for (size_t k = 0U; k < n && e == MCC_OK; k++) {
                e = out_ch(m, io, num[k]);
            }
        } else {
            return MCC_ERR_FORMAT;
        }
        if (e != MCC_OK) {
            return e;
        }
    }
    return flush_out(m, io);
}

/* Copy a VM string into `dst` as a NUL-terminated C string */
static int32_t ref_to_cstr(os_userapp_mem_t *m, uint32_t ref, char *dst, uint32_t cap) {
    for (uint32_t i = 0U; i < cap; i++) {
        int32_t ch = 0;
        if (i < REF_LEN(ref) || REF_KIND(ref) == REF_STR) {
            int32_t e = ref_access(m, ref, i, &ch, false);
            if (e != MCC_OK) {
                return e;
            }
        }
        dst[i] = (char)ch;
        if (ch == 0) {
            return MCC_OK;
        }
    }
    return MCC_ERR_BOUNDS;
}

/* File builtins return the byte count or the negative filesystem error */
static MCC_NOINLINE int32_t vm_file(os_userapp_mem_t *m, const mcc_host_io_t *io, uint32_t id,
                                    const int32_t *args, int32_t *ret) {
    uint32_t ref = (uint32_t)args[1];
    if ((ref & 0xC0000000UL) != REF_TAG) {
        return MCC_ERR_BAD_REF;
    }
    int32_t e = ref_to_cstr(m, (uint32_t)args[0], m->run.f.path, sizeof(m->run.f.path));
    if (e != MCC_OK) {
        return e;
    }
    const bool reading = (id == BI_READ_FILE);
    int32_t fd = io->fs_open(io->ctx, m->run.f.path,
                             reading ? OS_FS_O_RDONLY :
                             (OS_FS_O_WRONLY | OS_FS_O_CREAT |
                              ((id == BI_APPEND_FILE) ? OS_FS_O_APPEND : OS_FS_O_TRUNC)));
    if (fd < 0) {
        *ret = fd;
        return MCC_OK;
    }
    uint32_t total = 0U;
    int32_t io_err = 0;
    if (reading) {
        /* Keep one element for the terminator */
        uint32_t cap = (REF_LEN(ref) > 0U) ? (REF_LEN(ref) - 1U) : 0U;
        while (e == MCC_OK && total < cap) {
            uint32_t want = (cap - total > MCC_IO_BUF) ? MCC_IO_BUF : (cap - total);
            int32_t n = io->fs_read(io->ctx, fd, m->run.f.io_buf, want);
            if (n <= 0) {
                io_err = n;
                break;
            }
            for (int32_t k = 0; k < n && e == MCC_OK; k++) {
                int32_t ch = (int32_t)(uint8_t)m->run.f.io_buf[k];
                e = ref_access(m, ref, total++, &ch, true);
            }
        }
        int32_t nul = 0;
        if (e == MCC_OK) {
            e = ref_access(m, ref, total, &nul, true);
        }
    } else {
        bool end = false;
        while (e == MCC_OK && io_err == 0 && !end) {
            uint32_t n = 0U;
            while (n < MCC_IO_BUF && total + n < REF_LEN(ref)) {
                int32_t ch = 0;
                e = ref_access(m, ref, total + n, &ch, false);
                if (e != MCC_OK || ch == 0) {
                    end = true;
                    break;
                }
                m->run.f.io_buf[n++] = (char)ch;
            }
            end = end || (total + n >= REF_LEN(ref));
            if (n > 0U && e == MCC_OK) {
                int32_t w = io->fs_write(io->ctx, fd, m->run.f.io_buf, n);
                io_err = (w == (int32_t)n) ? 0 : ((w < 0) ? w : (int32_t)OS_ERR_IO);
                total += n;
            }
        }
    }
    const bool aborted = !reading && (io_err != 0 || e != MCC_OK);
    os_status_t cst = io->fs_close(io->ctx, fd, aborted);
    if (io_err == 0 && cst != OS_OK) {
        io_err = (int32_t)cst;
    }
    *ret = (io_err != 0) ? io_err : (int32_t)total;
    return e;
}

static MCC_NOINLINE int32_t vm_delay(const mcc_host_io_t *io, int32_t ms) {
    while (ms > 0) {
        int32_t slice = (ms > 20) ? 20 : ms;
        if (io->check_stop(io->ctx)) {
            return MCC_ERR_STOPPED;
        }
        io->delay_ms(io->ctx, (uint32_t)slice);
        ms -= slice;
    }
    return io->check_stop(io->ctx) ? MCC_ERR_STOPPED : MCC_OK;
}

static MCC_NOINLINE int32_t vm_builtin(os_userapp_mem_t *m, const mcc_host_io_t *io, uint32_t id,
                                       const int32_t *args, uint32_t argc, int32_t *ret) {
    *ret = 0;
    for (uint32_t i = 0U; i < BUILTIN_COUNT; i++) {
        if (k_builtins[i].id == id) {
            if (argc < k_builtins[i].argc) {
                return MCC_ERR_BYTECODE;
            }
            break;
        }
    }
    switch (id) {
        case BI_PRINT:
            return vm_print(m, io, args, argc);
        case BI_PUTS: {
            int32_t e = out_ref(m, io, (uint32_t)args[0]);
            if (e == MCC_OK) e = out_ch(m, io, '\n');
            return (e == MCC_OK) ? flush_out(m, io) : e;
        }
        case BI_PUTCHAR: {
            int32_t e = out_ch(m, io, (char)args[0]);
            *ret = args[0];
            return (e == MCC_OK) ? flush_out(m, io) : e;
        }
        case BI_GETKEY:
            *ret = io->get_key(io->ctx);
            return MCC_OK;
        case BI_DELAY:
            return vm_delay(io, args[0]);
        case BI_TICKS:
            *ret = (int32_t)(io->ticks(io->ctx) & 0x7FFFFFFFUL);
            return MCC_OK;
        case BI_GPIO:
            *ret = (int32_t)io->gpio_set(io->ctx, (uint32_t)args[0], (args[1] != 0) ? 1U : 0U);
            return MCC_OK;
        case BI_RAND: {
            uint32_t x = m->vm.f.rng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            m->vm.f.rng = x;
            *ret = (int32_t)(x & 0x7FFFFFFFUL);
            return MCC_OK;
        }
        case BI_SRAND:
            m->vm.f.rng = (args[0] == 0) ? 1U : (uint32_t)args[0];
            return MCC_OK;
        case BI_STRLEN: {
            uint32_t ref = (uint32_t)args[0];
            int32_t ch = 1;
            uint32_t i = 0U;
            for (; i < REF_LEN(ref) && ch != 0; i++) {
                int32_t e = ref_access(m, ref, i, &ch, false);
                if (e != MCC_OK) {
                    return e;
                }
            }
            *ret = (int32_t)((ch == 0) ? i - 1U : i);
            return ((ref & 0xC0000000UL) == REF_TAG) ? MCC_OK : MCC_ERR_BAD_REF;
        }
        case BI_WRITE_FILE:
        case BI_APPEND_FILE:
        case BI_READ_FILE:
            return vm_file(m, io, id, args, ret);
        default:
            return MCC_ERR_BYTECODE;
    }
}

/* One step per 64 backward jumps, calls or returns: let other tasks run and honour Ctrl+C / kill */
static MCC_NOINLINE int32_t vm_pace(os_userapp_mem_t *m, const mcc_host_io_t *io) {
    if ((++m->vm.f.back_edges & 63U) != 0U) {
        return MCC_OK;
    }
    if (io->check_stop(io->ctx)) {
        return MCC_ERR_STOPPED;
    }
    io->yield(io->ctx);
    return MCC_OK;
}

int32_t MCC_Run(os_userapp_mem_t *m, const mcc_host_io_t *io) {
    mcc_vm_fields_t *vm = &m->vm.f;
    int32_t *st = m->run.f.u.stack;
    int32_t err = MCC_OK;

    if (vm->error != MCC_OK) {
        return vm->error;
    }
    vm->exit_code  = 0;
    vm->out_len    = 0U;
    vm->back_edges = 0U;
    vm->rng        = 0x2545F491UL;
    clear_words(st, sizeof(m->run.f.u.stack));

    uint32_t pc = vm->entry;
    uint32_t fp = 0U;
    uint32_t sp = 1U;             /* main has no parameters: its return link is st[0] = 0 (HALT) */
    const uint32_t code_len = (vm->code_len <= MCC_CODE_MAX) ? vm->code_len : 0U;

    while (err == MCC_OK) {
        if (pc >= code_len) {
            err = MCC_ERR_BYTECODE;
            break;
        }
        vm->pc = (uint16_t)pc;
        uint32_t ins = vm->code[pc++];
        uint32_t op  = INS_OP(ins);
        uint32_t arg = INS_ARG(ins);

        /* Stack effect check: operands available, one free slot (two for DUP2) */
        uint32_t need = 0U;
        if (op == OP_POP || op == OP_DUP || op == OP_STG || op == OP_STL || op == OP_JZ ||
            op == OP_JNZ || op == OP_JZK || op == OP_JNZK || op == OP_RET || op == OP_HALT ||
            (op >= OP_NEG && op <= OP_BYTE)) {
            need = 1U;
        } else if (op == OP_DUP2 || op == OP_LDX || (op >= OP_ADD && op <= OP_GE)) {
            need = 2U;
        } else if (op == OP_STX) {
            need = 3U;
        }
        if (sp < need) {
            err = MCC_ERR_BYTECODE;
            break;
        }
        if (sp + 2U > MCC_STACK_MAX) {
            err = MCC_ERR_STACK;
            break;
        }

        switch (op) {
            case OP_HALT:
                vm->exit_code = st[sp - 1U];
                (void)flush_out(m, io);
                return MCC_OK;
            case OP_PUSH:
                st[sp++] = sext24(arg);
                break;
            case OP_CONST:
                if (arg >= MCC_CONST_MAX) { err = MCC_ERR_BYTECODE; break; }
                st[sp++] = vm->consts[arg];
                break;
            case OP_POP:
                sp--;
                break;
            case OP_DUP:
                st[sp] = st[sp - 1U];
                sp++;
                break;
            case OP_DUP2:
                st[sp] = st[sp - 2U];
                st[sp + 1U] = st[sp - 1U];
                sp += 2U;
                break;
            case OP_LDG:
            case OP_STG:
                if (arg >= MCC_GLOBALS_MAX) { err = MCC_ERR_BYTECODE; break; }
                if (op == OP_LDG) {
                    st[sp++] = m->run.f.globals[arg];
                } else {
                    m->run.f.globals[arg] = st[sp - 1U];
                }
                break;
            case OP_LDL:
            case OP_STL:
                if (fp + arg >= sp) { err = MCC_ERR_BYTECODE; break; }
                if (op == OP_LDL) {
                    st[sp] = st[fp + arg];
                    sp++;
                } else {
                    st[fp + arg] = st[sp - 1U];
                }
                break;
            case OP_LDX: {
                int32_t v = 0;
                err = ref_access(m, (uint32_t)st[sp - 2U], (uint32_t)st[sp - 1U], &v, false);
                sp--;
                st[sp - 1U] = v;
                break;
            }
            case OP_STX: {
                int32_t v = st[sp - 1U];
                err = ref_access(m, (uint32_t)st[sp - 3U], (uint32_t)st[sp - 2U], &v, true);
                sp -= 2U;
                st[sp - 1U] = v;
                break;
            }
            case OP_REFG:
            case OP_REFL: {
                uint32_t base = (arg >> 10) & 0x1FFFU;
                uint32_t len  = arg & 0x3FFU;
                base += (op == OP_REFG) ? 0U : (MCC_GLOBALS_MAX + fp);
                if (base + len > VM_DATA_WORDS) { err = MCC_ERR_BYTECODE; break; }
                st[sp++] = (int32_t)REF_MAKE(((arg & 0x00800000UL) != 0U) ? REF_CHAR : REF_INT, base, len);
                break;
            }
            case OP_REFS:
                st[sp++] = (int32_t)REF_MAKE(REF_STR, (arg >> 10) & 0x3FFU, arg & 0x3FFU);
                break;
            case OP_NEG:  st[sp - 1U] = (int32_t)(0U - (uint32_t)st[sp - 1U]); break;
            case OP_NOT:  st[sp - 1U] = (st[sp - 1U] == 0) ? 1 : 0; break;
            case OP_BNOT: st[sp - 1U] = (int32_t)~(uint32_t)st[sp - 1U]; break;
            case OP_BOOL: st[sp - 1U] = (st[sp - 1U] != 0) ? 1 : 0; break;
            case OP_BYTE: st[sp - 1U] = (int32_t)((uint32_t)st[sp - 1U] & 0xFFU); break;
            case OP_JZ:
            case OP_JNZ:
                sp--;
                if ((st[sp] == 0) != (op == OP_JZ)) {
                    break;
                }
                if (arg < pc) {
                    err = vm_pace(m, io);
                }
                pc = arg;
                break;
            case OP_JZK: /* && : keep 0 and skip, otherwise drop and evaluate the right side */
            case OP_JNZK:
                if ((st[sp - 1U] == 0) == (op == OP_JZK)) {
                    st[sp - 1U] = (op == OP_JZK) ? 0 : 1;
                    if (arg < pc) {
                        err = vm_pace(m, io);
                    }
                    pc = arg;
                } else {
                    sp--;
                }
                break;
            case OP_JMP:
                if (arg < pc) {
                    err = vm_pace(m, io);
                }
                pc = arg;
                break;
            case OP_CALL: {
                uint32_t np = arg & 0xFFU;
                if (np > sp) { err = MCC_ERR_BYTECODE; break; }
                st[sp] = (int32_t)((pc << 16) | fp);
                fp = sp - np;
                sp++;
                pc = arg >> 8;
                err = vm_pace(m, io);
                break;
            }
            case OP_ENTER:
                if (arg > MCC_STACK_MAX || sp + arg + 2U > MCC_STACK_MAX) { err = MCC_ERR_STACK; break; }
                for (uint32_t i = 0U; i < arg; i++) {
                    st[sp++] = 0;
                }
                break;
            case OP_RET: {
                int32_t v = st[sp - 1U];
                if (fp + arg >= sp) { err = MCC_ERR_BYTECODE; break; }
                uint32_t link = (uint32_t)st[fp + arg];
                sp = fp;
                fp = link & 0xFFFFU;
                pc = link >> 16;
                if (fp > sp) { err = MCC_ERR_BYTECODE; break; }
                st[sp++] = v;
                err = vm_pace(m, io);
                break;
            }
            case OP_BUILTIN: {
                uint32_t argc = arg & 0xFFU;
                int32_t ret = 0;
                if (argc > sp) { err = MCC_ERR_BYTECODE; break; }
                sp -= argc;
                if ((arg >> 8) == BI_EXIT && argc == 1U) {
                    vm->exit_code = st[sp];
                    return MCC_OK;
                }
                err = vm_builtin(m, io, arg >> 8, &st[sp], argc, &ret);
                st[sp++] = ret;
                break;
            }
            default:
                if (op >= OP_ADD && op <= OP_GE) {
                    int32_t r = 0;
                    err = alu(op, st[sp - 2U], st[sp - 1U], &r);
                    sp--;
                    st[sp - 1U] = r;
                } else {
                    err = MCC_ERR_BYTECODE;
                }
                break;
        }
    }

    (void)flush_out(m, io);
    vm->error    = err;
    vm->err_line = 0U;
    vm->err_col  = 0U;
    uint32_t cnt = (vm->stmt_count <= MCC_STMT_MAP_MAX) ? vm->stmt_count : 0U;
    for (uint32_t i = 0U; i < cnt && m->run.f.stmt_map[i].pc <= vm->pc; i++) {
        vm->err_line = m->run.f.stmt_map[i].line;
    }
    return err;
}

#endif /* MAGENTA_FS_ENABLED */
