#ifndef MCC_H
#define MCC_H

#include "os_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(MAGENTA_FS_ENABLED)

/*
 * mcc - Magenta C: single-pass C-subset compiler + bytecode VM (100% Unprivileged User Mode).
 *
 * Language: int / char / void, global and local variables, 1-D arrays, array and string
 * parameters (int a[], char *s), functions with recursion and prototypes, if/else, while,
 * do-while, for, break, continue, return, every C integer operator (precedence climbing),
 * object-like #define, // and block comments. #include lines are ignored.
 * Not supported: pointer arithmetic, structs, floats, switch, goto, function-like macros.
 *
 * Every operation is defined: + - * wrap modulo 2^32; division by zero, INT_MIN / -1, shift
 * counts outside [0..31] and out-of-bounds indexes stop the program with a diagnostic.
 */
#define MCC_SRC_MAX         4095U
#define MCC_CODE_MAX        768U
#define MCC_CONST_MAX       64U
#define MCC_STR_MAX         512U
#define MCC_GLOBALS_MAX     192U
#define MCC_STACK_MAX       512U
#define MCC_STMT_MAP_MAX    128U
#define MCC_IO_BUF          256U
/* Levels (parentheses, unary operators, right operands, blocks) below a top-level statement
 * and its outermost expression: 12 nested parentheses compile, 13 report MCC_ERR_TOO_DEEP */
#define MCC_MAX_NEST_DEPTH  12U
#define MCC_MAX_SYMS        64U
#define MCC_MAX_FUNCS       24U
#define MCC_MAX_PARAMS      8U
#define MCC_MAX_MACROS      24U
#define MCC_MACRO_DEPTH     4U
#define MCC_MAX_EXPANSIONS  2048U  /* Bounds compile time of nested #define bodies */

typedef enum {
    MCC_OK = 0,
    /* Compile-time */
    MCC_ERR_SYNTAX = 1,
    MCC_ERR_EXPECTED,
    MCC_ERR_UNDECLARED,
    MCC_ERR_REDEFINED,
    MCC_ERR_TYPE,
    MCC_ERR_LVALUE,
    MCC_ERR_ARGC,
    MCC_ERR_TOO_DEEP,
    MCC_ERR_CODE_FULL,
    MCC_ERR_CONST_FULL,
    MCC_ERR_STR_FULL,
    MCC_ERR_SYM_FULL,
    MCC_ERR_GLOBALS_FULL,
    MCC_ERR_NOT_CONST,
    MCC_ERR_LITERAL,
    MCC_ERR_UNSUPPORTED,
    MCC_ERR_NO_MAIN,
    MCC_ERR_MACRO,
    /* Load */
    MCC_ERR_FILE = 40,
    MCC_ERR_TOO_BIG,
    /* Run-time */
    MCC_ERR_DIV_ZERO = 60,
    MCC_ERR_ARITH_OVERFLOW,
    MCC_ERR_SHIFT_RANGE,
    MCC_ERR_BOUNDS,
    MCC_ERR_STACK,
    MCC_ERR_BAD_REF,
    MCC_ERR_FORMAT,
    MCC_ERR_BYTECODE,
    MCC_ERR_STOPPED            /* Ctrl+C, `kill` or lost SSH session */
} mcc_err_t;

/* Host services. On RP2350 each callback is a thin wrapper over one SVC. */
typedef struct {
    void        *ctx;
    os_status_t (*write_all)(void *ctx, const char *buf, size_t len);
    int32_t     (*get_key)(void *ctx);
    void        (*delay_ms)(void *ctx, uint32_t ms);
    uint32_t    (*ticks)(void *ctx);
    void        (*yield)(void *ctx);
    bool        (*check_stop)(void *ctx);
    os_status_t (*gpio_set)(void *ctx, uint32_t pin, uint32_t val);
    int32_t     (*fs_open)(void *ctx, const char *path, uint32_t flags);
    int32_t     (*fs_read)(void *ctx, int32_t fd, void *buf, uint32_t len);
    int32_t     (*fs_write)(void *ctx, int32_t fd, const void *buf, uint32_t len);
    os_status_t (*fs_close)(void *ctx, int32_t fd, bool abort); /* abort: keep the previous file */
} mcc_host_io_t;

typedef struct {
    uint16_t name;             /* Offset in source */
    uint8_t  name_len;
    uint8_t  kind;             /* Local / global, scalar / array / reference */
    uint8_t  type;
    uint8_t  reserved;
    uint16_t idx;
    uint16_t len;              /* Array length (0 = scalar or reference) */
} mcc_sym_t;

typedef struct {
    uint16_t name;
    uint8_t  name_len;
    uint8_t  nparams;
    uint16_t ptypes;           /* 2 bits per parameter */
    uint16_t addr;             /* 0xFFFF = prototype only */
    uint8_t  returns_void;
    uint8_t  reserved;
} mcc_func_t;

typedef struct {
    uint16_t name;
    uint16_t body;
    uint16_t body_len;
    uint8_t  name_len;
    uint8_t  reserved;
} mcc_macro_t;

typedef struct {
    uint16_t pos;
    uint16_t end;
} mcc_lexpos_t;

/* Compiler-only state: overlaid by the VM stack once compilation succeeds */
typedef struct {
    mcc_sym_t    syms[MCC_MAX_SYMS];
    mcc_func_t   funcs[MCC_MAX_FUNCS];
    mcc_macro_t  macros[MCC_MAX_MACROS];
    mcc_lexpos_t mac_stack[MCC_MACRO_DEPTH];
    int32_t      tok_val;
    uint16_t     src_len;
    uint16_t     pos;
    uint16_t     end;
    uint16_t     line;
    uint16_t     line_start;
    uint16_t     tok_off;
    uint16_t     tok_len;
    uint16_t     tok_line;
    uint16_t     tok_col;
    uint16_t     last_label;
    uint16_t     str_len;
    uint16_t     global_count;
    uint16_t     local_count;
    uint16_t     max_locals;
    uint16_t     brk_chain;
    uint16_t     cont_chain;
    uint16_t     expansions;
    uint8_t      tok;
    uint8_t      mac_depth;
    uint8_t      nest;
    uint8_t      sym_count;
    uint8_t      func_count;
    uint8_t      macro_count;
    uint8_t      const_count;
    uint8_t      in_loop;
    uint8_t      cur_func;
} mcc_compiler_t;

/* MPU layout of Task_UserApp: 3 private 4096 B domains */
typedef union {
    char    src[4096];
    uint8_t raw[4096];
} mcc_src_dom_t;

typedef struct {
    uint32_t code[MCC_CODE_MAX];
    int32_t  consts[MCC_CONST_MAX];
    char     strpool[MCC_STR_MAX];
    /* Results shared by compiler and VM */
    int32_t  exit_code;
    int32_t  error;
    uint32_t err_line;
    uint32_t err_col;
    uint16_t code_len;
    uint16_t entry;
    uint16_t str_used;
    uint16_t stmt_count;
    /* VM registers */
    uint32_t rng;
    uint32_t back_edges;
    uint16_t pc;
    uint16_t sp;
    uint16_t fp;
    uint16_t out_len;
} mcc_vm_fields_t;

typedef union {
    mcc_vm_fields_t f;
    uint8_t         raw[4096];
} mcc_vm_dom_t;

typedef struct {
    uint16_t pc;
    uint16_t line;
} mcc_stmt_map_t;

typedef struct {
    int32_t        globals[MCC_GLOBALS_MAX];
    mcc_stmt_map_t stmt_map[MCC_STMT_MAP_MAX];
    char           io_buf[MCC_IO_BUF];
    char           path[OS_FS_PATH_MAX];
    union {
        mcc_compiler_t c;
        int32_t        stack[MCC_STACK_MAX];
    } u;
} mcc_run_fields_t;

typedef union {
    mcc_run_fields_t f;
    uint8_t          raw[4096];
} mcc_run_dom_t;

typedef struct {
    mcc_src_dom_t src;         /* offset    0 -> MPU REG 2 */
    mcc_vm_dom_t  vm;          /* offset 4096 -> MPU REG 3 */
    mcc_run_dom_t run;         /* offset 8192 -> MPU REG 4 */
} os_userapp_mem_t;

_Static_assert(sizeof(mcc_vm_fields_t) <= 4096U, "mcc VM domain must fit in 4096 B");
_Static_assert(sizeof(mcc_run_fields_t) <= 4096U, "mcc run domain must fit in 4096 B");
_Static_assert(offsetof(os_userapp_mem_t, vm) == 4096U, "vm domain must start at 4096");
_Static_assert(offsetof(os_userapp_mem_t, run) == 8192U, "run domain must start at 8192");
_Static_assert(sizeof(os_userapp_mem_t) == 12288U, "os_userapp_mem_t must be 3 x 4096 B");

/* Load `path` into the source domain. Returns MCC_OK / MCC_ERR_FILE / MCC_ERR_TOO_BIG. */
int32_t MCC_Load(os_userapp_mem_t *m, const mcc_host_io_t *io, const char *path);

/* Compile the `len` source bytes already in m->src. Returns MCC_OK or the first error. */
int32_t MCC_Compile(os_userapp_mem_t *m, uint32_t len);

/* Execute compiled bytecode; the program result is in m->vm.f.exit_code. Safe on any bytecode. */
int32_t MCC_Run(os_userapp_mem_t *m, const mcc_host_io_t *io);

const char *MCC_ErrorText(int32_t err);

#endif /* MAGENTA_FS_ENABLED */
#endif /* MCC_H */
