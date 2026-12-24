#ifndef SHELL_INTERNAL_H
#define SHELL_INTERNAL_H

/*
 * Private interface between the shell modules. Everything here runs in Unprivileged User Mode:
 * no global variables, no libc, only SVC wrappers and Flash-resident helpers.
 *
 *   shell.c        command table, dispatcher, USB and SSH sessions
 *   shell_line.c   line editing and history
 *   shell_util.c   strings, tokens, console output, path resolution
 *   cmd_system.c   help, ps, caps, ipc, uptime, mem, faults, reboot, exit
 *   cmd_net.c      net
 *   cmd_fs.c       pwd, cd, ls, mkdir, rmdir, touch, cat, rm, mv, cp, echo, df, mkfs, clear
 *   cmd_apps.c     nano, check, run, jobs, kill
 *   cmd_villain.c  hardware isolation self-tests
 *
 * To add a command: write its handler in the right cmd_*.c, declare it below with
 * SHELL_COMMAND(name) and add one row to k_commands in shell.c. `help` follows by itself.
 */

#include "os_shell.h"
#include "magenta.h"

/* Return values outside the exit-code range, interpreted by the dispatcher and the session loop */
#define SHELL_RC_EXIT  (-1000)  /* Close the session (`exit`, or console lost) */
#define SHELL_RC_USAGE (-1001)  /* Wrong arguments: print the usage line and return 1 */

typedef struct {
    uintptr_t       stack_base;
    char           *line;
    size_t          line_cap;
#if defined(MAGENTA_FS_ENABLED)
    os_shell_mem_t *mem;        /* NULL when the task has no workspace: file commands are hidden */
#endif
} shell_ctx_t;

/* A handler gets its arguments without leading blanks and returns the exit code */
typedef int32_t (*shell_handler_t)(shell_ctx_t *sh, const char *args);

typedef struct {
    const char     *name;
    const char     *args;       /* Argument synopsis; NULL when the command takes none */
    const char     *summary;
    shell_handler_t handler;
    bool            needs_mem;  /* Uses the 2 x 4 KB workspace */
} shell_command_t;

/* The shell_cmd_ prefix makes the post-build isolation check follow handlers called by pointer */
#define SHELL_COMMAND(name) int32_t shell_cmd_##name(shell_ctx_t *sh, const char *args)

/* cmd_system.c */
SHELL_COMMAND(help);
SHELL_COMMAND(ps);
SHELL_COMMAND(caps);
SHELL_COMMAND(ipc);
SHELL_COMMAND(uptime);
SHELL_COMMAND(mem);
SHELL_COMMAND(faults);
SHELL_COMMAND(reboot);
SHELL_COMMAND(exit);
/* cmd_net.c */
SHELL_COMMAND(net);
/* cmd_villain.c */
SHELL_COMMAND(villain);
#if defined(MAGENTA_FS_ENABLED)
/* cmd_fs.c */
SHELL_COMMAND(pwd);
SHELL_COMMAND(cd);
SHELL_COMMAND(ls);
SHELL_COMMAND(mkdir);
SHELL_COMMAND(rmdir);
SHELL_COMMAND(touch);
SHELL_COMMAND(cat);
SHELL_COMMAND(rm);
SHELL_COMMAND(mv);
SHELL_COMMAND(cp);
SHELL_COMMAND(echo);
SHELL_COMMAND(df);
SHELL_COMMAND(mkfs);
SHELL_COMMAND(clear);
/* cmd_apps.c */
SHELL_COMMAND(nano);
SHELL_COMMAND(check);
SHELL_COMMAND(run);
SHELL_COMMAND(jobs);
SHELL_COMMAND(kill);
#endif

/* shell.c */
const shell_command_t *shell_command_at(const shell_ctx_t *sh, uint32_t index);

/* shell_line.c */
typedef enum {
    SHELL_LINE_READY = 0,   /* sh->line holds a complete line */
    SHELL_LINE_EOF,         /* Ctrl+D or end of input; sh->line holds what was typed before it */
    SHELL_LINE_CLOSED       /* The console is gone */
} shell_line_event_t;

void               shell_line_init(shell_ctx_t *sh);
shell_line_event_t shell_line_read(shell_ctx_t *sh, bool is_ssh);

/* shell_util.c */
bool        shell_streq(const char *a, const char *b);
const char *shell_skip_blanks(const char *s);
const char *shell_next_token(const char *s, char *out, size_t cap); /* Returns what follows it */
#if defined(MAGENTA_FS_ENABLED)
size_t      shell_strlen(const char *s);
void        shell_strcpy(char *dst, size_t cap, const char *src);
os_status_t shell_write_all(const char *buf, size_t len);           /* Waits for a slow terminal */
#endif

#endif /* SHELL_INTERNAL_H */
