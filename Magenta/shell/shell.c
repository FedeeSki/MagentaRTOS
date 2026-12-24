#include "shell_internal.h"

/* Command table, dispatcher and sessions. See shell_internal.h for the module map. */

#define CMD(name, args, summary)     { #name, args, summary, shell_cmd_##name, false }
#define CMD_MEM(name, args, summary) { #name, args, summary, shell_cmd_##name, true }

static const shell_command_t k_commands[] = {
    CMD(help,       NULL,               "Show this help"),
    CMD(ps,         NULL,               "Tasks: state, priority, CPU time, stack peak"),
    CMD(caps,       NULL,               "Tasks: capabilities, IPC quota, MPU regions, faults"),
    CMD(ipc,        NULL,               "Semaphores, mutexes, queues and events in use"),
    CMD(net,        NULL,               "Wi-Fi, IPv4 and SSH status"),
    CMD(uptime,     NULL,               "Time since boot and clock drift"),
    CMD(mem,        NULL,               "Flash and SRAM usage"),
    CMD(faults,     NULL,               "Contained faults and last fatal fault"),
    CMD(reboot,     NULL,               "Restart the board"),
    CMD(exit,       NULL,               "Close the SSH session (no effect on USB)"),
#if defined(MAGENTA_FS_ENABLED)
    CMD_MEM(pwd,    NULL,               "Print the current directory"),
    CMD_MEM(cd,     "[dir]",            "Change directory (default /home)"),
    CMD_MEM(ls,     "[-l] [path]",      "List a directory"),
    CMD_MEM(mkdir,  "<dir>",            "Create a directory"),
    CMD_MEM(rmdir,  "<dir>",            "Remove an empty directory"),
    CMD_MEM(touch,  "<file>",           "Create an empty file"),
    CMD_MEM(cat,    "<file>",           "Print a file"),
    CMD_MEM(rm,     "<file>",           "Remove a file"),
    CMD_MEM(mv,     "<src> <dst>",      "Rename or move"),
    CMD_MEM(cp,     "<src> <dst>",      "Copy a file"),
    CMD_MEM(echo,   "[text] [>|>> file]", "Print text or write it to a file"),
    CMD_MEM(df,     NULL,               "File system status"),
    CMD_MEM(mkfs,   "--force",          "Format the file system (erases every file)"),
    CMD_MEM(clear,  NULL,               "Clear the screen"),
    CMD_MEM(nano,   "<file>",           "Edit a file (^G for help)"),
    CMD_MEM(check,  "<file.c>",         "Compile a C program without running it"),
    CMD_MEM(run,    "[-bg] <file.c>",   "Compile and run a C program (Ctrl+C stops it)"),
    CMD_MEM(jobs,   NULL,               "Show the last C program"),
    CMD_MEM(kill,   NULL,               "Stop the running C program"),
#endif
    CMD(villain,    "<test>",           "timer resets gpio stkof stkedge spbad bkpt syscall ipc_sp"),
};

/* `index`-th command available in this session, or NULL past the end */
const shell_command_t *shell_command_at(const shell_ctx_t *sh, uint32_t index) {
    for (size_t i = 0U; i < sizeof(k_commands) / sizeof(k_commands[0]); i++) {
#if defined(MAGENTA_FS_ENABLED)
        if (k_commands[i].needs_mem && sh->mem == NULL) {
            continue;
        }
#endif
        if (index == 0U) {
            return &k_commands[i];
        }
        index--;
    }
    (void)sh;
    return NULL;
}

static int32_t execute(shell_ctx_t *sh, const char *line) {
    char name[12]; /* Longer than any command: a truncated name never matches */
    const char *args = shell_skip_blanks(shell_next_token(line, name, sizeof(name)));
    if (name[0] == '\0') {
        return 0;
    }
    const shell_command_t *cmd;
    for (uint32_t i = 0U; (cmd = shell_command_at(sh, i)) != NULL; i++) {
        if (!shell_streq(name, cmd->name)) {
            continue;
        }
        int32_t rc = (cmd->args == NULL && *args != '\0') ? SHELL_RC_USAGE : cmd->handler(sh, args);
        if (rc == SHELL_RC_USAGE) {
            OS_SafePrintf("Usage: %s %s\r\n  %s\r\n", cmd->name, (cmd->args != NULL) ? cmd->args : "",
                          cmd->summary);
            return 1;
        }
        return rc;
    }
    OS_SafePrintf("Unknown command: '%s' (type 'help')\r\n", line);
    return 127;
}

static void interactive_session(shell_ctx_t *sh, bool is_ssh, uint32_t gen) {
    OS_SafePrintf("\r\n========================================\r\n");
    OS_SafePrintf("  MagentaRTOS v" MAGENTA_VERSION " (RP2350 M33)\r\n");
    OS_SafePrintf("  Type 'help' for available commands.\r\n");
    OS_SafePrintf("========================================\r\n");

    for (;;) {
        shell_line_event_t ev = shell_line_read(sh, is_ssh);
        if (ev == SHELL_LINE_CLOSED) {
            return;
        }
        int32_t rc = execute(sh, sh->line);
        if (is_ssh && (ev == SHELL_LINE_EOF || rc == SHELL_RC_EXIT)) {
            (void)OS_ConsoleSessionDone(gen, (rc == SHELL_RC_EXIT) ? 0 : rc);
            return;
        }
    }
}

static void run_channel(shell_ctx_t *sh, uint8_t channel) {
    shell_line_init(sh);
    uint32_t last_gen = 0U;
    for (;;) {
#if defined(MAGENTA_FS_ENABLED)
        if (sh->mem != NULL) {
            shell_strcpy(sh->mem->state.f.cwd, sizeof(sh->mem->state.f.cwd), "/home");
        }
#endif
        if (channel == OS_CONSOLE_CH_USB) {
            interactive_session(sh, false, 0U);
            continue;
        }
        os_ssh_session_ev_t ev;
        if (OS_ConsoleSessionPoll(&ev) != OS_OK || !ev.active || ev.gen == last_gen) {
            OS_Delay(10U);
            continue;
        }
        last_gen = ev.gen;
        if (ev.mode == OS_SSH_MODE_EXEC) { /* One command: no banner, echo or prompt */
            int32_t rc = execute(sh, ev.exec_cmd);
            (void)OS_ConsoleSessionDone(ev.gen, (rc == SHELL_RC_EXIT) ? 0 : rc);
        } else if (ev.mode == OS_SSH_MODE_SHELL) {
            interactive_session(sh, true, ev.gen);
        }
    }
}

/* Shell without a workspace: the line buffer lives on the task stack */
void OS_Shell_RunChannel(uintptr_t self_stack_base, uint8_t channel) {
    char line[64];
    shell_ctx_t sh;
    sh.stack_base = self_stack_base;
    sh.line       = line;
    sh.line_cap   = sizeof(line);
#if defined(MAGENTA_FS_ENABLED)
    sh.mem        = NULL;
#endif
    run_channel(&sh, channel);
}

void OS_Shell_Run(uintptr_t self_stack_base) {
    OS_Shell_RunChannel(self_stack_base, OS_CONSOLE_CH_USB);
}

#if defined(MAGENTA_FS_ENABLED)
void OS_Shell_RunChannelWithMem(uintptr_t self_stack_base, uint8_t channel, os_shell_mem_t *mem) {
    if (mem == NULL) {
        OS_Shell_RunChannel(self_stack_base, channel);
        return;
    }
    shell_ctx_t sh;
    sh.stack_base = self_stack_base;
    sh.line       = mem->state.f.line;
    sh.line_cap   = sizeof(mem->state.f.line);
    sh.mem        = mem;
    run_channel(&sh, channel);
}
#endif
