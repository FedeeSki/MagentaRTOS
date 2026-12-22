#ifndef OS_SHELL_H
#define OS_SHELL_H

#include <stdint.h>

/*
 * MagentaRTOS Interactive User-Mode Shell (runs in Unprivileged Thread Mode).
 * Communicates exclusively via SVC syscalls (zero direct kernel RAM or MMIO access).
 *
 * @param self_stack_base  Base address of the calling shell task's stack (used only
 *                         by the diagnostic `villain stkedge` test). Pass 0 if unused.
 */
void OS_Shell_Run(uintptr_t self_stack_base);

/*
 * Channel-aware User-Mode Shell entry point:
 *   - channel == OS_CONSOLE_CH_USB (0): interactive USB CDC console (permanent loop)
 *   - channel == OS_CONSOLE_CH_SSH (1): multi-session SSH PTY / exec loop driven by
 *     SYSCALL_CONSOLE_SESSION (POLL / DONE) with session generation tracking.
 */
void OS_Shell_RunChannel(uintptr_t self_stack_base, uint8_t channel);

#endif /* OS_SHELL_H */
