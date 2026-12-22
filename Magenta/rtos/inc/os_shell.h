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

#endif /* OS_SHELL_H */
