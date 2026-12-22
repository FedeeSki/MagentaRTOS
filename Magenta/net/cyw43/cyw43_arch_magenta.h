#ifndef MAGENTA_CYW43_ARCH_H
#define MAGENTA_CYW43_ARCH_H

/*
 * Official pico-sdk PICO_CYW43_ARCH_HEADER hook for MagentaRTOS native async_context.
 * Selected via -DPICO_CYW43_ARCH_HEADER="cyw43_arch_magenta.h" on TEST=L3 builds.
 */
#ifndef CYW43_TASK_STACK_SIZE
#define CYW43_TASK_STACK_SIZE 1024
#endif

#ifndef CYW43_TASK_PRIORITY
#define CYW43_TASK_PRIORITY 14
#endif

#endif /* MAGENTA_CYW43_ARCH_H */
