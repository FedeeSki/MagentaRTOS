#ifndef HOST_IPC_OPEN_H
#define HOST_IPC_OPEN_H

/*
 * Knowing a handle does not authorize an Unprivileged task: it must create the object or find it
 * by name. These helpers perform that lookup for test tasks, exactly as firmware tasks do.
 */
#include "magenta.h"

extern os_tcb_t *currentTCB;

/* `tcb` looks up every named object it is allowed to find */
static inline void host_open_named_as(os_tcb_t *tcb) {
    os_tcb_t *saved = currentTCB;
    os_ipc_info_t info;
    currentTCB = tcb;
    for (uint32_t i = 0U; OS_Ipc_GetInfo(i, &info) == OS_OK; i++) {
        if (info.name[0] != '\0') {
            (void)OS_Internal_IpcFind(info.name);
        }
    }
    currentTCB = saved;
}

static inline void host_open_named_all(void) {
    for (os_tcb_t *it = OS_Kernel_GetTaskListHead(); it != NULL; it = it->all_next) {
        host_open_named_as(it);
    }
}

#endif /* HOST_IPC_OPEN_H */
