#ifndef MAGENTA_NET_MANAGER_H
#define MAGENTA_NET_MANAGER_H

#include "os_types.h"

/* Pure Wi-Fi reconnection FSM (testable on host without CYW43 headers) */
#define OS_WIFI_LINK_DOWN          0
#define OS_WIFI_LINK_JOIN          1
#define OS_WIFI_LINK_NOIP          2
#define OS_WIFI_LINK_UP            3

#define OS_WIFI_RETRY_BASE_MS      10000ULL
#define OS_WIFI_RETRY_MAX_MS       40000ULL
#define OS_WIFI_JOIN_STALL_MS      30000ULL
#define OS_WIFI_LEAVE_SETTLE_MS    500ULL

typedef enum {
    OS_WIFI_ACT_NONE   = 0,
    OS_WIFI_ACT_UP     = 1,
    OS_WIFI_ACT_JOIN   = 2,
    OS_WIFI_ACT_LEAVE  = 3
} os_wifi_action_t;

typedef struct {
    bool      join_started;
    bool      was_up;
    bool      leave_pending;
    uint32_t  retry_count;
    os_tick_t last_attempt_ms;
} os_wifi_fsm_t;

os_wifi_action_t OS_Net_EvalWifiFsm(os_wifi_fsm_t *fsm, int link_status, os_tick_t now_ms);

#ifndef MAGENTA_HOST_TEST
/*
 * MagentaRTOS Network Manager (CYW43439 Wi-Fi + lwIP NO_SYS=0).
 * Runs inside Privileged Task_NetSsh after OS_Start().
 */
bool OS_Net_Init(void);
void OS_Net_PollWifi(void);
void OS_Net_SetHostKeyInfo(const uint8_t fp32[32], bool ephemeral);
void OS_Net_SetSelfTestStatus(uint8_t crypto_st, uint8_t loopback_st);
void OS_Net_RecordSshEvent(bool active, bool inc_session, bool inc_auth_ok, bool inc_auth_fail);
void OS_Net_RecordSshKex(uint8_t kex_alg);
#endif

#endif /* MAGENTA_NET_MANAGER_H */
