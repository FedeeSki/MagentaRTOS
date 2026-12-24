#include "net_manager.h"
#include <string.h>

/* Pure Wi-Fi STA reconnection state machine (shared by RP2350 target and host tests) */
os_wifi_action_t OS_Net_EvalWifiFsm(os_wifi_fsm_t *fsm, int link_status, os_tick_t now_ms) {
    if (fsm == NULL) {
        return OS_WIFI_ACT_NONE;
    }

    if (link_status == OS_WIFI_LINK_UP) {
        fsm->join_started    = true;
        fsm->was_up          = true;
        fsm->leave_pending   = false;
        fsm->retry_count     = 0U;
        fsm->last_attempt_ms = now_ms;
        return OS_WIFI_ACT_UP;
    }

    /* Settling window after forced leave so late CYW43_EV_DISASSOC cannot clobber a new join */
    if (fsm->leave_pending) {
        if ((now_ms - fsm->last_attempt_ms) >= OS_WIFI_LEAVE_SETTLE_MS) {
            fsm->leave_pending   = false;
            fsm->last_attempt_ms = now_ms;
            return OS_WIFI_ACT_JOIN;
        }
        return OS_WIFI_ACT_NONE;
    }

    /* Not UP: clear was_up immediately so caller drops stale IPv4/UP status */
    if (fsm->was_up) {
        fsm->was_up          = false;
        fsm->last_attempt_ms = now_ms;
    }

    if (!fsm->join_started) {
        fsm->join_started    = true;
        fsm->retry_count     = 0U;
        fsm->last_attempt_ms = now_ms;
        return OS_WIFI_ACT_JOIN;
    }

    /* Link DOWN (0) or error (< 0: FAIL / NONET / BADAUTH): exponential backoff 10s -> 20s -> 40s */
    if (link_status <= OS_WIFI_LINK_DOWN) {
        uint32_t shift = (fsm->retry_count > 2U) ? 2U : fsm->retry_count;
        os_tick_t backoff = OS_WIFI_RETRY_BASE_MS << shift;
        if (backoff > OS_WIFI_RETRY_MAX_MS) {
            backoff = OS_WIFI_RETRY_MAX_MS;
        }
        if ((now_ms - fsm->last_attempt_ms) >= backoff) {
            fsm->retry_count++;
            fsm->last_attempt_ms = now_ms;
            return OS_WIFI_ACT_JOIN;
        }
        return OS_WIFI_ACT_NONE;
    }

    /* Stuck in JOIN (1) or NOIP (2) beyond 30s -> issue leave, then settle 500 ms before join */
    if ((now_ms - fsm->last_attempt_ms) >= OS_WIFI_JOIN_STALL_MS) {
        fsm->retry_count++;
        fsm->leave_pending   = true;
        fsm->last_attempt_ms = now_ms;
        return OS_WIFI_ACT_LEAVE;
    }

    return OS_WIFI_ACT_NONE;
}

#ifndef MAGENTA_HOST_TEST

#include "async_context_magenta.h"
#include "magenta.h"
#include "pico/cyw43_arch.h"
#include "cyw43.h"
#include "lwip/netif.h"

_Static_assert(CYW43_LINK_DOWN == OS_WIFI_LINK_DOWN, "CYW43_LINK_DOWN mismatch");
_Static_assert(CYW43_LINK_JOIN == OS_WIFI_LINK_JOIN, "CYW43_LINK_JOIN mismatch");
_Static_assert(CYW43_LINK_NOIP == OS_WIFI_LINK_NOIP, "CYW43_LINK_NOIP mismatch");
_Static_assert(CYW43_LINK_UP   == OS_WIFI_LINK_UP,   "CYW43_LINK_UP mismatch");

/* Load local Wi-Fi / SSH secrets if present (excluded from git); fallback to template */
#if defined(__has_include)
#  if __has_include("wifi_secrets.h")
#    include "wifi_secrets.h"
#    define MAGENTA_HAS_WIFI_SECRETS 1
#  endif
#endif

#ifndef MAGENTA_HAS_WIFI_SECRETS
#  include "wifi_secrets.h.example"
#endif

/* Place Wi-Fi PSK strictly in Privileged-only .magenta_kernel_secrets Flash partition */
static const char g_wifi_password_secret[] OS_KERNEL_SECRET = WIFI_PASSWORD;

static os_net_info_t g_net_info;
static os_wifi_fsm_t g_wifi_fsm;
static bool          g_cyw43_ready = false;

static void copy_ssid_safe(char dst[33], const char *src) {
    size_t i = 0U;
    if (src != NULL) {
        for (; i < 32U && src[i] != '\0'; i++) {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

static bool mac_is_nonzero(const uint8_t mac[6]) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < 6U; i++) {
        acc |= mac[i];
    }
    return acc != 0U;
}

bool OS_Net_Init(void) {
    /* Preserve any pre-published SSH host-key / self-test metadata across net init */
    uint8_t saved_fp[32];
    uint8_t saved_ephem = g_net_info.hostkey_ephemeral;
    uint8_t saved_cst   = g_net_info.crypto_selftest_ok;
    uint8_t saved_lst   = g_net_info.loopback_selftest_ok;
    memcpy(saved_fp, g_net_info.hostkey_fp, sizeof(saved_fp));

    memset(&g_net_info, 0, sizeof(g_net_info));
    memset(&g_wifi_fsm, 0, sizeof(g_wifi_fsm));
    memcpy(g_net_info.hostkey_fp, saved_fp, sizeof(saved_fp));
    g_net_info.hostkey_ephemeral    = saved_ephem;
    g_net_info.crypto_selftest_ok   = saved_cst;
    g_net_info.loopback_selftest_ok = saved_lst;
    g_cyw43_ready = false;
    g_net_info.state = (uint8_t)OS_NET_INIT;
    copy_ssid_safe(g_net_info.ssid, WIFI_SSID);

    OS_LogPrintfNonBlocking("[NET] Initializing CYW43439 + lwIP (NO_SYS=0, IO_IRQ_BANK0=0xA0)...\r\n");

    if (cyw43_arch_init() != 0) {
        g_net_info.state = (uint8_t)OS_NET_ERROR;
        OS_LogPrintfNonBlocking("[NET] ERROR: cyw43_arch_init() failed!\r\n");
        return false;
    }

    cyw43_arch_enable_sta_mode();

    /* Verify radio actually came up and returned a valid non-zero MAC address */
    uint8_t mac[6] = {0};
    (void)cyw43_wifi_get_mac(&cyw43_state, CYW43_ITF_STA, mac);
    bool sta_up = (cyw43_state.itf_state & (1U << CYW43_ITF_STA)) != 0U;
    if (!sta_up || !mac_is_nonzero(mac)) {
        g_net_info.state = (uint8_t)OS_NET_ERROR;
        OS_LogPrintfNonBlocking("[NET] ERROR: CYW43439 STA bring-up failed (itf=0x%x)\r\n",
                                (unsigned)cyw43_state.itf_state);
        return false;
    }

    g_cyw43_ready = true;
    memcpy(g_net_info.mac, mac, sizeof(mac));
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, 1);

    uint32_t ok_cnt = 0U, err_cnt = 0U;
    async_context_magenta_get_irq_stats(&ok_cnt, &err_cnt);
    OS_LogPrintfNonBlocking("[NET] CYW43439 ready | MAC=%02X:%02X:%02X:%02X:%02X:%02X | FromISR ok=%lu err=%lu\r\n",
                            (unsigned)mac[0], (unsigned)mac[1], (unsigned)mac[2],
                            (unsigned)mac[3], (unsigned)mac[4], (unsigned)mac[5],
                            (unsigned long)ok_cnt, (unsigned long)err_cnt);

    if (g_net_info.ssid[0] == '\0') {
        g_net_info.state = (uint8_t)OS_NET_UNCONFIGURED;
        OS_LogPrintfNonBlocking("[NET] Wi-Fi credentials unconfigured (create Magenta/config/wifi_secrets.h)\r\n");
    } else {
        g_net_info.state = (uint8_t)OS_NET_CONNECTING;
        OS_Net_PollWifi();
    }

    return true;
}

void OS_Net_PollWifi(void) {
    if (!g_cyw43_ready || g_net_info.ssid[0] == '\0') {
        return;
    }

    int link = cyw43_tcpip_link_status(&cyw43_state, CYW43_ITF_STA);
    os_wifi_action_t act = OS_Net_EvalWifiFsm(&g_wifi_fsm, link, OS_Time_GetTicks());

    if (act == OS_WIFI_ACT_UP) {
        struct netif *n = &cyw43_state.netif[CYW43_ITF_STA];
        OS_CRITICAL_STATE();
        OS_ENTER_CRITICAL();
        g_net_info.state   = (uint8_t)OS_NET_UP;
        g_net_info.ip_addr = ip4_addr_get_u32(netif_ip4_addr(n));
        g_net_info.netmask = ip4_addr_get_u32(netif_ip4_netmask(n));
        g_net_info.gateway = ip4_addr_get_u32(netif_ip4_gw(n));
        OS_EXIT_CRITICAL();
        return;
    }

    /* Any non-UP link immediately drops stale UP state & IPv4 fields */
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (g_net_info.state == (uint8_t)OS_NET_UP) {
        g_net_info.state   = (uint8_t)OS_NET_CONNECTING;
        g_net_info.ip_addr = 0U;
        g_net_info.netmask = 0U;
        g_net_info.gateway = 0U;
    }
    OS_EXIT_CRITICAL();

    if (act == OS_WIFI_ACT_LEAVE) {
        (void)cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA);
    } else if (act == OS_WIFI_ACT_JOIN) {
        g_net_info.state = (uint8_t)OS_NET_CONNECTING;
        uint32_t auth = (g_wifi_password_secret[0] != '\0') ? CYW43_AUTH_WPA2_AES_PSK : CYW43_AUTH_OPEN;
        int err = cyw43_arch_wifi_connect_async(WIFI_SSID, g_wifi_password_secret, auth);
        if (err != 0) {
            OS_LogPrintfNonBlocking("[NET] Wi-Fi join start error: %d\r\n", err);
        }
    }
}

void OS_Net_SetHostKeyInfo(const uint8_t fp32[32], bool ephemeral) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (fp32 != NULL) {
        memcpy(g_net_info.hostkey_fp, fp32, 32U);
    }
    g_net_info.hostkey_ephemeral = ephemeral ? 1U : 0U;
    OS_EXIT_CRITICAL();
}

void OS_Net_SetSelfTestStatus(uint8_t crypto_st, uint8_t loopback_st) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_net_info.crypto_selftest_ok   = crypto_st;
    g_net_info.loopback_selftest_ok = loopback_st;
    OS_EXIT_CRITICAL();
}

void OS_Net_RecordSshEvent(bool active, bool inc_session, bool inc_auth_ok, bool inc_auth_fail) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_net_info.ssh_active = active ? 1U : 0U;
    if (inc_session)   g_net_info.ssh_sessions++;
    if (inc_auth_ok)   g_net_info.ssh_auth_ok++;
    if (inc_auth_fail) g_net_info.ssh_auth_fail++;
    OS_EXIT_CRITICAL();
}

void OS_Net_RecordSshKex(uint8_t kex_alg) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_net_info.ssh_last_kex = kex_alg;
    if (kex_alg == OS_SSH_KEX_PQ_MLKEM768_X25519) {
        g_net_info.ssh_kex_pq++;
    } else if (kex_alg == OS_SSH_KEX_CLASSIC_X25519) {
        g_net_info.ssh_kex_classic++;
    }
    OS_EXIT_CRITICAL();
}

/* Overrides weak OS_Kernel_GetNetInfo in os_syscall.c */
os_status_t OS_Kernel_GetNetInfo(os_net_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    uint32_t ok_cnt = 0U, err_cnt = 0U;
    async_context_magenta_get_irq_stats(&ok_cnt, &err_cnt);

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    *out_info = g_net_info;
    out_info->irq_from_isr_ok  = ok_cnt;
    out_info->irq_from_isr_err = err_cnt;
    out_info->ssh_tx_dropped   = OS_Console_GetSshTxDropped();
    OS_EXIT_CRITICAL();
    return OS_OK;
}

#endif /* MAGENTA_HOST_TEST */
