#include "shell_internal.h"

/* Network status: Wi-Fi, IPv4, SSH server and boot self-tests */

static const char *net_state_name(uint8_t st) {
    switch (st) {
        case OS_NET_DISABLED:     return "DISABLED";
        case OS_NET_UNCONFIGURED: return "UNCONFIGURED";
        case OS_NET_INIT:         return "INIT";
        case OS_NET_CONNECTING:   return "CONNECTING";
        case OS_NET_UP:           return "UP";
        case OS_NET_ERROR:        return "ERROR";
        default:                  return "?";
    }
}

/* Stateless Base64 (no '=' padding) for 32-byte OpenSSH SHA256:<b64> fingerprint */
static void sh_format_sha256_b64(const uint8_t hash[32], char out[44]) {
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0U;
    for (size_t i = 0U; i < 32U; i += 3U) {
        uint32_t v = ((uint32_t)hash[i]) << 16;
        if (i + 1U < 32U) v |= ((uint32_t)hash[i + 1U]) << 8;
        if (i + 2U < 32U) v |= ((uint32_t)hash[i + 2U]);
        out[o++] = b64[(v >> 18) & 0x3FU];
        out[o++] = b64[(v >> 12) & 0x3FU];
        if (i + 1U < 32U) out[o++] = b64[(v >> 6) & 0x3FU];
        if (i + 2U < 32U) out[o++] = b64[v & 0x3FU];
    }
    out[o] = '\0';
}

static const char *selftest_name(uint8_t st) {
    switch (st) {
        case OS_SELFTEST_PASS: return "PASS";
        case OS_SELFTEST_FAIL: return "FAIL";
        default:               return "PENDING";
    }
}

#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
static const char *kex_alg_name(uint8_t kex_alg) {
    switch (kex_alg) {
        case OS_SSH_KEX_PQ_MLKEM768_X25519: return "mlkem768x25519-sha256";
        case OS_SSH_KEX_CLASSIC_X25519:     return "curve25519-sha256";
        default:                            return "none";
    }
}
#endif

SHELL_COMMAND(net) {
    (void)sh;
    (void)args;
    os_net_info_t ni;
    if (OS_GetNetInfo(&ni) != OS_OK) {
        OS_SafePrintf("net: syscall error\r\n");
        return 1;
    }
    OS_SafePrintf("Network : %s (SSID=%s)\r\n",
                  net_state_name(ni.state),
                  ni.ssid[0] ? ni.ssid : "<none>");
    if (ni.state == OS_NET_DISABLED) {
        OS_SafePrintf("  (Build with -DTEST=L3 for CYW43439 Wi-Fi + lwIP + SSHv2)\r\n");
        return 0;
    }
    char fp_b64[44];
    sh_format_sha256_b64(ni.hostkey_fp, fp_b64);
    OS_SafePrintf("  MAC      : %02X:%02X:%02X:%02X:%02X:%02X\r\n",
                  (unsigned)ni.mac[0], (unsigned)ni.mac[1], (unsigned)ni.mac[2],
                  (unsigned)ni.mac[3], (unsigned)ni.mac[4], (unsigned)ni.mac[5]);
    OS_SafePrintf("  IPv4     : %u.%u.%u.%u / %u.%u.%u.%u gw %u.%u.%u.%u\r\n",
                  (unsigned)(ni.ip_addr & 0xFFU), (unsigned)((ni.ip_addr >> 8) & 0xFFU),
                  (unsigned)((ni.ip_addr >> 16) & 0xFFU), (unsigned)((ni.ip_addr >> 24) & 0xFFU),
                  (unsigned)(ni.netmask & 0xFFU), (unsigned)((ni.netmask >> 8) & 0xFFU),
                  (unsigned)((ni.netmask >> 16) & 0xFFU), (unsigned)((ni.netmask >> 24) & 0xFFU),
                  (unsigned)(ni.gateway & 0xFFU), (unsigned)((ni.gateway >> 8) & 0xFFU),
                  (unsigned)((ni.gateway >> 16) & 0xFFU), (unsigned)((ni.gateway >> 24) & 0xFFU));
    OS_SafePrintf("  HostKey  : SHA256:%s (%s)\r\n",
                  fp_b64,
                  ni.hostkey_ephemeral ? "EPHEMERAL" : "PERSISTENT");
    OS_SafePrintf("  CYW43 IRQ: FromISR ok=%lu err=%lu\r\n",
                  (unsigned long)ni.irq_from_isr_ok, (unsigned long)ni.irq_from_isr_err);
    OS_SafePrintf("  SelfTest : crypto_hw=%s loopback_ssh=%s\r\n",
                  selftest_name(ni.crypto_selftest_ok),
                  selftest_name(ni.loopback_selftest_ok));
    OS_SafePrintf("  SSH      : active=%u sessions=%lu auth_ok=%lu auth_fail=%lu tx_drop=%lu\r\n",
                  (unsigned)ni.ssh_active,
                  (unsigned long)ni.ssh_sessions,
                  (unsigned long)ni.ssh_auth_ok,
                  (unsigned long)ni.ssh_auth_fail,
                  (unsigned long)ni.ssh_tx_dropped);
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    OS_SafePrintf("  KEX      : last=%s (pq=%lu classic=%lu)\r\n",
                  kex_alg_name(ni.ssh_last_kex),
                  (unsigned long)ni.ssh_kex_pq,
                  (unsigned long)ni.ssh_kex_classic);
#endif
    return 0;
}
