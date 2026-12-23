#ifndef MAGENTA_SSH_SERVER_H
#define MAGENTA_SSH_SERVER_H

#include "ssh_crypto.h"
#include "os_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * MagentaRTOS Embedded SSHv2 Server & Loopback Self-Test Client
 *
 * Implements RFC 4251-4254 + RFC 8731 (curve25519-sha256) + RFC 5656
 * (ecdsa-sha2-nistp256) + RFC 4344 (aes128-ctr) + RFC 6668 (hmac-sha2-256).
 *
 * Transport-agnostic via ssh_io_t so the exact same state machine runs on:
 *   - Host POSIX sockets (tested against real OpenSSH_10.2p1 under ASan+UBSan)
 *   - RP2350 lwIP BSD sockets (over CYW43439 Wi-Fi & 127.0.0.1 loopback)
 */

#define SSH_SERVER_BANNER           "SSH-2.0-MagentaRTOS_0.3"
#define SSH_CLIENT_BANNER           "SSH-2.0-MagentaSelfTest_0.3"

#define SSH_MAX_PACKET_SIZE         4096U
#define SSH_MAX_PAYLOAD_SIZE        (SSH_MAX_PACKET_SIZE - 32U)
/* Local receive window matches the lossless session rx_pend buffer (1024 B) */
#define SSH_LOCAL_WINDOW_SIZE       1024U
#define SSH_LOCAL_MAX_PACKET        1024U
#define SSH_MAX_SESSION_BYTES       (64ULL * 1024ULL * 1024ULL)

#define SSH_DEFAULT_LOGIN_MS        30000U
#define SSH_DEFAULT_IDLE_MS         300000U
#define SSH_DEFAULT_MAX_AUTH        5U
#define SSH_DEFAULT_BACKOFF_UNIT_MS 500U
#define SSH_MAX_BACKOFF_MS          5000U
#define SSH_DONE_DRAIN_TIMEOUT_MS   5000U

/* Transport + Console-Session Bridge */
typedef struct {
    void *ctx;

    /*
     * Non-blocking/timed read:
     *   > 0 : bytes read
     *     0 : timeout (no data yet, connection still open)
     *   < 0 : EOF or fatal socket error
     */
    int32_t (*read_some)(void *ctx, uint8_t *buf, size_t max_len, uint32_t timeout_ms);

    /* Write all bytes within timeout; returns true iff all bytes were sent */
    bool (*write_all)(void *ctx, const uint8_t *buf, size_t len, uint32_t timeout_ms);

    /* Monotonic millisecond clock & sleep */
    uint64_t (*get_time_ms)(void *ctx);
    void     (*sleep_ms)(void *ctx, uint32_t ms);

    /* Console channel 1 (User-Mode SSH shell) bridge — NULL for client-only io */
    uint32_t (*session_start)(void *ctx, uint8_t mode, const char *exec_cmd);
    void     (*session_end)(void *ctx);
    uint32_t (*rx_push)(void *ctx, const uint8_t *src, uint32_t len);
    uint32_t (*tx_pop)(void *ctx, uint8_t *dst, uint32_t max_len);
    uint32_t (*tx_available)(void *ctx);
    bool     (*is_done)(void *ctx, uint32_t gen, int32_t *out_exit_code);

    /* Optional event telemetry callback (auth ok / auth fail) */
    void     (*on_auth_event)(void *ctx, bool success);
} ssh_io_t;

typedef struct {
    const ssh_p256_keypair_t *host_key;
    const char               *username;

    /* Configured user public key (wire blob) */
    const uint8_t            *authorized_pubkey_blob;
    size_t                    authorized_pubkey_len;

    /* Optional temporary self-test key — honored ONLY when peer_is_loopback == true */
    const uint8_t            *loopback_pubkey_blob;
    size_t                    loopback_pubkey_len;
    bool                      peer_is_loopback;

    /* Optional password auth (disabled if false or password empty) */
    bool                      allow_password;
    const char               *password;

    /* Timeouts & rate limiting (0 = use RFC/ADR defaults) */
    uint32_t                  login_deadline_ms;
    uint32_t                  idle_timeout_ms;
    uint32_t                  max_auth_attempts;
    uint32_t                  auth_backoff_unit_ms;

    /* Persistent consecutive-failure counter across connections (caller-owned, optional) */
    uint32_t                 *consec_auth_fails;
} ssh_server_config_t;

typedef enum {
    SSH_SRV_OK              = 0,
    SSH_SRV_ERR_IO          = -1,
    SSH_SRV_ERR_PROTO       = -2,
    SSH_SRV_ERR_CRYPTO      = -3,
    SSH_SRV_ERR_AUTH        = -4,
    SSH_SRV_ERR_TIMEOUT     = -5,
    SSH_SRV_ERR_LIMIT       = -6
} ssh_server_result_t;

typedef enum {
    SSH_CLI_OK              = 0,
    SSH_CLI_ERR_IO          = -1,
    SSH_CLI_ERR_PROTO       = -2,
    SSH_CLI_ERR_HOSTKEY     = -3,
    SSH_CLI_ERR_AUTH_DENIED = -4,
    SSH_CLI_ERR_EXEC_FAILED = -5
} ssh_client_result_t;

/*
 * Caller-supplied working state for one SSHv2 connection.
 * Holds all packet buffers, KEX derived key material, lossless RX pending queue, and
 * TX scratch buffers off the task stack — always zeroized on every exit path!
 */
typedef struct {
    /* Packet I/O buffers (4 + SSH_MAX_PACKET_SIZE + 32 MAC) */
    uint8_t             rx_pkt[4U + SSH_MAX_PACKET_SIZE + SSH_SHA256_LEN];
    uint8_t             tx_pkt[4U + SSH_MAX_PACKET_SIZE + SSH_SHA256_LEN];
    /* Raw KEXINIT payloads for exchange hash H (OpenSSH 10+ KEXINIT can exceed 1 KB) */
    uint8_t             i_c[2048];
    size_t              i_c_len;
    uint8_t             i_s[512];
    size_t              i_s_len;
    /* Banners without CRLF */
    char                v_c[256];
    size_t              v_c_len;
    /* Ephemeral KEX key derivation scratch (always zeroized with work on every exit path) */
    uint8_t             k_mpint[40];
    uint8_t             iv_c2s[SSH_SHA256_LEN];
    uint8_t             iv_s2c[SSH_SHA256_LEN];
    uint8_t             enc_c2s[SSH_SHA256_LEN];
    uint8_t             enc_s2c[SSH_SHA256_LEN];
    uint8_t             mac_c2s[SSH_SHA256_LEN];
    uint8_t             mac_s2c[SSH_SHA256_LEN];
    /* Lossless RX pending FIFO matching SSH_LOCAL_WINDOW_SIZE (prevents 128B ring drops) */
    uint8_t             rx_pend[SSH_LOCAL_WINDOW_SIZE];
    uint32_t            rx_pend_head;
    uint32_t            rx_pend_tail;
    uint32_t            rx_pend_len;
    /* TX channel scratch buffers (off task stack to keep RP2350 stack HWM low) */
    uint8_t             tx_chunk[SSH_LOCAL_MAX_PACKET];
    uint8_t             tx_ch_pl[9U + SSH_LOCAL_MAX_PACKET];
    /* Active crypto state */
    ssh_aes_ctr_state_t aes_rx;
    ssh_aes_ctr_state_t aes_tx;
    uint8_t             mac_key_rx[SSH_HMAC_KEY_LEN];
    uint8_t             mac_key_tx[SSH_HMAC_KEY_LEN];
    uint8_t             session_id[SSH_SHA256_LEN];
    uint32_t            seq_rx;
    uint32_t            seq_tx;
    uint64_t            bytes_rx;
    uint64_t            bytes_tx;
    bool                enc_rx_active;
    bool                enc_tx_active;
    bool                kex_done;
} ssh_session_work_t;

ssh_server_result_t magenta_sshd_handle_connection(const ssh_io_t *io,
                                                   const ssh_server_config_t *cfg,
                                                   ssh_session_work_t *work);

/*
 * Minimal SSHv2 loopback client for on-silicon RP2350 lwIP self-test & host tests.
 * Performs full KEX (curve25519-sha256), verifies server host key (ecdsa-sha2-nistp256),
 * authenticates with client_kp (publickey), runs `exec_cmd`, collects stdout into `out_buf`.
 */
ssh_client_result_t ssh_loopback_client_exec(const ssh_io_t *io,
                                             const uint8_t *expected_host_blob,
                                             size_t expected_host_blob_len,
                                             const char *username,
                                             const ssh_p256_keypair_t *client_kp,
                                             const char *exec_cmd,
                                             char *out_buf,
                                             size_t out_buf_max,
                                             size_t *out_len,
                                             int32_t *out_exit_status,
                                             ssh_session_work_t *work);

/* Variant with explicit client initial receive window (for small-window backpressure tests) */
ssh_client_result_t ssh_loopback_client_exec_window(const ssh_io_t *io,
                                                    const uint8_t *expected_host_blob,
                                                    size_t expected_host_blob_len,
                                                    const char *username,
                                                    const ssh_p256_keypair_t *client_kp,
                                                    const char *exec_cmd,
                                                    uint32_t initial_window,
                                                    char *out_buf,
                                                    size_t out_buf_max,
                                                    size_t *out_len,
                                                    int32_t *out_exit_status,
                                                    ssh_session_work_t *work);

#ifdef MAGENTA_HOST_TEST
/* Server-side parser coverage counters (host tests / fuzzer only; 0 bytes on RP2350) */
typedef struct {
    uint32_t banner_rx;
    uint32_t kexinit_rx;
    uint32_t kex_ecdh_rx;
    uint32_t service_req_rx;
    uint32_t userauth_rx;
    uint32_t channel_open_rx;
    uint32_t channel_req_rx;
    uint32_t channel_data_rx;
    uint32_t window_adjust_rx;
    uint32_t global_req_rx;
    uint32_t rekey_rx;
    uint32_t window_exceeded_rx;
    uint32_t preauth_bad_svc_rx;
    uint32_t preauth_rekey_rx;
    uint32_t preauth_bad_userauth_rx;
    uint32_t enc_bad_pkt_len_rx;
    uint32_t enc_bad_mac_rx;
    uint32_t enc_bad_pad_rx;
    uint32_t enc_timeout_rx;
} ssh_host_cov_t;

void ssh_host_cov_reset(void);
void ssh_host_cov_get(ssh_host_cov_t *out);
#endif

#endif /* MAGENTA_SSH_SERVER_H */
