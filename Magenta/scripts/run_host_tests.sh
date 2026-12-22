#!/usr/bin/env bash
set -euo pipefail

# MagentaRTOS Host Verification Runner (ASan + UBSan + [NO-PRINTF-NET] + Real OpenSSH E2E)
# Usage: ./Magenta/scripts/run_host_tests.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PICO_SDK="${PICO_SDK_PATH:-$HOME/pico/pico-sdk}"
MBED_DIR="${PICO_SDK}/lib/mbedtls"

TMP_DIR="$(mktemp -d /tmp/magenta_host_tests.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cd "${REPO_ROOT}"

echo "=== [1/4] Gate [NO-PRINTF-NET] (Magenta/net/) ==="
if grep -rnE '\b(printf|vprintf|puts|putchar)\s*\(' Magenta/net/; then
    echo "[NO-PRINTF-NET] FAIL: forbidden stdio call found in Magenta/net/"
    exit 1
fi
echo "[NO-PRINTF-NET] PASS"

echo "=== [2/4] Host Suite: test_kernel_host (ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -DMAGENTA_HOST_TEST \
    -IMagenta/rtos/inc -IMagenta/rtos/port \
    Magenta/tests/host/test_kernel_host.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_fmt.c \
    Magenta/rtos/src/os_mpu.c \
    -o "${TMP_DIR}/test_kernel_host"
"${TMP_DIR}/test_kernel_host"

echo "=== [3/4] Host Suite: test_ipc_host (-DMAGENTA_TEST_SYS_ARCH, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -DMAGENTA_HOST_TEST -DMAGENTA_TEST_SYS_ARCH \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net -IMagenta/net/lwip -IMagenta/net/lwip/arch \
    Magenta/tests/host/test_ipc_host.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_fmt.c \
    Magenta/rtos/src/os_mpu.c \
    Magenta/net/lwip/arch/sys_arch.c \
    Magenta/net/net_manager.c \
    -o "${TMP_DIR}/test_ipc_host"
"${TMP_DIR}/test_ipc_host"

echo "=== [4/4] Host Suite: test_ssh_host (Mbed TLS 3.6.6 + Real OpenSSH E2E, ASan+UBSan) ==="
if [ ! -f "${MBED_DIR}/library/aes.c" ]; then
    echo "ERROR: Mbed TLS not found at ${MBED_DIR} (set PICO_SDK_PATH)"
    exit 1
fi

mkdir -p "${TMP_DIR}/mbed_obj"
MBED_SRCS=(
    aes.c asn1parse.c asn1write.c base64.c bignum.c bignum_core.c
    constant_time.c ctr_drbg.c ecdh.c ecdsa.c ecp.c ecp_curves.c
    ecp_curves_new.c memory_buffer_alloc.c platform.c platform_util.c sha256.c
)
for f in "${MBED_SRCS[@]}"; do
    gcc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
        -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
        -IMagenta/net/ssh -I"${MBED_DIR}/include" -I"${MBED_DIR}/library" \
        -c "${MBED_DIR}/library/${f}" -o "${TMP_DIR}/mbed_obj/${f%.c}.o"
done
ar rcs "${TMP_DIR}/libmagenta_mbedtls_host.a" "${TMP_DIR}/mbed_obj"/*.o

gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -pthread \
    -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_ssh_host.c \
    Magenta/net/ssh/ssh_crypto.c \
    Magenta/net/ssh/ssh_server.c \
    Magenta/rtos/src/os_shell.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_fmt.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -lutil -o "${TMP_DIR}/test_ssh_host"
"${TMP_DIR}/test_ssh_host"

echo ""
echo "=== ALL HOST SUITES AND [NO-PRINTF-NET] GATE PASSED ==="
