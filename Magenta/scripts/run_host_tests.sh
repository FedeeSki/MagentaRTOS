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

echo "=== [1/6] Gate [NO-PRINTF-NET] (Magenta/net/) ==="
if grep -rnE '\b(printf|vprintf|puts|putchar)\s*\(' Magenta/net/; then
    echo "[NO-PRINTF-NET] FAIL: forbidden stdio call found in Magenta/net/"
    exit 1
fi
echo "[NO-PRINTF-NET] PASS"

echo "=== [2/6] Gate [ELF-CHECK-NEG-TEST] (Secret Partition Anti-Leak Detector) ==="
if command -v arm-none-eabi-gcc >/dev/null 2>&1; then
    python3 -B - "${TMP_DIR}" <<'PY'
import os, subprocess, sys
sys.path.insert(0, "Magenta/scripts")
import check_elf_user_isolation as chk

td = sys.argv[1]
SECRET = "DUMMY_TEST_SECRET_9876543210"
c_path = os.path.join(td, "leak.c")
ld_path = os.path.join(td, "leak.ld")
elf_path = os.path.join(td, "leak.elf")
with open(c_path, "w") as f:
    f.write(f'''
__attribute__((section(".magenta_kernel_secrets"), used, aligned(32)))
const char dummy_secret_sym[] = "{SECRET}";
__attribute__((used))
const char leaked_rodata[] = "{SECRET}";
void _start(void) {{ for(;;); }}
''')
with open(ld_path, "w") as f:
    f.write('''
MEMORY { FLASH (rx) : ORIGIN = 0x10000000, LENGTH = 64K }
SECTIONS {
    .text : { *(.text*) *(.rodata*) } > FLASH
    .flash_end : ALIGN(32) {
        . = ALIGN(32);
        __magenta_user_flash_end__ = .;
        __magenta_kernel_secrets_start__ = .;
        FILL(0x00)
        KEEP(*(.magenta_kernel_secrets*))
        . = ALIGN(32);
        __magenta_kernel_secrets_end__ = .;
    } > FLASH =0xaa
}
''')
subprocess.check_call([
    "arm-none-eabi-gcc", "-mcpu=cortex-m33", "-mthumb", "-nostdlib",
    "-T", ld_path, c_path, "-o", elf_path
])
errs = []
chk.check_kernel_secrets_partition(elf_path, None, errs)
assert len(errs) == 1, f"Expected 1 leak error, got {errs}"
assert "SECRET-LEAK-IN-USER-FLASH" in errs[0], f"Unexpected error: {errs}"
assert "dummy_secret_sym" in errs[0], f"Missing symbol name: {errs}"
assert SECRET not in errs[0], "Secret value MUST NEVER appear in error output!"
print("[ELF-CHECK-NEG-TEST] PASS:", errs[0])
PY
else
    echo "[ELF-CHECK-NEG-TEST] SKIP (arm-none-eabi-gcc not in PATH)"
fi

echo "=== [3/6] Host Suite: test_kernel_host (ASan+UBSan) ==="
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

echo "=== [4/6] Host Suite: test_ipc_host (-DMAGENTA_TEST_SYS_ARCH, ASan+UBSan) ==="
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

echo "=== [5/6] Host Suite: test_ssh_host (Mbed TLS 3.6.6 + Real OpenSSH E2E, ASan+UBSan) ==="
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

echo "=== [6/6] Host Suite: test_ssh_fuzz_host (2-Level SSHv2 Fuzzer, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -pthread \
    -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_ssh_fuzz_host.c \
    Magenta/net/ssh/ssh_crypto.c \
    Magenta/net/ssh/ssh_server.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -o "${TMP_DIR}/test_ssh_fuzz_host"
"${TMP_DIR}/test_ssh_fuzz_host"

echo ""
echo "=== ALL HOST SUITES AND GATES PASSED ==="
