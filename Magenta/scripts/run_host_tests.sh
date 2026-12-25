#!/usr/bin/env bash
set -euo pipefail

# MagentaRTOS Host Verification Runner (ASan + UBSan + [NO-PRINTF-NET] + Real OpenSSH E2E)
# Usage: ./Magenta/scripts/run_host_tests.sh [all|suites|coverage]
#   suites   = every stage except the coverage gate
#   coverage = coverage gate only; independent of `suites`, so the two can run in parallel

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PICO_SDK="${PICO_SDK_PATH:-$HOME/pico/pico-sdk}"
MBED_DIR="${PICO_SDK}/lib/mbedtls"

TMP_DIR="$(mktemp -d /tmp/magenta_host_tests.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cd "${REPO_ROOT}"

PART="${1:-all}"
case "${PART}" in
    all|suites|coverage) ;;
    *) echo "Usage: $0 [all|suites|coverage]"; exit 2 ;;
esac

if [ ! -f "${MBED_DIR}/library/aes.c" ]; then
    echo "ERROR: Mbed TLS not found at ${MBED_DIR} (set PICO_SDK_PATH)"
    exit 1
fi
MBED_SRCS=(
    aes.c asn1parse.c asn1write.c base64.c bignum.c bignum_core.c
    constant_time.c ctr_drbg.c ecdh.c ecdsa.c ecp.c ecp_curves.c
    ecp_curves_new.c memory_buffer_alloc.c platform.c platform_util.c sha256.c
)

SHELL_SRCS=(Magenta/shell/shell.c Magenta/shell/shell_line.c Magenta/shell/shell_util.c Magenta/shell/cmd_system.c
    Magenta/shell/cmd_net.c Magenta/shell/cmd_fs.c Magenta/shell/cmd_apps.c Magenta/shell/cmd_villain.c)

# Phase 5A suites: MagentaFS, nano, mcc, shell + isolated C runtime behind the real syscall handler.
# -no-pie keeps globals and .rodata below 4 GB, so 32-bit SVC frames can carry real pointers.
FS_FLAGS=(-O1 -g -Wall -Wextra -Wshadow -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
    -no-pie -pthread -DMAGENTA_HOST_TEST -DMAGENTA_FS_ENABLED=1
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/fs -IMagenta/user -IMagenta/shell)
FS_CORE=(
    Magenta/rtos/src/os_kernel.c Magenta/rtos/src/os_fault_core.c Magenta/rtos/src/os_sync.c
    Magenta/rtos/src/os_fifo.c Magenta/rtos/src/os_time.c Magenta/rtos/src/os_syscall.c
    Magenta/rtos/src/os_fmt.c Magenta/rtos/src/os_mpu.c
    Magenta/fs/flash_hal.c Magenta/fs/magenta_fs.c
)
FS_USER=("${SHELL_SRCS[@]}" Magenta/user/os_nano.c Magenta/user/mcc.c Magenta/user/os_userapp.c)

if [ "${PART}" != coverage ]; then
echo "=== [1/15] Gate [NO-PRINTF-NET] (Magenta/net/) ==="
if grep -rnE '\b(printf|vprintf|puts|putchar)\s*\(' Magenta/net/; then
    echo "[NO-PRINTF-NET] FAIL: forbidden stdio call found in Magenta/net/"
    exit 1
fi
echo "[NO-PRINTF-NET] PASS"

echo "=== [2/15] Gate [ELF-CHECK-NEG-TEST] (Secret Partition Anti-Leak Detector) ==="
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

echo "=== [3/15] Host Suite: test_kernel_host (ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -DMAGENTA_HOST_TEST \
    -IMagenta/rtos/inc -IMagenta/rtos/port \
    Magenta/tests/host/test_kernel_host.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_fault_core.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_fmt.c \
    Magenta/rtos/src/os_mpu.c \
    -o "${TMP_DIR}/test_kernel_host"
"${TMP_DIR}/test_kernel_host"

echo "=== [4/15] Host Suite: test_ipc_host (-DMAGENTA_TEST_SYS_ARCH, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -DMAGENTA_HOST_TEST -DMAGENTA_TEST_SYS_ARCH \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net -IMagenta/net/lwip -IMagenta/net/lwip/arch \
    Magenta/tests/host/test_ipc_host.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_fault_core.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_fmt.c \
    Magenta/rtos/src/os_mpu.c \
    Magenta/net/lwip/arch/sys_arch.c \
    Magenta/net/net_manager.c \
    Magenta/net/tcp_isn.c \
    -o "${TMP_DIR}/test_ipc_host"
"${TMP_DIR}/test_ipc_host"

echo "=== [5/15] Host Suite: test_l3_adversarial_host (White-Box Fault Core + 100k Fuzzer, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -DMAGENTA_HOST_TEST \
    -IMagenta/rtos/inc -IMagenta/rtos/port \
    Magenta/tests/host/test_l3_adversarial_host.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_fault_core.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_fmt.c \
    Magenta/rtos/src/os_mpu.c \
    -o "${TMP_DIR}/test_l3_adversarial_host"
"${TMP_DIR}/test_l3_adversarial_host"

echo "=== [6/15] Host Suite: test_mlkem768_host (FIPS 202/203 ML-KEM-768 KATs, ASan+UBSan) ==="

mkdir -p "${TMP_DIR}/mbed_obj"
for f in "${MBED_SRCS[@]}"; do
    gcc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
        -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
        -IMagenta/net/ssh -I"${MBED_DIR}/include" -I"${MBED_DIR}/library" \
        -c "${MBED_DIR}/library/${f}" -o "${TMP_DIR}/mbed_obj/${f%.c}.o"
done
ar rcs "${TMP_DIR}/libmagenta_mbedtls_host.a" "${TMP_DIR}/mbed_obj"/*.o

gcc -O1 -g -Wall -Wextra -Wshadow -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_mlkem768_host.c \
    Magenta/net/ssh/mlkem768.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -o "${TMP_DIR}/test_mlkem768_host"
"${TMP_DIR}/test_mlkem768_host"

echo "=== [7/15] Host Suite: test_ssh_host (Mbed TLS 3.6.6 + ML-KEM-768 + Real OpenSSH E2E, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -pthread \
    -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/shell -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_ssh_host.c \
    Magenta/net/ssh/mlkem768.c \
    Magenta/net/ssh/ssh_crypto.c \
    Magenta/net/ssh/ssh_server.c \
    "${SHELL_SRCS[@]}" \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_fault_core.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_fmt.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -lutil -o "${TMP_DIR}/test_ssh_host"
"${TMP_DIR}/test_ssh_host"

echo "=== [8/15] Host Suite: test_ssh_fuzz_host (Deep Adversarial PQ+Classic SSHv2 Fuzzer, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -pthread \
    -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_ssh_fuzz_host.c \
    Magenta/net/ssh/mlkem768.c \
    Magenta/net/ssh/ssh_crypto.c \
    Magenta/net/ssh/ssh_server.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -o "${TMP_DIR}/test_ssh_fuzz_host"
"${TMP_DIR}/test_ssh_fuzz_host"

echo "=== [9/15] Host Suite: test_fs_host (MagentaFS power cuts, corruption, wear, fuzz, ASan+UBSan) ==="
gcc "${FS_FLAGS[@]}" Magenta/tests/host/test_fs_host.c "${FS_CORE[@]}" -o "${TMP_DIR}/test_fs_host"
"${TMP_DIR}/test_fs_host"

echo "=== [10/15] Host Suite: test_nano_host (Editor on mock terminal, ASan+UBSan) ==="
gcc "${FS_FLAGS[@]}" Magenta/tests/host/test_nano_host.c "${FS_CORE[@]}" "${FS_USER[@]}" -o "${TMP_DIR}/test_nano_host"
"${TMP_DIR}/test_nano_host"

echo "=== [11/15] Host Suite: test_mcc_host (C Compiler + VM, source & bytecode fuzz, ASan+UBSan) ==="
gcc "${FS_FLAGS[@]}" Magenta/tests/host/test_mcc_host.c Magenta/user/mcc.c Magenta/rtos/src/os_fmt.c \
    -o "${TMP_DIR}/test_mcc_host"
"${TMP_DIR}/test_mcc_host"

echo "=== [12/15] Host Suite: test_shell_host (Shell + UserApp Isolation via OS_Syscall_Handler, ASan+UBSan) ==="
gcc "${FS_FLAGS[@]}" Magenta/tests/host/test_shell_host.c "${FS_CORE[@]}" "${FS_USER[@]}" -o "${TMP_DIR}/test_shell_host"
"${TMP_DIR}/test_shell_host"

echo "=== [13/15] Host Suite: test_ssh_fs_e2e_host (Real OpenSSH PTY + FS + nano + run, ASan+UBSan) ==="
gcc "${FS_FLAGS[@]}" -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_ssh_fs_e2e_host.c "${FS_CORE[@]}" "${FS_USER[@]}" \
    Magenta/net/ssh/mlkem768.c Magenta/net/ssh/ssh_crypto.c Magenta/net/ssh/ssh_server.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" -lutil -o "${TMP_DIR}/test_ssh_fs_e2e_host"
"${TMP_DIR}/test_ssh_fs_e2e_host"

fi

if [ "${PART}" != suites ]; then
echo "=== [14/15] Coverage Gate: gcov -O0 --coverage -fprofile-update=atomic (isolated in TMP_DIR) ==="
COV_DIR="${TMP_DIR}/cov"
COV_OBJ="${COV_DIR}/obj"
COV_MBED="${COV_DIR}/mbed"
mkdir -p "${COV_OBJ}" "${COV_MBED}"

# Build non-sanitized Mbed TLS static lib for coverage binaries
for f in "${MBED_SRCS[@]}"; do
    gcc -O1 -g -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
        -IMagenta/net/ssh -I"${MBED_DIR}/include" -I"${MBED_DIR}/library" \
        -c "${MBED_DIR}/library/${f}" -o "${COV_MBED}/${f%.c}.o"
done
ar rcs "${COV_DIR}/libmbed_cov.a" "${COV_MBED}"/*.o

# Compile each shared MagentaRTOS source ONCE so .gcda profiles accumulate cleanly across all 5 suites
COV_FLAGS=(-O0 -g --coverage -fprofile-update=atomic -DMAGENTA_HOST_TEST)
for src in \
    Magenta/rtos/src/os_kernel.c \
    Magenta/rtos/src/os_fault_core.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_syscall.c \
    Magenta/rtos/src/os_fmt.c \
    Magenta/rtos/src/os_mpu.c \
    "${SHELL_SRCS[@]}"; do
    base="$(basename "${src}" .c)"
    gcc "${COV_FLAGS[@]}" -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/shell \
        -c "${REPO_ROOT}/${src}" -o "${COV_OBJ}/${base}.o"
done

for src in Magenta/net/lwip/arch/sys_arch.c Magenta/net/net_manager.c Magenta/net/tcp_isn.c; do
    base="$(basename "${src}" .c)"
    gcc "${COV_FLAGS[@]}" -IMagenta/rtos/inc -IMagenta/rtos/port \
        -IMagenta/net -IMagenta/net/lwip -IMagenta/net/lwip/arch \
        -c "${REPO_ROOT}/${src}" -o "${COV_OBJ}/${base}.o"
done

for src in Magenta/net/ssh/mlkem768.c Magenta/net/ssh/ssh_crypto.c Magenta/net/ssh/ssh_server.c; do
    base="$(basename "${src}" .c)"
    gcc "${COV_FLAGS[@]}" -pthread -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
        -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
        -c "${REPO_ROOT}/${src}" -o "${COV_OBJ}/${base}.o"
done

CORE_OBJS=(
    "${COV_OBJ}/os_kernel.o" "${COV_OBJ}/os_fault_core.o" "${COV_OBJ}/os_sync.o"
    "${COV_OBJ}/os_fifo.o" "${COV_OBJ}/os_time.o" "${COV_OBJ}/os_syscall.o"
    "${COV_OBJ}/os_fmt.o" "${COV_OBJ}/os_mpu.o"
)

gcc -O0 -g -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port \
    -c "${REPO_ROOT}/Magenta/tests/host/test_kernel_host.c" -o "${COV_DIR}/test_kernel_host.o"
gcc --coverage -fprofile-update=atomic "${COV_DIR}/test_kernel_host.o" "${CORE_OBJS[@]}" \
    -o "${COV_DIR}/cov_kernel"

gcc -O0 -g -DMAGENTA_HOST_TEST -DMAGENTA_TEST_SYS_ARCH \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net -IMagenta/net/lwip -IMagenta/net/lwip/arch \
    -c "${REPO_ROOT}/Magenta/tests/host/test_ipc_host.c" -o "${COV_DIR}/test_ipc_host.o"
gcc --coverage -fprofile-update=atomic "${COV_DIR}/test_ipc_host.o" "${CORE_OBJS[@]}" \
    "${COV_OBJ}/sys_arch.o" "${COV_OBJ}/net_manager.o" "${COV_OBJ}/tcp_isn.o" -o "${COV_DIR}/cov_ipc"

gcc -O0 -g -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port \
    -c "${REPO_ROOT}/Magenta/tests/host/test_l3_adversarial_host.c" -o "${COV_DIR}/test_l3_adversarial_host.o"
gcc --coverage -fprofile-update=atomic "${COV_DIR}/test_l3_adversarial_host.o" "${CORE_OBJS[@]}" \
    -o "${COV_DIR}/cov_l3"

gcc -O0 -g -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    -c "${REPO_ROOT}/Magenta/tests/host/test_mlkem768_host.c" -o "${COV_DIR}/test_mlkem768_host.o"
gcc --coverage -fprofile-update=atomic "${COV_DIR}/test_mlkem768_host.o" \
    "${COV_OBJ}/mlkem768.o" "${COV_DIR}/libmbed_cov.a" -o "${COV_DIR}/cov_mlkem768"

gcc -O0 -g -pthread -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/shell -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    -c "${REPO_ROOT}/Magenta/tests/host/test_ssh_host.c" -o "${COV_DIR}/test_ssh_host.o"
gcc --coverage -fprofile-update=atomic -pthread "${COV_DIR}/test_ssh_host.o" \
    "${COV_OBJ}/mlkem768.o" "${COV_OBJ}/ssh_crypto.o" "${COV_OBJ}/ssh_server.o" "${COV_OBJ}"/shell*.o "${COV_OBJ}"/cmd_*.o \
    "${COV_OBJ}/os_syscall.o" "${COV_OBJ}/os_kernel.o" "${COV_OBJ}/os_fault_core.o" \
    "${COV_OBJ}/os_sync.o" "${COV_OBJ}/os_fifo.o" "${COV_OBJ}/os_time.o" "${COV_OBJ}/os_fmt.o" \
    "${COV_DIR}/libmbed_cov.a" -lutil -o "${COV_DIR}/cov_ssh"

gcc -O0 -g -pthread -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    -c "${REPO_ROOT}/Magenta/tests/host/test_ssh_fuzz_host.c" -o "${COV_DIR}/test_ssh_fuzz_host.o"
gcc --coverage -fprofile-update=atomic -pthread "${COV_DIR}/test_ssh_fuzz_host.o" \
    "${COV_OBJ}/mlkem768.o" "${COV_OBJ}/ssh_crypto.o" "${COV_OBJ}/ssh_server.o" \
    "${COV_DIR}/libmbed_cov.a" -o "${COV_DIR}/cov_ssh_fuzz"

# Phase 5A coverage uses its own objects (MAGENTA_FS_ENABLED changes the shared kernel sources)
COV_FS="${COV_DIR}/fsobj"
mkdir -p "${COV_FS}"
COV_FS_FLAGS=("${COV_FLAGS[@]}" -DMAGENTA_FS_ENABLED=1 -no-pie -pthread
    -I"${REPO_ROOT}/Magenta/rtos/inc" -I"${REPO_ROOT}/Magenta/rtos/port"
    -I"${REPO_ROOT}/Magenta/fs" -I"${REPO_ROOT}/Magenta/user" -I"${REPO_ROOT}/Magenta/shell")
for src in "${FS_CORE[@]}" "${FS_USER[@]}"; do
    gcc "${COV_FS_FLAGS[@]}" -c "${REPO_ROOT}/${src}" -o "${COV_FS}/$(basename "${src}" .c).o"
done
for t in fs nano mcc shell; do
    gcc -O0 -g -DMAGENTA_HOST_TEST -DMAGENTA_FS_ENABLED=1 -no-pie -pthread \
        -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/fs -IMagenta/user -IMagenta/shell \
        -c "${REPO_ROOT}/Magenta/tests/host/test_${t}_host.c" -o "${COV_DIR}/test_${t}_host.o"
    objs=("${COV_FS}"/*.o)
    if [ "${t}" = fs ]; then
        objs=()
        for src in "${FS_CORE[@]}"; do objs+=("${COV_FS}/$(basename "${src}" .c).o"); done
    elif [ "${t}" = mcc ]; then
        objs=("${COV_FS}/mcc.o" "${COV_FS}/os_fmt.o")
    fi
    gcc --coverage -fprofile-update=atomic -no-pie -pthread "${COV_DIR}/test_${t}_host.o" "${objs[@]}" \
        -o "${COV_DIR}/cov_${t}"
    "${COV_DIR}/cov_${t}" >/dev/null
done

# Run all 6 suites sequentially to accumulate .gcda profiles cleanly
"${COV_DIR}/cov_kernel"   >/dev/null
"${COV_DIR}/cov_ipc"      >/dev/null
"${COV_DIR}/cov_l3"       >/dev/null
"${COV_DIR}/cov_mlkem768" >/dev/null
"${COV_DIR}/cov_ssh"      >/dev/null
"${COV_DIR}/cov_ssh_fuzz" >/dev/null

# Parse gcov -b from inside COV_OBJ (zero *.gcda/*.gcno/*.gcov ever created in REPO_ROOT)
python3 -B - "${COV_OBJ}" "${REPO_ROOT}" "${COV_FS}" <<'PY'
import os, re, subprocess, sys

cov_obj, repo_root, cov_fs = sys.argv[1], sys.argv[2], sys.argv[3]
GATES = [
    ("os_fault_core", 100.0, 100.0),
    ("os_mpu",         96.0,  93.0),
    ("os_sync",        94.0,  84.0),
    ("os_fifo",        92.0,  80.0),
    ("os_syscall",     76.0,  68.0),
    ("mlkem768",       95.0,  90.0),
    ("ssh_server",     88.0,  72.0),
]
FS_GATES = [
    ("magenta_fs",     85.0,  70.0),
    ("os_nano",        85.0,  70.0),
    ("mcc",            95.0,  85.0),
    ("os_userapp",     85.0,  70.0),
]

failed = False
print("Module             | Lines (%)  (Gate)  | Branches Taken (%) (Gate) | Status")
print("-------------------+--------------------+---------------------------+-------")
for obj_dir, mod, min_line, min_br in [(cov_obj, *g) for g in GATES] + [(cov_fs, *g) for g in FS_GATES]:
    out = subprocess.check_output(["gcov", "-b", f"{mod}.o"], cwd=obj_dir, text=True, stderr=subprocess.DEVNULL)
    # Extract the File block matching <mod>.c
    line_pct, br_pct = None, None
    in_mod = False
    for ln in out.splitlines():
        if ln.startswith("File "):
            in_mod = ln.endswith(f"{mod}.c'")
        elif in_mod:
            m1 = re.search(r"Lines executed:([0-9.]+)%", ln)
            m2 = re.search(r"Taken at least once:([0-9.]+)%", ln)
            if m1 and line_pct is None:
                line_pct = float(m1.group(1))
            if m2 and br_pct is None:
                br_pct = float(m2.group(1))
    assert line_pct is not None and br_pct is not None, f"Failed to parse gcov for {mod}: {out}"
    ok = (line_pct >= min_line) and (br_pct >= min_br)
    if not ok:
        failed = True
    print(f"{mod+'.c':18s} | {line_pct:6.2f}% (>={min_line:5.1f}%) | {br_pct:6.2f}% (>={min_br:5.1f}%)         | {'PASS' if ok else 'FAIL'}")

# Ensure ZERO coverage artifacts exist anywhere inside REPO_ROOT (pruning hidden & top-level build* dirs)
leftovers = []
for root, dirs, files in os.walk(repo_root):
    rel = os.path.relpath(root, repo_root)
    dirs[:] = [
        d for d in dirs
        if not d.startswith(".") and not (rel == "." and d.startswith("build"))
    ]
    for fn in files:
        if fn.endswith((".gcda", ".gcno", ".gcov")):
            leftovers.append(os.path.join(rel, fn))
if leftovers:
    print(f"[GCOV-GATE] FAIL: leftover coverage files in repo: {leftovers}")
    sys.exit(1)
if failed:
    print("[GCOV-GATE] FAIL: one or more modules below mandatory coverage threshold!")
    sys.exit(1)
print("[GCOV-GATE] PASS (11/11 modules above line & branch thresholds, 0 repo artifacts)")
PY

fi

if [ "${PART}" != coverage ]; then
echo "=== [15/15] Gate [ARM-CT-DISASM] (mlkem768.c Cortex-M33 -O3 Constant-Time Audit + Neg-Test) ==="
if command -v arm-none-eabi-gcc >/dev/null 2>&1 && command -v arm-none-eabi-objdump >/dev/null 2>&1; then
    mkdir -p "${TMP_DIR}/ct_audit"
    arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16 \
        -O3 -Wall -Wextra -Wshadow -Werror \
        -c "${REPO_ROOT}/Magenta/net/ssh/mlkem768.c" -o "${TMP_DIR}/ct_audit/mlkem768.o"
    python3 -B - "${TMP_DIR}/ct_audit/mlkem768.o" "${REPO_ROOT}/Magenta/net/ssh/mlkem768.c" "${TMP_DIR}/ct_audit" "${REPO_ROOT}/Magenta/net/ssh" <<'PY'
import os, re, subprocess, sys

obj, src_c, td, inc_dir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

# Exact (max_total_branches, max_forward_branches) for all 18 secret-handling MLKEM_NOINLINE
# functions under arm-none-eabi-gcc Cortex-M33 -O3 (zero slack: any compiler change or secret
# branch triggers a re-audit). All 15 non-NTT/non-cmov functions MUST have 0 forward branches.
EXACT_LIMITS = {
    "canon_mod_q":             (0, 0),
    "mlkem_ct_neq_mask":       (1, 0),
    "mlkem_cmov_ct":           (3, 2),  # 2 public len/overlap bls + 1 backward loop bne
    "poly_cbd2":               (1, 0),
    "poly_frommsg":            (1, 0),
    "poly_tomsg":              (2, 0),
    "poly_compress_v":         (1, 0),
    "poly_decompress_v":       (1, 0),
    "polyvec_compress_u":      (2, 0),
    "polyvec_decompress_u":    (2, 0),
    "poly_tobytes":            (1, 0),
    "poly_frombytes":          (1, 0),
    "poly_add_reduce":         (1, 0),
    "poly_sub_reduce":         (1, 0),
    "poly_tomont":             (1, 0),
    "ntt":                     (4, 2),  # nested loop guards on public len/start/j
    "invntt":                  (5, 3),  # nested loop guards on public len/start/j
    "poly_basemul_montgomery": (1, 0),
}

def audit_obj(obj_path):
    dis = subprocess.check_output(["arm-none-eabi-objdump", "-d", obj_path], text=True)
    errs = []
    for ln in dis.splitlines():
        if re.search(r"\t\b(sdiv|udiv)\b", ln):
            errs.append(f"forbidden division: {ln.strip()}")
    cur = None
    stats = {}
    for ln in dis.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            cur = m.group(1)
            if cur in EXACT_LIMITS:
                stats[cur] = [0, 0]
            continue
        if cur in EXACT_LIMITS:
            parts = ln.split("\t")
            if len(parts) >= 3:
                addr = int(parts[0].strip().rstrip(":"), 16)
                inst = " ".join(parts[2:]).split()
                mnem = inst[0]
                if re.match(r"^(cbz|cbnz|it[te]*)$", mnem):
                    errs.append(f"{cur}: forbidden {mnem} -> {ln.strip()}")
                elif re.match(r"^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(\.[nw])?$", mnem):
                    tgt = int(inst[1], 16)
                    stats[cur][0] += 1
                    if tgt >= addr:
                        stats[cur][1] += 1
    missing = set(EXACT_LIMITS.keys()) - set(stats.keys())
    if missing:
        errs.append(f"missing MLKEM_NOINLINE secret functions: {sorted(missing)}")
    for fn, (max_tot, max_fwd) in EXACT_LIMITS.items():
        if fn in stats:
            tot, fwd = stats[fn]
            if tot > max_tot or fwd > max_fwd:
                errs.append(f"{fn}: branches (tot={tot}, fwd={fwd}) exceed exact limit ({max_tot}, {max_fwd})")
    return errs

# 1. Verify production mlkem768.o
prod_errs = audit_obj(obj)
assert not prod_errs, "ARM-CT-DISASM violations:\n  " + "\n  ".join(prod_errs)

# 2. Negative self-test: inject early-exit secret branch into mlkem_ct_neq_mask and verify rejection
src_txt = open(src_c).read()
needle = "diff |= (uint32_t)(a[i] ^ b[i]);"
assert needle in src_txt
mut_c = os.path.join(td, "mlkem768_mut.c")
mut_o = os.path.join(td, "mlkem768_mut.o")
with open(mut_c, "w") as f:
    f.write(src_txt.replace(needle, needle + " if (diff != 0U) break;", 1))
subprocess.check_call([
    "arm-none-eabi-gcc", "-mcpu=cortex-m33", "-mthumb", "-mfloat-abi=hard", "-mfpu=fpv5-sp-d16",
    "-O3", "-Wall", "-Wextra", "-Wshadow", "-Werror", f"-I{inc_dir}", "-c", mut_c, "-o", mut_o
])
mut_errs = audit_obj(mut_o)
assert any("mlkem_ct_neq_mask" in e for e in mut_errs), f"ARM-CT-NEG-TEST FAILED to catch secret branch! errs={mut_errs}"
print(f"[ARM-CT-NEG-TEST] PASS: caught injected early-exit branch -> {mut_errs[0]}")
print("[ARM-CT-DISASM] PASS (0 sdiv/udiv, 18/18 secret functions at exact branch/fwd limits, 0 it/cbz/cbnz)")
PY
else
    echo "[ARM-CT-DISASM] SKIP (arm-none-eabi-gcc or arm-none-eabi-objdump not in PATH)"
fi
fi

echo ""
echo "=== ALL HOST SUITES AND GATES PASSED (${PART}) ==="
