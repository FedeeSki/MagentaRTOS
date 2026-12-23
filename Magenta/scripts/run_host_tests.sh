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

echo "=== [1/8] Gate [NO-PRINTF-NET] (Magenta/net/) ==="
if grep -rnE '\b(printf|vprintf|puts|putchar)\s*\(' Magenta/net/; then
    echo "[NO-PRINTF-NET] FAIL: forbidden stdio call found in Magenta/net/"
    exit 1
fi
echo "[NO-PRINTF-NET] PASS"

echo "=== [2/8] Gate [ELF-CHECK-NEG-TEST] (Secret Partition Anti-Leak Detector) ==="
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

echo "=== [3/8] Host Suite: test_kernel_host (ASan+UBSan) ==="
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

echo "=== [4/8] Host Suite: test_ipc_host (-DMAGENTA_TEST_SYS_ARCH, ASan+UBSan) ==="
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
    -o "${TMP_DIR}/test_ipc_host"
"${TMP_DIR}/test_ipc_host"

echo "=== [5/8] Host Suite: test_l3_adversarial_host (White-Box Fault Core + 100k Fuzzer, ASan+UBSan) ==="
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

echo "=== [6/8] Host Suite: test_ssh_host (Mbed TLS 3.6.6 + Real OpenSSH E2E, ASan+UBSan) ==="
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
    Magenta/rtos/src/os_fault_core.c \
    Magenta/rtos/src/os_sync.c \
    Magenta/rtos/src/os_fifo.c \
    Magenta/rtos/src/os_time.c \
    Magenta/rtos/src/os_fmt.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -lutil -o "${TMP_DIR}/test_ssh_host"
"${TMP_DIR}/test_ssh_host"

echo "=== [7/8] Host Suite: test_ssh_fuzz_host (Deep Adversarial SSHv2 Fuzzer, ASan+UBSan) ==="
gcc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -pthread \
    -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    Magenta/tests/host/test_ssh_fuzz_host.c \
    Magenta/net/ssh/ssh_crypto.c \
    Magenta/net/ssh/ssh_server.c \
    "${TMP_DIR}/libmagenta_mbedtls_host.a" \
    -o "${TMP_DIR}/test_ssh_fuzz_host"
"${TMP_DIR}/test_ssh_fuzz_host"

echo "=== [8/8] Coverage Gate: gcov -O0 --coverage -fprofile-update=atomic (isolated in TMP_DIR) ==="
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
    Magenta/rtos/src/os_shell.c; do
    base="$(basename "${src}" .c)"
    gcc "${COV_FLAGS[@]}" -IMagenta/rtos/inc -IMagenta/rtos/port \
        -c "${REPO_ROOT}/${src}" -o "${COV_OBJ}/${base}.o"
done

for src in Magenta/net/lwip/arch/sys_arch.c Magenta/net/net_manager.c; do
    base="$(basename "${src}" .c)"
    gcc "${COV_FLAGS[@]}" -IMagenta/rtos/inc -IMagenta/rtos/port \
        -IMagenta/net -IMagenta/net/lwip -IMagenta/net/lwip/arch \
        -c "${REPO_ROOT}/${src}" -o "${COV_OBJ}/${base}.o"
done

for src in Magenta/net/ssh/ssh_crypto.c Magenta/net/ssh/ssh_server.c; do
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
    "${COV_OBJ}/sys_arch.o" "${COV_OBJ}/net_manager.o" -o "${COV_DIR}/cov_ipc"

gcc -O0 -g -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port \
    -c "${REPO_ROOT}/Magenta/tests/host/test_l3_adversarial_host.c" -o "${COV_DIR}/test_l3_adversarial_host.o"
gcc --coverage -fprofile-update=atomic "${COV_DIR}/test_l3_adversarial_host.o" "${CORE_OBJS[@]}" \
    -o "${COV_DIR}/cov_l3"

gcc -O0 -g -pthread -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    -c "${REPO_ROOT}/Magenta/tests/host/test_ssh_host.c" -o "${COV_DIR}/test_ssh_host.o"
gcc --coverage -fprofile-update=atomic -pthread "${COV_DIR}/test_ssh_host.o" \
    "${COV_OBJ}/ssh_crypto.o" "${COV_OBJ}/ssh_server.o" "${COV_OBJ}/os_shell.o" \
    "${COV_OBJ}/os_syscall.o" "${COV_OBJ}/os_kernel.o" "${COV_OBJ}/os_fault_core.o" \
    "${COV_OBJ}/os_sync.o" "${COV_OBJ}/os_fifo.o" "${COV_OBJ}/os_time.o" "${COV_OBJ}/os_fmt.o" \
    "${COV_DIR}/libmbed_cov.a" -lutil -o "${COV_DIR}/cov_ssh"

gcc -O0 -g -pthread -DMAGENTA_HOST_TEST -DMBEDTLS_CONFIG_FILE='"magenta_mbedtls_config.h"' \
    -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/net/ssh -I"${MBED_DIR}/include" \
    -c "${REPO_ROOT}/Magenta/tests/host/test_ssh_fuzz_host.c" -o "${COV_DIR}/test_ssh_fuzz_host.o"
gcc --coverage -fprofile-update=atomic -pthread "${COV_DIR}/test_ssh_fuzz_host.o" \
    "${COV_OBJ}/ssh_crypto.o" "${COV_OBJ}/ssh_server.o" \
    "${COV_DIR}/libmbed_cov.a" -o "${COV_DIR}/cov_ssh_fuzz"

# Run all 5 suites sequentially to accumulate .gcda profiles cleanly
"${COV_DIR}/cov_kernel"   >/dev/null
"${COV_DIR}/cov_ipc"      >/dev/null
"${COV_DIR}/cov_l3"       >/dev/null
"${COV_DIR}/cov_ssh"      >/dev/null
"${COV_DIR}/cov_ssh_fuzz" >/dev/null

# Parse gcov -b from inside COV_OBJ (zero *.gcda/*.gcno/*.gcov ever created in REPO_ROOT)
python3 -B - "${COV_OBJ}" "${REPO_ROOT}" <<'PY'
import os, re, subprocess, sys

cov_obj, repo_root = sys.argv[1], sys.argv[2]
GATES = [
    ("os_fault_core", 100.0, 100.0),
    ("os_mpu",         96.0,  93.0),
    ("os_sync",        94.0,  84.0),
    ("os_fifo",        92.0,  80.0),
    ("os_syscall",     76.0,  68.0),
    ("ssh_server",     88.0,  72.0),
]

failed = False
print("Module             | Lines (%)  (Gate)  | Branches Taken (%) (Gate) | Status")
print("-------------------+--------------------+---------------------------+-------")
for mod, min_line, min_br in GATES:
    out = subprocess.check_output(["gcov", "-b", f"{mod}.o"], cwd=cov_obj, text=True, stderr=subprocess.DEVNULL)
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
print("[GCOV-GATE] PASS (6/6 modules above line & branch thresholds, 0 repo artifacts)")
PY

echo ""
echo "=== ALL HOST SUITES AND GATES PASSED ==="
