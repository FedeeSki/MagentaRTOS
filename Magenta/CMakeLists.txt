cmake_minimum_required(VERSION 3.13)

# Target Raspberry Pi Pico 2 W / WH (RP2350 Cortex-M33)
set(PICO_BOARD pico2_w)
set(PICO_PLATFORM rp2350)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Force the correct CPU, FPU, and ABI flags globally
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16" CACHE INTERNAL "C Flags")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16" CACHE INTERNAL "CXX Flags")
set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16" CACHE INTERNAL "ASM Flags")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -mcpu=cortex-m33 -mthumb" CACHE INTERNAL "Linker Flags")

# 1. Import the Pico SDK setup
include(pico_sdk_import.cmake)

set(PICO_BOARD pico2_w CACHE STRING "Board type")
set(PICO_PLATFORM rp2350-arm-s CACHE STRING "Platform type")

project(Magenta C CXX ASM)

# Select minimal deterministic Mbed TLS config before pico_sdk_init() (used only when TEST=L3)
set(PICO_MBEDTLS_CONFIG_FILE "magenta_mbedtls_config.h")

# 2. Initialize the SDK
pico_sdk_init()

# Firmware image to build. The descriptive names are aliases of the historical L1..L4:
#   core = L1 (kernel + USB shell)      net       = L3 (Wi-Fi, SSH, file system, C runtime)
#   ipc  = L2 (user-mode IPC suite)     isolation = L4 (MPU, capabilities, fault containment)
set(TEST "L1" CACHE STRING "Firmware image: core|ipc|net|isolation (or L1|L2|L3|L4)")
set_property(CACHE TEST PROPERTY STRINGS "L1" "L2" "L3" "L4" "core" "ipc" "net" "isolation")
set(TEST_ALIAS_core "L1")
set(TEST_ALIAS_ipc "L2")
set(TEST_ALIAS_net "L3")
set(TEST_ALIAS_isolation "L4")
if(DEFINED TEST_ALIAS_${TEST})
    set(TEST "${TEST_ALIAS_${TEST}}") # Shadows the cache entry, which keeps the name typed
endif()
if(NOT "${TEST}" MATCHES "^L[1-4]$")
    message(FATAL_ERROR "Unknown TEST '${TEST}': use core, ipc, net, isolation or L1..L4")
endif()
option(OS_DISABLE_FPU_SCRUB_FOR_TEST "Diagnostic negative control ONLY: disable FPU scrubbing in isr_pendsv" OFF)

if("${TEST}" STREQUAL "L2")
    set(TEST_APP_SOURCE "tests/test_sync.c")
elseif("${TEST}" STREQUAL "L3")
    set(TEST_APP_SOURCE "tests/test_net_ssh.c")
elseif("${TEST}" STREQUAL "L4")
    set(TEST_APP_SOURCE "tests/test_isolation.c")
else()
    set(TEST_APP_SOURCE "tests/main.c")
endif()

message(STATUS "TEST: ${TEST} (${TEST_APP_SOURCE})")

set(MAGENTA_C_SOURCES
    ${TEST_APP_SOURCE}

    # Layer 1: Microkernel Core O(1) & Porting
    rtos/src/os_kernel.c
    rtos/src/os_time.c
    rtos/src/os_fault_core.c
    rtos/port/os_port.c

    # Layer 2: IPC & Sync
    rtos/src/os_sync.c
    rtos/src/os_fifo.c

    # Syscalls, MPU domains and formatter
    rtos/src/os_fmt.c
    rtos/src/os_syscall.c
    rtos/src/os_mpu.c

    # User-Mode shell (module map in shell/shell_internal.h)
    shell/shell.c
    shell/shell_line.c
    shell/shell_util.c
    shell/cmd_system.c
    shell/cmd_net.c
    shell/cmd_fs.c
    shell/cmd_apps.c
    shell/cmd_villain.c
)

if("${TEST}" STREQUAL "L3")
    list(APPEND MAGENTA_C_SOURCES
        fs/flash_hal.c
        fs/magenta_fs.c
        user/os_nano.c
        user/mcc.c
        user/os_userapp.c
        net/cyw43/async_context_magenta.c
        net/lwip/arch/sys_arch.c
        net/net_manager.c
        net/tcp_isn.c
        net/ssh/mlkem768.c
        net/ssh/ssh_crypto.c
        net/ssh/ssh_server.c
    )
endif()

add_executable(Magenta
    ${MAGENTA_C_SOURCES}
    rtos/port/os_port_asm.s
)

# Strict warnings on MagentaRTOS sources (without breaking Pico SDK files)
set_source_files_properties(${MAGENTA_C_SOURCES} PROPERTIES
    COMPILE_OPTIONS "-Wall;-Wextra;-Wshadow"
)

if("${TEST}" STREQUAL "L3")
    set_source_files_properties(fs/flash_hal.c fs/magenta_fs.c user/mcc.c user/os_userapp.c PROPERTIES
        COMPILE_OPTIONS "-Wall;-Wextra;-Wshadow;-fstack-usage"
    )
endif()

if(OS_DISABLE_FPU_SCRUB_FOR_TEST)
    target_compile_definitions(Magenta PRIVATE OS_DISABLE_FPU_SCRUB_FOR_TEST=1)
endif()

# 3. Include Directories
target_include_directories(Magenta PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/rtos/inc
    ${CMAKE_CURRENT_LIST_DIR}/rtos/port
    ${CMAKE_CURRENT_LIST_DIR}/shell
)

# 4. Link to Pico libraries
target_link_libraries(Magenta PRIVATE
    pico_stdlib
    hardware_gpio
    hardware_uart
    hardware_exception
    hardware_watchdog
)

if("${TEST}" STREQUAL "L3")
    suppress_mbedtls_warnings()
    target_sources(Magenta PRIVATE
        ${PICO_SDK_PATH}/src/rp2_common/pico_mbedtls/pico_mbedtls.c
    )
    target_include_directories(Magenta PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}/fs
        ${CMAKE_CURRENT_LIST_DIR}/user
        ${CMAKE_CURRENT_LIST_DIR}/net
        ${CMAKE_CURRENT_LIST_DIR}/net/cyw43
        ${CMAKE_CURRENT_LIST_DIR}/net/lwip
        ${CMAKE_CURRENT_LIST_DIR}/net/ssh
        ${CMAKE_CURRENT_LIST_DIR}/config
    )
    target_compile_definitions(Magenta PRIVATE
        MAGENTA_NET_ENABLED=1
        MAGENTA_FS_ENABLED=1
        CYW43_LWIP=1
        PICO_CYW43_ARCH_HEADER=cyw43_arch_magenta.h
        PICO_CYW43_LOGGING_ENABLED=0
        PICO_MBEDTLS_SHA256_ALT_USE_DMA=0
        LWIP_PROVIDE_ERRNO=1
        OS_MAX_SEMS=24U
        OS_MAX_MUTEXES=20U
        OS_MAX_QUEUES=12U
        OS_MAX_EVENTS=12U
    )
    target_link_libraries(Magenta PRIVATE
        hardware_flash
        pico_cyw43_arch
        pico_async_context_base
        pico_lwip
        pico_lwip_arch
        pico_mbedtls_crypto
        pico_mbedtls_headers
        pico_sha256
        pico_rand
    )
    # CPU budget of Task_Cyw43: hooks into the unbounded receive loop of the radio driver
    target_link_options(Magenta PRIVATE
        "LINKER:--wrap=cyw43_ll_process_packets"
        "LINKER:--wrap=cyw43_cb_process_ethernet"
    )
endif()

# 5. Enable USB CDC stdio only (disabling blocking 115200 UART avoids tick/console stalls)
pico_enable_stdio_usb(Magenta 1)
pico_enable_stdio_uart(Magenta 0)

# 6. Official Pico SDK linker overrides (.magenta_user_domains SRAM + .magenta_kernel_secrets Flash)
pico_add_linker_script_override_path(Magenta ${CMAKE_CURRENT_LIST_DIR}/linker
    FILES section_extra_post_data.incl section_flash_end.incl)

# 7. Generate .uf2 / .bin / .hex outputs
pico_add_extra_outputs(Magenta)

# 7. Post-build ELF static verification (CLZ in OS_Scheduler + User-Mode isolation check)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_custom_command(TARGET Magenta POST_BUILD
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/scripts/check_elf_user_isolation.py
            --test ${TEST} $<TARGET_FILE:Magenta>
    COMMENT "Running MagentaRTOS ELF isolation & CLZ post-build verification (TEST=${TEST})"
)
