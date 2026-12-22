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

# 2. Initialize the SDK
pico_sdk_init()

set(TEST "L1" CACHE STRING "Test suite to build (L1 or L2)")
set_property(CACHE TEST PROPERTY STRINGS "L1" "L2")

if("${TEST}" STREQUAL "L2")
    set(TEST_APP_SOURCE "tests/test_sync.c")
elseif("${TEST}" STREQUAL "L3")
    message(FATAL_ERROR "L3 test target planned for Phase 4")
else()
    set(TEST_APP_SOURCE "tests/main.c")
endif()

message(STATUS "TEST: ${TEST} (${TEST_APP_SOURCE})")

set(MAGENTA_C_SOURCES
    ${TEST_APP_SOURCE}

    # Layer 1: Microkernel Core O(1) & Porting
    rtos/src/os_kernel.c
    rtos/src/os_time.c
    rtos/port/os_port.c

    # Layer 2: IPC & Sync
    rtos/src/os_sync.c
    rtos/src/os_fifo.c

    # Layer 3 / Syscalls / User-mode Shell & Formatter
    rtos/src/os_fmt.c
    rtos/src/os_syscall.c
    rtos/src/os_mpu.c
    rtos/src/os_shell.c
)

add_executable(Magenta
    ${MAGENTA_C_SOURCES}
    rtos/port/os_port_asm.s
)

# Strict warnings on MagentaRTOS sources (without breaking Pico SDK files)
set_source_files_properties(${MAGENTA_C_SOURCES} PROPERTIES
    COMPILE_OPTIONS "-Wall;-Wextra;-Wshadow"
)

# 3. Include Directories
target_include_directories(Magenta PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/rtos/inc
    ${CMAKE_CURRENT_LIST_DIR}/rtos/port
    ${CMAKE_CURRENT_LIST_DIR}/drivers
)

# 4. Link to Pico libraries
target_link_libraries(Magenta PRIVATE
    pico_stdlib
    hardware_gpio
    hardware_uart
    hardware_exception
    hardware_watchdog
)

# 5. Enable USB CDC stdio only (disabling blocking 115200 UART avoids tick/console stalls)
pico_enable_stdio_usb(Magenta 1)
pico_enable_stdio_uart(Magenta 0)

# 6. Generate .uf2 / .bin / .hex outputs
pico_add_extra_outputs(Magenta)

# 7. Post-build ELF static verification (CLZ in OS_Scheduler + User-Mode isolation check)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_custom_command(TARGET Magenta POST_BUILD
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/scripts/check_elf_user_isolation.py
            --test ${TEST} $<TARGET_FILE:Magenta>
    COMMENT "Running MagentaRTOS ELF isolation & CLZ post-build verification (TEST=${TEST})"
)
