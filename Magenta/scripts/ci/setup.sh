#!/usr/bin/env bash
# Prepares a clean Ubuntu 26.04 machine or container for the host tests and the firmware build.
# Usage: PICO_SDK_PATH=<dir> ./Magenta/scripts/ci/setup.sh
# The compiler matters: [ARM-CT-DISASM] audits the exact branches emitted by the ARM GCC of this
# release, and the SSH tests need an OpenSSH client that supports mlkem768x25519-sha256.
set -euo pipefail

PICO_SDK_VERSION="2.3.1"
: "${PICO_SDK_PATH:?set PICO_SDK_PATH to the directory that will hold the Pico SDK}"

export DEBIAN_FRONTEND=noninteractive
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"
${SUDO} apt-get update -q
${SUDO} apt-get install -yq --no-install-recommends \
    build-essential ca-certificates cmake git ninja-build openssh-client python3 \
    gcc-arm-none-eabi libnewlib-arm-none-eabi libstdc++-arm-none-eabi-newlib

if [ ! -f "${PICO_SDK_PATH}/pico_sdk_init.cmake" ]; then
    git clone -q --depth 1 --branch "${PICO_SDK_VERSION}" https://github.com/raspberrypi/pico-sdk.git "${PICO_SDK_PATH}"
    git -C "${PICO_SDK_PATH}" submodule update -q --init --depth 1 \
        lib/cyw43-driver lib/lwip lib/mbedtls lib/tinyusb
fi

arm-none-eabi-gcc --version | head -1
ssh -V
