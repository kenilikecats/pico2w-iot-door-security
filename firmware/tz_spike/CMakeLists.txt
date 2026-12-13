# TrustZone 試做（RP2350 / Pico 2 W）：Secure + Non-secure 單一映像
cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# == Pico VS Code 擴充用，請勿改動 ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.3.1)
set(toolchainVersion 15_2_Rel1)
set(picotoolVersion 2.3.1)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================
set(PICO_BOARD pico2_w CACHE STRING "Board type")
# TrustZone 只存在於 Arm 核心（不可用 RISC-V）
set(PICO_PLATFORM rp2350-arm-s CACHE STRING "Platform")

include(pico_sdk_import.cmake)
project(tz_spike C CXX ASM)
pico_sdk_init()

add_executable(tz_spike
    secure.c
    ns_app.c
    tz_gateway.S
)
target_include_directories(tz_spike PRIVATE ${CMAKE_CURRENT_LIST_DIR})

# Secure 端：啟用 CMSE（BLXNS 呼叫 Non-secure、cmse_check_address_range 等內建函式）
# 閘道為手寫（tz_gateway.S），不使用 cmse_nonsecure_entry 的自動 veneer
set_source_files_properties(secure.c PROPERTIES COMPILE_OPTIONS "-mcmse")
# Non-secure 端：禁止編譯器自動插入 memcpy/memset（那些在 Secure flash）
set_source_files_properties(ns_app.c PROPERTIES COMPILE_OPTIONS "-ffreestanding;-fno-builtin;-fno-stack-protector")

# 以 ld/ 內的 section_extra_post_*.incl 覆寫 SDK 的空白掛勾
pico_add_linker_script_override_path(tz_spike ${CMAKE_CURRENT_LIST_DIR}/ld)

target_link_libraries(tz_spike
    pico_stdlib
    pico_sha256
    hardware_exception
    hardware_watchdog
)

pico_enable_stdio_usb(tz_spike 1)
pico_enable_stdio_uart(tz_spike 0)
pico_add_extra_outputs(tz_spike)
